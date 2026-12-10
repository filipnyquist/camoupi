import { mkdir, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { Type } from "typebox";
import type { Route } from "playwright-core";
import { filterRecords, fmtLine, type NetRecord, toCurl, toHar } from "../net.ts";
import { clip, Counter, redactHeaders, sz } from "../util.ts";
import { delta, type Deps, finish, mark, settle, spill } from "./common.ts";
import { StringEnum } from "./common.ts";

const FilterProps = {
	method: Type.Optional(Type.String()),
	status: Type.Optional(Type.String({ description: "exact (500) or class (4xx)" })),
	host: Type.Optional(Type.String({ description: "substring of host" })),
	path_regex: Type.Optional(Type.String({ description: "regex on path+query" })),
	type: Type.Optional(Type.String({ description: "resource type: document, xhr, fetch, script, websocket, other…" })),
	body_contains: Type.Optional(Type.String({ description: "substring in request or response body" })),
	since_id: Type.Optional(Type.String({ description: "only after this request id, e.g. r40" })),
	action: Type.Optional(Type.String({ description: "only requests caused by this action id, e.g. a7" })),
	tab: Type.Optional(Type.String()),
	source: Type.Optional(StringEnum(["browser", "replay"] as const)),
	in_scope_only: Type.Optional(Type.Boolean({ description: "default true" })),
	include_static: Type.Optional(Type.Boolean({ description: "include images/css/fonts (default false)" })),
};

const HOP = /^(host|content-length|connection|keep-alive|transfer-encoding|te|upgrade|proxy-connection)$/i;
const titleOf = (b?: string) => b?.match(/<title[^>]*>([^<]*)/i)?.[1]?.trim();

function grepCtx(text: string, re: RegExp, max = 8, ctxLen = 80): string[] {
	const out: string[] = [];
	const g = new RegExp(re.source, re.flags.includes("g") ? re.flags : re.flags + "g");
	let m: RegExpExecArray | null;
	while ((m = g.exec(text)) && out.length < max) {
		out.push(`@${m.index}: …${text.slice(Math.max(0, m.index - ctxLen), m.index + m[0].length + ctxLen).replace(/\s+/g, " ")}…`);
		if (m[0].length === 0) g.lastIndex++;
	}
	return out;
}

export function registerNetTools({ pi, rt }: Deps) {
	const seq = { executionMode: "sequential" as const };

	pi.registerTool({
		name: "cf_net_list", label: "Network log", ...seq,
		description: "List captured HTTP traffic of the active session, one line per request: id method status host+path size type [flags] action tab. " +
			"Every request is attributed to the cf_* action (aN) that caused it. Static assets and out-of-scope hosts are hidden by default. Use cf_net_get for details.",
		parameters: Type.Object({ ...FilterProps, limit: Type.Optional(Type.Number({ description: "default 40, newest last" })), offset: Type.Optional(Type.Number()) }),
		async execute(_id, p) {
			return rt.run(async () => {
				const s = await rt.session();
				const recs = await filterRecords(s.store, p);
				const limit = p.limit ?? 40;
				const end = recs.length - (p.offset ?? 0);
				const page = recs.slice(Math.max(0, end - limit), end);
				const head = `${recs.length} matching of ${s.store.records.length} captured${recs.length > page.length ? ` (showing ${page.length}; use offset/limit or filters)` : ""}`;
				return finish(rt, [head, ...page.map(fmtLine)].join("\n"), "net_list");
			});
		},
	});

	pi.registerTool({
		name: "cf_net_get", label: "Request details", ...seq,
		description: "Show one captured request/response. part: summary (default), request (headers+body), response (headers+body), headers, body (response body), all. " +
			"Large bodies are paged with offset/limit; search (regex) returns matches with context instead (good for finding reflections). Secret-looking headers are redacted unless reveal_secrets=true. save_to writes the raw response body to a file.",
		parameters: Type.Object({
			id: Type.String(),
			part: Type.Optional(StringEnum(["summary", "request", "response", "headers", "body", "all"] as const)),
			offset: Type.Optional(Type.Number()),
			limit: Type.Optional(Type.Number({ description: "body chars, default 6000" })),
			search: Type.Optional(Type.String({ description: "regex searched in request+response bodies" })),
			reveal_secrets: Type.Optional(Type.Boolean()),
			save_to: Type.Optional(Type.String()),
		}),
		async execute(_id, p) {
			return rt.run(async () => {
				const s = await rt.session();
				const r = s.store.get(p.id);
				const body = (await s.store.body(r))?.toString("utf8");
				const hdrs = (h?: Record<string, string>) => Object.entries(redactHeaders(h ?? {}, p.reveal_secrets)).map(([k, v]) => `  ${k}: ${v}`).join("\n");
				if (p.save_to) { const b = await s.store.body(r); if (b) await writeFile(p.save_to, b); }
				const lines = [fmtLine(r), `url: ${r.url}`];
				if (r.failure) lines.push("failure: " + r.failure);
				if (p.search) {
					const re = new RegExp(p.search, "i");
					lines.push(`request body matches:`, ...grepCtx(r.postData ?? "", re), `response body matches (${sz(body?.length)}):`, ...grepCtx(body ?? "", re));
					return finish(rt, lines.join("\n"), "net_get");
				}
				const part = p.part ?? "summary";
				const off = p.offset ?? 0, lim = p.limit ?? 6000;
				const bodySlice = (b?: string) => b == null ? "(no body captured)" : b.slice(off, off + lim) + (b.length > off + lim ? `\n…[${b.length - off - lim} more chars; offset=${off + lim}]` : "") + (r.bodyTruncated ? "\n[body capture capped at 2MB]" : "");
				if (part === "summary") {
					lines.push(`time: ${new Date(r.t).toISOString()} dur=${r.durMs ?? "?"}ms action=${r.action ?? "-"} tab=${r.tab ?? "-"} source=${r.source}${r.of ? " of " + r.of : ""}`);
					const interesting = /^(content-type|location|set-cookie|content-security-policy|access-control-|x-frame-options|server|x-powered-by|www-authenticate|cache-control)/i;
					lines.push("response headers (selected):", hdrs(Object.fromEntries(Object.entries(r.resHeaders ?? {}).filter(([k]) => interesting.test(k)))));
					if (r.postData) lines.push("request body: " + clip(r.postData, 500));
					lines.push(`response body: ${sz(body?.length)} ${titleOf(body) ? "title=" + JSON.stringify(titleOf(body)) : ""}`, clip(body ?? "", 600));
				}
				if (part === "request" || part === "headers" || part === "all") lines.push(`--- request ${r.method} ${r.url}`, hdrs(r.reqHeaders));
				if (part === "request" || part === "all") lines.push(r.postData ? r.postData.slice(off, off + lim) : "(no request body)");
				if (part === "response" || part === "headers" || part === "all") lines.push(`--- response ${r.status ?? ""} ${r.statusText ?? ""}`, hdrs(r.resHeaders));
				if (part === "response" || part === "body" || part === "all") lines.push(bodySlice(body));
				return finish(rt, lines.join("\n"), "net_get");
			});
		},
	});

	pi.registerTool({
		name: "cf_net_replay", label: "Replay request", ...seq,
		description: "Re-send a captured request (by id) or a raw one, applying only the changes in patch (url, method, params, headers, body, body_params). " +
			"Default sends via Playwright's HTTP client sharing the session cookie jar/proxy (fast, NOT rendered, no JS runs). render=true sends it from the browser tab instead " +
			"(GET → navigation, form POST → submitted form, other → fetch + document.write) so the response is parsed and executed — use this to confirm XSS (watch for dialogs). " +
			"Returns new id, status, diff vs original, and grep matches. Out-of-scope URLs are refused.",
		parameters: Type.Object({
			id: Type.Optional(Type.String({ description: "request id to start from" })),
			raw: Type.Optional(Type.Object({ method: Type.String(), url: Type.String(), headers: Type.Optional(Type.Record(Type.String(), Type.String())), body: Type.Optional(Type.String()) })),
			patch: Type.Optional(Type.Object({
				url: Type.Optional(Type.String()),
				method: Type.Optional(Type.String()),
				params: Type.Optional(Type.Record(Type.String(), Type.Union([Type.String(), Type.Null()]), { description: "query params to set (null deletes)" })),
				headers: Type.Optional(Type.Record(Type.String(), Type.Union([Type.String(), Type.Null()]), { description: "headers to set (null deletes)" })),
				body: Type.Optional(Type.String({ description: "replace whole body" })),
				body_params: Type.Optional(Type.Record(Type.String(), Type.Union([Type.String(), Type.Null()]), { description: "set fields in urlencoded or JSON body" })),
			})),
			use_session_cookies: Type.Optional(Type.Boolean({ description: "default true: drop original Cookie header, let the jar attach current cookies" })),
			follow_redirects: Type.Optional(Type.Boolean({ description: "default false" })),
			render: Type.Optional(Type.Boolean()),
			grep: Type.Optional(Type.String({ description: "regex to look for in the response (e.g. your payload)" })),
			timeout_ms: Type.Optional(Type.Number()),
		}),
		async execute(_id, p) {
			return rt.run(async () => {
				const s = await rt.session();
				const o: Pick<NetRecord, "method" | "url" | "reqHeaders" | "postData" | "status" | "size" | "id"> & { body?: string; resHeaders?: Record<string, string> } =
					p.id ? { ...s.store.get(p.id), body: (await s.store.body(s.store.get(p.id)))?.toString("utf8") } :
					p.raw ? { id: "raw", method: p.raw.method, url: p.raw.url, reqHeaders: p.raw.headers ?? {}, postData: p.raw.body } :
					(() => { throw new Error("id or raw required"); })();
				const patch = p.patch ?? {};
				const u = new URL(patch.url ?? o.url);
				for (const [k, v] of Object.entries(patch.params ?? {})) v === null ? u.searchParams.delete(k) : u.searchParams.set(k, v);
				const url = u.toString();
				s.assertScope(url);
				const method = (patch.method ?? o.method).toUpperCase();
				const headers: Record<string, string> = {};
				for (const [k, v] of Object.entries(o.reqHeaders)) if (!HOP.test(k) && !k.startsWith(":")) headers[k.toLowerCase()] = v;
				if (p.use_session_cookies !== false) delete headers.cookie;
				for (const [k, v] of Object.entries(patch.headers ?? {})) v === null ? delete headers[k.toLowerCase()] : (headers[k.toLowerCase()] = v);
				let body = patch.body ?? o.postData;
				if (patch.body_params && body !== undefined) {
					const ct = headers["content-type"] ?? "";
					if (/json/.test(ct)) {
						const j = JSON.parse(body);
						for (const [k, v] of Object.entries(patch.body_params)) v === null ? delete j[k] : (j[k] = v);
						body = JSON.stringify(j);
					} else {
						const f = new URLSearchParams(body);
						for (const [k, v] of Object.entries(patch.body_params)) v === null ? f.delete(k) : f.set(k, v);
						body = f.toString();
					}
				} else if (patch.body_params) body = new URLSearchParams(Object.entries(patch.body_params).filter(([, v]) => v !== null) as [string, string][]).toString();
				const a = s.beginAction(`replay ${o.id}${p.render ? " (render)" : ""}`);
				const m = mark(s);

				if (p.render) {
					const page = await s.page();
					const ct = headers["content-type"] ?? "";
					let mode: string;
					if (method === "GET") {
						mode = "navigation";
						await page.goto(url, { referer: headers.referer, timeout: p.timeout_ms ?? 30000 }).catch(() => {});
					} else if (!body || /x-www-form-urlencoded/.test(ct)) {
						mode = "form submit";
						if (!page.url().startsWith(u.origin)) await page.goto(u.origin + "/", { timeout: p.timeout_ms ?? 30000 }).catch(() => {});
						const loaded = page.waitForEvent("load", { timeout: p.timeout_ms ?? 30000 }).catch(() => {});
						await page.evaluate(([action, method, body]) => {
							const f = document.createElement("form");
							f.method = method; f.action = action; f.style.display = "none";
							for (const [k, v] of new URLSearchParams(body ?? "")) { const i = document.createElement("textarea"); i.name = k; i.value = v; f.appendChild(i); }
							document.body.appendChild(f); f.submit();
						}, [url, method, body] as const);
						await loaded;
					} else {
						mode = "fetch + document.write";
						if (!page.url().startsWith(u.origin)) await page.goto(u.origin + "/", { timeout: p.timeout_ms ?? 30000 }).catch(() => {});
						await page.evaluate(async ([url, method, headers, body]) => {
							const h = { ...headers } as Record<string, string>;
							for (const k of Object.keys(h)) if (/^(cookie|user-agent|accept-encoding|origin|referer|sec-)/i.test(k)) delete h[k];
							const r = await fetch(url, { method, headers: h, body, credentials: "include" });
							const t = await r.text();
							document.open(); document.write(t); document.close();
						}, [url, method, headers, body] as const).catch(() => {});
					}
					await settle(page, 1500, s);
					return finish(rt, `${a} rendered via ${mode} on ${s.current}: ${page.url()}\n${delta(s, m) || "(no new requests/dialogs)"}`, "replay", { action: a });
				}

				const rec = s.store.newReplayRecord({ method, url, reqHeaders: headers, postData: body, of: o.id });
				const data = body?.startsWith("base64:") ? Buffer.from(body.slice(7), "base64") : body;
				const res = await s.context.request.fetch(url, { method, headers, data, maxRedirects: p.follow_redirects ? 20 : 0, failOnStatusCode: false, timeout: p.timeout_ms ?? 30000, ignoreHTTPSErrors: true });
				rec.status = res.status(); rec.statusText = res.statusText(); rec.resHeaders = res.headers(); rec.mime = rec.resHeaders["content-type"]?.split(";")[0]; rec.durMs = Date.now() - rec.t;
				const buf = await res.body().catch(() => Buffer.alloc(0));
				await s.store.saveBody(rec, buf);
				await s.store.persist(rec);
				const nb = buf.toString("utf8");
				const diff: string[] = [];
				if (o.status !== undefined && o.status !== rec.status) diff.push(`status ${o.status} → ${rec.status}`);
				if (o.size !== undefined && o.size !== rec.size) diff.push(`size ${sz(o.size)} → ${sz(rec.size)} (Δ${(rec.size ?? 0) - (o.size ?? 0)})`);
				const t1 = titleOf(o.body), t2 = titleOf(nb);
				if (t1 !== t2) diff.push(`title ${JSON.stringify(t1)} → ${JSON.stringify(t2)}`);
				if (rec.resHeaders["set-cookie"]) diff.push("set-cookie: " + rec.resHeaders["set-cookie"].split("\n").map((c) => c.split("=")[0]).join(", "));
				if (rec.resHeaders.location) diff.push("location: " + rec.resHeaders.location);
				const lines = [fmtLine(rec), diff.length ? "diff: " + diff.join("; ") : "diff: (same status/size/title)"];
				if (p.grep) { const g = grepCtx(nb, new RegExp(p.grep, "i")); lines.push(`grep /${p.grep}/: ${g.length ? "" : "no match"}`, ...g); }
				else lines.push("body: " + clip(nb, 800));
				return finish(rt, lines.join("\n"), "replay", { id: rec.id });
			});
		},
	});

	pi.registerTool({
		name: "cf_dialogs", label: "Check dialogs", ...seq,
		description: "Check JavaScript dialogs (alert/confirm/prompt/beforeunload) raised by pages in the active session — the execution proof for XSS payloads. " +
			"Dialogs are captured at the browser engine level (works despite Camoufox's isolated worlds) and auto-handled per the session dialog_policy so pages never hang. " +
			"Change handling at any time: set_policy (accept|dismiss) and screenshot=true|false (capture each dialog before closing it: native screenshot of the real alert box incl. URL bar; ONLY possible when the browser runs in virtual/Xvfb mode — otherwise this returns an error). " +
			"show_screenshot=true returns the latest matching dialog's screenshot inline. " +
			"Filter by since (dN), action (aN), match (regex on message, e.g. your unique marker); wait_ms waits for a matching dialog to appear. Returns found yes/no plus entries.",
		parameters: Type.Object({
			match: Type.Optional(Type.String({ description: "regex on dialog message" })),
			since: Type.Optional(Type.String({ description: "dialog id, e.g. d3" })),
			action: Type.Optional(Type.String({ description: "action id that triggered it, e.g. a12" })),
			type: Type.Optional(StringEnum(["alert", "confirm", "prompt", "beforeunload"] as const)),
			wait_ms: Type.Optional(Type.Number({ description: "wait up to this long for a matching dialog (max 60000)" })),
			set_policy: Type.Optional(StringEnum(["dismiss", "accept"] as const)),
			screenshot: Type.Optional(Type.Boolean({ description: "enable/disable screenshot-before-close for future dialogs" })),
			show_screenshot: Type.Optional(Type.Boolean({ description: "return the newest matching dialog screenshot as an image" })),
			limit: Type.Optional(Type.Number()),
		}),
		async execute(_id, p, signal) {
			const s = await rt.run(() => rt.session());
			if (p.set_policy) s.dialogPolicy = p.set_policy;
			if (p.screenshot === true) {
				const sup = await rt.dialogCaptureSupport();
				if (!sup.ok) throw new Error(sup.reason);
			}
			if (p.screenshot !== undefined) s.dialogScreenshot = p.screenshot;
			await s.idle();
			const re = p.match ? new RegExp(p.match, "i") : undefined;
			const since = p.since ? Number(p.since.slice(1)) : 0;
			const ok = (d: (typeof s.dialogs)[0]) => (!since || Number(d.id.slice(1)) > since) && (!p.action || d.action === p.action) && (!p.type || d.type === p.type) && (!re || re.test(d.message));
			let found = s.dialogs.filter(ok);
			if (!found.length && p.wait_ms) {
				// not serialized through rt.run so other tools could still act; we only listen
				await new Promise<void>((resolve) => {
					const done = () => { s.dialogWaiters.delete(w); clearTimeout(t); resolve(); };
					const w = (d: (typeof s.dialogs)[0]) => { if (ok(d)) done(); };
					const t = setTimeout(done, Math.min(p.wait_ms!, 60000));
					s.dialogWaiters.add(w);
					signal?.addEventListener("abort", done, { once: true });
				});
				found = s.dialogs.filter(ok);
			}
			const rows = found.slice(-(p.limit ?? 30)).map((d) => `${d.id} ${d.type}(${JSON.stringify(clip(d.message, 300))}) ${d.handled} action=${d.action ?? "-"} ${d.tab} ${d.url} @${new Date(d.t).toISOString()}${d.screenshot ? `\n   📷 ${d.screenshot} (${d.screenshotKind})` : d.screenshotKind === "failed" ? "\n   📷 screenshot failed (display capture unavailable)" : ""}`);
			const head = `found: ${found.length ? "YES (" + found.length + ")" : "no"} — policy=${s.dialogPolicy} screenshot=${s.dialogScreenshot ? "on" : "off"} (browser mode ${rt.mode}), total dialogs=${s.dialogs.length}`;
			const res = await finish(rt, head + (rows.length ? "\n" + rows.join("\n") : ""), "dialogs", { found: found.length });
			const withShot = [...found].reverse().find((d) => d.screenshot);
			if (p.show_screenshot && withShot?.screenshot) {
				const { readFile } = await import("node:fs/promises");
				(res.content as any[]).push({ type: "image", data: (await readFile(withShot.screenshot)).toString("base64"), mimeType: "image/png" });
			}
			return res;
		},
	});

	// ---- deferred (loaded on demand via tool_search) ----

	interface Rule { id: string; pattern: string; mode: string; handler: (r: Route) => Promise<void>; matcher: string | RegExp; hits: number; desc: string }
	const rules = new Map<string, Map<string, Rule>>();
	const ruleCounter = new Counter("rt");

	pi.registerTool({
		name: "cf_net_route", label: "Intercept rules", ...seq, exposure: "deferred",
		description: "Intercept and modify traffic in the active session. mode: abort (block), fulfill (serve status/headers/body), modify (fetch real response, then remove/set response headers e.g. strip content-security-policy, and body_replace), " +
			"request (modify outgoing request headers/body before sending). pattern: glob ('**/api/*') or regex ('/re/'). Actions: add, list, remove, clear. Keep routes narrow and temporary.",
		parameters: Type.Object({
			action: StringEnum(["add", "list", "remove", "clear"] as const),
			id: Type.Optional(Type.String()),
			pattern: Type.Optional(Type.String()),
			mode: Type.Optional(StringEnum(["abort", "fulfill", "modify", "request"] as const)),
			status: Type.Optional(Type.Number()),
			headers_set: Type.Optional(Type.Record(Type.String(), Type.String())),
			headers_remove: Type.Optional(Type.Array(Type.String())),
			body: Type.Optional(Type.String()),
			body_replace: Type.Optional(Type.Array(Type.Object({ find: Type.String({ description: "regex" }), replace: Type.String() }))),
			times: Type.Optional(Type.Number()),
		}),
		async execute(_id, p) {
			return rt.run(async () => {
				const s = await rt.session();
				let rs = rules.get(s.name);
				if (!rs) rules.set(s.name, (rs = new Map()));
				if (p.action === "add") {
					if (!p.pattern || !p.mode) throw new Error("pattern and mode required");
					const matcher = /^\/.+\/[a-z]*$/.test(p.pattern) ? new RegExp(p.pattern.slice(1, p.pattern.lastIndexOf("/")), p.pattern.slice(p.pattern.lastIndexOf("/") + 1)) : p.pattern;
					const rule: Rule = { id: ruleCounter.next(), pattern: p.pattern, mode: p.mode, matcher, hits: 0, desc: JSON.stringify({ status: p.status, headers_set: p.headers_set, headers_remove: p.headers_remove, body_replace: p.body_replace, body: p.body && clip(p.body, 60) }), handler: async () => {} };
					const rm = (h: Record<string, string>) => { for (const k of p.headers_remove ?? []) delete h[k.toLowerCase()]; return { ...h, ...(p.headers_set ?? {}) }; };
					rule.handler = async (route: Route) => {
						rule.hits++;
						try {
							if (p.mode === "abort") return await route.abort();
							if (p.mode === "fulfill") return await route.fulfill({ status: p.status ?? 200, headers: p.headers_set, body: p.body ?? "" });
							if (p.mode === "request") {
								const h = rm(await route.request().allHeaders());
								return await route.continue({ headers: h, ...(p.body !== undefined ? { postData: p.body } : {}) });
							}
							const resp = await route.fetch();
							let b: string | Buffer = await resp.body();
							if (p.body_replace?.length) { let t = b.toString("utf8"); for (const r of p.body_replace) t = t.replace(new RegExp(r.find, "g"), r.replace); b = t; }
							if (p.body !== undefined) b = p.body;
							const h = rm(resp.headers());
							delete h["content-length"];
							await route.fulfill({ response: resp, status: p.status ?? resp.status(), headers: h, body: b });
						} catch { await route.continue().catch(() => {}); }
					};
					await s.context.route(matcher, rule.handler, { times: p.times });
					rs.set(rule.id, rule);
				} else if (p.action === "remove" && p.id) {
					const r = rs.get(p.id);
					if (r) { await s.context.unroute(r.matcher, r.handler); rs.delete(p.id); }
				} else if (p.action === "clear") {
					for (const r of rs.values()) await s.context.unroute(r.matcher, r.handler).catch(() => {});
					rs.clear();
				}
				return finish(rt, [...rs.values()].map((r) => `${r.id} ${r.mode} ${r.pattern} hits=${r.hits} ${r.desc}`).join("\n") || "(no routes)", "route");
			});
		},
	});

	pi.registerTool({
		name: "cf_net_export", label: "Export traffic", ...seq, exposure: "deferred",
		description: "Export captured traffic (same filters as cf_net_list, or explicit ids) as HAR 1.2, curl commands, or NDJSON to a file (default under .camoupi/exports). For Burp/Caido import or reports.",
		parameters: Type.Object({
			format: StringEnum(["har", "curl", "ndjson"] as const),
			ids: Type.Optional(Type.Array(Type.String())),
			...FilterProps,
			embed_bodies: Type.Optional(Type.Boolean({ description: "HAR: embed response bodies (default true)" })),
			path: Type.Optional(Type.String()),
		}),
		async execute(_id, p) {
			return rt.run(async () => {
				const s = await rt.session();
				const recs = p.ids?.length ? p.ids.map((i) => s.store.get(i)) : await filterRecords(s.store, p);
				const dir = join(rt.baseDir, "exports");
				await mkdir(dir, { recursive: true });
				const path = p.path ?? join(dir, `${s.name}-${Date.now()}.${p.format === "har" ? "har" : p.format === "curl" ? "sh" : "ndjson"}`);
				const data = p.format === "har" ? JSON.stringify(await toHar(s.store, recs, p.embed_bodies !== false), null, 1) : p.format === "curl" ? recs.map((r) => `# ${r.id}\n${toCurl(r)}`).join("\n\n") : recs.map((r) => JSON.stringify(r)).join("\n");
				await writeFile(path, data);
				return finish(rt, `exported ${recs.length} requests → ${path} (${sz(data.length)})`, "export", { path });
			});
		},
	});

	pi.registerTool({
		name: "cf_ws", label: "WebSockets", ...seq, exposure: "deferred",
		description: "Inspect WebSocket connections and frames captured in the active session (observe only; Camoufox cannot intercept WebSockets). Without socket: list sockets. With socket (w1): frames, filter by direction/search.",
		parameters: Type.Object({
			socket: Type.Optional(Type.String()),
			direction: Type.Optional(StringEnum(["sent", "recv"] as const)),
			search: Type.Optional(Type.String()),
			limit: Type.Optional(Type.Number()),
		}),
		async execute(_id, p) {
			return rt.run(async () => {
				const s = await rt.session();
				if (!p.socket) return finish(rt, s.store.ws.map((w) => `${w.id} ${w.url} frames=${w.frames.length}${w.closed ? " closed" : ""} ${w.tab ?? ""}`).join("\n") || "(no websockets)", "ws");
				const w = s.store.ws.find((x) => x.id === p.socket);
				if (!w) throw new Error("unknown socket " + p.socket);
				const re = p.search ? new RegExp(p.search, "i") : undefined;
				const fr = w.frames.map((f, i) => ({ ...f, i })).filter((f) => (!p.direction || f.dir === p.direction) && (!re || re.test(f.data)));
				return finish(rt, fr.slice(-(p.limit ?? 40)).map((f) => `${w.id}#${f.i} ${f.dir === "sent" ? "→" : "←"} ${clip(f.data, 500)}`).join("\n") || "(no frames)", "ws");
			});
		},
	});
}
