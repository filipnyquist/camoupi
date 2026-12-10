import { appendFile, mkdir, writeFile, readFile } from "node:fs/promises";
import { join } from "node:path";
import type { BrowserContext, Request, Response, Page, WebSocket } from "playwright-core";
import { clip, Counter, isTextualType, sz } from "./util.ts";

export interface NetRecord {
	id: string;
	t: number;
	action?: string;
	tab?: string;
	source: "browser" | "replay";
	of?: string; // replay of
	method: string;
	url: string;
	type: string;
	nav: boolean;
	reqHeaders: Record<string, string>;
	postData?: string; // utf8 (or base64: prefix)
	redirectedFrom?: string;
	status?: number;
	statusText?: string;
	resHeaders?: Record<string, string>;
	mime?: string;
	size?: number;
	bodyFile?: string;
	bodyTruncated?: boolean;
	failure?: string;
	oos?: boolean;
	durMs?: number;
}

export interface WsRecord { id: string; url: string; tab?: string; frames: { dir: "sent" | "recv"; t: number; data: string }[]; closed?: boolean }

const STATIC_RE = /\.(png|jpe?g|gif|webp|avif|ico|svg|woff2?|ttf|otf|eot|mp4|webm|mp3|css|map)(\?|$)/i;
const BODY_CAP = 2_000_000;

export class NetStore {
	records: NetRecord[] = [];
	byId = new Map<string, NetRecord>();
	private ids = new WeakMap<Request, string>();
	private counter = new Counter("r");
	ws: WsRecord[] = [];
	private wsCounter = new Counter("w");
	private bodyDir: string;
	private logFile: string;

	readonly dir: string;
	private hooks: { action: () => string | undefined; tabOf: (p: Page | null) => string | undefined; inScope: (url: string) => boolean };
	constructor(dir: string, hooks: NetStore["hooks"]) {
		this.dir = dir;
		this.hooks = hooks;
		this.bodyDir = join(dir, "bodies");
		this.logFile = join(dir, "traffic.ndjson");
	}

	async init() { await mkdir(this.bodyDir, { recursive: true }); }

	attach(ctx: BrowserContext) {
		ctx.on("request", (req) => this.onRequest(req));
		ctx.on("requestfinished", (req) => void this.onFinished(req).catch(() => {}));
		ctx.on("requestfailed", (req) => {
			const r = this.byId.get(this.ids.get(req) ?? "");
			if (r) { r.failure = req.failure()?.errorText ?? "failed"; void this.persist(r); }
		});
	}

	attachPage(page: Page) {
		page.on("websocket", (ws: WebSocket) => {
			const rec: WsRecord = { id: this.wsCounter.next(), url: ws.url(), tab: this.hooks.tabOf(page), frames: [] };
			this.ws.push(rec);
			const push = (dir: "sent" | "recv") => (f: { payload: string | Buffer }) => {
				if (rec.frames.length > 5000) rec.frames.shift();
				rec.frames.push({ dir, t: Date.now(), data: typeof f.payload === "string" ? f.payload : "base64:" + f.payload.toString("base64") });
			};
			ws.on("framesent", push("sent"));
			ws.on("framereceived", push("recv"));
			ws.on("close", () => (rec.closed = true));
		});
	}

	private onRequest(req: Request) {
		const id = this.counter.next();
		this.ids.set(req, id);
		let frame: Page | null = null;
		try { frame = req.frame().page(); } catch {}
		const pd = req.postDataBuffer();
		const rec: NetRecord = {
			id, t: Date.now(), action: this.hooks.action(), tab: this.hooks.tabOf(frame), source: "browser",
			method: req.method(), url: req.url(), type: req.resourceType(), nav: req.isNavigationRequest(),
			reqHeaders: req.headers(),
			postData: pd ? (isProbablyText(pd) ? pd.toString("utf8") : "base64:" + pd.toString("base64")) : undefined,
			redirectedFrom: req.redirectedFrom() ? this.ids.get(req.redirectedFrom()!) : undefined,
			oos: !this.hooks.inScope(req.url()),
		};
		this.add(rec);
	}

	private async onFinished(req: Request) {
		const rec = this.byId.get(this.ids.get(req) ?? "");
		if (!rec) return;
		const res = await req.response();
		if (!res) return;
		await this.fillResponse(rec, res, req);
		await this.persist(rec);
	}

	async fillResponse(rec: NetRecord, res: Response, req?: Request) {
		rec.status = res.status();
		rec.statusText = res.statusText();
		try { rec.reqHeaders = await (req ?? res.request()).allHeaders(); } catch {}
		rec.resHeaders = await res.allHeaders().catch(() => res.headers());
		rec.mime = rec.resHeaders["content-type"]?.split(";")[0];
		rec.durMs = Date.now() - rec.t;
		const wantBody = !rec.oos && !STATIC_RE.test(rec.url) && isTextualType(rec.mime) && !(rec.status >= 300 && rec.status < 400);
		if (wantBody) {
			const body = await res.body().catch(() => null);
			if (body) await this.saveBody(rec, body);
		} else {
			const len = Number(rec.resHeaders["content-length"]);
			if (!Number.isNaN(len)) rec.size = len;
		}
	}

	async saveBody(rec: NetRecord, body: Buffer) {
		rec.size = body.length;
		const b = body.length > BODY_CAP ? body.subarray(0, BODY_CAP) : body;
		rec.bodyTruncated = body.length > BODY_CAP;
		rec.bodyFile = join(this.bodyDir, rec.id + ".bin");
		await writeFile(rec.bodyFile, b);
	}

	add(rec: NetRecord) {
		this.records.push(rec);
		this.byId.set(rec.id, rec);
		if (this.records.length > 50000) { const old = this.records.shift()!; this.byId.delete(old.id); }
	}

	newReplayRecord(base: Partial<NetRecord> & { method: string; url: string }): NetRecord {
		const rec: NetRecord = { id: this.counter.next(), t: Date.now(), source: "replay", type: "fetch", nav: false, reqHeaders: {}, oos: !this.hooks.inScope(base.url), action: this.hooks.action(), ...base };
		this.add(rec);
		return rec;
	}

	async persist(rec: NetRecord) {
		await appendFile(this.logFile, JSON.stringify(rec) + "\n").catch(() => {});
	}

	async body(rec: NetRecord): Promise<Buffer | null> {
		if (!rec.bodyFile) return null;
		return readFile(rec.bodyFile).catch(() => null);
	}

	get(id: string): NetRecord {
		const r = this.byId.get(id);
		if (!r) throw new Error(`unknown request id ${id} (have r1..${this.records.at(-1)?.id ?? "none"}). Use cf_net_list.`);
		return r;
	}

	lastId() { return this.records.at(-1)?.id; }
	idNum(id?: string) { return id ? Number(id.slice(1)) : 0; }
}

export interface NetFilter {
	method?: string; status?: string; host?: string; path_regex?: string; type?: string; body_contains?: string;
	since_id?: string; action?: string; tab?: string; in_scope_only?: boolean; include_static?: boolean; source?: string;
}

export async function filterRecords(store: NetStore, f: NetFilter): Promise<NetRecord[]> {
	const since = store.idNum(f.since_id);
	const pathRe = f.path_regex ? new RegExp(f.path_regex, "i") : undefined;
	const out: NetRecord[] = [];
	for (const r of store.records) {
		if (since && store.idNum(r.id) <= since) continue;
		if ((f.in_scope_only ?? true) && r.oos) continue;
		if (!f.include_static && (STATIC_RE.test(r.url) || ["image", "font", "stylesheet", "media"].includes(r.type))) continue;
		if (f.method && r.method.toUpperCase() !== f.method.toUpperCase()) continue;
		if (f.status) {
			const s = String(r.status ?? "");
			if (/^\dxx$/i.test(f.status) ? s[0] !== f.status[0] : s !== f.status) continue;
		}
		if (f.type && r.type !== f.type) continue;
		if (f.action && r.action !== f.action) continue;
		if (f.tab && r.tab !== f.tab) continue;
		if (f.source && r.source !== f.source) continue;
		let u: URL | undefined;
		try { u = new URL(r.url); } catch {}
		if (f.host && !u?.host.includes(f.host)) continue;
		if (pathRe && !pathRe.test(u ? u.pathname + u.search : r.url)) continue;
		if (f.body_contains) {
			const b = (await store.body(r))?.toString("utf8") ?? "";
			if (!b.includes(f.body_contains) && !(r.postData ?? "").includes(f.body_contains)) continue;
		}
		out.push(r);
	}
	return out;
}

export function fmtLine(r: NetRecord): string {
	let u: URL | undefined;
	try { u = new URL(r.url); } catch {}
	const p = u ? u.host + clip(u.pathname + u.search, 140) : clip(r.url, 160);
	const flags: string[] = [];
	if (r.resHeaders?.["set-cookie"]) flags.push("set-cookie");
	if (r.postData) flags.push("body:" + sz(r.postData.length));
	if (r.nav) flags.push("nav");
	if (r.source === "replay") flags.push("replay" + (r.of ? "-of-" + r.of : ""));
	if (r.redirectedFrom) flags.push("redir-from-" + r.redirectedFrom);
	if (r.oos) flags.push("OOS");
	const st = r.failure ? "ERR(" + r.failure + ")" : r.status ?? "…";
	return `${r.id} ${r.method} ${st} ${p} ${sz(r.size)} ${r.mime ?? r.type}${flags.length ? " [" + flags.join(",") + "]" : ""}${r.action ? " " + r.action : ""}${r.tab ? " " + r.tab : ""}`;
}

function isProbablyText(b: Buffer): boolean {
	const n = Math.min(b.length, 512);
	for (let i = 0; i < n; i++) { const c = b[i]; if (c === 0 || (c < 9) || (c > 13 && c < 32)) return false; }
	return true;
}

/** HAR 1.2 from the store (Playwright's recordHar only writes on context close). */
export async function toHar(store: NetStore, recs: NetRecord[], embed: boolean) {
	const entries = [];
	for (const r of recs) {
		const u = (() => { try { return new URL(r.url); } catch { return undefined; } })();
		const body = embed ? await store.body(r) : null;
		entries.push({
			startedDateTime: new Date(r.t).toISOString(), time: r.durMs ?? 0, _id: r.id, _action: r.action,
			request: {
				method: r.method, url: r.url, httpVersion: "HTTP/1.1",
				headers: Object.entries(r.reqHeaders).map(([name, value]) => ({ name, value })),
				queryString: u ? [...u.searchParams].map(([name, value]) => ({ name, value })) : [], cookies: [],
				headersSize: -1, bodySize: r.postData?.length ?? 0,
				...(r.postData ? { postData: { mimeType: r.reqHeaders["content-type"] ?? "", text: r.postData } } : {}),
			},
			response: {
				status: r.status ?? 0, statusText: r.statusText ?? "", httpVersion: "HTTP/1.1", cookies: [],
				headers: Object.entries(r.resHeaders ?? {}).map(([name, value]) => ({ name, value })),
				content: { size: r.size ?? 0, mimeType: r.mime ?? "", ...(body ? { text: body.toString("base64"), encoding: "base64" } : {}) },
				redirectURL: r.resHeaders?.location ?? "", headersSize: -1, bodySize: r.size ?? -1,
			},
			cache: {}, timings: { send: 0, wait: r.durMs ?? 0, receive: 0 },
		});
	}
	return { log: { version: "1.2", creator: { name: "camoupi", version: "0.1.0" }, entries } };
}

export function toCurl(r: NetRecord): string {
	const parts = [`curl -i -X ${r.method} ${shq(r.url)}`];
	for (const [k, v] of Object.entries(r.reqHeaders)) if (!/^(host|content-length)$/i.test(k)) parts.push(`-H ${shq(k + ": " + v)}`);
	if (r.postData && !r.postData.startsWith("base64:")) parts.push(`--data-raw ${shq(r.postData)}`);
	return parts.join(" \\\n  ");
}
const shq = (s: string) => "'" + s.replace(/'/g, "'\\''") + "'";
