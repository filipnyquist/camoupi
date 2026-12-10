import { join } from "node:path";
import type { Locator, Page } from "playwright-core";
import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";
import { Type } from "typebox";

/** String enum as {type:"string", enum:[...]} (provider-friendly, unlike anyOf of literals). */
export const StringEnum = <const T extends readonly string[]>(values: T, opts: { description?: string } = {}) =>
	Type.Unsafe<T[number]>({ type: "string", enum: [...values], ...opts });
import type { Runtime } from "../runtime.ts";
import type { Session } from "../session.ts";
import { fmtLine } from "../net.ts";
import { clip, out } from "../util.ts";

export interface Deps { pi: ExtensionAPI; rt: Runtime }

export const spill = (rt: Runtime) => join(rt.baseDir, "artifacts");

export function locate(page: Page, target: string): Locator {
	const t = target.trim();
	if (/^e\d+$/.test(t)) return page.locator("aria-ref=" + t);
	let m = t.match(/^role:([a-z]+)(?:\[name=(.+)\])?$/i);
	if (m) return page.getByRole(m[1] as any, m[2] ? { name: m[2].replace(/^["']|["']$/g, "") } : {}).first();
	if (t.startsWith("text:")) return page.getByText(t.slice(5)).first();
	if (t.startsWith("label:")) return page.getByLabel(t.slice(6)).first();
	if (t.startsWith("placeholder:")) return page.getByPlaceholder(t.slice(12)).first();
	return page.locator(t).first();
}

export const TARGET_DOC = "Target: snapshot ref (e12), CSS/XPath selector, role:button[name=Save], text:Sign in, label:Email, or placeholder:Search";

const INTERACTIVE = /^\s*- (link|button|textbox|searchbox|checkbox|radio|combobox|listbox|option|menuitem|menuitemcheckbox|menuitemradio|tab|slider|spinbutton|switch|heading|form|dialog|alert|iframe|img)\b/;

export const tabRev = new WeakMap<Page, number>();

export async function snapshot(page: Page, mode = "interactive", opts: { find?: string; scope?: string; max_chars?: number } = {}): Promise<string> {
	const head = `[${await page.title().catch(() => "")}] ${page.url()}`;
	if (mode === "text") {
		const t = await (opts.scope ? locate(page, opts.scope) : page.locator("body")).innerText({ timeout: 5000 }).catch((e) => "(no text: " + e.message + ")");
		return head + "\n" + clip(t, opts.max_chars ?? 10000);
	}
	if (mode === "forms") return head + "\n" + (await formsView(page));
	const target = opts.scope ? locate(page, opts.scope) : page;
	let yaml = await (target as any).ariaSnapshot({ mode: "ai", timeout: 10000 });
	const rev = (tabRev.get(page) ?? 0) + 1;
	tabRev.set(page, rev);
	let lines: string[] = yaml.split("\n");
	if (mode === "interactive") lines = lines.filter((l) => INTERACTIVE.test(l) || /\[ref=/.test(l) && /: \S/.test(l) && !/^\s*- (generic|paragraph|text|list|listitem|row|cell|group)\b/.test(l));
	if (opts.find) {
		const re = new RegExp(opts.find, "i");
		lines = lines.filter((l) => re.test(l));
	}
	let body = lines.join("\n");
	const max = opts.max_chars ?? 12000;
	if (body.length > max) body = body.slice(0, max) + `\n…[snapshot cut at ${max} chars of ${body.length}; use find=, scope= or max_chars=]`;
	return `${head}  (snapshot rev ${rev}, mode ${mode}${opts.find ? ", find " + opts.find : ""})\n${body}`;
}

export async function formsView(page: Page): Promise<string> {
	const forms: any[] = await page.evaluate(() => {
		const f2 = (e: any) => ({ tag: e.tagName.toLowerCase(), type: e.type, name: e.name || e.id, value: String(e.value ?? "").slice(0, 80), hidden: e.type === "hidden" });
		const fs = [...document.forms].map((f, i) => ({ i, action: f.getAttribute("action") ?? "", resolved: f.action, method: (f.getAttribute("method") || "get").toUpperCase(), id: f.id, fields: [...f.elements].map(f2) }));
		const loose = [...document.querySelectorAll("input,textarea,select")].filter((e: any) => !e.form).map(f2);
		return [...fs, ...(loose.length ? [{ i: "loose", action: "", resolved: "", method: "-", id: "", fields: loose }] : [])];
	});
	if (!forms.length) return "(no forms or inputs)";
	return forms.map((f) => `form#${f.i}${f.id ? " id=" + f.id : ""} ${f.method} ${f.resolved || f.action || "(self)"}\n` + f.fields.map((x: any) => `  ${x.hidden ? "[hidden] " : ""}${x.tag}${x.type && x.type !== x.tag ? ":" + x.type : ""} name=${x.name}${x.value ? " value=" + JSON.stringify(x.value) : ""}`).join("\n")).join("\n");
}

/** Mark of everything observed so far, for "what happened since" deltas. */
export function mark(s: Session) {
	return { req: s.store.idNum(s.store.lastId()), log: s.log.length, dialogs: s.dialogs.length };
}

export function delta(s: Session, m: ReturnType<typeof mark>, opts: { maxReq?: number } = {}): string {
	const lines: string[] = [];
	const reqs = s.store.records.filter((r) => s.store.idNum(r.id) > m.req && !r.oos && !["image", "font", "stylesheet", "media"].includes(r.type));
	const all = s.store.records.filter((r) => s.store.idNum(r.id) > m.req);
	if (all.length) {
		lines.push(`requests: ${all[0].id}..${all.at(-1)!.id} (${all.length} total, ${reqs.length} non-static in-scope)`);
		const max = opts.maxReq ?? 8;
		for (const r of reqs.slice(0, max)) lines.push("  " + fmtLine(r));
		if (reqs.length > max) lines.push(`  … +${reqs.length - max} more (cf_net_list since_id=${"r" + m.req})`);
	}
	for (const d of s.dialogs.slice(m.dialogs)) lines.push(`⚠ DIALOG ${d.id} ${d.type}(${JSON.stringify(clip(d.message, 200))}) on ${d.tab} ${clip(d.url, 150)} [${d.handled}]${d.screenshot ? " 📷 " + d.screenshot + " (" + d.screenshotKind + ")" : ""}`);
	for (const e of s.log.slice(m.log)) if ((e.kind === "console" && /error|warn/.test(e.level ?? "")) || e.kind === "pageerror" || e.kind === "crash") lines.push(`${e.kind}${e.level ? "(" + e.level + ")" : ""}: ${clip(e.text, 200)}`);
	return lines.join("\n");
}

export async function settle(page: Page, ms = 1500, s?: Session) {
	await page.waitForLoadState("load", { timeout: ms * 4 }).catch(() => {});
	await page.waitForLoadState("networkidle", { timeout: ms }).catch(() => {});
	await s?.idle();
}

export async function finish(rt: Runtime, txt: string, label: string, details: Record<string, unknown> = {}, maxBytes?: number) {
	return { content: [{ type: "text" as const, text: await out(txt, { spillDir: spill(rt), label, maxBytes }) }], details };
}
