import { mkdir, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { formatSize, truncateHead, truncateTail } from "@earendil-works/pi-coding-agent";

export const SECRET_HEADER_RE = /^(authorization|proxy-authorization|cookie|set-cookie|x-api-key|api-key|x-auth-token|x-csrf-token|x-xsrf-token)$|token|secret|session|passw/i;

export function redactHeaders(h: Record<string, string>, reveal = false): Record<string, string> {
	if (reveal) return h;
	const o: Record<string, string> = {};
	for (const [k, v] of Object.entries(h)) o[k] = SECRET_HEADER_RE.test(k) ? `<redacted len=${v.length}>` : v;
	return o;
}

export function rand(n = 8): string {
	const a = "abcdefghijklmnopqrstuvwxyz0123456789";
	let s = "";
	for (let i = 0; i < n; i++) s += a[Math.floor(Math.random() * a.length)];
	return s;
}


export class Counter {
	private n = 0;
	readonly prefix: string;
	constructor(prefix: string) { this.prefix = prefix; }
	next(): string { return this.prefix + ++this.n; }
}

export function hostMatches(host: string, pattern: string): boolean {
	pattern = pattern.toLowerCase().trim();
	host = host.toLowerCase();
	if (pattern.startsWith("*.")) return host === pattern.slice(2) || host.endsWith(pattern.slice(1));
	return host === pattern;
}

export interface OutOpts { maxBytes?: number; maxLines?: number; tail?: boolean; spillDir?: string; label?: string }

/** Truncate tool output to pi's limits; spill the full text to disk when cut. */
export async function out(text: string, o: OutOpts = {}): Promise<string> {
	const maxBytes = o.maxBytes ?? 30 * 1024;
	const r = (o.tail ? truncateTail : truncateHead)(text, { maxBytes, maxLines: o.maxLines ?? 1500 });
	if (!r.truncated) return text;
	let where = "";
	if (o.spillDir) {
		await mkdir(o.spillDir, { recursive: true });
		const p = join(o.spillDir, `${o.label ?? "out"}-${Date.now()}.txt`);
		await writeFile(p, text);
		where = ` Full output: ${p}`;
	}
	const note = `[truncated: showing ${r.outputLines}/${r.totalLines} lines, ${formatSize(r.outputBytes)}/${formatSize(r.totalBytes)}.${where}]`;
	return o.tail ? note + "\n" + r.content : r.content + "\n" + note;
}

export const sz = (n?: number) => (n == null ? "-" : n < 1024 ? n + "B" : n < 1048576 ? (n / 1024).toFixed(1) + "KB" : (n / 1048576).toFixed(1) + "MB");

export function clip(s: string, n: number): string {
	return s.length > n ? s.slice(0, n) + `…[+${s.length - n}]` : s;
}

export function text(t: string, details: Record<string, unknown> = {}) {
	return { content: [{ type: "text" as const, text: t }], details };
}

export function isTextualType(ct: string | undefined): boolean {
	if (!ct) return true;
	return /text|json|javascript|xml|html|x-www-form-urlencoded|graphql|csv|svg/i.test(ct);
}

export function sleep(ms: number) { return new Promise((r) => setTimeout(r, ms)); }
