import { mkdir } from "node:fs/promises";
import { join } from "node:path";
import type { Browser, BrowserContext, BrowserContextOptions, Page } from "playwright-core";
import { NetStore } from "./net.ts";
import { Counter, hostMatches } from "./util.ts";

export interface SessionOpts {
	scope_hosts?: string[];
	proxy?: { server: string; username?: string; password?: string; bypass?: string };
	ignore_https_errors?: boolean;
	extra_headers?: Record<string, string>;
	locale?: string;
	user_agent?: string;
	dialog_policy?: "dismiss" | "accept";
	/** Capture evidence screenshot of each dialog before closing it. */
	dialog_screenshot?: boolean;
	fresh_identity?: boolean;
	state_path?: string;
}

export interface LogEntry { id: string; t: number; kind: "console" | "pageerror" | "dialog" | "crash"; level?: string; text: string; url?: string; tab?: string }
export interface DialogEntry { id: string; t: number; type: string; message: string; defaultValue?: string; url: string; tab: string; action?: string; handled: string; screenshot?: string; screenshotKind?: "native" | "failed" }

export class Session {
	context!: BrowserContext;
	store: NetStore;
	tabs = new Map<string, Page>();
	private pageIds = new WeakMap<Page, string>();
	current?: string;
	private tabCounter = new Counter("t");
	private actionCounter = new Counter("a");
	private logCounter = new Counter("c");
	currentAction?: string;
	actions: { id: string; desc: string; t: number }[] = [];
	log: LogEntry[] = [];
	dialogs: DialogEntry[] = [];
	private dialogCounter = new Counter("d");
	/** Resolvers waiting for the next dialog (cf_dialogs wait). */
	dialogWaiters = new Set<(d: DialogEntry) => void>();
	/** In-flight dialog handling (screenshot + close); tools await this before reporting. */
	private dialogWork = new Set<Promise<void>>();
	async idle(timeoutMs = 15000) {
		const t = Date.now();
		while (this.dialogWork.size && Date.now() - t < timeoutMs) await Promise.race([Promise.all(this.dialogWork), new Promise((r) => setTimeout(r, 250))]);
	}
	dir: string;
	scope: string[];
	dialogPolicy: "dismiss" | "accept";
	dialogScreenshot: boolean;
	/** Native capture hook (set by Runtime when a virtual display is available). Returns false if unavailable. */
	captureDisplay?: (out: string) => Promise<boolean>;

	readonly name: string;
	opts: SessionOpts;
	constructor(name: string, baseDir: string, opts: SessionOpts) {
		this.name = name;
		this.opts = opts;
		this.dir = join(baseDir, "sessions", name);
		this.scope = opts.scope_hosts ?? [];
		this.dialogPolicy = opts.dialog_policy ?? "dismiss";
		this.dialogScreenshot = opts.dialog_screenshot ?? false;
		this.store = new NetStore(this.dir, {
			action: () => this.currentAction,
			tabOf: (p) => (p ? this.pageIds.get(p) : undefined),
			inScope: (u) => this.inScope(u),
		});
	}

	async open(browser: Browser, newContext?: (b: Browser, o: Record<string, unknown>) => Promise<BrowserContext>) {
		await mkdir(this.dir, { recursive: true });
		await this.store.init();
		const o: BrowserContextOptions = {
			ignoreHTTPSErrors: this.opts.ignore_https_errors ?? true,
			...(this.opts.proxy ? { proxy: this.opts.proxy } : {}),
			...(this.opts.extra_headers ? { extraHTTPHeaders: this.opts.extra_headers } : {}),
			...(this.opts.locale ? { locale: this.opts.locale } : {}),
			...(this.opts.user_agent ? { userAgent: this.opts.user_agent } : {}),
			...(this.opts.state_path ? { storageState: this.opts.state_path } : {}),
		};
		this.context = this.opts.fresh_identity && newContext ? await newContext(browser, o as Record<string, unknown>) : await browser.newContext(o);
		this.store.attach(this.context);
		this.context.on("page", (p) => this.registerPage(p));
		for (const p of this.context.pages()) this.registerPage(p);
	}

	inScope(url: string): boolean {
		if (!this.scope.length) return true;
		try {
			const u = new URL(url);
			if (!/^https?:|^wss?:/.test(u.protocol)) return true;
			return this.scope.some((s) => hostMatches(u.hostname, s));
		} catch { return true; }
	}

	assertScope(url: string) {
		if (!this.inScope(url)) throw new Error(`${url} is out of scope for session "${this.name}" (scope: ${this.scope.join(", ")}). Change with cf_session action=scope.`);
	}

	beginAction(desc: string): string {
		const id = this.actionCounter.next();
		this.currentAction = id;
		this.actions.push({ id, desc, t: Date.now() });
		if (this.actions.length > 2000) this.actions.shift();
		return id;
	}

	tabId(p: Page) { return this.pageIds.get(p); }

	registerPage(p: Page): string {
		const existing = this.pageIds.get(p);
		if (existing) return existing;
		const id = this.tabCounter.next();
		this.pageIds.set(p, id);
		this.tabs.set(id, p);
		this.current = id;
		this.wirePage(p, id);
		p.on("close", () => {
			this.tabs.delete(id);
			if (this.current === id) this.current = [...this.tabs.keys()].at(-1);
		});
		return id;
	}

	private pushLog(e: Omit<LogEntry, "id" | "t">) {
		this.log.push({ id: this.logCounter.next(), t: Date.now(), ...e });
		if (this.log.length > 5000) this.log.shift();
	}

	private wirePage(p: Page, tab: string) {
		this.store.attachPage(p);
		// Every dialog must be accepted/dismissed or the page (and the next action) stalls.
		p.on("dialog", (d) => {
			const work = this.handleDialog(p, tab, d).finally(() => this.dialogWork.delete(work));
			this.dialogWork.add(work);
		});
		p.on("console", (m) => this.pushLog({ kind: "console", level: m.type(), text: m.text(), url: m.location()?.url || p.url(), tab }));
		p.on("pageerror", (e) => this.pushLog({ kind: "pageerror", level: "error", text: String(e?.message ?? e), url: p.url(), tab }));
		p.on("crash", () => this.pushLog({ kind: "crash", level: "error", text: "page crashed", url: p.url(), tab }));
	}

	private async handleDialog(p: Page, tab: string, d: import("playwright-core").Dialog) {
		{
			const type = d.type();
			const handled = type === "beforeunload" ? "accepted" : this.dialogPolicy === "accept" ? "accepted" : "dismissed";
			const e: DialogEntry = { id: this.dialogCounter.next(), t: Date.now(), type, message: d.message(), defaultValue: type === "prompt" ? d.defaultValue() : undefined, url: p.url(), tab, action: this.currentAction, handled };
			this.dialogs.push(e);
			if (this.dialogs.length > 5000) this.dialogs.shift();
			this.pushLog({ kind: "dialog", level: type, text: e.message, url: e.url, tab });
			const shot = this.dialogScreenshot && type !== "beforeunload";
			const out = join(this.dir, "..", "..", "artifacts", `dialog-${this.name}-${e.id}-${Date.now()}.png`);
			if (shot && this.captureDisplay) {
				// dialog is still open: grab the real display (Playwright screenshots block while a dialog is up)
				await mkdir(join(out, ".."), { recursive: true }).catch(() => {});
				await new Promise((r) => setTimeout(r, 1000)); // let the dialog paint
				const ok = await this.captureDisplay(out).catch(() => false);
				if (ok) { e.screenshot = out; e.screenshotKind = "native"; }
			}
			try {
				if (handled === "accepted") await d.accept(type === "prompt" ? d.defaultValue() : undefined);
				else await d.dismiss();
			} catch {}
			if (shot && !e.screenshot) e.screenshotKind = "failed";
			for (const w of this.dialogWaiters) w(e);
		}
	}

	async page(): Promise<Page> {
		const cur = this.current ? this.tabs.get(this.current) : undefined;
		if (cur && !cur.isClosed()) return cur;
		const p = await this.context.newPage();
		this.registerPage(p);
		return p;
	}

	async newTab(): Promise<[string, Page]> {
		const p = await this.context.newPage();
		return [this.registerPage(p), p];
	}

	async close() {
		await this.context?.close().catch(() => {});
		this.tabs.clear();
	}
}
