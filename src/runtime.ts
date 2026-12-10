import { join } from "node:path";
import type { Browser } from "playwright-core";
import { loadCamoufox } from "./camoufox-loader.ts";
import { Session, type SessionOpts } from "./session.ts";
import { findBrowserDisplay, grabDisplay } from "./xgrab.ts";
import { execFileSync } from "node:child_process";

const hasXvfb = () => { try { execFileSync("which", ["Xvfb"], { stdio: "ignore" }); return true; } catch { return false; } };

export interface LaunchPrefs {
	headed?: boolean;
	virtual?: boolean;
	proxy?: { server: string; username?: string; password?: string; bypass?: string };
	extra?: Record<string, unknown>; // passthrough camoufox launch options
}

export class Runtime {
	private browser?: Browser;
	private launching?: Promise<Browser>;
	private tail: Promise<unknown> = Promise.resolve();
	sessions = new Map<string, Session>();
	active = "main";
	baseDir = join(process.cwd(), ".camoupi");
	prefs: LaunchPrefs = {
		headed: process.env.CAMOUPI_HEADED === "1",
		// default: real (headful) Firefox on a hidden Xvfb display — stealthier than headless and lets us
		// capture native dialogs. CAMOUPI_HEADLESS=1 forces true headless.
		virtual: process.env.CAMOUPI_HEADLESS !== "1" && hasXvfb(),
		proxy: process.env.CAMOUPI_PROXY ? { server: process.env.CAMOUPI_PROXY } : undefined,
	};
	display?: string;
	screenSize = process.env.CAMOUFOX_VIRTUAL_DISPLAY_SIZE?.split("x").slice(0, 2).join("x") ?? "1920x1080";
	/** Native dialog screenshots need the browser on camoufox's virtual Xvfb display (captured via the built-in X11 client in xgrab.ts). */
	async dialogCaptureSupport(): Promise<{ ok: boolean; reason?: string }> {
		const fix = "Dialog screenshots only work in virtual (Xvfb) mode: run cf_session action=restart browser_mode=virtual (closes all sessions), or unset CAMOUPI_HEADLESS / don't use --camoupi-headed.";
		if (this.mode !== "virtual") return { ok: false, reason: `cannot screenshot dialogs: browser ${this.launched ? "is running" : "will launch"} in ${this.mode} mode. ${fix}` };
		if (!hasXvfb()) return { ok: false, reason: "cannot screenshot dialogs: Xvfb is not installed (needed for virtual mode)." };
		if (this.launched && !this.display) return { ok: false, reason: "cannot screenshot dialogs: could not find the virtual display of the running browser. Try cf_session action=restart." };
		return { ok: true };
	}
	get mode() { return this.prefs.headed ? "headed" : this.prefs.virtual ? "virtual" : "headless"; }
	private newContextFn?: (b: Browser, o: Record<string, unknown>) => Promise<any>;

	/** Serialize all browser work. */
	run<T>(fn: () => Promise<T>): Promise<T> {
		const p = this.tail.then(fn, fn);
		this.tail = p.catch(() => {});
		return p;
	}

	get launched() { return !!this.browser?.isConnected(); }
	version() { return this.browser?.version(); }

	async getBrowser(): Promise<Browser> {
		if (this.browser?.isConnected()) return this.browser;
		this.launching ??= (async () => {
			const { firefox } = await import("playwright-core");
			if (this.prefs.virtual && !this.prefs.headed) process.env.CAMOUFOX_VIRTUAL_DISPLAY_SIZE ??= this.screenSize + "x24";
			const cf = await loadCamoufox();
			this.newContextFn = cf.NewContext as any;
			const b: Browser = await (cf.NewBrowser as (bt: unknown, o: Record<string, unknown>) => Promise<Browser>)(firefox, {
				headless: this.prefs.headed ? false : this.prefs.virtual ? "virtual" : true,
				os: "linux",
				exclude_addons: ["UBO"],
				main_world_eval: true,
				i_know_what_im_doing: true,
				...(this.prefs.proxy ? { proxy: this.prefs.proxy } : {}),
				...(this.prefs.extra ?? {}),
			});
			b.on("disconnected", () => {
				this.browser = undefined;
				this.sessions.clear();
			});
			this.browser = b;
			this.display = this.prefs.virtual && !this.prefs.headed ? findBrowserDisplay() : undefined;
			return b;
		})().finally(() => (this.launching = undefined));
		return this.launching;
	}

	async startSession(name: string, opts: SessionOpts): Promise<Session> {
		const b = await this.getBrowser();
		const old = this.sessions.get(name);
		if (old) await old.close();
		const s = new Session(name, this.baseDir, opts);
		await s.open(b, this.newContextFn);
		s.captureDisplay = async (out) => {
			if (!this.display) return false;
			await grabDisplay(this.display, out);
			return true;
		};
		this.sessions.set(name, s);
		this.active = name;
		return s;
	}

	/** Active (or named) session; lazily creates "main" with default options. */
	async session(name?: string): Promise<Session> {
		const n = name ?? this.active;
		const s = this.sessions.get(n);
		if (s) return s;
		if (name && name !== "main" && this.sessions.size) throw new Error(`no session "${name}". Sessions: ${[...this.sessions.keys()].join(", ")}`);
		return this.startSession(n, {});
	}

	async shutdown() {
		const b = this.browser;
		this.browser = undefined;
		this.display = undefined;
		for (const s of this.sessions.values()) await s.close();
		this.sessions.clear();
		await b?.close().catch(() => {});
	}
}
