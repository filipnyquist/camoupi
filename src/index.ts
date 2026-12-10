/**
 * camoupi — pi extension that drives a Camoufox (stealth Firefox) browser for authorized
 * AI-driven web pentesting: isolated sessions, save/load auth state, navigation & interaction,
 * full network capture/replay/interception, and dialog detection for XSS confirmation.
 *
 * The factory only registers; the browser launches lazily on the first cf_* tool call and is
 * closed on session_shutdown (quit, /reload, /new, resume, fork).
 */
import { mkdir, writeFile } from "node:fs/promises";
import { join } from "node:path";
import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";
import { Runtime } from "./runtime.ts";
import { registerBrowserTools } from "./tools/browser.ts";
import { registerNetTools } from "./tools/net.ts";

export default function camoupi(pi: ExtensionAPI) {
	const rt = new Runtime();

	pi.registerFlag("camoupi-headed", { description: "Run Camoufox with a visible window", type: "boolean", default: false });
	pi.registerFlag("camoupi-proxy", { description: "Upstream proxy for the browser, e.g. http://127.0.0.1:8080", type: "string" });

	registerBrowserTools({ pi, rt });
	registerNetTools({ pi, rt });

	pi.on("session_start", async (_e, ctx) => {
		rt.baseDir = join(ctx.cwd, ".camoupi");
		if (pi.getFlag("camoupi-headed") === true) rt.prefs.headed = true;
		const proxy = pi.getFlag("camoupi-proxy");
		if (typeof proxy === "string" && proxy) rt.prefs.proxy = { server: proxy };
		// artifacts contain live credentials: never commit them
		await mkdir(rt.baseDir, { recursive: true }).catch(() => {});
		await writeFile(join(rt.baseDir, ".gitignore"), "*\n").catch(() => {});
	});

	pi.on("session_shutdown", async () => {
		await rt.shutdown();
	});

	pi.registerCommand("camoupi", {
		description: "camoupi browser control: status | launch | close | headed on|off | proxy <url>|off",
		handler: async (args, ctx) => {
			const [cmd, arg] = (args ?? "").trim().split(/\s+/);
			switch (cmd || "status") {
				case "status": {
					const lines = [`browser: ${rt.launched ? rt.version() + " " + rt.mode : "not launched"} headed=${!!rt.prefs.headed} proxy=${rt.prefs.proxy?.server ?? "-"}`, `dir: ${rt.baseDir}`];
					for (const s of rt.sessions.values()) lines.push(`  ${s.name}${s.name === rt.active ? "*" : ""}: ${s.store.records.length} requests, ${s.dialogs.length} dialogs, tabs ${[...s.tabs.keys()].join(",")}, scope [${s.scope.join(", ") || "ANY"}]`);
					ctx.ui.notify(lines.join("\n"), "info");
					return;
				}
				case "launch": await rt.run(() => rt.getBrowser()); ctx.ui.notify(`Camoufox ${rt.version()} launched`, "info"); return;
				case "close": await rt.run(() => rt.shutdown()); ctx.ui.notify("browser closed", "info"); return;
				case "headed": rt.prefs.headed = arg !== "off"; ctx.ui.notify(`headed=${rt.prefs.headed} (applies on next launch; /camoupi close first)`, "info"); return;
				case "proxy": rt.prefs.proxy = !arg || arg === "off" ? undefined : { server: arg }; ctx.ui.notify(`proxy=${rt.prefs.proxy?.server ?? "-"} (applies on next launch)`, "info"); return;
				default: ctx.ui.notify("usage: /camoupi status|launch|close|headed on|off|proxy <url>|off", "warning");
			}
		},
	});
}
