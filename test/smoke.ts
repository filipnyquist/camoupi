/**
 * Smoke test for the Camoufox behaviours camoupi's design depends on.
 * Run: node test/smoke.ts   (re-run on every camoufox/playwright pin bump)
 */
import { firefox, type Browser } from "playwright-core";
import { loadCamoufox } from "../src/camoufox-loader.ts";
import { startFixture } from "./fixture-server.ts";

const results: [string, boolean, string][] = [];
const check = async (name: string, fn: () => Promise<string | boolean>) => {
	try {
		const r = await fn();
		results.push([name, r !== false, typeof r === "string" ? r : ""]);
	} catch (e) {
		results.push([name, false, String((e as Error).message).split("\n")[0]]);
	}
};

const { server, base } = await startFixture();
const { NewBrowser } = await loadCamoufox();
const t0 = Date.now();
const browser = (await NewBrowser(firefox, {
	headless: true,
	os: "linux",
	exclude_addons: ["UBO"] as any,
	main_world_eval: true,
	i_know_what_im_doing: true,
} as any)) as unknown as Browser;
results.push(["launch", true, `${Date.now() - t0}ms ${browser.version()}`]);

const ctx = await browser.newContext();
const page = await ctx.newPage();

await check("dialog event for page alert()", async () => {
	const p = page.waitForEvent("dialog", { timeout: 5000 });
	page.goto(base + "/alert").catch(() => {});
	const d = await p;
	const msg = d.message();
	await d.dismiss();
	return msg === "native-1" ? `type=${d.type()} msg=${msg}` : false;
});

await check("console event from page script", async () => {
	const p = page.waitForEvent("console", { predicate: (m: any) => m.text().includes("PAGE-CONSOLE-1"), timeout: 5000 });
	await page.goto(base + "/console");
	const m = await p;
	return `type=${m.type()}`;
});

await check("isolated evaluate cannot see page global", async () => {
	const v = await page.evaluate("typeof window.pageGlobal");
	return v === "undefined" ? "isolated (as expected)" : `saw: ${v}`;
});

await check("mw: evaluate sees page global", async () => {
	const v = await page.evaluate("mw:window.pageGlobal");
	return v === 42 ? "42" : false;
});

await check("mw: addInitScript reaches main world", async () => {
	const p2 = await ctx.newPage();
	await p2.addInitScript("mw:window.__cpxProbe = 'installed'; ");
	await p2.goto(base + "/console");
	const v = await p2.evaluate("mw:window.__cpxProbe");
	await p2.close();
	return v === "installed" ? "installed" : `got ${v}`;
});

await check("mw: init-script canary callable by page payload", async () => {
	const p2 = await ctx.newPage();
	await p2.addInitScript(`mw:(() => { Object.defineProperty(window, "__cpx", { value: (id) => { document.documentElement.setAttribute("data-cpx-" + id, "1"); console.debug("CPXHIT:" + id); } }); })()`);
	const cons = p2.waitForEvent("console", { predicate: (m: any) => m.text().startsWith("CPXHIT:"), timeout: 5000 });
	await p2.goto(base + "/reflect?q=" + encodeURIComponent("<img src=x onerror=__cpx('xabc12345')>"));
	const m = await cons;
	const attr = await p2.evaluate(() => document.documentElement.hasAttribute("data-cpx-xabc12345"));
	await p2.close();
	return attr ? `console=${m.text()} attr=true` : false;
});

await check("DOM XSS via hash fires alert", async () => {
	const p = page.waitForEvent("dialog", { timeout: 5000 });
	page.goto(base + "/dom#" + encodeURIComponent("<img src=x onerror=alert('dom-1')>")).catch(() => {}); // an open dialog blocks load
	const d = await p; const m = d.message(); await d.dismiss();
	return m === "dom-1" ? m : false;
});

await check("request/response events + response.body()", async () => {
	const seen: string[] = [];
	const h = async (r: any) => { if (r.url().includes("/api/json")) seen.push((await r.body()).toString()); };
	ctx.on("response", h);
	await page.goto(base + "/api/json?q=zz");
	await page.waitForTimeout(200);
	ctx.off("response", h);
	return seen[0]?.includes("zz") ? seen[0] : false;
});

await check("request.postDataBuffer() on form POST", async () => {
	const p = ctx.waitForEvent("request", { predicate: (r: any) => r.url().endsWith("/submit"), timeout: 5000 });
	await page.goto(base + "/form");
	await page.fill("textarea[name=comment]", "hello world");
	await page.click("button");
	const r = await p;
	const b = r.postDataBuffer()?.toString();
	return b?.includes("comment=hello+world") ? b : `got ${b}`;
});

await check("route + fulfill", async () => {
	await ctx.route("**/api/json*", (r: any) => r.fulfill({ status: 200, contentType: "application/json", body: '{"routed":true}' }));
	await page.goto(base + "/api/json");
	const t = await page.textContent("body");
	await ctx.unroute("**/api/json*");
	return t?.includes("routed") ? "fulfilled" : `got ${t}`;
});

await check("route.fetch + modify (strip CSP)", async () => {
	await ctx.route("**/csp*", async (r: any) => {
		const resp = await r.fetch();
		const headers = { ...resp.headers() }; delete headers["content-security-policy"];
		await r.fulfill({ response: resp, headers });
	});
	const p = page.waitForEvent("dialog", { timeout: 5000 });
	page.goto(base + "/csp?q=" + encodeURIComponent("<script>alert('csp-stripped')</script>")).catch(() => {});
	const d = await p; const m = d.message(); await d.dismiss();
	await ctx.unroute("**/csp*");
	return m;
});

await check("storageState round-trip (cookie + localStorage)", async () => {
	await page.goto(base + "/login");
	const st = await ctx.storageState();
	const c2 = await browser.newContext({ storageState: st });
	const p2 = await c2.newPage();
	await p2.goto(base + "/whoami");
	const who = await p2.textContent("body");
	const ls = await p2.evaluate(() => localStorage.getItem("tok"));
	await c2.close();
	return who?.includes("sid=abc123") && ls === "xyz" ? `cookie ok, ls=${ls}` : `who=${who} ls=${ls}`;
});

await check("context.request shares cookie jar", async () => {
	const r = await ctx.request.get(base + "/whoami");
	const j = await r.json();
	return j.cookie?.includes("sid=abc123") ? j.cookie : `got ${JSON.stringify(j)}`;
});

await check("ariaSnapshot", async () => {
	await page.goto(base + "/");
	const s = await page.locator("body").ariaSnapshot();
	return s.includes("Click me") ? s.split("\n").length + " lines" : false;
});

await check("screenshot", async () => {
	const b = await page.screenshot();
	return b.length > 1000 ? b.length + " bytes" : false;
});

await browser.close();
server.close();
let fail = 0;
for (const [n, ok, info] of results) { if (!ok) fail++; console.log(`${ok ? "PASS" : "FAIL"}  ${n}${info ? "  — " + info : ""}`); }
console.log(fail ? `\n${fail} failed` : "\nall passed");
process.exit(fail ? 1 : 0);
