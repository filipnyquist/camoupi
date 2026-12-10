/**
 * End-to-end test of the registered tools through a fake pi host, against the local fixture.
 * Run: node test/tools.test.ts
 */
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import camoupi from "../src/index.ts";
import { startFixture } from "./fixture-server.ts";

const tools = new Map<string, any>();
const handlers = new Map<string, Function[]>();
const fakePi: any = {
	registerTool: (t: any) => tools.set(t.name, t),
	registerFlag: () => {}, getFlag: () => undefined, registerCommand: () => {},
	on: (ev: string, h: Function) => handlers.set(ev, [...(handlers.get(ev) ?? []), h]),
};
camoupi(fakePi);
const cwd = await mkdtemp(join(process.env.TMPDIR ?? tmpdir(), "camoupi-test-"));
for (const h of handlers.get("session_start") ?? []) await h({}, { cwd });

const { server, base } = await startFixture();
let fails = 0;
async function call(name: string, params: any, expect?: RegExp | ((t: string) => boolean), show = 400) {
	const t = tools.get(name);
	let txt: string, err = false;
	try {
		const r = await t.execute("id", params, undefined, undefined, { cwd });
		txt = r.content.map((c: any) => (c.type === "text" ? c.text : `[${c.type} ${c.mimeType} ${c.data.length}b64]`)).join("\n");
	} catch (e: any) { txt = "THROWN: " + e.message; err = true; }
	const ok = expect ? (typeof expect === "function" ? expect(txt) : expect.test(txt)) : !err;
	if (!ok) fails++;
	console.log(`\n### ${ok ? "PASS" : "FAIL"} ${name} ${JSON.stringify(params).slice(0, 140)}\n${txt.slice(0, show)}`);
	return txt;
}

const host = new URL(base).hostname;
console.log("tools:", [...tools.keys()].join(", "));
await call("cf_session", { action: "start", scope_hosts: [host] }, /started session main/);
await call("cf_navigate", { url: base + "/form" }, /200 .*\/form[\s\S]*textbox \[ref=e\d+\]/, 800);
await call("cf_snapshot", { mode: "forms" }, /\[hidden\] input:hidden name=csrf value="tok123"/);
await call("cf_act", { steps: [{ op: "fill", target: "textarea[name=comment]", value: "hello" }, { op: "click", target: "role:button[name=Send]" }] }, /POST 200 .*\/submit/, 800);
const list = await call("cf_net_list", {}, /POST 200/);
const postId = list.split("\n").find((l) => l.includes("POST"))!.split(" ")[0];
await call("cf_net_get", { id: postId, part: "request" }, /comment=hello/);
await call("cf_navigate", { url: base + "/login", snapshot: false }, /set-cookie/);
await call("cf_net_list", { path_regex: "/login" }, /set-cookie/);
await call("cf_net_get", { id: (await call("cf_net_list", { path_regex: "/login" })).trim().split("\n").at(-1)!.split(" ")[0], part: "headers" }, /set-cookie: sid=abc123/);
const getId = (await call("cf_navigate", { url: base + "/reflect?q=hi", snapshot: false }, /200/)).match(/requests: (r\d+)/)![1];
await call("cf_net_replay", { id: getId, patch: { params: { q: "<img src=x onerror=alert('m1')>" } }, grep: "onerror=alert" }, /grep[\s\S]*@\d+/, 600);
await call("cf_net_replay", { id: getId, patch: { params: { q: "<img src=x onerror=alert('m2')>" } }, render: true }, /DIALOG d\d+ alert\("m2"\)/, 600);
await call("cf_net_replay", { id: postId, patch: { body_params: { comment: "<svg onload=alert('m3')>" } }, render: true }, /DIALOG .*m3/, 600);
await call("cf_dialogs", { match: "m2" }, /found: YES/);
await call("cf_navigate", { url: base + "/dom#" + encodeURIComponent("<img src=x onerror=alert('m4')>"), snapshot: false }, /DIALOG .*m4/);
await call("cf_dialogs", { match: "never-fires", wait_ms: 500 }, /found: no/);
if (process.env.CAMOUPI_HEADLESS === "1") {
	await call("cf_dialogs", { screenshot: true }, /THROWN: cannot screenshot dialogs: browser is running in headless mode/);
	await call("cf_session", { action: "start", name: "x", dialog_screenshot: true }, /THROWN: cannot screenshot dialogs/);
} else {
	await call("cf_dialogs", { screenshot: true, set_policy: "accept" }, /policy=accept screenshot=on \(browser mode virtual\)/);
	await call("cf_navigate", { url: base + "/reflect?q=" + encodeURIComponent("<h1>EVIDENCE</h1><img src=x onerror=alert('shot-1')>"), snapshot: false }, /DIALOG .*shot-1.*📷 .*\.png \(native\)/);
	await call("cf_dialogs", { match: "shot-1", show_screenshot: true }, (t) => /accepted/.test(t) && /\[image image\/png/.test(t) && /\(native\)/.test(t));
	await call("cf_dialogs", { screenshot: false, set_policy: "dismiss" }, /policy=dismiss screenshot=off/);
}
await call("cf_eval", { code: "window.pageGlobal", world: "main" }, (t) => t.trim() === "undefined" || /\d/.test(t));
await call("cf_navigate", { url: base + "/console", snapshot: false });
await call("cf_eval", { code: "window.pageGlobal", world: "main" }, /^42/);
await call("cf_eval", { code: "typeof window.pageGlobal" }, /undefined/);
await call("cf_net_route", { action: "add", pattern: "**/csp*", mode: "modify", headers_remove: ["content-security-policy"] }, /rt1 modify/);
await call("cf_navigate", { url: base + "/csp?q=" + encodeURIComponent("<script>alert('m5')</script>"), snapshot: false }, /DIALOG .*m5/);
await call("cf_net_route", { action: "clear" }, /no routes/);
await call("cf_navigate", { url: base + "/login", snapshot: false }, /200/);
await call("cf_state", { action: "save", name: "userA" }, /cookies: sid@/);
await call("cf_session", { action: "fresh", name: "anon", scope_hosts: [host] }, /started session anon/);
await call("cf_net_replay", { raw: { method: "GET", url: base + "/whoami" } }, /"cookie":null/);
await call("cf_state", { action: "load", name: "userA", verify_url: base + "/whoami", verify_text: "sid=abc123" }, /verify: OK/);
await call("cf_navigate", { url: "https://example.com/" }, /out of scope/);
await call("cf_session", { action: "list" }, /main[\s\S]*anon \(active\)/);
await call("cf_session", { action: "use", name: "main" }, /main \(active\)/);
await call("cf_console", {}, /dialog/);
await call("cf_net_export", { format: "har" }, /exported \d+ requests/);
await call("cf_screenshot", { inline: true }, /image\/jpeg/);
await call("cf_storage", { area: "cookies", action: "list" }, /sid="abc123"/);
await call("cf_tabs", { action: "list" }, /t1 \*/);
for (const h of handlers.get("session_shutdown") ?? []) await h({}, { cwd });
server.close();
console.log(`\n${fails ? fails + " FAILED" : "ALL PASSED"} (artifacts in ${cwd})`);
process.exit(fails ? 1 : 0);
