/** Tiny deliberately-vulnerable fixture app for smoke tests. Binds 127.0.0.1 only. */
import { createServer, type Server } from "node:http";

const page = (body: string, head = "") => `<!doctype html><html><head><title>fx</title>${head}</head><body>${body}</body></html>`;

export function startFixture(port = 0): Promise<{ server: Server; base: string }> {
	const server = createServer((req, res) => {
		const u = new URL(req.url ?? "/", "http://x");
		const q = u.searchParams.get("q") ?? "";
		const send = (code: number, body: string, headers: Record<string, string> = {}) => {
			res.writeHead(code, { "content-type": "text/html; charset=utf-8", ...headers });
			res.end(body);
		};
		switch (u.pathname) {
			case "/":
				return send(200, page('<a href="/reflect?q=hi">reflect</a> <a href="/form">form</a> <button id=b onclick="document.title=\'clicked\'">Click me</button> <input id=t name=t placeholder="Type here">'));
			case "/reflect": // raw reflection in text and in a double-quoted attribute
				return send(200, page(`<div id=r>${q}</div><input name=q value="${q}">`));
			case "/encoded":
				return send(200, page(`<div id=r>${q.replace(/[<>"'&]/g, (c) => "&#" + c.charCodeAt(0) + ";")}</div>`));
			case "/alert":
				return send(200, page("<script>alert('native-1')</script>"));
			case "/console":
				return send(200, page("<script>console.debug('PAGE-CONSOLE-1'); window.pageGlobal = 42;</script>"));
			case "/dom": // DOM XSS: hash -> innerHTML
				return send(200, page("<div id=o></div><script>document.getElementById('o').innerHTML = decodeURIComponent(location.hash.slice(1))</script>"));
			case "/csp":
				return send(200, page(`<div>${q}</div>`), { "content-security-policy": "script-src 'self'" });
			case "/form":
				return send(200, page('<form method=post action="/submit"><input name=user value=alice><input type=hidden name=csrf value=tok123><textarea name=comment></textarea><button>Send</button></form>'));
			case "/submit": {
				let data = "";
				req.on("data", (c) => (data += c));
				req.on("end", () => send(200, page(`<pre id=echo>${data}</pre><div id=c>${new URLSearchParams(data).get("comment") ?? ""}</div>`)));
				return;
			}
			case "/login":
				return send(200, page("<script>localStorage.setItem('tok','xyz')</script>logged in"), { "set-cookie": "sid=abc123; Path=/; HttpOnly" });
			case "/whoami":
				res.writeHead(200, { "content-type": "application/json" });
				return res.end(JSON.stringify({ cookie: req.headers.cookie ?? null }));
			case "/api/json":
				res.writeHead(200, { "content-type": "application/json" });
				return res.end(JSON.stringify({ ok: true, q }));
			default:
				return send(404, page("not found"));
		}
	});
	return new Promise((resolve) => server.listen(port, "127.0.0.1", () => {
		const a = server.address();
		resolve({ server, base: `http://127.0.0.1:${typeof a === "object" && a ? a.port : port}` });
	}));
}

if (import.meta.url === `file://${process.argv[1]}`) {
	const { base } = await startFixture(Number(process.env.PORT ?? 8765));
	console.log("fixture on", base);
}
