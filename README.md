# camoupi

A [pi](https://github.com/earendil-works/pi) extension that drives a **Camoufox** (anti-detect Firefox) browser for **authorized, AI-driven web pentesting**.

- Isolated named sessions (BrowserContexts) with optional host scope, proxy (Burp/Caido), fresh fingerprints
- Save/load auth state (cookies + localStorage, optional sessionStorage) with login verification
- Navigate / snapshot (accessibility refs `eN`) / batched interactions
- Full network capture attributed to the action that caused it; inspect, search, replay (HTTP or rendered in-browser), intercept/modify, export HAR/curl, WebSocket frames
- Dialog detection (alert/confirm/prompt) as XSS execution proof — engine-level, auto-closed so pages never hang; policy (accept/dismiss) and **screenshot-before-close** switchable in a running session

## Install

```sh
npm install
npm run fetch        # downloads Camoufox into ~/.cache/camoupi/camoufox (needs GITHUB_TOKEN if rate-limited)
pi -e /path/to/camoupi            # try it
# or add "/path/to/camoupi" to "packages" in ~/.pi/agent/settings.json
```

Flags: `--camoupi-headed`, `--camoupi-proxy http://127.0.0.1:8080`. Env: `CAMOUPI_HEADLESS=1` (true headless instead of the default virtual Xvfb display), `CAMOUPI_HEADED=1`, `CAMOUPI_PROXY`, `CAMOUPI_CACHE_HOME`, `CAMOUFOX_VIRTUAL_DISPLAY_SIZE` (default 1920x1080x24).

Browser modes: **virtual** (default when Xvfb is installed: real Firefox on a hidden Xvfb display), headless, headed. Switch at runtime with `cf_session action=restart browser_mode=...`.
Command: `/camoupi status|launch|close|headed on|off|proxy <url>|off`.

## Tools

| Tool | Purpose |
|---|---|
| `cf_session` | start / fresh / use / list / info / scope / close / restart / shutdown sessions |
| `cf_state` | save / load / list / delete auth state (`.camoupi/states`) |
| `cf_navigate` | goto / back / forward / reload; returns status, redirects, requests, dialogs, snapshot |
| `cf_snapshot` | interactive / full / forms (incl. hidden inputs) / text |
| `cf_act` | batched click, fill, type, press, select, check, hover, upload, submit, wait |
| `cf_eval` | JS in isolated (stealth) or main (page globals) world |
| `cf_screenshot` | file + optional inline image |
| `cf_console` | console, page errors, dialogs, crashes |
| `cf_dialogs` | check/wait for dialogs by marker, action, type — XSS confirmation; `set_policy=accept|dismiss`, `screenshot=true|false`, `show_screenshot=true` |
| `cf_net_list` / `cf_net_get` | traffic list with filters; details, paged bodies, regex search, full headers (incl. cookies/auth) |
| `cf_net_replay` | replay with patch (params/headers/body/body_params); `render=true` runs it in the browser |
| `cf_tabs`, `cf_storage`, `cf_net_route`, `cf_net_export`, `cf_ws` | deferred (loaded via tool search) |

Artifacts (states, traffic NDJSON, bodies, screenshots, exports) go to `<cwd>/.camoupi/` (git-ignored; contains live credentials).

## Dialog screenshots

`cf_dialogs screenshot=true` (or `cf_session start dialog_screenshot=true`) holds each dialog open, grabs the browser's Xvfb display with a tiny built-in X11 client (GetImage over the local socket, PNG via node:zlib — no ffmpeg/ImageMagick) — full display: real alert box, origin, URL bar with payload —, then accepts/dismisses per policy. Playwright itself cannot screenshot while a dialog is open, so this **only works in virtual mode** (needs Xvfb); in headless/headed mode enabling it returns an error telling you to `cf_session action=restart browser_mode=virtual`. If the alert fires during initial page load, page content behind the dialog may not be painted yet.

## Pins and caveats

- `camoufox@0.5.9` (browser v158.0.1-beta.41, no telemetry) + `playwright-core@1.62.1` — **exact pins**: Playwright ≥1.63 silently breaks `route()` on this browser line.
- The launcher's install dir is redirected to `~/.cache/camoupi` because camoufox 0.5.9 deletes a foreign `~/.cache/camoufox` (e.g. another tool's camoufox-js install) on first launch.
- uBlock Origin is excluded (it drops requests from the log and breaks routes/state loading).
- Camoufox runs Playwright JS in an isolated world; `cf_eval world=main` uses the `mw:` prefix (`main_world_eval`).

## Tests

```sh
npm run smoke   # 16 checks of Camoufox behaviours the design relies on (re-run on every pin bump)
npm test        # end-to-end test of all tools through a fake pi host against test/fixture-server.ts
```
