/**
 * Native-dialog evidence capture, dependency-free.
 *
 * Playwright cannot screenshot (or evaluate) while a JS dialog is open. When the browser runs on
 * camoufox's virtual Xvfb display (started with -ac, i.e. no auth, on a local unix socket) we speak
 * just enough X11 to fetch the root window (GetImage) and encode it as PNG with node:zlib. The
 * result is the whole display: browser chrome, URL bar, page and the real dialog box.
 */
import { readFileSync } from "node:fs";
import { writeFile } from "node:fs/promises";
import { connect } from "node:net";
import { crc32, deflateSync } from "node:zlib";

function children(pid: number): number[] {
	try { return readFileSync(`/proc/${pid}/task/${pid}/children`, "utf8").trim().split(/\s+/).filter(Boolean).map(Number); } catch { return []; }
}

/** DISPLAY of the camoufox browser process launched by this Node process, if any. */
export function findBrowserDisplay(): string | undefined {
	const q = [process.pid];
	const seen = new Set<number>();
	while (q.length) {
		const p = q.shift()!;
		for (const c of children(p)) {
			if (seen.has(c)) continue;
			seen.add(c);
			q.push(c);
			try {
				if (!/camoufox/i.test(readFileSync(`/proc/${c}/comm`, "utf8"))) continue;
				const d = readFileSync(`/proc/${c}/environ`, "utf8").split("\0").find((x) => x.startsWith("DISPLAY="));
				if (d) return d.slice(8);
			} catch {}
		}
	}
	return undefined;
}

/** Minimal X11 client: setup + one GetImage(ZPixmap) of the root window. Returns RGB rows. */
async function x11RootImage(display: string, timeoutMs = 10000): Promise<{ width: number; height: number; rgb: Buffer }> {
	const n = display.match(/^:(\d+)/)?.[1];
	if (n === undefined) throw new Error("unsupported DISPLAY " + display);
	const sock = connect(`/tmp/.X11-unix/X${n}`);
	let buf = Buffer.alloc(0);
	let want = 0;
	let wake: (() => void) | undefined;
	let failure: Error | undefined;
	sock.on("data", (d: Buffer) => { buf = Buffer.concat([buf, d]); if (buf.length >= want) wake?.(); });
	sock.on("error", (e) => { failure = e; wake?.(); });
	const timer = setTimeout(() => { failure = new Error("X11 capture timed out"); sock.destroy(); wake?.(); }, timeoutMs);
	const read = async (len: number) => {
		want = len;
		while (buf.length < len) {
			if (failure) throw failure;
			await new Promise<void>((r) => (wake = r));
			if (failure) throw failure;
		}
		const out = buf.subarray(0, len);
		buf = buf.subarray(len);
		return out;
	};
	try {
		await new Promise<void>((res, rej) => { sock.once("connect", res); sock.once("error", rej); });
		// connection setup, little-endian, protocol 11.0, no auth (Xvfb -ac)
		const setup = Buffer.alloc(12);
		setup[0] = 0x6c; setup.writeUInt16LE(11, 2); setup.writeUInt16LE(0, 4);
		sock.write(setup);
		const head = await read(8);
		const body = await read(head.readUInt16LE(6) * 4);
		if (head[0] !== 1) throw new Error("X11 setup refused: " + body.subarray(0, head[1]).toString());
		const vendorLen = body.readUInt16LE(16);
		const nFormats = body[21];
		let o = 32 + Math.ceil(vendorLen / 4) * 4;
		const formats = new Map<number, number>(); // depth -> bits per pixel
		for (let i = 0; i < nFormats; i++, o += 8) formats.set(body[o], body[o + 1]);
		const root = body.readUInt32LE(o);
		const width = body.readUInt16LE(o + 20);
		const height = body.readUInt16LE(o + 22);
		const depth = body[o + 38];
		if (depth !== 24 || formats.get(24) !== 32 || body[22] !== 0) throw new Error(`unsupported X visual depth=${depth} bpp=${formats.get(depth)}`);
		// GetImage (opcode 73), format ZPixmap(2), length 5 words
		const req = Buffer.alloc(20);
		req[0] = 73; req[1] = 2; req.writeUInt16LE(5, 2);
		req.writeUInt32LE(root, 4); req.writeInt16LE(0, 8); req.writeInt16LE(0, 10);
		req.writeUInt16LE(width, 12); req.writeUInt16LE(height, 14); req.writeUInt32LE(0xffffffff, 16);
		sock.write(req);
		const rh = await read(32);
		if (rh[0] === 0) throw new Error("X11 GetImage error code " + rh[1]);
		const data = await read(rh.readUInt32LE(4) * 4); // BGRX, 4 bytes/pixel, rows padded to 32 bits
		const rgb = Buffer.alloc(width * height * 3);
		for (let i = 0, j = 0; i < width * height; i++, j += 3) {
			rgb[j] = data[i * 4 + 2]; rgb[j + 1] = data[i * 4 + 1]; rgb[j + 2] = data[i * 4];
		}
		return { width, height, rgb };
	} finally {
		clearTimeout(timer);
		sock.destroy();
	}
}

function png(width: number, height: number, rgb: Buffer): Buffer {
	const chunk = (type: string, data: Buffer) => {
		const len = Buffer.alloc(4); len.writeUInt32BE(data.length);
		const td = Buffer.concat([Buffer.from(type, "ascii"), data]);
		const crc = Buffer.alloc(4); crc.writeUInt32BE(crc32(td) >>> 0);
		return Buffer.concat([len, td, crc]);
	};
	const ihdr = Buffer.alloc(13);
	ihdr.writeUInt32BE(width, 0); ihdr.writeUInt32BE(height, 4);
	ihdr[8] = 8; ihdr[9] = 2; // 8-bit RGB
	const stride = width * 3;
	const raw = Buffer.alloc((stride + 1) * height);
	for (let y = 0; y < height; y++) rgb.copy(raw, y * (stride + 1) + 1, y * stride, (y + 1) * stride);
	return Buffer.concat([Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]), chunk("IHDR", ihdr), chunk("IDAT", deflateSync(raw, { level: 6 })), chunk("IEND", Buffer.alloc(0))]);
}

/** Grab the whole X display into `out` (PNG). */
export async function grabDisplay(display: string, out: string): Promise<void> {
	const { width, height, rgb } = await x11RootImage(display);
	await writeFile(out, png(width, height, rgb));
}
