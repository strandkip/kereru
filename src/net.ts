/*
 * Copyright (c) 2026 Joe Abley
 *
 * Permission to use, copy, modify, and distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 *
 * Where any part of this software is not protected by copyright, the
 * author claims no rights in it, and anyone may use, copy, modify and
 * distribute it for any purpose without restriction. The disclaimer
 * above applies to it too.
 */

/*
 * The Transport for the Workers runtime: connect() for TCP to origins,
 * fetch() for DoH to the resolver. Adapted from korimako's net.ts.
 */

import { connect } from "cloudflare:sockets";
import { MAX_MESSAGE } from "./msg.ts";
import type { Conn, Dial } from "./pool.ts";
import type { Transport } from "./transport.ts";

async function doh(url: string, query: Uint8Array, timeoutMs: number):
    Promise<Uint8Array> {
	const res = await fetch(url, {
		method: "POST",
		headers: {
			"content-type": "application/dns-message",
			"accept": "application/dns-message",
		},
		body: query,
		signal: AbortSignal.timeout(timeoutMs),
	});
	if (res.status !== 200)
		throw new Error(`resolver answered HTTP ${res.status}`);
	const ct = res.headers.get("content-type") ?? "";
	if (!ct.toLowerCase().startsWith("application/dns-message"))
		throw new Error(`resolver answered with ${ct}`);
	const body = new Uint8Array(await res.arrayBuffer());
	if (body.length > MAX_MESSAGE)
		throw new Error(`resolver answer of ${body.length} octets`);
	return body;
}

async function tcp(address: string, port: number, query: Uint8Array,
    timeoutMs: number): Promise<Uint8Array> {
	const hostname = address.includes(":") ? `[${address}]` : address;
	let timer: ReturnType<typeof setTimeout> | undefined;
	const socket = connect({ hostname, port },
	    { secureTransport: "off", allowHalfOpen: false });
	const work = (async () => {
		const framed = new Uint8Array(query.length + 2);
		framed[0] = query.length >> 8;
		framed[1] = query.length & 0xff;
		framed.set(query, 2);
		const writer = socket.writable.getWriter();
		await writer.write(framed);
		writer.releaseLock();
		const reader = socket.readable.getReader();
		let buf = new Uint8Array(0);
		let want = -1;
		for (;;) {
			if (want < 0 && buf.length >= 2)
				want = ((buf[0] << 8) | buf[1]) + 2;
			if (want >= 0 && buf.length >= want)
				return buf.slice(2, want);
			const { value, done } = await reader.read();
			if (done)
				throw new Error(`origin closed the connection after ` +
				    `${buf.length} octets`);
			const next = new Uint8Array(buf.length + value.length);
			next.set(buf);
			next.set(value, buf.length);
			buf = next;
			if (buf.length > MAX_MESSAGE + 2)
				throw new Error("origin sent too much");
		}
	})();
	const timeout = new Promise<never>((_, reject) => {
		timer = setTimeout(() => reject(new Error(
		    `no answer within ${timeoutMs} ms`)), timeoutMs);
	});
	try {
		return await Promise.race([work, timeout]);
	} finally {
		clearTimeout(timer);
		work.catch(() => {});
		socket.close().catch(() => {});
	}
}

export const workersTransport: Transport = {
	doh,
	tcp,
	random16: () => crypto.getRandomValues(new Uint16Array(1))[0],
	now: () => Date.now(),
};

/*
 * A long-lived connection for a pool (option B): bytes go to onData as
 * they arrive, and onClose is called once when the connection ends.
 */
export const poolDial: Dial = async (address, port, onData, onClose) => {
	const hostname = address.includes(":") ? `[${address}]` : address;
	const socket = connect({ hostname, port },
	    { secureTransport: "off", allowHalfOpen: false });
	await socket.opened;
	const writer = socket.writable.getWriter();
	let done = false;
	const end = () => {
		if (!done) {
			done = true;
			onClose();
		}
	};
	(async () => {
		const reader = socket.readable.getReader();
		for (;;) {
			const { value, done: eof } = await reader.read();
			if (eof)
				break;
			onData(value);
		}
	})().catch(() => {}).finally(end);
	const conn: Conn = {
		write: (b) => writer.write(b),
		close: () => {
			socket.close().catch(() => {});
			end();
		},
	};
	return conn;
};
