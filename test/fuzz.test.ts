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
 * A mutation fuzzer over messages: the functions that look inside a
 * message throw only MessageError, and the ones that edit one never
 * throw, and never make a message that walks badly out of one that
 * walked well. KERERU_FUZZ sets the rounds (`make fuzz`).
 */

import assert from "node:assert/strict";
import { test } from "node:test";
import {
	MessageError, addKeepalive, addressAnswers, keepaliveMs, layout, localAnswer, minTtl,
	pad, questionBytes, readName, stripHopByHop, svcbAnswers,
} from "../src/msg.ts";
import { Pool } from "../src/pool.ts";
import { matches } from "../src/origin.ts";
import { alpn, dohpath, msg, opt, reply, rr, svcb } from "./helpers.ts";

const ROUNDS = Number(process.env.KERERU_FUZZ ?? "20000");

let seed = 0x2545f491;
function rnd(n: number): number {
	seed ^= seed << 13;
	seed ^= seed >>> 17;
	seed ^= seed << 5;
	return (seed >>> 0) % n;
}

const q = msg({ additional: [opt([[10, Array(8).fill(1)], [12, [0, 0]],
    [3, []]], true)] });
const SEEDS = [
	q,
	reply(q, { answer: [rr({ owner: [0xc0, 12], type: 1, rdata: [192, 0,
	    2, 1] })], authority: [rr({ owner: [0xc0, 12], type: 6, rdata: [0xc0,
	    12, 0xc0, 12, ...Array(20).fill(1)] })], additional: [opt([[10,
	    Array(24).fill(2)]])] }),
	reply(msg({ qname: "_dns.ns1.example.org", qtype: 64 }), { answer: [
	    rr({ owner: [0xc0, 12], type: 64, rdata: svcb(1, "doh.example.net",
	    [alpn("h2", "h3"), dohpath("/dns-query{?dns}")]) })] }),
	/* A CNAME to an address, as a resolver gives it. */
	reply(msg({ qname: "ns1.example.org", qtype: 28 }), { answer: [
	    rr({ owner: [0xc0, 12], type: 5, rdata: [4, 104, 111, 115, 116,
	    0xc0, 16] }), rr({ owner: [4, 104, 111, 115, 116, 0xc0, 16],
	    type: 28, rdata: Array(16).fill(1) })] }),
];

function mutate(b: Uint8Array): Uint8Array {
	const a = Array.from(b);
	for (let n = 1 + rnd(4); n > 0; n--) {
		const i = rnd(a.length + 1);
		switch (rnd(4)) {
		case 0:
			a[i] = rnd(256);
			break;
		case 1:
			a.splice(i, 1);
			break;
		case 2:
			a.splice(i, 0, rnd(256));
			break;
		default:
			a.length = Math.min(a.length, i);
		}
	}
	return Uint8Array.from(a.map((x) => x ?? 0));
}

function only(f: () => unknown): void {
	try {
		f();
	} catch (e) {
		if (!(e instanceof MessageError))
			throw e;
	}
}

test(`fuzzing message handling, ${ROUNDS} rounds`, () => {
	for (let i = 0; i < ROUNDS; i++) {
		const m = mutate(SEEDS[rnd(SEEDS.length)]);
		only(() => layout(m));
		only(() => svcbAnswers(m));
		only(() => addressAnswers(m, "ns1.example.org.", 1));
		only(() => addressAnswers(m, "ns1.example.org.", 28));
		only(() => readName(m, 12));
		let walked = true;
		try {
			layout(m);
		} catch {
			walked = false;
		}
		const s = stripHopByHop(m).message;
		const p = pad(m);
		const k = addKeepalive(m);
		keepaliveMs(m);
		if (walked) {
			assert.doesNotThrow(() => layout(s));
			assert.doesNotThrow(() => layout(p));
			assert.doesNotThrow(() => layout(k));
			assert.ok(p.length <= 65535);
		} else {
			assert.equal(s, m);
			assert.equal(p, m);
			assert.equal(k, m);
		}
		minTtl(m);
		questionBytes(m);
		if (m.length >= 4)
			assert.doesNotThrow(() => layout(localAnswer(m, { rcode: 5,
			    ede: { code: 18, text: "x" } })));
		if (m.length >= 12)
			matches(SEEDS[0], m);
	}
});

/*
 * Whatever an origin sends down a pooled connection, in whatever
 * pieces, the pool neither throws nor answers a query with something
 * that does not match it.
 */
test(`fuzzing a pooled connection, ${ROUNDS / 100} streams`, async () => {
	for (let i = 0; i < ROUNDS / 100; i++) {
		let onData: (b: Uint8Array) => void = () => {};
		let closed = false;
		const pool = new Pool("192.0.2.53", 53, async (_a, _p, d, c) => {
			/* One connection: a retry finds the origin gone. */
			if (closed)
				throw new Error("refused");
			onData = d;
			return { write: async () => {}, close: () => {
				closed = true;
				c();
			} };
		}, { now: () => 0, set: () => 0, clear: () => {} }, () => 0x1234,
		    { sessions: 1 });
		const sent = SEEDS[0];
		const got = pool.query(sent).then((a) => {
			assert.equal(matches(setIdOf(sent, a), a), null);
		}, () => {});
		await new Promise<void>((r) => setImmediate(r));
		/* Mostly the right ID, so that matching gets exercised. */
		const stream: number[] = [];
		for (let n = 1 + rnd(3); n > 0; n--) {
			const m = mutate(rnd(2) === 0 ? reply(sent) : SEEDS[rnd(3)]);
			const len = rnd(8) === 0 ? rnd(65536) : m.length;
			stream.push(len >> 8, len & 0xff, ...m);
		}
		for (let o = 0; o < stream.length && !closed;) {
			const n = 1 + rnd(stream.length - o);
			assert.doesNotThrow(() => onData(Uint8Array.from(
			    stream.slice(o, o + n))));
			o += n;
		}
		if (!closed)
			onData(new Uint8Array(65540));
		await got;
	}
});

function setIdOf(q: Uint8Array, a: Uint8Array): Uint8Array {
	const b = q.slice();
	b[0] = a[0];
	b[1] = a[1];
	return b;
}
