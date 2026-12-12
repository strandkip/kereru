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

/* Building DNS messages by hand for the tests, and a fake network. */

import type { Transport } from "../src/transport.ts";

export function name(n: string): number[] {
	const out: number[] = [];
	for (const l of n.replace(/\.$/, "").split(".").filter((x) => x !== "")) {
		const b = new TextEncoder().encode(l);
		out.push(b.length, ...b);
	}
	out.push(0);
	return out;
}

const be16 = (v: number) => [v >> 8, v & 0xff];
const be32 = (v: number) => [v >>> 24, (v >> 16) & 0xff, (v >> 8) & 0xff,
    v & 0xff];

export interface RrSpec {
	owner: number[];	/* encoded, possibly a pointer */
	type: number;
	ttl?: number;
	class?: number;
	rdata: number[];
}

export function rr(r: RrSpec): number[] {
	return [...r.owner, ...be16(r.type), ...be16(r.class ?? 1),
	    ...be32(r.ttl ?? 300), ...be16(r.rdata.length), ...r.rdata];
}

export function opt(options: [number, number[]][], doBit = false): number[] {
	const rd: number[] = [];
	for (const [code, data] of options)
		rd.push(...be16(code), ...be16(data.length), ...data);
	return [0, ...be16(41), ...be16(1232), 0, 0, doBit ? 0x80 : 0, 0,
	    ...be16(rd.length), ...rd];
}

export interface MsgSpec {
	id?: number;
	flags?: number;		/* the 16 bits after the ID */
	qname?: string;
	qtype?: number;
	noQuestion?: boolean;
	answer?: number[][];
	authority?: number[][];
	additional?: number[][];
}

export function msg(m: MsgSpec): Uint8Array {
	const q = m.noQuestion ? [] : [...name(m.qname ?? "www.example.org"),
	    ...be16(m.qtype ?? 1), 0, 1];
	const an = m.answer ?? [], ns = m.authority ?? [],
	    ar = m.additional ?? [];
	return Uint8Array.from([...be16(m.id ?? 0x1234),
	    ...be16(m.flags ?? 0x0100), ...be16(m.noQuestion ? 0 : 1),
	    ...be16(an.length), ...be16(ns.length), ...be16(ar.length),
	    ...q, ...an.flat(), ...ns.flat(), ...ar.flat()]);
}

/* An answer to q: QR and AA set, the given RCODE and sections. */
export function reply(q: Uint8Array, extra: MsgSpec = {}, rcode = 0):
    Uint8Array {
	const qend = 12 + (q.length > 12 ? skip(q, 12) + 4 - 12 : 0);
	const question = Array.from(q.subarray(12, qend));
	const an = extra.answer ?? [], ns = extra.authority ?? [],
	    ar = extra.additional ?? [];
	return Uint8Array.from([q[0], q[1], 0x84 | (q[2] & 0x79), rcode,
	    0, 1, ...be16(an.length), ...be16(ns.length), ...be16(ar.length),
	    ...question, ...an.flat(), ...ns.flat(), ...ar.flat()]);
}

function skip(b: Uint8Array, o: number): number {
	/* A name that runs off the end fails the test, rather than hang it. */
	while (b[o] !== 0) {
		if (o >= b.length)
			throw new Error("reply: the question's name has no end");
		o += b[o] + 1;
	}
	return o + 1;
}

export function svcb(priority: number, target: string,
    params: [number, number[]][]): number[] {
	const out = [...be16(priority), ...name(target)];
	for (const [k, v] of params)
		out.push(...be16(k), ...be16(v.length), ...v);
	return out;
}

export function alpn(...ids: string[]): [number, number[]] {
	const v: number[] = [];
	for (const id of ids)
		v.push(id.length, ...new TextEncoder().encode(id));
	return [1, v];
}

export const dohpath = (p: string): [number, number[]] =>
    [7, Array.from(new TextEncoder().encode(p))];

export interface Sent {
	address: string;
	port: number;
	query: Uint8Array;
}

/*
 * A fake network: origin answers come from a function of the query,
 * and the resolver's from another; every TCP query is recorded.
 */
export class FakeNet implements Transport {
	sent: Sent[] = [];
	dohSent: { url: string; query: Uint8Array }[] = [];
	clock = 1_800_000_000_000;
	private r = 1;
	origin: (q: Uint8Array, address: string) => Promise<Uint8Array> |
	    Uint8Array;
	resolver: (q: Uint8Array) => Promise<Uint8Array> | Uint8Array;

	constructor(origin: FakeNet["origin"], resolver: FakeNet["resolver"]) {
		this.origin = origin;
		this.resolver = resolver;
	}

	async tcp(address: string, port: number, query: Uint8Array):
	    Promise<Uint8Array> {
		this.sent.push({ address, port, query });
		return this.origin(query, address);
	}

	async doh(url: string, query: Uint8Array): Promise<Uint8Array> {
		this.dohSent.push({ url, query });
		return this.resolver(query);
	}

	random16(): number {
		/*
		 * Deterministic, and not the IDs the tests use: 0 comes only
		 * at the 38,911th draw and 0x1234 later still, far past what
		 * any test draws from one FakeNet.
		 */
		this.r = (this.r * 75 + 74) % 65537;
		return this.r & 0xffff;
	}

	now(): number {
		return this.clock;
	}
}

export const bytes = (h: string) => Uint8Array.from(h.match(/../g) ?? [],
    (x) => parseInt(x, 16));
export const hex = (b: Uint8Array) => Array.from(b,
    (x) => x.toString(16).padStart(2, "0")).join("");
