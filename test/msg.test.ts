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

import assert from "node:assert/strict";
import { test } from "node:test";
import {
	MessageError, O_COOKIE, O_EDE, O_KEEPALIVE, O_PADDING, RCODE_REFUSED,
	addKeepalive, keepaliveMs,
	T_AXFR, layout, localAnswer, minTtl, options, pad, questionBytes,
	readName, skipName, stripHopByHop, svcbAnswers, addressAnswers,
} from "../src/msg.ts";
import { alpn, dohpath, hex, msg, name, opt, reply, rr, svcb } from
    "./helpers.ts";

const NSID: [number, number[]] = [3, []];
const COOKIE: [number, number[]] = [O_COOKIE, [1, 2, 3, 4, 5, 6, 7, 8]];
const KEEP: [number, number[]] = [O_KEEPALIVE, []];
const PADDING: [number, number[]] = [O_PADDING, [0, 0, 0]];

test("names are skipped and read, pointers only backwards", () => {
	const b = Uint8Array.from([...name("Www.Example.org"), 0xc0, 0]);
	assert.equal(skipName(b, 0), 17);
	assert.equal(readName(b, 0), "www.example.org.");
	assert.equal(readName(b, 17), "www.example.org.");
	assert.throws(() => skipName(Uint8Array.from([0xc0, 0]), 0),
	    MessageError);
	assert.throws(() => readName(Uint8Array.from([0xc0, 0]), 0),
	    MessageError);
	assert.throws(() => skipName(Uint8Array.from([0x40]), 0), MessageError);
	assert.throws(() => skipName(Uint8Array.from([3, 97]), 0),
	    MessageError);
	const long = Uint8Array.from([...Array(128).fill([1, 97]).flat(), 0]);
	assert.throws(() => skipName(long, 0), MessageError);
	/* A pointer back into a name that leads to itself is a loop. */
	const loop = Uint8Array.from([1, 97, 0xc0, 0]);
	assert.throws(() => readName(loop, 2), MessageError);
});

test("odd bytes in labels are escaped, so names compare honestly", () => {
	const b = Uint8Array.from([3, 0x61, 0x2e, 0x62, 0]);
	assert.equal(readName(b, 0), "a\\046b.");
	assert.notEqual(readName(b, 0), readName(Uint8Array.from(
	    [1, 0x61, 1, 0x62, 0]), 0));
});

test("layout finds the question, records and the single OPT", () => {
	const q = msg({ additional: [opt([NSID])] });
	const l = layout(q);
	assert.equal(l.qtype, 1);
	assert.equal(l.optCount, 1);
	assert.ok(l.opt !== undefined);
	assert.equal(hex(questionBytes(q) ?? new Uint8Array()),
	    hex(Uint8Array.from([...name("www.example.org"), 0, 1, 0, 1])));
	const two = msg({ additional: [opt([]), opt([])] });
	assert.equal(layout(two).opt, undefined);
	assert.equal(layout(two).optCount, 2);
	assert.throws(() => layout(Uint8Array.from([...q, 0])), MessageError);
	assert.throws(() => layout(q.subarray(0, q.length - 1)), MessageError);
	assert.equal(questionBytes(msg({ noQuestion: true })), undefined);
});

test("hop-by-hop options are removed and nothing else changes", () => {
	const q = msg({ additional: [opt([COOKIE, NSID, KEEP, PADDING],
	    true)] });
	const e = stripHopByHop(q);
	assert.equal(e.padding, true);
	assert.equal(hex(e.message), hex(msg({ additional: [opt([NSID],
	    true)] })));
	/* Untouched when there is nothing to remove. */
	const plain = msg({ additional: [opt([NSID])] });
	assert.equal(stripHopByHop(plain).message, plain);
	/* A cookie alone leaves an empty OPT. */
	assert.equal(hex(stripHopByHop(msg({ additional: [opt([COOKIE])] }))
	    .message), hex(msg({ additional: [opt([])] })));
	/* Two OPTs, or a broken option, are the origin's to judge. */
	const two = msg({ additional: [opt([COOKIE]), opt([])] });
	assert.equal(stripHopByHop(two).message, two);
	const bad = msg({ additional: [opt([COOKIE])] });
	bad[bad.length - 9] = 0xff;	/* the cookie's length */
	assert.equal(stripHopByHop(bad).message, bad);
	/* Stripping in the middle of a message keeps later records. */
	const mid = msg({ additional: [opt([COOKIE]), rr({ owner: name("x"),
	    type: 1, rdata: [192, 0, 2, 1] })] });
	assert.equal(hex(stripHopByHop(mid).message), hex(msg({
	    additional: [opt([]), rr({ owner: name("x"), type: 1,
	    rdata: [192, 0, 2, 1] })] })));
});

test("padding makes a multiple of 468, as RFC 8467 asks", () => {
	for (const n of [0, 1, 300, 455, 456, 1000]) {
		const r = msg({ answer: n === 0 ? [] : [rr({ owner: name("a"),
		    type: 16, rdata: [Math.min(n, 255), ...Array(Math.min(n,
		    255)).fill(97)] })], additional: [opt([])] });
		const p = pad(r);
		assert.equal(p.length % 468, 0, `n=${n}`);
		const o = options(p, layout(p).opt!);
		assert.equal(o.at(-1)?.code, O_PADDING);
		assert.ok(o.at(-1)!.data.every((x) => x === 0));
	}
	const noOpt = msg({});
	assert.equal(pad(noOpt), noOpt);
});

test("the smallest TTL, with an SOA's MINIMUM counted", () => {
	const a = (ttl: number) => rr({ owner: name("a"), type: 1, ttl,
	    rdata: [192, 0, 2, 1] });
	assert.equal(minTtl(msg({ answer: [a(300), a(60)] })), 60);
	const soa = rr({ owner: name("example.org"), type: 6, ttl: 3600,
	    rdata: [...name("ns"), ...name("h"), 0, 0, 0, 1, 0, 0, 0, 2, 0, 0,
	    0, 3, 0, 0, 0, 4, 0, 0, 1, 44] });
	assert.equal(minTtl(msg({ authority: [soa] })), 300);
	assert.equal(minTtl(msg({ additional: [opt([])] })), 0);
	assert.equal(minTtl(msg({ answer: [a(0x80000000)] })), 0);
	assert.equal(minTtl(Uint8Array.from([1, 2, 3])), 0);
});

test("local answers echo ID, opcode, RD and question; EDE and padding", () => {
	const q = msg({ id: 0xbeef, qtype: T_AXFR, additional: [opt([PADDING],
	    true)] });
	const a = localAnswer(q, { rcode: RCODE_REFUSED,
	    ede: { code: 18, text: "no" } });
	const l = layout(a);
	assert.equal(a[0], 0xbe);
	assert.equal(a[1], 0xef);
	assert.equal(a[2], 0x81);	/* QR, RD */
	assert.equal(a[3], RCODE_REFUSED);	/* AA, RA clear */
	assert.equal(l.qtype, T_AXFR);
	assert.equal(a.length % 468, 0);
	const o = options(a, l.opt!);
	assert.deepEqual(Array.from(o[0].data), [0, 18, 110, 111]);
	assert.equal(o[0].code, O_EDE);
	assert.equal(a[l.opt!.start + 7] & 0x80, 0x80);	/* DO copied */
	/* Even from an OPT record whose owner is not the root, as it must be. */
	const odd = msg({ additional: [rr({ owner: name("a"), type: 41,
	    class: 1232, ttl: 0x8000, rdata: [] })] });
	const oa = localAnswer(odd, { rcode: 5 });
	assert.equal(oa[layout(oa).opt!.start + 7] & 0x80, 0x80);
	/* No OPT in the query, none in the answer. */
	const plain = localAnswer(msg({}), { rcode: 2, ede: { code: 23 } });
	assert.equal(layout(plain).optCount, 0);
	/* A query that cannot be walked gets the header alone. */
	const junk = Uint8Array.from([1, 2, 0x01, 0, 0, 1, 0, 0, 0, 0, 0, 0, 9]);
	assert.equal(localAnswer(junk, { rcode: 5 }).length, 12);
});

test("SVCB records are read, alpn and dohpath included", () => {
	const owner = name("_dns.ns1.example.org");
	const r = reply(msg({ qname: "_dns.ns1.example.org", qtype: 64 }), {
	    answer: [rr({ owner: [0xc0, 12], type: 64, ttl: 600,
	    rdata: svcb(1, "doh.example.net", [alpn("h2", "h3"),
	    dohpath("/dns-query{?dns}")]) })] });
	const s = svcbAnswers(r);
	assert.equal(s.length, 1);
	assert.equal(s[0].owner, "_dns.ns1.example.org.");
	assert.equal(s[0].target, "doh.example.net.");
	assert.deepEqual(s[0].alpn, ["h2", "h3"]);
	assert.equal(s[0].dohpath, "/dns-query{?dns}");
	assert.equal(s[0].ttl, 600);
	assert.ok(owner.length > 0);
	const bad = reply(msg({ qname: "_dns.ns1.example.org", qtype: 64 }), {
	    answer: [rr({ owner: [0xc0, 12], type: 64,
	    rdata: [0, 1, 0xc0, 12] })] });
	assert.throws(() => svcbAnswers(bad), MessageError);
});

test("edns-tcp-keepalive: asked for once, read in units of 100 ms", () => {
	const q = msg({ additional: [opt([[3, []]])] });
	const k = addKeepalive(q);
	assert.deepEqual(options(k, layout(k).opt!).map((x) => [x.code,
	    x.data.length]), [[3, 0], [O_KEEPALIVE, 0]]);
	assert.equal(addKeepalive(k), k);
	/* Never EDNS where the client sent none. */
	const plain = msg({});
	assert.equal(addKeepalive(plain), plain);
	assert.equal(keepaliveMs(reply(q, { additional: [opt([[O_KEEPALIVE,
	    [1, 0x2c]]])] })), 30_000);
	assert.equal(keepaliveMs(reply(q, { additional: [opt([[O_KEEPALIVE,
	    []]])] })), undefined);
	assert.equal(keepaliveMs(reply(q, { additional: [opt([[O_KEEPALIVE,
	    [0, 1, 2]]])] })), undefined);
	assert.equal(keepaliveMs(reply(q)), undefined);
	assert.equal(keepaliveMs(Uint8Array.of(1, 2, 3)), undefined);
});

test("addresses from an answer, through CNAMEs, with the lowest TTL",
    () => {
	const q = msg({ qname: "NS1.Example.org", qtype: 1 });
	/* ns1 CNAME host.example.org, host CNAME h2.example.org, h2 A. */
	const r = reply(q, { answer: [
	    rr({ owner: [0xc0, 12], type: 5, ttl: 300,
	    rdata: name("Host.example.org") }),
	    rr({ owner: name("host.example.org"), type: 5, ttl: 50,
	    rdata: name("h2.example.org") }),
	    rr({ owner: name("h2.example.org"), type: 1, ttl: 900,
	    rdata: [192, 0, 2, 7] }),
	    rr({ owner: name("h2.example.org"), type: 1, ttl: 20,
	    rdata: [192, 0, 2, 8] }),
	    /* Not on the chain: ignored. */
	    rr({ owner: name("other.example.org"), type: 1, rdata: [192, 0, 2,
	    9] }),
	    rr({ owner: name("h2.example.org"), type: 1, class: 3,
	    rdata: [192, 0, 2, 10] })] });
	assert.deepEqual(addressAnswers(r, "ns1.example.org.", 1).map((a) =>
	    [Array.from(a.address).join("."), a.ttl]),
	    [["192.0.2.7", 50], ["192.0.2.8", 20]]);
	/* No records of the type: none, not an error. */
	assert.deepEqual(addressAnswers(r, "ns1.example.org.", 28), []);
	assert.deepEqual(addressAnswers(reply(q), "ns1.example.org.", 1), []);
	/* A record of the wrong length, and a loop, throw. */
	assert.throws(() => addressAnswers(reply(q, { answer: [rr({
	    owner: [0xc0, 12], type: 1, rdata: [192, 0, 2] })] }),
	    "ns1.example.org.", 1), MessageError);
	assert.throws(() => addressAnswers(reply(q, { answer: [rr({
	    owner: [0xc0, 12], type: 5, rdata: [0xc0, 12] })] }),
	    "ns1.example.org.", 1), /CNAME chain too long/);
	/* Eight links are followed; a ninth is too many. */
	const chain = (n: number) => reply(q, { answer: [
	    ...Array.from({ length: n }, (_, i) => rr({ owner: i === 0 ?
	    [0xc0, 12] : name(`c${i}.example.org`), type: 5,
	    rdata: name(`c${i + 1}.example.org`) })),
	    rr({ owner: name(`c${n}.example.org`), type: 1,
	    rdata: [192, 0, 2, 1] })] });
	assert.equal(addressAnswers(chain(8), "ns1.example.org.", 1).length, 1);
	assert.throws(() => addressAnswers(chain(9), "ns1.example.org.", 1),
	    /CNAME chain too long/);
});
