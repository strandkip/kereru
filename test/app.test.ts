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
import { type Env, type PoolCall, type PoolResult, State, brokenWhy,
    clientKey, fromBase64url, handleRequest, outcome } from "../src/app.ts";
import { Tokens, Window, batchFor } from "../src/lease.ts";
import type { PoolStats } from "../src/pool.ts";
import { type Row, outcomeTotals, view } from "../src/history.ts";
import type { ErrorNote } from "../src/errors.ts";
import { ConfigError, addressBytes, parseConfig } from "../src/config.ts";
import type { Stored } from "../src/consent.ts";
import { O_COOKIE, O_EDE, O_PADDING, layout, options, readName, setId } from
    "../src/msg.ts";
import { FakeNet, alpn, dohpath, hex, msg, opt, reply, rr, svcb } from
    "./helpers.ts";

const HOST = "doh.example.net";
/* The one origin's DoH path, and its template as the record has it. */
const DOH = "/ns1.example.org/dns-query";
const DOHPATH = DOH + "{?dns}";
const CONFIG = JSON.stringify({
	lookaside: {
		[HOST]: { origins: { "ns1.example.org": {
		    connectionsPerSecond: 3 } } },
	},
	contact: "hostmaster@example.org",
});

/* The origin's addresses, as its A and AAAA records give them (ns2's
 * is 198.51.100.54). */
const ADDRESSES = ["192.0.2.53", "198.51.100.53", "203.0.113.53"];

/*
 * The resolver's answer: for SVCB, a record naming HOST, or as varied;
 * for A and AAAA, the addresses given (ADDRESSES by default).
 */
function consent(q: Uint8Array, o: { target?: string; alpn?: string[];
    path?: string; ad?: boolean; ttl?: number; rcode?: number;
    a?: string[]; aaaa?: string[]; addressTtl?: number } = {}):
    Uint8Array {
	const qtype = layout(q).qtype;
	const ns2 = readName(q, 12) === "ns2.example.com.";
	const addrs = qtype === 1 ? o.a ?? (ns2 ? ["198.51.100.54"] : ADDRESSES) :
	    qtype === 28 ? o.aaaa ?? [] : undefined;
	const r = reply(q, { answer: addrs !== undefined ?
	    addrs.map((x) => rr({ owner: [0xc0, 12], type: qtype!,
	    ttl: o.addressTtl ?? 600, rdata: Array.from(addressBytes(x)!) })) :
	    [rr({ owner: [0xc0, 12], type: 64,
	    ttl: o.ttl ?? 600, rdata: svcb(1, o.target ?? HOST,
	    [alpn(...(o.alpn ?? ["h2", "h3"])),
	    dohpath(o.path ?? `/${readName(q, 12).slice(5, -1)}/dns-query{?dns}`)
	    ]) })] }, o.rcode ?? 0);
	r[2] &= ~0x04;		/* not authoritative: a resolver */
	r[3] &= ~0x20;
	if (o.ad)
		r[3] |= 0x20;
	return r;
}

function setup(o: { config?: string; resolver?: FakeNet["resolver"];
    origin?: FakeNet["origin"]; env?: Partial<Env> } = {}) {
	const net = new FakeNet(o.origin ?? ((q) => reply(q)),
	    o.resolver ?? ((q) => consent(q)));
	const env: Env = { KERERU_CONFIG: o.config ?? CONFIG, ...o.env };
	const st = new State();
	const post = async (body: Uint8Array, host = HOST) => handleRequest(
	    new Request(`https://${host}${DOH}`, { method: "POST",
	    headers: { "content-type": "application/dns-message" }, body }),
	    env, net, st);
	const get = (path: string, init: RequestInit = {}, host = HOST) =>
	    handleRequest(new Request(`https://${host}${path}`, init), env, net,
	    st);
	return { net, env, st, post, get };
}

/* Where the errors an isolate noted came from. */
const noted = (st: State) => st.notes.take(Infinity)?.map((n) => n.where) ??
    [];

const body = async (r: Response) => new Uint8Array(await r.arrayBuffer());

function ede(m: Uint8Array): { code: number; text: string } | undefined {
	const l = layout(m);
	const e = l.opt === undefined ? undefined :
	    options(m, l.opt).find((x) => x.code === O_EDE);
	return e === undefined ? undefined : { code: (e.data[0] << 8) |
	    e.data[1], text: new TextDecoder().decode(e.data.subarray(2)) };
}

const b64url = (b: Uint8Array) => btoa(String.fromCharCode(...b))
    .replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");

test("a query is forwarded and answered, hop-by-hop options handled", async () => {
	const { net, post } = setup({ origin: (q) => reply(q, {
	    answer: [rr({ owner: [0xc0, 12], type: 1, ttl: 120,
	    rdata: [192, 0, 2, 1] })],
	    additional: [opt([[O_COOKIE, Array(24).fill(7)], [3, [1, 2]]])] }) });
	const q = msg({ id: 0x0000, additional: [opt([[O_COOKIE,
	    Array(8).fill(1)], [O_PADDING, [0, 0]], [3, []]], true)] });
	const r = await post(q);
	assert.equal(r.status, 200);
	assert.equal(r.headers.get("content-type"), "application/dns-message");
	assert.equal(r.headers.get("cache-control"), "max-age=120");
	assert.equal(net.sent.length, 1);
	const sent = net.sent[0].query;
	/* The origin got a fresh ID and no cookie or padding, NSID kept. */
	assert.notEqual(hex(sent.subarray(0, 2)), "0000");
	assert.equal(hex(sent.subarray(2)), hex(msg({ additional: [opt([[3,
	    []]], true)] }).subarray(2)));
	const a = await body(r);
	assert.equal(hex(a.subarray(0, 2)), "0000");
	assert.equal(a.length % 468, 0);
	const o = options(a, layout(a).opt!);
	assert.deepEqual(o.map((x) => x.code), [3, O_PADDING]);
	assert.deepEqual(Array.from(o[0].data), [1, 2]);
});

test("GET with base64url works the same", async () => {
	const { get, net } = setup();
	const q = msg({ id: 0xabcd });
	const r = await get(`${DOH}?dns=${b64url(q)}`);
	assert.equal(r.status, 200);
	const a = await body(r);
	assert.equal(hex(a.subarray(0, 2)), "abcd");
	assert.equal(net.sent.length, 1);
	assert.equal(hex(fromBase64url(b64url(q)) ?? new Uint8Array()), hex(q));
	assert.equal(fromBase64url("a+b="), undefined);
	assert.equal(fromBase64url("abcde"), undefined);
});

test("the origin's answers pass through, REFUSED and FORMERR included", async () => {
	for (const rc of [1, 3, 4, 5]) {
		const { post } = setup({ origin: (q) => reply(q, {}, rc) });
		const q = msg({ id: 7 });
		const a = await body(await post(q));
		assert.equal(a[3] & 0x0f, rc);
		assert.equal(hex(a.subarray(2)), hex(reply(q, {}, rc).subarray(2)));
	}
	/* A query kereru cannot read past the header still goes. */
	const { post, net } = setup({ origin: (q) => Uint8Array.from([q[0], q[1],
	    0x80, 1, 0, 0, 0, 0, 0, 0, 0, 0]) });
	const junk = Uint8Array.from([0, 9, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 99]);
	const a = await body(await post(junk));
	assert.equal(net.sent.length, 1);
	assert.equal(a[3], 1);
	assert.equal(hex(a.subarray(0, 2)), "0009");
});

test("bad answers are tried at most twice, then SERVFAIL", async () => {
	const { post, net } = setup({ origin: (q) => {
		const r = reply(q);
		r[1] ^= 1;	/* wrong ID */
		return r;
	} });
	const ra = await post(msg({ id: 1 }));
	assert.equal(outcome(ra), "servfail-origin");
	const a = await body(ra);
	assert.equal(net.sent.length, 2);
	assert.notEqual(net.sent[0].address, net.sent[1].address);
	assert.equal(a[3] & 0x0f, 2);
	assert.equal(ede(a), undefined);
	for (const bad of [
		(q: Uint8Array) => reply(msg({ id: (q[0] << 8) | q[1],
		    qname: "other.example.org" })),
		(q: Uint8Array) => Uint8Array.from([...q]),	/* QR clear */
		(q: Uint8Array) => q.subarray(0, 5),
		(q: Uint8Array) => {	/* wrong opcode */
			const r = reply(q);
			r[2] |= 0x10;
			return r;
		},
		() => { throw new Error("connection refused"); },
	]) {
		const s = setup({ origin: bad });
		const r = await body(await s.post(msg({})));
		assert.equal(r[3] & 0x0f, 2);
		assert.equal(s.net.sent.length, 2);
	}
	/* One bad address, one good: answered. */
	const s = setup({ origin: (q, addr) => addr === "192.0.2.53" ?
	    Uint8Array.from([]) : reply(q) });
	const r = await body(await s.post(msg({ id: 5 })));
	assert.equal(r[3] & 0x0f, 0);
	/* An error with no question is accepted. */
	const n = setup({ origin: (q) => Uint8Array.from([q[0], q[1], 0x80, 4,
	    0, 0, 0, 0, 0, 0, 0, 0]) });
	assert.equal((await body(await n.post(msg({}))))[3], 4);
	assert.equal(n.net.sent.length, 1);
});

test("zone transfers are refused here, never forwarded", async () => {
	for (const qtype of [251, 252]) {
		const { post, net } = setup();
		const a = await body(await post(msg({ qtype, additional:
		    [opt([])] })));
		assert.equal(a[3] & 0x0f, 5);
		assert.equal(ede(a)?.code, 18);
		assert.equal(net.sent.length, 0);
	}
});

test("without consent, everything is REFUSED and nothing forwarded", async () => {
	const cases: [string, FakeNet["resolver"]][] = [
		["no record", (q) => reply(q)],
		["wrong target", (q) => consent(q, { target: "other.example.net" })],
		["wrong alpn", (q) => consent(q, { alpn: ["dot"] })],
		["wrong dohpath", (q) => consent(q, { path: "/q{?dns}" })],
		["AliasMode", (q) => {
			const r = consent(q);
			const rd = svcb(1, HOST, [alpn("h2", "h3"),
			    dohpath(DOHPATH)]);
			r[r.length - rd.length + 1] = 0;	/* priority 0 */
			return r;
		}],
		["wrong owner", (q) => {
			const r = reply(q, { answer: [rr({ owner: [4, 95, 100,
			    110, 115, 3, 110, 115, 50, 0], type: 64,
			    rdata: svcb(1, HOST, [alpn("h2"),
			    dohpath(DOHPATH)]) })] });
			return r;
		}],
		["NXDOMAIN", (q) => consent(q, { rcode: 3 })],
		["SERVFAIL", (q) => consent(q, { rcode: 2 })],
		["resolver down", () => { throw new Error("timeout"); }],
		["garbage", () => Uint8Array.from([1, 2, 3])],
	];
	for (const [what, resolver] of cases) {
		const { post, net } = setup({ resolver });
		const a = await body(await post(msg({ additional: [opt([])] })));
		assert.equal(a[3] & 0x0f, 5, what);
		const e = ede(a);
		assert.equal(e?.code, 18, what);
		assert.match(e?.text ?? "", /_dns\.ns1\.example\.org\./, what);
		assert.equal(net.sent.length, 0, what);
	}
	/* The question asked of the resolver. */
	const { post, net } = setup();
	await post(msg({}));
	assert.equal(net.dohSent[0].url, "https://cloudflare-dns.com/dns-query");
	const l = layout(net.dohSent[0].query);
	assert.equal(l.qtype, 64);
	assert.equal(hex(net.dohSent[0].query.subarray(12, 12 + 22)),
	    hex(Uint8Array.from([4, 95, 100, 110, 115, 3, 110, 115, 49, 7, 101,
	    120, 97, 109, 112, 108, 101, 3, 111, 114, 103, 0])));
});

/* How many times the resolver was asked for the consent record. */
/* A resolver giving each origin one address. */
const one = (q: Uint8Array) => consent(q, { a: readName(q, 12) ===
    "ns2.example.com." ? ["198.51.100.54"] : ["192.0.2.53"] });

const consentLookups = (net: FakeNet) =>
    net.dohSent.filter((d) => layout(d.query).qtype === 64).length;

test("requireAuthenticData wants the AD bit on every lookup", async () => {
	const cfg = JSON.parse(CONFIG);
	cfg.lookaside[HOST].origins["ns1.example.org"].requireAuthenticData =
	    true;
	const no = setup({ config: JSON.stringify(cfg) });
	const a = await body(await no.post(msg({ additional: [opt([])] })));
	assert.equal(a[3] & 0x0f, 5);
	assert.match(ede(a)?.text ?? "",
	    /^_dns\.ns1\.example\.org\. SVCB is not authenticated by DNSSEC \(AD clear\)$/);
	const yes = setup({ config: JSON.stringify(cfg),
	    resolver: (q) => consent(q, { ad: true }) });
	assert.equal((await body(await yes.post(msg({}))))[3] & 0x0f, 0);
	assert.match(await (await yes.get("/llms.txt")).text(), /through the validating resolver\. In use: 192\.0\.2\.53, 198\.51\.100\.53, 203\.0\.113\.53\.\n\nA, AAAA and SVCB records must be authenticated by DNSSEC \(the response obtained must have the AD bit set\)\.\n/);
	/* Consent authentic, but the addresses not: SERVFAIL, and why. */
	const half = setup({ config: JSON.stringify(cfg),
	    resolver: (q) => consent(q, { ad: layout(q).qtype === 64 }) });
	const h = await body(await half.post(msg({ additional: [opt([])] })));
	assert.equal(h[3] & 0x0f, 2);
	assert.deepEqual(ede(h), { code: 22, text: "ns1.example.org. A is " +
	    "not authenticated by DNSSEC (AD clear); ns1.example.org. AAAA " +
	    "is not authenticated by DNSSEC (AD clear)" });
	assert.equal(half.net.sent.length, 0);
	/* One family authentic is enough. */
	const v6 = setup({ config: JSON.stringify(cfg), resolver: (q) =>
	    consent(q, { ad: layout(q).qtype !== 1, aaaa: ["2001:db8::53"] }) });
	assert.equal((await body(await v6.post(msg({}))))[3] & 0x0f, 0);
	assert.deepEqual(v6.net.sent.map((x) => x.address), ["2001:db8::53"]);
	/* Without the setting, AD does not matter. */
	const plain = setup();
	assert.equal((await body(await plain.post(msg({}))))[3] & 0x0f, 0);
	assert.doesNotMatch(await (await plain.get("/llms.txt")).text(),
	    /must be authenticated/);
});

test("the origin's addresses come from its A and AAAA records", async () => {
	const s = setup({ resolver: (q) => consent(q, {
	    a: ["192.0.2.53", "10.0.0.53", "104.16.0.53", "192.0.2.53"],
	    aaaa: ["2001:DB8:0:0:0:0:0:53", "fe80::53"] }) });
	assert.equal((await body(await s.post(msg({}))))[3] & 0x0f, 0);
	/* The SVCB, A and AAAA questions, asked together, with DO. */
	assert.deepEqual(s.net.dohSent.map((d) => [readName(d.query, 12),
	    layout(d.query).qtype]), [["_dns.ns1.example.org.", 64],
	    ["ns1.example.org.", 1], ["ns1.example.org.", 28]]);
	/* Cloudflare's and special-purpose ones left out, once each. */
	for (let i = 0; i < 6; i++)
		await s.post(msg({}));
	assert.deepEqual([...new Set(s.net.sent.map((x) => `${x.address} ` +
	    x.port))].sort(), ["192.0.2.53 53", "2001:db8::53 53"]);
	const t = await (await s.get("/llms.txt")).text();
	assert.match(t, /In use: 192\.0\.2\.53, 2001:db8::53\./);
	assert.match(t, /\| yes \| ns1\.example\.org \|/);
	assert.doesNotMatch(t, /"addresses"/);
	/* None usable: consent stands, but the query gets SERVFAIL. */
	const none = setup({ resolver: (q) => consent(q, { a: ["127.0.0.1"] }) });
	const rn = await none.post(msg({ additional: [opt([])] }));
	assert.equal(outcome(rn), "servfail-address");
	const n = await body(rn);
	assert.equal(n[3] & 0x0f, 2);
	assert.deepEqual(ede(n), { code: 22, text: "127.0.0.1 is " +
	    "special-purpose" });
	assert.match(await (await none.get("/llms.txt")).text(),
	    /None can be used: 127\.0\.0\.1 is special-purpose\. Queries get SERVFAIL/);
	const empty = setup({ resolver: (q) => consent(q, { a: [] }) });
	assert.equal(ede(await body(await empty.post(msg({ additional:
	    [opt([])] }))))?.text, "ns1.example.org. has no A or AAAA records");
	/* A lookup that fails is tried again in a minute. */
	let down = true;
	const f = setup({ resolver: (q) => {
		if (down && layout(q).qtype === 1)
			throw new Error("down");
		return consent(q, { aaaa: ["2001:db8::53"] });
	} });
	await f.post(msg({}));
	assert.deepEqual(f.net.sent.map((x) => x.address), ["2001:db8::53"]);
	down = false;
	f.net.clock += 61_000;
	for (let i = 0; i < 8; i++)
		await f.post(msg({}));
	assert.equal(consentLookups(f.net), 2);
	assert.ok(f.net.sent.some((x) => x.address === "192.0.2.53"));
	/* At most eight are used, A first. */
	const many = setup({ resolver: (q) => consent(q, { a: Array.from(
	    { length: 7 }, (_, i) => `192.0.2.${i + 1}`),
	    aaaa: ["2001:db8::1", "2001:db8::2"] }) });
	await many.post(msg({}));
	assert.match(await (await many.get("/llms.txt")).text(),
	    /In use: 192\.0\.2\.1, [^]*192\.0\.2\.7, 2001:db8::1\./);
	/* Before any query, the page says so. */
	assert.match(await (await setup().get("/llms.txt")).text(),
	    /They have not been looked up yet\./);
});

test("the addresses are believed no longer than their records' TTL",
    async () => {
	const s = setup({ resolver: (q) => consent(q, { ttl: 3000,
	    addressTtl: 120 }) });
	await s.post(msg({}));
	s.net.clock += 119_000;
	await s.post(msg({}));
	assert.equal(consentLookups(s.net), 1);
	s.net.clock += 2_000;
	await s.post(msg({}));
	assert.equal(consentLookups(s.net), 2);
});

test("consent is cached for the TTL, between a minute and an hour", async () => {
	const { post, net } = setup({ resolver: (q) => consent(q, { ttl: 10 }) });
	await post(msg({}));
	await post(msg({}));
	assert.equal(consentLookups(net), 1);
	net.clock += 59_000;
	await post(msg({}));
	assert.equal(consentLookups(net), 1);
	net.clock += 2_000;
	await post(msg({}));
	assert.equal(consentLookups(net), 2);
	const big = setup({ resolver: (q) => consent(q, { ttl: 86400 }) });
	await big.post(msg({}));
	big.net.clock += 3_601_000;
	await big.post(msg({}));
	assert.equal(consentLookups(big.net), 2);
	/* A failure is retried after a minute, and consent then holds. */
	let up = false;
	const f = setup({ resolver: (q) => {
		if (!up)
			throw new Error("down");
		return consent(q);
	} });
	assert.equal((await body(await f.post(msg({}))))[3] & 0x0f, 5);
	up = true;
	assert.equal((await body(await f.post(msg({}))))[3] & 0x0f, 5);
	f.net.clock += 30_000;
	assert.equal((await body(await f.post(msg({}))))[3] & 0x0f, 5);
	f.net.clock += 31_000;
	assert.equal((await body(await f.post(msg({}))))[3] & 0x0f, 0);
});

test("HTTP errors: methods, types, sizes, hosts", async () => {
	const { get, post } = setup();
	assert.equal((await get(DOH)).status, 400);
	assert.equal((await get(`${DOH}?dns=!!`)).status, 400);
	assert.equal((await get(DOH, { method: "PUT" })).status, 405);
	assert.equal((await get(DOH, { method: "POST",
	    headers: { "content-type": "text/plain" }, body: "x" })).status, 415);
	assert.equal((await post(new Uint8Array(65536))).status, 413);
	/* A body with no length, that would never end, is refused anyway. */
	const endless = new ReadableStream<Uint8Array>({
		pull: (c) => c.enqueue(new Uint8Array(4096)) });
	assert.equal((await get(DOH, { method: "POST",
	    headers: { "content-type": "application/dns-message" },
	    body: endless, duplex: "half" } as RequestInit)).status, 413);
	assert.equal((await post(new Uint8Array(11))).status, 400);
	const resp = msg({});
	resp[2] |= 0x80;
	assert.equal((await post(resp)).status, 400);
	assert.equal((await post(msg({}), "other.example.net")).status, 421);
	assert.equal((await get("/nothing")).status, 404);
	assert.equal((await get("/", { method: "POST" })).status, 405);
});

test("the per-client limit gives 429", async () => {
	const keys: string[] = [];
	const { post } = setup({ env: { LIMITER: { limit: async (o) => {
		keys.push(o.key);
		return { success: false };
	} } } });
	const r = await post(msg({}));
	assert.equal(r.status, 429);
	assert.equal(r.headers.get("retry-after"), "60");
	assert.deepEqual(keys, ["unknown"]);
});

test("the origin's connection limit gives 429, and fails closed", async () => {
	const w = new Window();
	let clock = 0;
	const env: Partial<Env> = { ORIGINS: {
		idFromName: (n: string) => n,
		get: (id: unknown) => ({ lease: async (want: number,
		    limit: number) => {
			assert.equal(id, "ns1.example.org.");
			return w.lease(clock, want, limit);
		} }),
	} };
	const s = setup({ env });
	clock = s.net.clock;
	for (let i = 0; i < 3; i++)
		assert.equal((await s.post(msg({}))).status, 200);
	const r = await s.post(msg({}));
	assert.equal(r.status, 429);
	assert.equal(outcome(r), "rate-origin");
	assert.equal(r.headers.get("retry-after"), "1");
	assert.equal(s.net.sent.length, 3);
	/* A retry needs a token too. */
	const w2 = new Window();
	const bad = setup({ origin: () => { throw new Error("reset"); },
	    env: { ORIGINS: { idFromName: (n: string) => n, get: () => ({
	    lease: async (want: number) => w2.lease(clock, want, 1) }) } } });
	const r2 = await bad.post(msg({}));
	assert.equal(r2.status, 429);
	assert.equal(bad.net.sent.length, 1);
	const down = setup({ env: { ORIGINS: { idFromName: (n: string) => n,
	    get: () => ({ lease: async () => { throw new Error("no DO"); } }) } } });
	const r3 = await down.post(msg({}));
	assert.equal(r3.status, 503);
	assert.equal(outcome(r3), "unavailable");
	assert.deepEqual(noted(down.st), ["the origin's connection limiter"]);
	assert.equal(down.net.sent.length, 0);
});

test("the hourly ceiling closes the isolate until the hour turns", async () => {
	let allow = true, reports = 0;
	const s = setup({ env: { QUERIES: { idFromName: (n: string) => n,
	    get: () => ({ admit: async (n: number) => {
		    assert.equal(n, 100);
		    reports++;
		    return allow;
	    } }) } } });
	for (let i = 0; i < 99; i++)
		await s.post(msg({}));
	assert.equal(reports, 0);
	allow = false;
	const a = await body(await s.post(msg({ additional: [opt([])] })));
	assert.equal(reports, 1);
	assert.equal(a[3] & 0x0f, 2);
	assert.equal(ede(a)?.code, 23);
	assert.match(ede(a)?.text ?? "", /hourly query limit is reached/);
	const sent = s.net.sent.length;
	await s.post(msg({}));
	assert.equal(s.net.sent.length, sent);
	s.net.clock += 3_600_000;
	allow = true;
	assert.equal((await body(await s.post(msg({}))))[3] & 0x0f, 0);
});

test("a counter that cannot be reached closes the isolate for a minute",
    async () => {
	let up = false;
	const reports: number[] = [];
	const s = setup({ env: { QUERIES: { idFromName: (n: string) => n,
	    get: () => ({ admit: async (n: number) => {
		    if (!up)
			    throw new Error("no DO");
		    reports.push(n);
		    return true;
	    } }) } } });
	for (let i = 0; i < 99; i++)
		await s.post(msg({}));
	const sent = s.net.sent.length;
	const ra = await s.post(msg({ additional: [opt([])] }));
	assert.equal(outcome(ra), "servfail-limit");
	assert.deepEqual(noted(s.st), ["the service's query counter"]);
	const a = await body(ra);
	assert.equal(a[3] & 0x0f, 2);
	assert.equal(ede(a)?.code, 23);
	assert.match(ede(a)?.text ?? "", /counter cannot be reached/);
	assert.equal(s.net.sent.length, sent);
	/* Still closed within the minute, without asking again. */
	up = true;
	s.net.clock += 59_000;
	assert.equal((await body(await s.post(msg({}))))[3] & 0x0f, 2);
	assert.deepEqual(reports, []);
	/* Then it asks at once, and the count it could not report is kept. */
	s.net.clock += 1_000;
	assert.equal((await body(await s.post(msg({}))))[3] & 0x0f, 0);
	assert.deepEqual(reports, [101]);
});

test("a broken configuration gives SERVFAIL and says so", async () => {
	const { post, get, net } = setup({ config: "{\"lookaside\": 1}" });
	const a = await body(await post(msg({})));
	assert.equal(a[3] & 0x0f, 2);
	assert.equal(net.sent.length + net.dohSent.length, 0);
	assert.match(await (await get("/")).text(), /configuration is invalid/);
});

test("a JSON variable, already an object, works as the text does",
    async () => {
	const s = setup({ env: { KERERU_CONFIG: JSON.parse(CONFIG) } });
	assert.equal((await s.post(msg({}))).status, 200);
	assert.equal(s.net.sent.length, 1);
	/*
	 * A new object with the same contents keeps what the isolate has
	 * learnt: consent is not looked up again.
	 */
	s.env.KERERU_CONFIG = JSON.parse(CONFIG);
	assert.equal((await s.post(msg({}))).status, 200);
	assert.equal(consentLookups(s.net), 1);
	/* Different contents are read again; a bad object is refused. */
	s.env.KERERU_CONFIG = { lookaside: 1 };
	assert.equal((await body(await s.post(msg({}))))[3] & 0x0f, 2);
	const t = await (await s.get("/")).text();
	assert.match(t, /configuration is invalid/);
	/* The page says why, so the operator need not guess. */
	assert.match(t, /KERERU_CONFIG arrived as a JSON object: contact must be a non-empty string/);
});

test("the reason a configuration is refused masks addresses", () => {
	const why = (v: unknown) => {
		try {
			parseConfig(v);
		} catch (e) {
			return brokenWhy(v, e);
		}
		return "parsed";
	};
	/* No message names an address now, but one would be masked. */
	for (const a of ["104.16.1.1", "2606:4700::1111", "192.0.2.1:22",
	    "[2001:db8::1]:80", "::ffff:104.16.1.1"]) {
		const w = brokenWhy({}, new ConfigError("doh.example.net: " +
		    `ns1.example.org: ${a}: not allowed`));
		assert.match(w, /^KERERU_CONFIG arrived as a JSON object: doh\.example\.net: ns1\.example\.org: \(address\)/, a);
		assert.doesNotMatch(w, /104\.16|2606|192\.0\.2|2001|db8/, w);
	}
	assert.equal(why(undefined), "KERERU_CONFIG arrived as nothing " +
	    "(not set): KERERU_CONFIG is not set");
	assert.equal(why("{"), "KERERU_CONFIG arrived as text, 1 characters: " +
	    "KERERU_CONFIG is not valid JSON");
	assert.equal(why([]), "KERERU_CONFIG arrived as a list: KERERU_CONFIG " +
	    "must be a JSON object");
	assert.equal(brokenWhy({}, new TypeError("x 192.0.2.1")),
	    "KERERU_CONFIG arrived as a JSON object: an unexpected TypeError");
});

test("the pages describe the lookaside, its record and its status", async () => {
	const { get, post } = setup();
	const t = await (await get("/")).text();
	/* Server Status comes first, with a row for the origin. */
	assert.match(t, /^# kereru running as doh\.example\.net\n\nkereru [0-9.]+\n\n## Server Status\n\n\| DoH URL template \| Origin Consent \| Origin server \|\n\| --- \| --- \| --- \|\n\| https:\/\/doh\.example\.net\/ns1\.example\.org\/dns-query\{\?dns\} \| unknown \| ns1\.example\.org \|\n/);
	assert.match(t, /\ndoh\.example\.net receives queries over DoH and proxies them to the nameservers above over TCP\. Origin Consent is whether an SVCB record naming doh\.example\.net was found at the last check: unknown until the first query for it\. Without it, every query for that origin gets REFUSED, with Extended DNS Error 18 \(Prohibited\) saying what is missing\. More information about queries to each origin server can be found in the sections below\.\n/);
	assert.match(t, /_dns\.ns1\.example\.org\. 3600 IN SVCB 1 doh\.example\.net\. alpn=h2,h3 dohpath=\/ns1\.example\.org\/dns-query\{\?dns\}/);
	assert.match(t, /DoH URL template: https:\/\/doh\.example\.net\/ns1\.example\.org\/dns-query\{\?dns\}/);
	assert.match(t, /not checked yet/);
	assert.match(t, /github\.com\/strandkip\/kereru/);
	assert.match(t, /\n## Software\n/);
	assert.match(t, /\n## Data Retention\n/);
	assert.match(t, /maintained in \[GitHub\]\(https:\/\/github\.com\/strandkip\/kereru\)\./);
	assert.match(t, /hostmaster@example\.org/);
	await post(msg({}));
	const after = await (await get("/llms.txt")).text();
	assert.match(after, /That record is found/);
	assert.match(after, /\{\?dns\} \| yes \| ns1\.example\.org/);
	const h = await get("/", { headers: { accept: "text/html" } });
	assert.equal(h.headers.get("content-type"), "text/html; charset=utf-8");
	assert.match(h.headers.get("content-security-policy") ?? "",
	    /default-src 'none'/);
	const html = await h.text();
	assert.doesNotMatch(html, /<script/i);
	assert.match(html, /<pre>_dns\.ns1/);
	assert.match(html, /<h2>Software<\/h2>/);
	assert.match(html, /<p>kereru is not a resolver\. [^<]*REFUSED\. kereru is written to run in <a href="https:\/\/developers\.cloudflare\.com\/workers\/">Cloudflare Workers<\/a> and is maintained in <a href="https:\/\/github\.com\/strandkip\/kereru">GitHub<\/a>\.<\/p>/);
	assert.match(html, /<title>kereru running as doh\.example\.net<\/title>[^]*<h1>kereru running as doh\.example\.net<\/h1>\n<h2>Server Status<\/h2>\n<div class="scroll"><table>/);
	assert.match(html, /<td><a href="#origin-ns1\.example\.org">ns1\.example\.org<\/a><\/td>/);
	/* Cells keep to a line; a URL may break after its slashes alone. */
	assert.match(html, /<td class="url"><span>https:\/\/doh\.example\.net\/<\/span><wbr><span>ns1\.example\.org\/<\/span><wbr><span>dns-query\{\?dns\}<\/span><\/td>/);
	assert.match(html, /th, td \{[^}]*white-space: nowrap;/);
	/* Each origin and the configuration fold away, with no script. */
	assert.match(html, /<h2>More Information<\/h2>\n+<details>\n<summary><h3>Configuration<\/h3><\/summary>\n[^]*<pre>\{[^]*<\/details>\n<details id="origin-ns1\.example\.org">\n<summary><h3>Origin server ns1\.example\.org<\/h3><\/summary>\n/);
	assert.doesNotMatch(html, /<details open/);
	const other = await (await get("/", {}, "kereru.example.workers.dev")).text();
	assert.match(other, /is not a lookaside name/);
	assert.equal((await get("/", { method: "HEAD" })).body, null);
});

test("with a pool, queries go through the address's pool object", async () => {
	const pooled = JSON.stringify({ lookaside: { [HOST]: { origins: {
	    "ns1.example.org": { connectionsPerSecond: 3, pool: { shards: 2, sessions: 3,
	    perSession: 9 } } } } }, contact: "hostmaster@example.org" });
	const calls: { name: unknown; address: string; port: number;
	    q: Uint8Array; o: PoolCall }[] = [];
	let result = (q: Uint8Array): PoolResult => ({ ok: true,
	    answer: setId(reply(q, { additional: [opt([[O_COOKIE,
	    Array(16).fill(2)]])] }), 0x4242) });
	let reachable = true;
	const POOLS: Env["POOLS"] = {
		idFromName: (n: string) => n,
		get: (name: unknown) => ({ query: async (address: string,
		    port: number, q: Uint8Array, o: PoolCall) => {
			if (!reachable)
				throw new Error("no pool object");
			calls.push({ name, address, port, q, o });
			return result(q);
		}, stats: async () => {
			if (!reachable)
				throw new Error("no pool object");
			return String(name).endsWith(":0") ? stats : undefined;
		} }),
	};
	const stats: PoolStats = { since: Date.parse("2026-12-01T10:00:00Z"),
	    open: 2, opened: 3, queries: 300, answered: 299, retried: 1,
	    closed: { idle: 1, drained: 0, origin: 0, bad: 0, unanswered: 0,
	    write: 0 } };
	const s = setup({ config: pooled, env: { POOLS }, resolver: (q) =>
	    consent(q, { a: ["192.0.2.53"] }) });
	const r = await s.post(msg({ id: 0x0707,
	    additional: [opt([[O_COOKIE, Array(8).fill(1)]])] }));
	assert.equal(r.status, 200);
	assert.equal(s.net.sent.length, 0);
	assert.equal(calls.length, 1);
	assert.match(String(calls[0].name), /^pool:ns1\.example\.org\.:192\.0\.2\.53:53:[01]$/);
	assert.equal(calls[0].address, "192.0.2.53");
	assert.equal(calls[0].port, 53);
	assert.deepEqual(calls[0].o, { origin: "ns1.example.org.",
	    connectionsPerSecond: 3, sessions: 3, perSession: 9 });
	/* The pool gets the query with hop-by-hop options gone ... */
	assert.equal(hex(calls[0].q.subarray(2)), hex(msg({
	    additional: [opt([])] }).subarray(2)));
	/* ... and the client gets its own ID back, the origin's cookie gone. */
	const a = await body(r);
	assert.equal(hex(a.subarray(0, 2)), "0707");
	assert.deepEqual(options(a, layout(a).opt!), []);
	/* Both shards get used. */
	for (let i = 0; i < 20; i++)
		await s.post(msg({}));
	assert.equal(new Set(calls.map((c) => c.name)).size, 2);

	/* What the pool says maps to answers. */
	result = () => ({ ok: false, kind: "rate", why: "limit" });
	assert.equal((await s.post(msg({}))).status, 429);
	result = () => ({ ok: false, kind: "limiter", why: "no DO" });
	assert.equal((await s.post(msg({}))).status, 503);
	assert.deepEqual(noted(s.st), ["the origin's connection limiter"]);
	result = () => ({ ok: false, kind: "busy", why: "full" });
	let rr2 = await s.post(msg({}));
	assert.equal(rr2.status, 200);
	assert.equal((await body(rr2))[3] & 0x0f, 2);
	result = () => ({ ok: false, kind: "origin", why: "reset" });
	rr2 = await s.post(msg({}));
	assert.equal((await body(rr2))[3] & 0x0f, 2);
	assert.equal(s.net.sent.length, 0);

	/* The front page shows each object's counts. */
	let page = await (await s.get("/llms.txt")).text();
	assert.match(page, /Queries are pipelined on up to 3 TCP sessions to /);
	assert.match(page, /192\.0\.2\.53:53:0: 2 open now; since 2026-12-01T10:00:00\.000Z \(\d+ minutes\), 3 opened, 300 queries sent \(1 of them retries\), 299 answered, about 100 per connection\. Closed: 1 idle, 0 drained/);
	assert.match(page, /192\.0\.2\.53:53:1: no queries yet, or not reachable/);

	/* An unreachable pool object: a connection of our own instead. */
	reachable = false;
	page = await (await s.get("/llms.txt")).text();
	assert.match(page, /192\.0\.2\.53:53:0: no queries yet, or not reachable/);
	const before = calls.length;
	const r3 = await s.post(msg({}));
	assert.equal(r3.status, 200);
	assert.equal((await body(r3))[3] & 0x0f, 0);
	assert.equal(s.net.sent.length, 1);
	assert.equal(calls.length, before);
	assert.deepEqual(noted(s.st), ["a pool object (the query went direct)"]);
});

test("without a pool in the configuration, the pool objects go unused",
    async () => {
	const s = setup({ env: { POOLS: { idFromName: (n: string) => n,
	    get: () => ({ query: async () => {
		throw new Error("not to be called");
	    }, stats: async () => {
		throw new Error("not to be called");
	    } }) } } });
	assert.equal((await s.post(msg({}))).status, 200);
	assert.equal(s.net.sent.length, 1);
	assert.match(await (await s.get("/llms.txt")).text(),
	    /A new TCP connection for every query\./);
});

test("experiments: one method only, and no HTTP caching", async () => {
	const conf = (ex: string[]) => JSON.stringify({ lookaside: { [HOST]: {
	    origins: { "ns1.example.org": {} },
	    experiments: ex } }, contact: "hostmaster@example.org" });
	const q = msg({});
	const get = `${DOH}?dns=${b64url(q)}`;

	let s = setup({ config: conf(["post-only"]) });
	let r = await s.get(get);
	assert.equal(r.status, 405);
	assert.equal(r.headers.get("allow"), "POST");
	assert.equal((await s.post(q)).status, 200);
	assert.equal(s.net.sent.length, 1);
	assert.match(await (await s.get("/llms.txt")).text(),
	    /Switched on for this lookaside: post-only\./);

	s = setup({ config: conf(["get-only"]) });
	r = await s.post(q);
	assert.equal(r.status, 405);
	assert.equal(r.headers.get("allow"), "GET");
	assert.equal((await s.get(get)).status, 200);
	/* Other methods get the usual answer. */
	r = await s.get(DOH, { method: "PUT" });
	assert.equal(r.status, 405);
	assert.equal(r.headers.get("allow"), "GET, POST");

	const ttl = (q: Uint8Array) => reply(q, { answer: [rr({ owner: [0xc0, 12],
	    type: 1, ttl: 120, rdata: [192, 0, 2, 1] })] });
	s = setup({ config: conf(["no-store"]), origin: ttl });
	r = await s.post(q);
	assert.equal(r.status, 200);
	assert.equal(r.headers.get("cache-control"), "no-store");
	s = setup({ config: conf([]), origin: ttl });
	assert.equal((await s.post(q)).headers.get("cache-control"),
	    "max-age=120");
	assert.doesNotMatch(await (await s.get("/llms.txt")).text(),
	    /Experiments/);
});

test("the pages show the lookaside's configuration, and notes on " +
    "retired keys", async () => {
	let s = setup();
	let t = await (await s.get("/llms.txt")).text();
	const i = t.indexOf("{", t.indexOf("### Configuration"));
	const shown = JSON.parse(t.slice(i, t.indexOf("\n}\n", i) + 2));
	assert.deepEqual(shown, {
	    resolver: "https://cloudflare-dns.com/dns-query",
	    lookaside: { "doh.example.net": { origins: { "ns1.example.org": {
	    requireAuthenticData: false, connectionsPerSecond: 3 } },
	    experiments: [] } } });
	/* What the page shows is a configuration that parses. */
	assert.doesNotThrow(() => parseConfig({ ...shown,
	    contact: "hostmaster@example.org" }));
	const h = await (await s.get("/", { headers: { accept: "text/html" } }))
	    .text();
	assert.match(h, /<pre>\{\n  &quot;resolver&quot;/);
	assert.doesNotMatch(t, /Note:/);

	const old = JSON.stringify({ lookaside: { [HOST]: { origins: {
	    "ns1.example.org": { addresses: ["198.51.100.1",
	    "[2001:db8::99]:5353"], hideAddresses: true, locationHint: "weur",
	    pool: { shards: 1, sessions: 2, perSession: 4 } } } },
	    /* Another name's notes are for its own page. */
	    "doh2.example.net": { origins: { "ns9.example.org": {
	    requireValidation: false } } } },
	    contact: "hostmaster@example.org" });
	s = setup({ config: old, env: { POOLS: { idFromName: (n: string) => n,
	    get: () => ({ query: async () => ({ ok: false, kind: "origin",
	    why: "x" }) as PoolResult, stats: async () => undefined }) } } });
	t = await (await s.get("/llms.txt")).text();
	assert.match(t, /Note: ns1\.example\.org: addresses, hideAddresses are no longer used and can be removed: addresses come from the origin's A and AAAA records, and requireAuthenticData replaces requireValidation\./);
	assert.match(t, /"pool": \{\n\s+"shards": 1/);
	assert.match(t, /"locationHint": "weur"/);
	assert.doesNotMatch(t, /ns9|requireValidation is/);
	/* The configured addresses are not used, nor shown. */
	assert.doesNotMatch(t, /198\.51\.100\.1\b|2001:db8::99|"addresses"/);
	/* Pool objects are listed by the addresses found, once found. */
	assert.doesNotMatch(t, /:53:0:/);
	await s.post(msg({}));
	t = await (await s.get("/llms.txt")).text();
	assert.match(t, /192\.0\.2\.53:53:0: no queries yet/);
	assert.match(t, /203\.0\.113\.53:53:0: no queries yet/);
});

test("counts go to History in batches, after the response", async () => {
	const stored: Row[] = [];
	let fail = false;
	const waits: Promise<unknown>[] = [];
	const HISTORY: Env["HISTORY"] = {
		idFromName: (n: string) => n,
		get: (id: unknown) => {
			assert.equal(id, "history");
			return {
				add: async (rows: Row[]) => {
					if (fail)
						throw new Error("no History");
					stored.push(...rows);
				},
				view: async (la: string, or: string) =>
				    view(stored, la, or, Math.floor(clock() / 60_000)),
				outcomes: async (host: string) => outcomeTotals(stored,
				    host, Math.floor(clock() / 60_000)),
			};
		},
	};
	const s = setup({ env: { HISTORY } });
	const clock = () => s.net.clock;
	const post = (q: Uint8Array) => handleRequest(new Request(
	    `https://${HOST}${DOH}`, { method: "POST", headers: {
	    "content-type": "application/dns-message" }, body: q }), s.env,
	    s.net, s.st, (p) => waits.push(p));
	assert.equal((await post(msg({}))).status, 200);
	await Promise.all(waits);
	const minute = Math.floor(s.net.clock / 60_000);
	assert.deepEqual(stored, [
		{ series: "lookaside:doh.example.net/ns1.example.org", minute, queries: 1,
		    earlyData: 0, originQueries: 0, connections: 0 },
		{ series: "origin:ns1.example.org.", minute, queries: 0,
		    earlyData: 0, originQueries: 1, connections: 1 },
		{ series: "outcome:doh.example.net:answered", minute, queries: 1,
		    earlyData: 0, originQueries: 0, connections: 0 },
	]);
	/* Within the second, held back; then sent together. */
	await post(msg({}));
	await post(msg({}));
	await Promise.all(waits);
	assert.equal(stored.length, 3);
	s.net.clock += 1_000;
	fail = true;
	await post(msg({}));
	await Promise.all(waits);
	assert.equal(stored.length, 3);
	assert.deepEqual(noted(s.st), ["History, the counts over time"]);
	/* What failed to go is sent with the next batch. */
	fail = false;
	s.net.clock += 1_000;
	await post(msg({}));
	await Promise.all(waits);
	s.net.clock += 1_000;
	/* Cloudflare marks a request sent as 0-RTT early data. */
	assert.equal((await handleRequest(new Request(`https://${HOST}${DOH}` +
	    `?dns=${b64url(msg({}))}`, { headers: { "early-data": "1" } }),
	    s.env, s.net, s.st, (p) => waits.push(p))).status, 200);
	await Promise.all(waits);
	const sum = (series: string,
	    k: "queries" | "connections" | "earlyData") =>
	    stored.filter((r) => r.series === series).reduce((n, r) => n + r[k],
	    0);
	assert.equal(sum("lookaside:doh.example.net/ns1.example.org", "queries"), 6);
	assert.equal(sum("lookaside:doh.example.net/ns1.example.org", "earlyData"),
	    1);
	assert.equal(sum("origin:ns1.example.org.", "connections"), 6);
	/* The pages show the activity. */
	const t = await (await s.get("/llms.txt")).text();
	assert.match(t, /In the last hour: 6 queries received over DoH, 1 of them as 0-RTT early data; 6 sent to the origin over 6 connections, 1 per connection\./);
	assert.match(t, /Hour ending \(UTC\) +queries +early data/);
	const h = await (await s.get("/", { headers: { accept: "text/html" } }))
	    .text();
	assert.match(h, /<svg viewBox/);
	assert.match(h, /<figcaption>Queries received over DoH, per 10 minutes, over the last day \(UTC\)<\/figcaption>/);
	assert.doesNotMatch(h, /<script/i);
	/* Nothing in History names a client or a query. */
	assert.doesNotMatch(JSON.stringify(stored), /www\.example\.org|192\.0\.2/);
});

test("without History, the page says there are no counts", async () => {
	const s = setup();
	assert.match(await (await s.get("/llms.txt")).text(),
	    /No counts over time are available just now\./);
});

test("every DoH URL names its origin; a bare one gets a hint", async () => {
	const { get, post, net } = setup();
	const q = msg({});
	for (const path of ["/dns-query", "/ns2.example.org/dns-query",
	    "/x/ns1.example.org/dns-query", "//dns-query"]) {
		const r = await get(`${path}?dns=${b64url(q)}`);
		assert.equal(r.status, 404, path);
		assert.match(await r.text(), /DoH URLs here name the origin: https:\/\/doh\.example\.net\/ns1\.example\.org\/dns-query\{\?dns\}/);
	}
	assert.equal(net.sent.length, 0);
	assert.equal(net.dohSent.length, 0);
	/* The origin's name is matched as host names are. */
	for (const path of ["/NS1.Example.ORG/dns-query",
	    "/ns1.example.org./dns-query"])
		assert.equal((await get(`${path}?dns=${b64url(q)}`)).status, 200,
		    path);
	/* Not a lookaside name: 421, whatever the path. */
	assert.equal((await get(`/dns-query?dns=${b64url(q)}`, {},
	    "other.example.net")).status, 421);
	assert.equal((await post(q, "other.example.net")).status, 421);
});

test("one name, two origins: each its own addresses, consent and counts",
    async () => {
	const config = JSON.stringify({ lookaside: { [HOST]: { origins: {
	    "ns1.example.org": {},
	    "ns2.example.com": {} } } },
	    contact: "hostmaster@example.org" });
	/* Only ns2's operator has published a record naming HOST. */
	let ns1ok = false;
	const resolver = (q: Uint8Array) => hex(q).includes(hex(
	    Uint8Array.from([3, ...Array.from("ns2", (c) => c.charCodeAt(0))]))) ?
	    consent(q, { path: "/ns2.example.com/dns-query{?dns}" }) :
	    ns1ok ? one(q) : reply(q);
	const stored: Row[] = [];
	const waits: Promise<unknown>[] = [];
	const HISTORY: Env["HISTORY"] = {
		idFromName: (n: string) => n,
		get: () => ({
			add: async (rows: Row[]) => { stored.push(...rows); },
			view: async (la: string, or: string) =>
			    view(stored, la, or, Math.floor(s.net.clock / 60_000)),
			outcomes: async (host: string) => outcomeTotals(stored, host,
			    Math.floor(s.net.clock / 60_000)),
		}),
	};
	const s = setup({ config, resolver, env: { HISTORY } });
	const post = (path: string) => handleRequest(new Request(
	    `https://${HOST}${path}`, { method: "POST", headers: {
	    "content-type": "application/dns-message" }, body: msg({}) }),
	    s.env, s.net, s.st, (p) => waits.push(p));
	let r = await body(await post("/ns1.example.org/dns-query"));
	assert.equal(r[3] & 0x0f, 5);
	assert.equal(s.net.sent.length, 0);
	assert.match(await (await s.get("/llms.txt")).text(),
	    /ns1\.example\.org\/dns-query\{\?dns\} \| no \| /);
	r = await body(await post("/ns2.example.com/dns-query"));
	assert.equal(r[3] & 0x0f, 0);
	assert.deepEqual(s.net.sent.map((x) => x.address), ["198.51.100.54"]);
	/* ns1's refusal is cached apart from ns2's consent. */
	ns1ok = true;
	s.net.clock += 3_600_000;
	r = await body(await post("/ns1.example.org/dns-query"));
	assert.equal(r[3] & 0x0f, 0);
	assert.deepEqual(s.net.sent.map((x) => x.address), ["198.51.100.54",
	    "192.0.2.53"]);
	await Promise.all(waits);
	const series = [...new Set(stored.map((x) => x.series))].sort();
	assert.deepEqual(series, ["lookaside:doh.example.net/ns1.example.org",
	    "lookaside:doh.example.net/ns2.example.com",
	    "origin:ns1.example.org.", "origin:ns2.example.com.",
	    "outcome:doh.example.net:answered",
	    "outcome:doh.example.net:refused-consent"]);
	const t = await (await s.get("/llms.txt")).text();
	assert.match(t, /ns1\.example\.org\/dns-query\{\?dns\} \| yes \| ns1\.example\.org \|\n\| https:\/\/doh\.example\.net\/ns2\.example\.com\/dns-query\{\?dns\} \| yes \| ns2\.example\.com \|/);
	assert.match(t, /\n## More Information\n\n### Configuration\n[^]*\n### Origin server ns1\.example\.org\n[^]*\n### Origin server ns2\.example\.com\n/);
	assert.match(t, /_dns\.ns2\.example\.com\. 3600 IN SVCB 1 doh\.example\.net\. alpn=h2,h3 dohpath=\/ns2\.example\.com\/dns-query\{\?dns\}/);
	assert.equal(t.match(/That record is found/g)?.length, 2);
	assert.deepEqual(t.match(/In the last day: \d+ queries received over DoH, 0 of them as 0-RTT early data; \d+ sent/g),
	    ["In the last day: 3 queries received over DoH, 0 of them as 0-RTT early data; 2 sent",
	    "In the last day: 2 queries received over DoH, 0 of them as 0-RTT early data; 1 sent",
	    "In the last day: 1 queries received over DoH, 0 of them as 0-RTT early data; 1 sent"]);
	const h = await (await s.get("/", { headers: { accept: "text/html" } }))
	    .text();
	/* Two charts for each origin, and two for the server as a whole. */
	assert.equal(h.match(/<svg viewBox/g)?.length, 6);
	assert.match(h, /\.<\/p>\n<p>In the last week: 3 queries received over DoH, 0 of them as 0-RTT early data; 2 sent to origins over 2 connections, 1 per connection\.<\/p>\n<p>In the last hour: 1 DoH request, 1 answered by origins, 0 not \(0 of them internal errors\)\. The record of internal errors is not available just now\. See Outcomes and Recent Errors below\.<\/p>\n<figure>/);
});

test("the front page asks at most 24 pool objects, over all origins",
    async () => {
	const pool = { shards: 16 };
	const config = JSON.stringify({ lookaside: { [HOST]: { origins: {
	    "ns1.example.org": { pool },
	    "ns2.example.com": { pool } } } },
	    contact: "hostmaster@example.org" });
	let asked = 0;
	const s = setup({ config, resolver: one, env: { POOLS: {
	    idFromName: (n: string) => n,
	    get: () => ({ query: async () => ({ ok: false, kind: "origin",
	    why: "x" }) as PoolResult, stats: async () => {
		asked++;
		return undefined;
	    } }) } } });
	/* Pool objects are known once the addresses are. */
	await s.post(msg({}));
	await s.get(`/ns2.example.com/dns-query?dns=${b64url(msg({}))}`);
	const t = await (await s.get("/llms.txt")).text();
	assert.equal(asked, 24);
	assert.match(t, /198\.51\.100\.54:53:7: no queries yet/);
	assert.doesNotMatch(t, /198\.51\.100\.54:53:8:/);
});

test("a name with one origin counts the rows stored under its old name",
    async () => {
	const minute = (s: { net: FakeNet }) => Math.floor(s.net.clock / 60_000);
	const run = async (config?: string) => {
		const stored: Row[] = [];
		const HISTORY: Env["HISTORY"] = {
			idFromName: (n: string) => n,
			get: () => ({
				add: async (rows: Row[]) => { stored.push(...rows); },
				view: async (la: string | string[], or: string) =>
				    view(stored, la, or, minute(s)),
				outcomes: async (host: string) => outcomeTotals(stored,
				    host, minute(s)),
			}),
		};
		const s = setup({ config, env: { HISTORY } });
		/* Counted before 8 December 2026, under the name alone. */
		stored.push({ series: "lookaside:doh.example.net",
		    minute: minute(s) - 120, queries: 40, earlyData: 0,
		    originQueries: 0,
		    connections: 0 }, { series: "origin:ns1.example.org.",
		    minute: minute(s) - 120, queries: 0, earlyData: 0,
		    originQueries: 40,
		    connections: 20 });
		return (await s.get("/llms.txt")).text();
	};
	assert.match(await run(), /In the last day: 40 queries received over DoH, 0 of them as 0-RTT early data; 40 sent to the origin over 20 connections, 2 per connection\./);
	/* With two origins, the old rows cannot be split between them. */
	const two = JSON.stringify({ lookaside: { [HOST]: { origins: {
	    "ns1.example.org": {},
	    "ns2.example.com": {} } } },
	    contact: "hostmaster@example.org" });
	assert.match(await run(two), /In the last day: 0 queries received over DoH, 0 of them as 0-RTT early data; 40 sent/);
});

test("isolates share consent verdicts through the Consent object",
    async () => {
	const store = new Map<string, unknown>();
	let down = false;
	const CONSENT: Env["CONSENT"] = {
		idFromName: (n: string) => n,
		get: (id: unknown) => {
			assert.equal(id, "consent");
			return {
				get: async (keys: string[]) => {
					if (down)
						throw new Error("no Consent object");
					return Object.fromEntries(keys.filter((k) =>
					    store.has(k)).map((k) => [k, store.get(k)])) as
					    Record<string, Stored>;
				},
				put: async (k: string, s: Stored) => {
					if (down)
						throw new Error("no Consent object");
					store.set(k, structuredClone(s));
				},
			};
		},
	};
	const s = setup({ env: { CONSENT } });
	const other = new State();
	const n = () => consentLookups(s.net);
	const postAs = (st: State) => handleRequest(new Request(
	    `https://${HOST}${DOH}`, { method: "POST", headers: {
	    "content-type": "application/dns-message" }, body: msg({}) }),
	    s.env, s.net, st);
	const pageAs = async (st: State) => (await handleRequest(new Request(
	    `https://${HOST}/llms.txt`), s.env, s.net, st)).text();
	/* Before any query, nobody knows. */
	assert.match(await pageAs(other), /\| unknown \|/);
	assert.equal((await s.post(msg({}))).status, 200);
	assert.equal(n(), 1);
	assert.ok(store.has("doh.example.net/ns1.example.org"));
	/* Another isolate takes the verdict, and shows it, without asking. */
	assert.match(await pageAs(other), /\| yes \|/);
	assert.equal((await postAs(other)).status, 200);
	assert.equal(n(), 1);
	assert.equal(s.net.sent.length, 2);
	/* Once it lapses, the next isolate looks again. */
	s.net.clock += 601_000;
	const third = new State();
	assert.equal((await postAs(third)).status, 200);
	assert.equal(n(), 2);
	/* A verdict that claims to hold longer than any may is ignored. */
	const k = "doh.example.net/ns1.example.org";
	store.set(k, { verdict: { ok: true, reason: "x", checked: s.net.clock,
	    addresses: ["192.0.2.53"] }, until: s.net.clock + 7_200_000 });
	await postAs(new State());
	assert.equal(n(), 3);
	/* So is one that is not a verdict at all. */
	for (const verdict of ["yes", { ok: true, reason: "x" },
	    /* Consent from before addresses came with it. */
	    { ok: true, reason: "x", checked: s.net.clock },
	    { ok: 1, reason: "x", checked: 0 },
	    /* Nor one whose addresses could not have come from here. */
	    { ok: true, reason: "x", checked: 0, addresses: ["10.0.0.53"] },
	    { ok: true, reason: "x", checked: 0, addresses: "192.0.2.53" },
	    { ok: true, reason: "x", checked: 0, addresses: ["192.0.2.53"],
	    noAddresses: 1 },
	    { ok: true, reason: "x", checked: 0, addresses: Array.from(
	    { length: 9 }, (_, i) => `192.0.2.${i + 1}`) }]) {
		store.set(k, { verdict, until: s.net.clock + 60_000 });
		await postAs(new State());
	}
	assert.equal(n(), 11);
	/* The page ignores what is not a verdict, too. */
	store.set(k, { verdict: { ok: true, reason: "x", checked: s.net.clock,
	    addresses: [7] }, until: s.net.clock + 60_000 });
	assert.match(await pageAs(new State()), /\| unknown \|/);
	/* Without the object, each isolate looks for itself, as before. */
	down = true;
	const lone = new State();
	const r = await postAs(lone);
	assert.equal(r.status, 200);
	assert.equal(n(), 12);
	assert.deepEqual(noted(lone), ["the shared consent verdicts",
	    "the shared consent verdicts"]);
	assert.match(await pageAs(new State()), /\| unknown \|/);
});

test("a shared refusal is shared too, and the page shows the newer " +
    "verdict", async () => {
	const store = new Map<string, Stored>();
	const CONSENT: Env["CONSENT"] = {
		idFromName: (n: string) => n,
		get: () => ({
			get: async (keys: string[]) => Object.fromEntries(keys
			    .filter((k) => store.has(k)).map((k) => [k,
			    store.get(k) as Stored])),
			put: async (k: string, v: Stored) => { store.set(k, v); },
		}),
	};
	const s = setup({ env: { CONSENT }, resolver: (q) => reply(q) });
	const a = await body(await s.post(msg({})));
	assert.equal(a[3] & 0x0f, 5);
	assert.equal(s.net.sent.length, 0);
	assert.equal(store.get("doh.example.net/ns1.example.org")?.verdict.ok,
	    false);
	/* Another isolate refuses too, without a lookup of its own. */
	const other = new State();
	const r = await handleRequest(new Request(`https://${HOST}${DOH}`,
	    { method: "POST", headers: { "content-type":
	    "application/dns-message" }, body: msg({}) }), s.env, s.net, other);
	assert.equal((await body(r))[3] & 0x0f, 5);
	assert.equal(consentLookups(s.net), 1);
	/* A newer verdict from elsewhere wins over this isolate's own. */
	store.set("doh.example.net/ns1.example.org", { verdict: { ok: true,
	    reason: "found elsewhere", checked: s.net.clock + 1,
	    addresses: ["192.0.2.53"] },
	    until: s.net.clock + 60_000 });
	assert.match(await (await s.get("/llms.txt")).text(), /\| yes \|[^]*That record is found \(found elsewhere\)/);
});

test("a location hint places the origin's pool objects and limiter",
    async () => {
	const conf = (hint?: string) => JSON.stringify({ lookaside: { [HOST]: {
	    origins: { "ns1.example.org": { pool: { shards: 1 }, ...(hint ? { locationHint: hint } : {}) } } } },
	    contact: "hostmaster@example.org" });
	const got: { kind: string; name: unknown; o: unknown;
	    call?: PoolCall }[] = [];
	const env = (): Partial<Env> => ({
		POOLS: { idFromName: (n: string) => n,
		    get: (name: unknown, o?: unknown) => ({
			query: async (_a: string, _p: number, q: Uint8Array,
			    call: PoolCall) => {
				got.push({ kind: "pool", name, o, call });
				return { ok: true, answer: reply(q) } as PoolResult;
			},
			stats: async () => {
				got.push({ kind: "stats", name, o });
				return undefined;
			} }) },
		ORIGINS: { idFromName: (n: string) => n,
		    get: (name: unknown, o?: unknown) => ({
			lease: async () => {
				got.push({ kind: "limiter", name, o });
				return { granted: 10, validMs: 1000 };
			} }) },
	});
	let s = setup({ config: conf("weur"), env: env(), resolver: one });
	assert.equal((await s.post(msg({}))).status, 200);
	await s.get("/llms.txt");
	assert.deepEqual(got.map((g) => [g.kind, g.name, g.o]), [
		["pool", "pool:weur:ns1.example.org.:192.0.2.53:53:0", { locationHint: "weur" }],
		["stats", "pool:weur:ns1.example.org.:192.0.2.53:53:0", { locationHint: "weur" }],
	]);
	/* The pool object is told, for the limiter it asks. */
	assert.equal(got[0].call?.locationHint, "weur");
	/* Without a pool, the direct path asks the limiter, also placed. */
	got.length = 0;
	const direct = JSON.stringify({ lookaside: { [HOST]: { origins: {
	    "ns1.example.org": { locationHint: "weur" } } } }, contact: "hostmaster@example.org" });
	s = setup({ config: direct, env: env(), resolver: one });
	await s.post(msg({}));
	assert.deepEqual(got.map((g) => [g.kind, g.name, g.o]),
	    [["limiter", "weur:ns1.example.org.", { locationHint: "weur" }]]);
	/* No hint: the names and placement as before. */
	got.length = 0;
	s = setup({ config: conf(), env: env(), resolver: one });
	await s.post(msg({}));
	assert.deepEqual(got.map((g) => [g.kind, g.name, g.o]),
	    [["pool", "pool:ns1.example.org.:192.0.2.53:53:0", undefined]]);
	assert.equal(got[0].call?.locationHint, undefined);
	assert.ok(!("locationHint" in (got[0].call ?? {})));
});

/* A History and an Errors that keep what they are given, in memory. */
function stores(clock: () => number) {
	const rows: Row[] = [];
	const notes: ErrorNote[] = [];
	const minute = () => Math.floor(clock() / 60_000);
	const HISTORY: Env["HISTORY"] = {
		idFromName: (n: string) => n,
		get: () => ({
			add: async (r: Row[]) => { rows.push(...r); },
			view: async (la: string | string[], or: string) =>
			    view(rows, la, or, minute()),
			outcomes: async (host: string) => outcomeTotals(rows, host,
			    minute()),
		}),
	};
	const ERRORS: Env["ERRORS"] = {
		idFromName: (n: string) => n,
		get: () => ({
			add: async (n: ErrorNote[]) => { notes.push(...n); },
			list: async () => notes,
		}),
	};
	return { rows, notes, HISTORY, ERRORS };
}

test("what became of each DoH request is counted, by outcome", async () => {
	let limit: "ok" | "over" | "throw" = "ok";
	const waits: Promise<unknown>[] = [];
	let clock = 0;
	const kept = stores(() => clock);
	const s = setup({ env: { HISTORY: kept.HISTORY, ERRORS: kept.ERRORS,
	    LIMITER: { limit: async () => {
		if (limit === "throw")
			throw new Error("the limiter is out to lunch");
		return { success: limit === "ok" };
	    } } } });
	clock = s.net.clock;
	const go = (path: string, init: RequestInit = {}) => handleRequest(
	    new Request(`https://${HOST}${path}`, init), s.env, s.net, s.st,
	    (p) => waits.push(p));
	const q = (m: Uint8Array) => go(`${DOH}?dns=${b64url(m)}`);
	const before = await (await go("/llms.txt")).text();
	assert.match(before, /In the last hour: 0 DoH requests, 0 answered by origins, 0 not \(0 of them internal errors\)\. No internal errors are recorded\./);
	assert.match(before, /### Recent Errors\n\n[^#|]*None are recorded\./);
	assert.equal((await q(msg({}))).status, 200);
	assert.equal((await q(msg({}))).status, 200);
	assert.equal(ede(await body(await q(msg({ qtype: 252,
	    additional: [opt([])] }))))?.code, 18);
	assert.equal((await go(DOH)).status, 400);
	assert.equal((await go("/nowhere.example/dns-query")).status, 404);
	limit = "over";
	assert.equal((await q(msg({}))).status, 429);
	limit = "throw";
	const r = await q(msg({}));
	assert.equal(r.status, 503);
	assert.equal(r.headers.get("retry-after"), "1");
	limit = "ok";
	/* Not a lookaside name, and pages: not counted. */
	await handleRequest(new Request(`https://other.example.net${DOH}`),
	    s.env, s.net, s.st, (p) => waits.push(p));
	await go("/llms.txt");
	s.net.clock += 1_000;
	clock = s.net.clock;
	await go("/");
	await Promise.all(waits);
	const totals = outcomeTotals(kept.rows, HOST,
	    Math.floor(clock / 60_000))[0].counts;
	assert.deepEqual(Object.fromEntries(Object.entries(totals)
	    .filter(([, n]) => n > 0)), { "answered": 2,
	    "refused-transfer": 1, "bad-request": 2, "rate-client": 1,
	    "unavailable": 1 });
	assert.deepEqual(kept.rows.filter((x) => !x.series.startsWith(
	    `outcome:${HOST}:`) && x.series.startsWith("outcome:")), []);
	/* The limiter's failure was noted, and nothing about the request. */
	assert.equal(kept.notes.length, 1);
	assert.equal(kept.notes[0].where, "the client rate limiter");
	assert.equal(kept.notes[0].what, "Error: the limiter is out to lunch");
	assert.doesNotMatch(JSON.stringify([kept.notes, kept.rows]),
	    /www\.example\.org|192\.0\.2/);
	const t = await (await go("/llms.txt")).text();
	assert.match(t, /In the last hour: 7 DoH requests, 2 answered by origins, 5 not \(0 of them internal errors\)\. The last internal error was at \d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ\. See Outcomes and Recent Errors below\./);
	assert.match(t, /\n### Outcomes\n\n\| Outcome \| Last hour \| Last day \| Last week \|\n\| --- \| --- \| --- \| --- \|\n\| Answered by the origin \| 2 \| 2 \| 2 \|\n/);
	assert.match(t, /\| REFUSED: zone transfer \| 1 \| 1 \| 1 \|/);
	assert.match(t, /\| HTTP 503: a limiter cannot be reached \| 1 \| 1 \| 1 \|/);
	assert.match(t, /\n### Recent Errors\n\n\| When \(UTC\) \| Where \| Error \|\n\| --- \| --- \| --- \|\n\| \d{4}-[^|]+Z \| the client rate limiter \| Error: the limiter is out to lunch \|\n/);
	const h = await (await go("/", { headers: { accept: "text/html" } }))
	    .text();
	assert.match(h, /<details id="outcomes">\n<summary><h3>Outcomes<\/h3><\/summary>/);
	assert.match(h, /<details id="errors">\n<summary><h3>Recent Errors<\/h3><\/summary>\n<div class="scroll"><table class="wrap">/);
});

test("an uncaught error is a 500 that names it, and is noted", async () => {
	const waits: Promise<unknown>[] = [];
	const kept = stores(() => 0);
	const s = setup({ env: { HISTORY: kept.HISTORY, ERRORS: kept.ERRORS } });
	const env = { ...s.env };
	Object.defineProperty(env, "CONSENT", { get: () => {
		throw new TypeError("no such thing");
	} });
	const r = await handleRequest(new Request(`https://${HOST}${DOH}?dns=` +
	    b64url(msg({}))), env, s.net, s.st, (p) => waits.push(p));
	assert.equal(r.status, 500);
	assert.equal(r.headers.get("cache-control"), "no-store");
	assert.equal(await r.text(),
	    "kereru: internal error (TypeError: no such thing)\n");
	await Promise.all(waits);
	assert.deepEqual(kept.notes.map((n) => [n.where, n.what]),
	    [["a request", "TypeError: no such thing"]]);
	assert.ok(kept.rows.some((x) => x.series ===
	    `outcome:${HOST}:internal-error` && x.queries === 1));
	/* Within ERRORS_FLUSH_MS, a second error waits for the next report. */
	const first = s.net.clock;
	s.net.clock += 5_000;
	await handleRequest(new Request(`https://${HOST}${DOH}?dns=` +
	    b64url(msg({}))), env, s.net, s.st, (p) => waits.push(p));
	await Promise.all(waits);
	assert.equal(kept.notes.length, 1);
	s.net.clock += 10_000;
	await handleRequest(new Request(`https://${HOST}/`), s.env, s.net, s.st,
	    (p) => waits.push(p));
	await Promise.all(waits);
	assert.equal(kept.notes.length, 2);
	const iso = (ms: number) => new Date(ms).toISOString()
	    .replace(/\.\d{3}Z$/, "Z");
	const page = await (await handleRequest(new Request(
	    `https://${HOST}/llms.txt`), s.env, s.net, s.st)).text();
	assert.ok(page.includes(`The last internal error was at ` +
	    `${iso(first + 5_000)}.`));
	assert.ok(page.includes(`| ${iso(first + 5_000)} | a request | ` +
	    `TypeError: no such thing |\n| ${iso(first)} | a request |`));
	/* The page says so, without either store. */
	const t = await (await setup().get("/llms.txt")).text();
	assert.match(t, /Counts of what became of requests are not available just now\. The record of internal errors is not available just now\./);
	assert.match(t, /### Recent Errors\n\n[^#]*The record is not available just now\./);
});

test("errors that Errors could not take go with the next report",
    async () => {
	const waits: Promise<unknown>[] = [];
	const kept = stores(() => 0);
	let down = true;
	const ERRORS: Env["ERRORS"] = { idFromName: (n: string) => n,
	    get: (id: unknown) => ({
		add: async (n: ErrorNote[]) => {
			if (down)
				throw new Error("no Errors object");
			return kept.ERRORS?.get(id).add(n);
		},
		list: async () => kept.notes,
	    }) };
	const s = setup({ env: { ERRORS, LIMITER: { limit: async () => {
		throw new Error("limiter down");
	    } } } });
	const go = () => handleRequest(new Request(`https://${HOST}${DOH}?dns=` +
	    b64url(msg({}))), s.env, s.net, s.st, (p) => waits.push(p));
	assert.equal((await go()).status, 503);
	await Promise.all(waits);
	assert.equal(kept.notes.length, 0);
	down = false;
	s.net.clock += 10_000;
	await go();
	await Promise.all(waits);
	assert.equal(kept.notes.length, 2);
});

test("a client is an IPv4 address or an IPv6 /64", async () => {
	assert.equal(clientKey("192.0.2.1"), "192.0.2.1");
	assert.equal(clientKey(null), "unknown");
	assert.equal(clientKey("2001:db8:1:2:3:4:5:6"),
	    clientKey("2001:db8:1:2:ffff::1"));
	assert.notEqual(clientKey("2001:db8:1:2::1"),
	    clientKey("2001:db8:1:3::1"));
	assert.equal(clientKey("not:an:address"), "not:an:address");
	const keys: string[] = [];
	const { get } = setup({ env: { LIMITER: { limit: async (o) => {
		keys.push(o.key);
		return { success: false };
	} } } });
	const headers = { "cf-connecting-ip": "2001:db8:1:2::1" };
	assert.equal((await get(`${DOH}?dns=${b64url(msg({}))}`,
	    { headers })).status, 429);
	/* The pages ask Durable Objects too, and are counted apart. */
	assert.equal((await get("/", { headers })).status, 429);
	assert.equal((await get("/llms.txt", { headers })).status, 429);
	assert.deepEqual(keys, ["2001:db8:1:2::/64", "page:2001:db8:1:2::/64",
	    "page:2001:db8:1:2::/64"]);
});

test("a burst does not lease tokens it will not spend", async () => {
	const w = new Window();
	const t = new Tokens();
	let used = 0;
	const lease = async (_o: string, want: number, limit: number) => {
		const l = w.lease(0, want, limit);
		used += l.granted;
		return l;
	};
	const got = await Promise.all(Array.from({ length: 20 }, () =>
	    t.take("ns1.example.org.", 100, 0, lease)));
	assert.ok(got.every((x) => x));
	assert.equal(used, 19 + batchFor(100));
	/* What is left of the batch is spent before more is asked for. */
	for (let i = 1; i < batchFor(100); i++)
		assert.ok(await t.take("ns1.example.org.", 100, 0, lease));
	assert.equal(used, 19 + batchFor(100));
});

test("a zone transfer with octets after it is refused too", async () => {
	const { net, post } = setup();
	const q = msg({ qname: "example.org", qtype: 252 });
	const r = await post(Uint8Array.from([...q, 0]));
	assert.equal((await body(r))[3] & 0x0f, 5);
	assert.equal(net.sent.length, 0);
});

test("a slow origin does not use up another's connections", async () => {
	const never = new Promise<Uint8Array>(() => {});
	const s = setup({ config: JSON.stringify({ lookaside: { [HOST]: {
	    origins: { "ns1.example.org": {}, "ns2.example.com": {} } } },
	    contact: "hostmaster@example.org" }),
	    origin: (q, a) => a === "198.51.100.54" ? never : reply(q) });
	const ask = (o: string) => s.get(`/${o}/dns-query?dns=` +
	    b64url(msg({})));
	const count = () => s.net.sent.filter((x) =>
	    x.address === "198.51.100.54").length;
	const slow = Array.from({ length: 40 }, () => ask("ns2.example.com"));
	/* All at once, so that a limit checked before a wait would leak. */
	const over = await Promise.race(slow);
	await new Promise((r) => setTimeout(r, 0));
	assert.equal((await body(over))[3] & 0x0f, 2);
	assert.equal(count(), 32);
	const r = await ask("ns1.example.org");
	assert.equal((await body(r))[3] & 0x0f, 0);
});

test("a consent lookup that never ends is not waited for for ever", async () => {
	let hang = true;
	const kept: Promise<unknown>[] = [];
	const net = new FakeNet((q) => reply(q), (q) => hang ?
	    new Promise<Uint8Array>(() => {}) : consent(q));
	const st = new State();
	const ask = () => handleRequest(new Request(`https://${HOST}${DOH}?dns=` +
	    b64url(msg({}))), { KERERU_CONFIG: CONFIG }, net, st,
	    (p) => { kept.push(p); });
	void ask();
	await new Promise((r) => setTimeout(r, 0));
	/* The Worker is told to see the shared lookup through. */
	assert.equal(kept.length, 1);
	hang = false;
	net.clock += 10_000;
	assert.equal((await ask()).status, 200);
});

test("a stored verdict made without AD is not used once AD is asked for", async () => {
	const store = new Map<string, Stored>();
	const env: Partial<Env> = { CONSENT: {
		idFromName: (n: string) => n,
		get: () => ({
			get: async (keys: string[]) => Object.fromEntries(keys
			    .filter((k) => store.has(k)).map((k) => [k,
			    store.get(k) as Stored])),
			put: async (k: string, v: Stored) => { store.set(k, v); },
		}),
	} };
	const rcodeOf = async (ad: boolean) => {
		const s = setup({ env, config: JSON.stringify({ lookaside: {
		    [HOST]: { origins: { "ns1.example.org": {
		    requireAuthenticData: ad } } } },
		    contact: "hostmaster@example.org" }) });
		return (await body(await s.post(msg({}))))[3] & 0x0f;
	};
	assert.equal(await rcodeOf(false), 0);
	assert.equal(store.size, 1);
	assert.equal(await rcodeOf(true), 5);
});
