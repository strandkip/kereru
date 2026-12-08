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
import { ConfigError, addressBytes, addressText, parseConfig, unusable }
    from "../src/config.ts";
import { Tokens, Window, batchFor } from "../src/lease.ts";

const good = {
	lookaside: {
		"Doh.Example.net": {
			origins: {
				"NS1.example.org.": {},
			},
		},
	},
	contact: "hostmaster@example.org",
};

test("a good configuration parses, with defaults filled in", () => {
	const c = parseConfig(JSON.stringify(good));
	/* A JSON variable arrives already parsed. */
	assert.deepEqual(parseConfig(JSON.parse(JSON.stringify(good))), c);
	assert.equal(c.resolver, "https://cloudflare-dns.com/dns-query");
	const h = c.lookaside.get("doh.example.net");
	assert.ok(h !== undefined);
	assert.deepEqual([...h.origins.keys()], ["ns1.example.org"]);
	assert.deepEqual(h.experiments, []);
	const la = h.origins.get("ns1.example.org");
	assert.ok(la !== undefined);
	assert.equal(la.host, "doh.example.net");
	assert.equal(la.key, "ns1.example.org");
	assert.equal(la.origin, "ns1.example.org.");
	/* From DNS, once looked up (consent.ts). */
	assert.deepEqual(la.addresses, []);
	assert.equal(la.dohpath, "/ns1.example.org/dns-query{?dns}");
	assert.equal(la.requireAuthenticData, false);
	assert.equal(la.connectionsPerSecond, 100);
	assert.equal(la.pool, undefined);
	assert.deepEqual(la.experiments, []);
	assert.deepEqual(c.notices, []);
	assert.equal(la.locationHint, undefined);
	O(good).locationHint = "weur";
	assert.equal(parsedOrigin(good)?.locationHint, "weur");
	delete O(good).locationHint;
});

test("experiments: known ones only, once each, not both methods", () => {
	const j = JSON.parse(JSON.stringify(good));
	const with_ = (ex: unknown) => {
		j.lookaside["Doh.Example.net"].experiments = ex;
		return () => parseConfig(JSON.stringify(j));
	};
	const h = with_(["no-store", "post-only"])().lookaside
	    .get("doh.example.net");
	assert.deepEqual(h?.experiments, ["no-store", "post-only"]);
	/* Each origin carries its host's. */
	assert.deepEqual(h?.origins.get("ns1.example.org")?.experiments,
	    ["no-store", "post-only"]);
	const bad = (ex: unknown, why: RegExp) => assert.throws(with_(ex),
	    (e: unknown) => e instanceof ConfigError && why.test(e.message));
	bad("no-store", /experiments must be a list/);
	bad(["0-rtt"], /unknown experiment "0-rtt"; known: post-only, get-only, no-store/);
	bad(["no-store", "no-store"], /listed twice/);
	bad(["post-only", "get-only"], /refuse every query/);
});

const O = (j: any) => j.lookaside["Doh.Example.net"].origins[
    "NS1.example.org."];
const parsedOrigin = (j: unknown) => parseConfig(JSON.stringify(j))
    .lookaside.get("doh.example.net")?.origins.get("ns1.example.org");

test("a pool is off unless asked for, with defaults for what is not " +
    "given", () => {
	const j = JSON.parse(JSON.stringify(good));
	O(j).pool = {};
	assert.deepEqual(parsedOrigin(j)?.pool,
	    { shards: 1, sessions: 4, perSession: 32 });
	O(j).pool = { shards: 16, sessions: 1, perSession: 256 };
	assert.deepEqual(parsedOrigin(j)?.pool,
	    { shards: 16, sessions: 1, perSession: 256 });
	const bad = (pool: unknown, why: RegExp) => {
		O(j).pool = pool;
		assert.throws(() => parseConfig(JSON.stringify(j)),
		    (e: unknown) => e instanceof ConfigError && why.test(e.message));
	};
	bad(true, /pool must be an object/);
	bad([], /pool must be an object/);
	bad({ size: 1 }, /unknown key "size"/);
	bad({ shards: 0 }, /pool\.shards/);
	bad({ shards: 17 }, /pool\.shards/);
	bad({ sessions: 0 }, /pool\.sessions/);
	bad({ sessions: 17 }, /pool\.sessions/);
	bad({ perSession: 0 }, /pool\.perSession/);
	bad({ perSession: 257 }, /pool\.perSession/);
	bad({ perSession: 2.5 }, /pool\.perSession/);
	bad({ perSession: "8" }, /pool\.perSession/);
});

test("bad configurations are refused, with a reason", () => {
	const bad = (patch: (j: any) => void, why: RegExp) => {
		const j = JSON.parse(JSON.stringify(good));
		patch(j);
		assert.throws(() => parseConfig(JSON.stringify(j)),
		    (e: unknown) => e instanceof ConfigError && why.test(e.message));
	};
	assert.throws(() => parseConfig(undefined), ConfigError);
	assert.throws(() => parseConfig([]), /must be a JSON object/);
	assert.throws(() => parseConfig(7), /must be a JSON object/);
	assert.throws(() => parseConfig("{"), ConfigError);
	bad((j) => { j.extra = 1; }, /unknown key "extra"/);
	bad((j) => { j.lookaside["Doh.Example.net"].port = 1; },
	    /unknown key "port"/);
	bad((j) => { O(j).port = 1; }, /unknown key "port"/);
	/* The shape before origins were named in the path. */
	bad((j) => { j.lookaside["Doh.Example.net"] = { origin:
	    "ns1.example.org", addresses: ["192.0.2.53"] }; },
	    /origins now go under "origins"/);
	bad((j) => { j.lookaside["Doh.Example.net"].origins = {}; },
	    /at least one origin/);
	bad((j) => { j.lookaside["Doh.Example.net"].origins = []; },
	    /origins must be an object/);
	bad((j) => { j.lookaside["Doh.Example.net"].origins = { "no way": O(j) };
	    }, /no way: not a host name/);
	bad((j) => { j.lookaside["Doh.Example.net"].origins["ns1.example.org"] =
	    O(j); }, /listed twice/);
	bad((j) => { O(j).dohpath = "/dns-query{?dns}"; },
	    /unknown key "dohpath"/);
	bad((j) => { O(j).experiments = []; }, /unknown key "experiments"/);
	bad((j) => { O(j).origin = "ns2.example.org"; }, /unknown key "origin"/);
	bad((j) => {
		for (let i = 0; i < 9; i++)
			j.lookaside["Doh.Example.net"].origins[`ns${i}.example.org`] =
			    O(j);
	}, /at most 8 origins/);
	bad((j) => { j.resolver = "http://dns.example/dns-query"; }, /https/);
	bad((j) => { j.resolver = "https://u:p@dns.example/"; }, /credentials/);
	bad((j) => { j.resolver = "https://dns.example:8443/"; }, /443/);
	bad((j) => { delete j.contact; }, /contact/);
	bad((j) => { j.lookaside = {}; }, /at least one/);
	bad((j) => { j.lookaside = { "not a host": j.lookaside["Doh.Example.net"] };
	    }, /not a host name/);
	bad((j) => { O(j).locationHint = "ams"; },
	    /locationHint must be one of wnam, enam, sam, weur/);
	bad((j) => {
		j.lookaside["doh2.example.net"] = { origins: { "ns1.example.org":
		    { ...O(j), locationHint: "weur" } } };
	}, /one origin, one place/);
	bad((j) => { O(j).requireAuthenticData = 1; },
	    /NS1\.example\.org\.: requireAuthenticData must be true or false/);
	bad((j) => { O(j).requireValidation = 1; },
	    /requireAuthenticData must be true or false/);
	bad((j) => { O(j).connectionsPerSecond = 0; }, /connectionsPerSecond/);
	bad((j) => { O(j).connectionsPerSecond = 100001; },
	    /connectionsPerSecond/);
	bad((j) => { O(j).connectionsPerSecond = 1.5; },
	    /connectionsPerSecond/);
	bad((j) => {
		j.lookaside["doh2.example.net"] = { origins: { "ns1.example.org":
		    { ...O(j), connectionsPerSecond: 7 } } };
	}, /one origin, one limit/);
	bad((j) => { j.lookaside["doh.example.net"] =
	    j.lookaside["Doh.Example.net"]; }, /listed twice/);
});

test("keys from before addresses came from DNS are accepted, with a " +
    "note", () => {
	const j = JSON.parse(JSON.stringify(good));
	Object.assign(O(j), { addresses: ["192.0.2.53"], hideAddresses: true });
	let c = parseConfig(j);
	assert.deepEqual(c.notices, ["Doh.Example.net: NS1.example.org.: " +
	    "addresses, hideAddresses are no longer used and can be removed: " +
	    "addresses come from the origin's A and AAAA records, and " +
	    "requireAuthenticData replaces requireValidation"]);
	assert.deepEqual(c.lookaside.get("doh.example.net")?.origins
	    .get("ns1.example.org")?.addresses, []);
	/* requireValidation meant what requireAuthenticData means. */
	j.lookaside["Doh.Example.net"].origins["NS1.example.org."] =
	    { requireValidation: true };
	c = parseConfig(j);
	assert.match(c.notices[0], /: requireValidation is no longer used/);
	assert.equal(c.lookaside.get("doh.example.net")?.origins
	    .get("ns1.example.org")?.requireAuthenticData, true);
	O(j).requireAuthenticData = false;
	assert.equal(parsedOrigin(j)?.requireAuthenticData, false);
});

test("addresses from DNS: their text, and which cannot be used", () => {
	const t = (a: string) => addressText(addressBytes(a)!);
	assert.equal(t("192.0.2.1"), "192.0.2.1");
	assert.equal(t("2001:DB8:0:0:0:0:0:1"), "2001:db8::1");
	assert.equal(t("2001:db8:0:1:0:0:0:1"), "2001:db8:0:1::1");
	assert.equal(t("2001:db8:0:0:1:0:0:1"), "2001:db8::1:0:0:1");
	assert.equal(t("2001:db8:1:1:1:1:0:1"), "2001:db8:1:1:1:1:0:1");
	assert.equal(t("::"), "::");
	assert.equal(t("::1"), "::1");
	assert.equal(t("fe80::"), "fe80::");
	assert.equal(t("2a03:6000:76f2:602::77"), "2a03:6000:76f2:602::77");
	const u = (a: string) => unusable(addressBytes(a)!);
	for (const a of ["192.0.2.53", "185.52.176.77", "2001:db8::53",
	    "2a03:6000:76f2:602::77"])
		assert.equal(u(a), undefined, a);
	for (const a of ["104.16.1.1", "2606:4700::1111"])
		assert.equal(u(a), "one of Cloudflare's own", a);
	for (const a of ["0.1.2.3", "10.1.2.3", "100.64.0.1", "127.0.0.1",
	    "169.254.1.1", "172.16.0.1", "172.31.255.255", "192.168.1.1",
	    "224.0.0.1", "255.255.255.255", "::", "::1", "::ffff:c000:201",
	    "fc00::1", "fd12::1", "fe80::1", "ff02::1"])
		assert.equal(u(a), "special-purpose", a);
	assert.equal(u("172.32.0.1"), undefined);
	assert.equal(u("::2"), undefined);
});

test("a window never grants more than the limit in a second", () => {
	const w = new Window();
	const t = 1_000_000_000_250;
	assert.deepEqual(w.lease(t, 10, 25), { granted: 10, validMs: 750 });
	assert.equal(w.lease(t + 1, 10, 25).granted, 10);
	assert.equal(w.lease(t + 2, 10, 25).granted, 5);
	assert.equal(w.lease(t + 3, 10, 25).granted, 0);
	assert.equal(w.lease(t + 750, 10, 25).granted, 10);	/* next second */
	assert.equal(batchFor(1), 1);
	assert.equal(batchFor(100), 5);
	assert.equal(batchFor(100000), 10);
});

test("an isolate spends its batch, then asks again", async () => {
	const w = new Window();
	let asked = 0, now = 1_000_000_000_000;
	const leaser = async (_o: string, want: number, limit: number) => {
		asked++;
		return w.lease(now, want, limit);
	};
	const tk = new Tokens();
	let ok = 0;
	for (let i = 0; i < 30; i++)
		if (await tk.take("ns1.example.org.", 20, now, leaser))
			ok++;
	assert.equal(ok, 20);
	/* 20 granted one at a time (batch 1), then refusals. */
	assert.equal(asked, 30);
	now += 1000;
	assert.equal(await tk.take("ns1.example.org.", 20, now, leaser), true);
	/* Tokens lapse with the window. */
	const t2 = new Tokens();
	const w2 = new Window();
	let n = 0;
	const l2 = async (_o: string, want: number, limit: number) => {
		n++;
		return w2.lease(now, want, limit);
	};
	assert.equal(await t2.take("o.", 200, now, l2), true);	/* batch 10 */
	assert.equal(await t2.take("o.", 200, now, l2), true);
	assert.equal(n, 1);
	assert.equal(await t2.take("o.", 200, now + 1000, l2), true);
	assert.equal(n, 2);
});

test("one name may stand in for several origins, and one origin may " +
    "be under several names", () => {
	const j = JSON.parse(JSON.stringify(good));
	j.lookaside["Doh.Example.net"].origins["ns2.example.com"] =
	    { addresses: ["198.51.100.53"], pool: {} };
	j.lookaside["doh2.example.net"] = { origins: { "ns1.example.org":
	    { addresses: ["192.0.2.54"] } } };
	const c = parseConfig(j);
	const h = c.lookaside.get("doh.example.net");
	assert.deepEqual([...(h?.origins.keys() ?? [])],
	    ["ns1.example.org", "ns2.example.com"]);
	const two = h?.origins.get("ns2.example.com");
	assert.equal(two?.dohpath, "/ns2.example.com/dns-query{?dns}");
	assert.equal(two?.origin, "ns2.example.com.");
	assert.deepEqual(two?.pool, { shards: 1, sessions: 4, perSession: 32 });
	assert.equal(h?.origins.get("ns1.example.org")?.pool, undefined);
	assert.equal(c.lookaside.get("doh2.example.net")?.origins
	    .get("ns1.example.org")?.host, "doh2.example.net");
});
