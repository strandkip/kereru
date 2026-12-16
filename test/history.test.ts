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

/* Counts over time: batching, views, text and charts. */

import assert from "node:assert/strict";
import { test } from "node:test";
import { Batch, FLUSH_COUNT, FLUSH_MS, type Row, bars, mergeViews,
    outcomeSeries, outcomeTotals,
    perConnection, view,
    viewCharts, viewText } from "../src/history.ts";

const T = Date.parse("2026-12-07T12:00:30Z");
const M = Math.floor(T / 60_000);

test("a batch is due after a second, or after enough events", () => {
	const b = new Batch();
	assert.equal(b.take(T), undefined);
	b.add("lookaside:a", T, { queries: 1, earlyData: 1 });
	/* The first report goes at once: nothing was sent before. */
	let rows = b.take(T);
	assert.deepEqual(rows, [{ series: "lookaside:a", minute: M, queries: 1,
	    earlyData: 1, originQueries: 0, connections: 0 }]);
	b.add("lookaside:a", T + 10, { queries: 1 });
	b.add("lookaside:a", T + 20, { queries: 1 });
	b.add("origin:o", T + 20, { connections: 1, originQueries: 3 });
	assert.equal(b.take(T + FLUSH_MS - 1), undefined);
	rows = b.take(T + FLUSH_MS);
	assert.deepEqual(rows, [{ series: "lookaside:a", minute: M, queries: 2,
	    earlyData: 0, originQueries: 0, connections: 0 }, { series:
	    "origin:o", minute: M, originQueries: 3, connections: 1, queries: 0,
	    earlyData: 0 }]);
	/* A full batch goes at once; force sends whatever is there. */
	for (let i = 0; i < FLUSH_COUNT - 1; i++)
		b.add("lookaside:a", T + FLUSH_MS + 1, { queries: 1 });
	assert.equal(b.take(T + FLUSH_MS + 1), undefined);
	b.add("lookaside:a", T + 61_000, { queries: 1 });
	rows = b.take(T + FLUSH_MS + 2);
	assert.equal(rows?.length, 2);
	assert.deepEqual(rows?.map((r) => [r.minute, r.queries]),
	    [[M, FLUSH_COUNT - 1], [M + 1, 1]]);
	b.add("lookaside:a", T + FLUSH_MS + 3, { queries: 1 });
	assert.equal(b.take(T + FLUSH_MS + 3), undefined);
	assert.equal(b.take(T + FLUSH_MS + 3, true)?.length, 1);
	/* Rows that could not be stored go back in. */
	b.restore(rows ?? []);
	assert.deepEqual(b.take(T + 10_000)?.map((r) => r.queries),
	    [FLUSH_COUNT - 1, 1]);
});

const row = (series: string, ago: number, c: Partial<Row>): Row => ({
	series, minute: M - ago, queries: 0, earlyData: 0, originQueries: 0,
	connections: 0,
	...c,
});

test("a view buckets the last day and totals the hour, day and week", () => {
	const rows = [
		row("lookaside:a", 0, { queries: 5 }),
		row("lookaside:a", 9, { queries: 1 }),
		row("lookaside:a", 10, { queries: 2 }),
		row("lookaside:a", 59, { queries: 4 }),
		row("lookaside:a", 60, { queries: 8 }),
		row("lookaside:a", 1439, { queries: 16 }),
		row("lookaside:a", 1440, { queries: 32 }),
		row("lookaside:a", 7 * 1440 - 1, { queries: 64 }),
		row("lookaside:a", 7 * 1440, { queries: 128 }),
		row("lookaside:a", -1, { queries: 256 }),
		row("lookaside:b", 0, { queries: 512 }),
		row("origin:o", 0, { originQueries: 30, connections: 2 }),
		row("origin:o", 100, { originQueries: 10, connections: 1 }),
		row("origin:p", 0, { originQueries: 99, connections: 1 }),
	];
	const v = view(rows, "lookaside:a", "origin:o", M);
	assert.equal(v.lookaside.length, 144);
	assert.equal(v.lookaside[143].queries, 6);
	assert.equal(v.lookaside[142].queries, 2);
	assert.equal(v.lookaside[0].queries, 16);
	assert.equal(v.lookaside.reduce((n, c) => n + c.queries, 0),
	    6 + 2 + 4 + 8 + 16);
	assert.deepEqual(v.totals.map((t) => [t.label, t.lookaside.queries]), [
		["the last hour", 12],
		["the last day", 36],
		["the last week", 132],
	]);
	assert.deepEqual(v.totals.map((t) => [t.origin.originQueries,
	    t.origin.connections]), [[30, 2], [40, 3], [40, 3]]);
	assert.equal(v.origin[143].connections, 2);
});

test("queries per connection, in text and in charts", () => {
	assert.equal(perConnection({ queries: 0, earlyData: 0, originQueries: 7,
	    connections: 0 }), "-");
	assert.equal(perConnection({ queries: 0, earlyData: 0, originQueries: 10,
	    connections: 3 }), "3.3");
	const v = view([row("lookaside:a", 0, { queries: 3, earlyData: 2 }),
	    row("origin:o", 0, { originQueries: 12, connections: 2 }),
	    row("origin:o", 70, { originQueries: 1, connections: 1 })],
	    "lookaside:a", "origin:o", M);
	const t = viewText(v);
	assert.equal(t[0], "In the last hour: 3 queries received over DoH, 2 of them as " +
	    "0-RTT early data; 12 sent to the " +
	    "origin over 2 connections, 6 per connection.");
	const table = t[3].split("\n");
	assert.equal(table.length, 25);
	assert.match(table[24], /^12:00 +3 +2 +12 +2 +6$/);
	assert.match(table[23], /^11:00 +0 +0 +1 +1 +1$/);
	assert.match(table[1], /^13:00 +0 +0 +0 +0 +-$/);
	const c = viewCharts(v);
	assert.doesNotMatch(c, /<script/i);
	assert.match(c, /<title>12:00: 3 queries<\/title>/);
	assert.match(c, /<title>12:00: 6 per connection<\/title>/);
	assert.equal((c.match(/<figure>/g) ?? []).length, 2);
});

test("a bar chart scales to its largest value, and skips empty bars", () => {
	const svg = bars([0, 5, 10, null], ["a", "b", "c", "d"], "T", "u");
	assert.equal((svg.match(/<rect/g) ?? []).length, 2);
	assert.match(svg, /<text x="0" y="12">10<\/text>/);
	const h = [...svg.matchAll(/height="([\d.]+)"/g)].map((m) => Number(m[1]));
	assert.deepEqual(h, [48, 96]);
	assert.match(bars([0], ["a"], "T", "u"), /<text x="0" y="12">1<\/text>/);
});

test("views merge bucket by bucket, totals too", () => {
	const v1 = view([row("lookaside:a", 0, { queries: 2 }),
	    row("origin:o", 0, { originQueries: 4, connections: 2 })],
	    "lookaside:a", "origin:o", M);
	const v2 = view([row("lookaside:b", 0, { queries: 3 }),
	    row("origin:p", 30, { originQueries: 6, connections: 1 })],
	    "lookaside:b", "origin:p", M);
	const m = mergeViews([v1, v2]);
	assert.ok(m !== undefined);
	assert.equal(m.lookaside.length, v1.lookaside.length);
	assert.equal(m.lookaside.at(-1)?.queries, 5);
	assert.equal(m.origin.at(-1)?.originQueries, 4);
	assert.equal(m.origin.at(-4)?.originQueries, 6);
	assert.deepEqual(m.totals.map((t) => [t.label, t.lookaside.queries,
	    t.origin.originQueries, t.origin.connections]),
	    [["the last hour", 5, 10, 3], ["the last day", 5, 10, 3],
	    ["the last week", 5, 10, 3]]);
	assert.equal(mergeViews([]), undefined);
});

test("outcome totals: each kind over the last hour, day and week", () => {
	const now = 1_000_000;
	const row = (series: string, age: number, queries: number): Row => ({
	    series, minute: now - age, queries, earlyData: 0, originQueries: 0,
	    connections: 0 });
	const a = outcomeSeries("doh.example.net", "answered");
	const t = outcomeTotals([
		row(a, 0, 1), row(a, 59, 2), row(a, 60, 4), row(a, 1439, 8),
		row(a, 1440, 16), row(a, 7 * 1440 - 1, 32), row(a, 7 * 1440, 64),
		row(a, -1, 128),
		row(outcomeSeries("doh.example.net", "internal-error"), 5, 3),
		row(outcomeSeries("doh.example.com", "answered"), 0, 256),
		row("outcome:doh.example.net:made-up", 0, 512),
		row("lookaside:doh.example.net/ns1.example.org", 0, 1024),
	], "doh.example.net", now);
	assert.deepEqual(t.map((x) => x.label), ["the last hour", "the last day",
	    "the last week"]);
	assert.deepEqual(t.map((x) => x.counts.answered), [3, 15, 63]);
	assert.deepEqual(t.map((x) => x.counts["internal-error"]), [3, 3, 3]);
	assert.deepEqual(t.map((x) => x.counts["rate-client"]), [0, 0, 0]);
	assert.equal(Object.keys(t[0].counts).length, 11);
});
