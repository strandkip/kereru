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
import { ERRORS_FLUSH_MS, Notes, RECENT_ERRORS, describe, isErrorNote } from
    "../src/errors.ts";

test("an error is described by its class and message, cut short", () => {
	assert.equal(describe(new RangeError("too far")), "RangeError: too far");
	assert.equal(describe("a string"), "thrown: a string");
	const long = describe(new Error("x".repeat(1000)));
	assert.equal(long.length, 300);
	assert.ok(long.endsWith("…"));
	assert.equal(describe(new Error("x".repeat(293))).length, 300);
	assert.ok(!describe(new Error("x".repeat(293))).endsWith("…"));
});

test("notes are reported at most every ERRORS_FLUSH_MS, newest kept", () => {
	const n = new Notes();
	assert.equal(n.take(0), undefined);
	n.note("here", new Error("one"), 1);
	assert.deepEqual(n.take(1), [{ at: 1, where: "here",
	    what: "Error: one" }]);
	assert.equal(n.take(2), undefined);
	n.note("here", new Error("two"), 3);
	assert.equal(n.take(ERRORS_FLUSH_MS), undefined);
	for (let i = 0; i < RECENT_ERRORS + 5; i++)
		n.note("there", new Error(`e${i}`), 10 + i);
	const got = n.take(ERRORS_FLUSH_MS + 1) ?? [];
	assert.equal(got.length, RECENT_ERRORS);
	assert.equal(got[0].what, "Error: e5");
	assert.equal(got.at(-1)?.what, `Error: e${RECENT_ERRORS + 4}`);
	assert.equal(n.take(3 * ERRORS_FLUSH_MS), undefined);
});

test("only well-formed notes are stored", () => {
	assert.ok(isErrorNote({ at: 1, where: "here", what: "Error: x" }));
	for (const bad of [null, 1, "x", {}, { at: "1", where: "", what: "" },
	    { at: 1, where: 2, what: "" }, { at: 1, where: "", what: null },
	    { at: 1, where: "x".repeat(101), what: "" },
	    { at: 1, where: "", what: "x".repeat(301) }])
		assert.ok(!isErrorNote(bad), JSON.stringify(bad));
});

test("notes that could not be reported go with the next report", () => {
	const n = new Notes();
	n.note("here", new Error("one"), 1);
	const lost = n.take(1) ?? [];
	n.note("here", new Error("two"), 2);
	n.restore(lost);
	assert.deepEqual(n.take(ERRORS_FLUSH_MS + 1)?.map((x) => x.what),
	    ["Error: one", "Error: two"]);
	for (let i = 0; i < RECENT_ERRORS; i++)
		n.note("there", new Error(`e${i}`), 10 + i);
	n.restore([{ at: 0, where: "x", what: "old" }]);
	const got = n.take(3 * ERRORS_FLUSH_MS) ?? [];
	assert.equal(got.length, RECENT_ERRORS);
	assert.equal(got[0].what, "Error: e0");
});
