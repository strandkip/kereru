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

/* The pool of pipelined sessions (option B), with a fake socket and clock. */

import assert from "node:assert/strict";
import { test } from "node:test";
import { O_KEEPALIVE, id, layout, options, setId } from "../src/msg.ts";
import { type Conn, type Dial, POOL_DEFAULTS, Pool, PoolError,
    type PoolOptions, poolKey } from "../src/pool.ts";
import { msg, opt, reply } from "./helpers.ts";

const flush = () => new Promise<void>((r) => setImmediate(r));

class FakeClock {
	t = 1_000_000;
	private timers = new Map<number, { at: number; f: () => void }>();
	private next = 1;

	now = () => this.t;
	set = (ms: number, f: () => void) => {
		const h = this.next++;
		this.timers.set(h, { at: this.t + ms, f });
		return h;
	};
	clear = (h: unknown) => {
		this.timers.delete(h as number);
	};

	async advance(ms: number): Promise<void> {
		const end = this.t + ms;
		for (;;) {
			let first: [number, { at: number; f: () => void }] | undefined;
			for (const e of this.timers)
				if (e[1].at <= end && (first === undefined ||
				    e[1].at < first[1].at))
					first = e;
			if (first === undefined)
				break;
			this.timers.delete(first[0]);
			this.t = first[1].at;
			first[1].f();
			await flush();
		}
		this.t = end;
		await flush();
	}
}

class FakeConn implements Conn {
	frames: Uint8Array[] = [];
	closed = false;
	onData: (b: Uint8Array) => void;
	onClose: () => void;

	constructor(onData: (b: Uint8Array) => void, onClose: () => void) {
		this.onData = onData;
		this.onClose = onClose;
	}

	async write(b: Uint8Array): Promise<void> {
		assert.equal((b[0] << 8) | b[1], b.length - 2);
		this.frames.push(b.slice(2));
	}

	close(): void {
		this.closed = true;
	}

	/* The origin's side. */
	send(m: Uint8Array): void {
		const f = new Uint8Array(m.length + 2);
		f[0] = m.length >> 8;
		f[1] = m.length & 0xff;
		f.set(m, 2);
		this.onData(f);
	}

	answer(i: number, extra = {}): void {
		this.send(reply(this.frames[i], extra));
	}

	hangUp(): void {
		this.closed = true;
		this.onClose();
	}
}

function setup(o: Partial<PoolOptions> = {}, admit?: () => Promise<boolean>,
    ids?: number[]) {
	const clock = new FakeClock();
	const conns: FakeConn[] = [];
	let fail = false;
	let dials = 0;
	const dial: Dial = async (address, port, onData, onClose) => {
		assert.equal(address, "192.0.2.53");
		assert.equal(port, 53);
		dials++;
		if (fail)
			throw new Error("refused");
		const c = new FakeConn(onData, onClose);
		conns.push(c);
		return c;
	};
	let n = 0;
	const random16 = () => ids !== undefined && ids.length > 0 ?
	    ids.shift()! : (0x1000 + n++) & 0xffff;
	const pool = new Pool("192.0.2.53", 53, dial, clock, random16, o, admit);
	return { pool, clock, conns, failDial: (v: boolean) => { fail = v; },
	    dials: () => dials };
}

const q = (name = "www.example.org") => msg({ qname: name,
    additional: [opt([])] });

async function rejects(p: Promise<unknown>, kind: string): Promise<void> {
	await assert.rejects(p, (e: unknown) => {
		assert.ok(e instanceof PoolError, String(e));
		assert.equal(e.kind, kind, e.message);
		return true;
	});
}

test("queries are pipelined on one session and matched by ID, out of " +
    "order", async () => {
	const s = setup();
	const a = s.pool.query(q("a.example.org"));
	await flush();
	const b = s.pool.query(q("b.example.org"));
	const c = s.pool.query(q("c.example.org"));
	await flush();
	assert.equal(s.conns.length, 1);
	const f = s.conns[0].frames;
	assert.equal(f.length, 3);
	assert.equal(new Set(f.map(id)).size, 3);
	/* Answers come back in any order (RFC 7766 section 7). */
	s.conns[0].answer(2);
	s.conns[0].answer(0);
	s.conns[0].answer(1);
	assert.deepEqual(Array.from(await a), Array.from(reply(f[0])));
	assert.deepEqual(Array.from(await b), Array.from(reply(f[1])));
	assert.deepEqual(Array.from(await c), Array.from(reply(f[2])));
	/* One answer split across reads, two in one read. */
	const d = s.pool.query(q("d.example.org"));
	const e = s.pool.query(q("e.example.org"));
	await flush();
	const rd = reply(f[3]), re = reply(f[4]);
	const all = new Uint8Array(rd.length + re.length + 4);
	all.set([rd.length >> 8, rd.length & 0xff], 0);
	all.set(rd, 2);
	all.set([re.length >> 8, re.length & 0xff], rd.length + 2);
	all.set(re, rd.length + 4);
	s.conns[0].onData(all.subarray(0, 5));
	s.conns[0].onData(all.subarray(5));
	assert.deepEqual(Array.from(await d), Array.from(rd));
	assert.deepEqual(Array.from(await e), Array.from(re));
	assert.equal(s.conns.length, 1);
});

test("the pool asks the origin for its idle timeout, once", async () => {
	const s = setup();
	const a = s.pool.query(q());
	await flush();
	const sent = s.conns[0].frames[0];
	const l = layout(sent);
	const k = options(sent, l.opt!).filter((x) => x.code === O_KEEPALIVE);
	assert.equal(k.length, 1);
	assert.equal(k[0].data.length, 0);
	s.conns[0].answer(0);
	await a;
	/* Not to a query without EDNS. */
	const b = s.pool.query(msg({}));
	await flush();
	assert.equal(s.conns[0].frames[1].length, msg({}).length);
	s.conns[0].answer(1);
	await b;
});

test("IDs are fresh: none in flight, none given up on", async () => {
	/* The random source repeats itself; the pool must not. */
	const s = setup({ deadlineMs: 100 }, undefined,
	    [7, 7, 7, 8, 7, 8, 9]);
	const a = s.pool.query(q());
	await flush();
	const b = s.pool.query(q());
	await flush();
	assert.deepEqual(s.conns[0].frames.map(id), [7, 8]);
	const ra = rejects(a, "origin");
	const rb = rejects(b, "origin");
	await s.clock.advance(100);
	await ra;
	await rb;
	/* 7 and 8 timed out, so they stay reserved on this session. */
	const c = s.pool.query(q());
	await flush();
	assert.equal(id(s.conns[0].frames[2]), 9);
	s.conns[0].answer(2);
	await c;
});

test("an answer to nothing we asked closes the session", async () => {
	const s = setup();
	const a = rejects(s.pool.query(q("a.example.org")), "origin");
	await flush();
	const f = s.conns[0].frames;
	/* The right ID, the wrong question: that query is not tried again. */
	s.conns[0].send(reply(setId(q("x.example.org"), id(f[0]))));
	assert.equal(s.conns[0].closed, true);
	await flush();
	await a;
	assert.equal(s.conns.length, 1);
	/* An unknown ID closes it too, and a second loss fails the query. */
	const b = s.pool.query(q("b.example.org"));
	await flush();
	s.conns[1].send(reply(setId(q("b.example.org"), 0xbeef)));
	assert.equal(s.conns[1].closed, true);
	await flush();
	const rb = rejects(b, "origin");
	s.conns[2].hangUp();
	await rb;
});

test("a message too short for an ID closes the session", async () => {
	const s = setup();
	const a = s.pool.query(q());
	await flush();
	s.conns[0].onData(Uint8Array.from([0, 1, 0]));
	assert.equal(s.conns[0].closed, true);
	await flush();
	s.conns[1].answer(0);
	await a;
});

test("the pool grows to its limit, then says it is busy", async () => {
	const s = setup({ perSession: 2, sessions: 2 });
	const qs: Promise<Uint8Array>[] = [];
	for (let i = 0; i < 4; i++) {
		qs.push(s.pool.query(q(`n${i}.example.org`)));
		await flush();
	}
	assert.equal(s.conns.length, 2);
	assert.equal(s.pool.size, 2);
	assert.deepEqual(s.conns.map((c) => c.frames.length), [2, 2]);
	await rejects(s.pool.query(q()), "busy");
	/* Room again once an answer is in, on the session it came from. */
	s.conns[1].answer(0);
	await qs[2];
	const e = s.pool.query(q("e.example.org"));
	await flush();
	assert.deepEqual(s.conns.map((c) => c.frames.length), [2, 3]);
	s.conns[1].answer(2);
	await e;
	for (const [c, i] of [[0, 0], [0, 1], [1, 1]] as const)
		s.conns[c].answer(i);
	await Promise.all(qs);
});

test("the least busy session takes the next query", async () => {
	const s = setup({ perSession: 2, sessions: 2 });
	const a = s.pool.query(q("a.example.org"));
	await flush();
	const b = s.pool.query(q("b.example.org"));
	await flush();
	const c = s.pool.query(q("c.example.org"));
	await flush();
	assert.deepEqual(s.conns.map((x) => x.frames.length), [2, 1]);
	s.conns[0].answer(0);
	s.conns[1].answer(0);
	await a;
	await c;
	/* conns[0] has one in flight, conns[1] none. */
	const d = s.pool.query(q("d.example.org"));
	await flush();
	assert.deepEqual(s.conns.map((x) => x.frames.length), [2, 2]);
	s.conns[0].answer(1);
	s.conns[1].answer(1);
	await b;
	await d;
});

test("a session that does not open in time is given up, and closed " +
    "if it opens later", async () => {
	const clock = new FakeClock();
	let open: (() => void) | undefined;
	let conn: FakeConn | undefined;
	const dial: Dial = (_a, _p, onData, onClose) => {
		conn = new FakeConn(onData, onClose);
		return new Promise((r) => {
			open = () => r(conn!);
		});
	};
	const pool = new Pool("192.0.2.53", 53, dial, clock, () => 1, {});
	const a = rejects(pool.query(q()), "origin");
	await flush();
	await clock.advance(POOL_DEFAULTS.deadlineMs);
	await a;
	open!();
	await flush();
	assert.equal(conn!.closed, true);
});

test("queries wait for a session that is opening, a few of them", async () => {
	const clock = new FakeClock();
	let open: (() => void) | undefined;
	let conn: FakeConn | undefined;
	let dials = 0;
	const dial: Dial = (_a, _p, onData, onClose) => {
		dials++;
		conn = new FakeConn(onData, onClose);
		return new Promise((r) => {
			open = () => r(conn!);
		});
	};
	let n = 1;
	const pool = new Pool("192.0.2.53", 53, dial, clock, () => n++,
	    { waiting: 2 });
	const a = pool.query(q("a.example.org"));
	await flush();
	const b = pool.query(q("b.example.org"));
	const c = pool.query(q("c.example.org"));
	await flush();
	await rejects(pool.query(q()), "busy");
	assert.equal(dials, 1);
	open!();
	await flush();
	assert.equal(conn!.frames.length, 3);
	for (let i = 0; i < 3; i++)
		conn!.answer(i);
	await Promise.all([a, b, c]);
});

test("an idle session closes after the origin's keepalive, less a " +
    "second", async () => {
	const s = setup({ idleMs: 10_000 });
	const a = s.pool.query(q());
	await flush();
	/* 50 units of 100 ms: 5 s, so close at 4 s. */
	s.conns[0].answer(0, { additional: [opt([[O_KEEPALIVE, [0, 50]]])] });
	await a;
	await s.clock.advance(3_999);
	assert.equal(s.conns[0].closed, false);
	await s.clock.advance(1);
	assert.equal(s.conns[0].closed, true);
	assert.equal(s.pool.size, 0);
	/* Scaled to zero; the next query opens a new one. */
	const b = s.pool.query(q());
	await flush();
	assert.equal(s.conns.length, 2);
	s.conns[1].answer(0);
	await b;
	/* Without a keepalive, the configured idle time. */
	await s.clock.advance(9_999);
	assert.equal(s.conns[1].closed, false);
	await s.clock.advance(1);
	assert.equal(s.conns[1].closed, true);
});

test("a query keeps an idle session open", async () => {
	const s = setup({ idleMs: 1_000 });
	const a = s.pool.query(q());
	await flush();
	s.conns[0].answer(0);
	await a;
	await s.clock.advance(900);
	const b = s.pool.query(q());
	await flush();
	await s.clock.advance(900);
	assert.equal(s.conns[0].closed, false);
	s.conns[0].answer(1);
	await b;
	await s.clock.advance(999);
	assert.equal(s.conns[0].closed, false);
	await s.clock.advance(1);
	assert.equal(s.conns[0].closed, true);
});

test("a session drains after enough queries, or enough time", async () => {
	const s = setup({ maxQueries: 2 });
	const a = s.pool.query(q());
	await flush();
	const b = s.pool.query(q());
	await flush();
	/* Draining: the next query goes to a new session. */
	const c = s.pool.query(q());
	await flush();
	assert.deepEqual(s.conns.map((x) => x.frames.length), [2, 1]);
	s.conns[0].answer(0);
	await a;
	assert.equal(s.conns[0].closed, false);
	s.conns[0].answer(1);
	await b;
	assert.equal(s.conns[0].closed, true);
	s.conns[1].answer(0);
	await c;

	const t = setup({ maxAgeMs: 60_000, idleMs: 120_000 });
	const d = t.pool.query(q());
	await flush();
	t.conns[0].answer(0);
	await d;
	await t.clock.advance(60_000);
	const e = t.pool.query(q());
	await flush();
	assert.equal(t.conns[0].frames.length, 2);
	t.conns[0].answer(1);
	await e;
	assert.equal(t.conns[0].closed, true);
});

test("a pool drained for new settings closes each session once its " +
    "answers are in", async () => {
	const s = setup({ idleMs: 600_000 });
	const a = s.pool.query(q());
	await flush();
	const b = s.pool.query(q());
	await flush();
	assert.equal(s.conns.length, 1);
	s.conns[0].answer(0);
	await a;
	s.pool.drain();
	assert.equal(s.conns[0].closed, false);
	s.conns[0].answer(1);
	await b;
	assert.equal(s.conns[0].closed, true);
	assert.equal(s.pool.stats().closed.drained, 1);

	/* An idle session closes at once, not after its idle timeout. */
	const t = setup({ idleMs: 600_000 });
	const c = t.pool.query(q());
	await flush();
	t.conns[0].answer(0);
	await c;
	t.pool.drain();
	assert.equal(t.conns[0].closed, true);
});

test("a change to any pool setting makes a new pool", () => {
	const o = { origin: "ns.example.org", sessions: 2, perSession: 16,
	    connectionsPerSecond: 1 };
	const k = poolKey("192.0.2.53", 53, o);
	assert.equal(poolKey("192.0.2.53", 53, { ...o }), k);
	assert.notEqual(poolKey("192.0.2.54", 53, o), k);
	assert.notEqual(poolKey("192.0.2.53", 853, o), k);
	assert.notEqual(poolKey("192.0.2.53", 53,
	    { ...o, origin: "ns.example.net" }), k);
	assert.notEqual(poolKey("192.0.2.53", 53, { ...o, sessions: 3 }), k);
	assert.notEqual(poolKey("192.0.2.53", 53, { ...o, perSession: 8 }), k);
	assert.notEqual(poolKey("192.0.2.53", 53,
	    { ...o, connectionsPerSecond: 2 }), k);
});

test("a query unanswered by its deadline fails; a late answer is " +
    "ignored", async () => {
	const s = setup({ deadlineMs: 2_000 });
	const a = s.pool.query(q());
	await flush();
	const ra = rejects(a, "origin");
	await s.clock.advance(2_000);
	await ra;
	s.conns[0].answer(0);
	assert.equal(s.conns[0].closed, false);
	const b = s.pool.query(q());
	await flush();
	s.conns[0].answer(1);
	await b;
});

test("three deadlines missed in a row close the session", async () => {
	const s = setup({ deadlineMs: 100 });
	const miss = async (n: number) => {
		const ps: Promise<void>[] = [];
		for (let i = 0; i < n; i++) {
			ps.push(rejects(s.pool.query(q()), "origin"));
			await flush();
		}
		await s.clock.advance(100);
		await Promise.all(ps);
	};
	await miss(2);
	/* An answer in between resets the count. */
	const ok = s.pool.query(q());
	await flush();
	s.conns[0].answer(2);
	await ok;
	await miss(2);
	assert.equal(s.conns[0].closed, false);
	await miss(1);
	assert.equal(s.conns[0].closed, true);
});

test("the origin hanging up retries each query once elsewhere", async () => {
	const s = setup();
	const a = s.pool.query(q("a.example.org"));
	const b = s.pool.query(q("b.example.org"));
	await flush();
	s.conns[0].hangUp();
	await flush();
	assert.equal(s.conns.length, 2);
	assert.equal(s.conns[1].frames.length, 2);
	/* Same question, new ID on the new session. */
	s.conns[1].answer(1);
	s.conns[1].answer(0);
	await a;
	await b;
});

test("a failure to connect fails the query and backs off", async () => {
	const s = setup({ backoffMs: 60_000 });
	s.failDial(true);
	await rejects(s.pool.query(q()), "origin");
	assert.equal(s.dials(), 1);
	s.failDial(false);
	await rejects(s.pool.query(q()), "backoff");
	assert.equal(s.dials(), 1);
	await s.clock.advance(60_000);
	const a = s.pool.query(q());
	await flush();
	s.conns[0].answer(0);
	await a;
	/* Losing a session during back-off fails what it held. */
	const b = s.pool.query(q());
	await flush();
	s.failDial(true);
	const c = s.pool.query(q());
	await flush();
	s.conns[0].hangUp();
	await rejects(b, "origin");
	await rejects(c, "backoff");
	assert.equal(s.dials(), 3);
	const d = s.pool.query(q());
	await rejects(d, "backoff");
});

test("back-off stops new connections, not queries on open ones",
    async () => {
	const s = setup({ perSession: 1, sessions: 2, backoffMs: 60_000 });
	const a = s.pool.query(q());
	await flush();
	s.failDial(true);
	await rejects(s.pool.query(q()), "origin");
	s.conns[0].answer(0);
	await a;
	const b = s.pool.query(q());
	await flush();
	assert.equal(s.conns[0].frames.length, 2);
	await rejects(s.pool.query(q()), "backoff");
	assert.equal(s.dials(), 2);
	s.conns[0].answer(1);
	await b;
});

test("each new connection needs the origin's limit to allow it", async () => {
	let allow = false, asked = 0;
	const s = setup({ perSession: 1, sessions: 2 }, async () => {
		asked++;
		return allow;
	});
	await rejects(s.pool.query(q()), "rate");
	assert.equal(s.dials(), 0);
	allow = true;
	const a = s.pool.query(q());
	await flush();
	assert.equal(asked, 2);
	/* Queries on an open session ask nothing. */
	s.conns[0].answer(0);
	await a;
	const b = s.pool.query(q());
	await flush();
	assert.equal(asked, 2);
	allow = false;
	await rejects(s.pool.query(q()), "rate");
	assert.equal(asked, 3);
	s.conns[0].answer(1);
	await b;
	/* An unreachable limiter fails closed. */
	const t = setup({}, async () => {
		throw new Error("no DO");
	});
	await rejects(t.pool.query(q()), "limiter");
	assert.equal(t.dials(), 0);
});

test("a write that fails closes the session", async () => {
	const s = setup();
	const a = s.pool.query(q());
	await flush();
	s.conns[0].write = async () => {
		throw new Error("broken pipe");
	};
	const b = s.pool.query(q());
	await flush();
	assert.equal(s.conns[0].closed, true);
	await flush();
	/* Both retried on a new session. */
	assert.equal(s.conns.length, 2);
	assert.equal(s.conns[1].frames.length, 2);
	s.conns[1].answer(0);
	s.conns[1].answer(1);
	await a;
	await b;
});

test("queries arriving together open one session, not one each",
    async () => {
	const s = setup({}, async () => true);
	const qs = [s.pool.query(q()), s.pool.query(q()), s.pool.query(q())];
	await flush();
	assert.equal(s.dials(), 1);
	assert.equal(s.conns[0].frames.length, 3);
	for (let i = 0; i < 3; i++)
		s.conns[0].answer(i);
	await Promise.all(qs);
});

test("64 KiB of garbage closes the session", async () => {
	const s = setup();
	const a = s.pool.query(q());
	await flush();
	const ra = rejects(a, "origin");
	s.conns[0].onData(Uint8Array.from([0xff, 0xff, ...new Uint8Array(10)]));
	/* Buffered until the frame is whole, then refused. */
	assert.equal(s.conns[0].closed, false);
	s.conns[0].onData(new Uint8Array(0x10000));
	assert.equal(s.conns[0].closed, true);
	await flush();
	s.conns[1].hangUp();
	await ra;
});

test("the pool counts connections, queries and why sessions closed",
    async () => {
	const s = setup({ idleMs: 1_000, deadlineMs: 100, maxQueries: 3 });
	const zero = s.pool.stats();
	assert.deepEqual(zero, { since: s.clock.t, open: 0, opened: 0,
	    queries: 0, answered: 0, retried: 0, closed: { idle: 0, drained: 0,
	    origin: 0, bad: 0, unanswered: 0, write: 0 } });
	/* Idle. */
	const a = s.pool.query(q());
	await flush();
	s.conns[0].answer(0);
	await a;
	await s.clock.advance(1_000);
	/* Drained after three queries. */
	for (let i = 0; i < 3; i++) {
		const b = s.pool.query(q());
		await flush();
		s.conns[1].answer(i);
		await b;
	}
	/* By the origin, with one query retried on the next session. */
	const c = s.pool.query(q());
	await flush();
	s.conns[2].hangUp();
	await flush();
	/* A bad answer closes that one; the query has had its retry. */
	const rc = rejects(c, "origin");
	s.conns[3].send(reply(setId(q("x.example.org"),
	    id(s.conns[3].frames[0]))));
	await rc;
	/* Unanswered three times. */
	for (let i = 0; i < 3; i++) {
		const d = rejects(s.pool.query(q()), "origin");
		await flush();
		await s.clock.advance(100);
		await d;
	}
	/* A failed write. */
	const e = s.pool.query(q());
	await flush();
	s.conns[5].write = async () => {
		throw new Error("broken pipe");
	};
	const re = rejects(e, "origin");
	const f = rejects(s.pool.query(q()), "origin");
	await flush();
	s.conns[6].hangUp();
	await re;
	await f;
	/* A connection that never opens is not counted. */
	s.failDial(true);
	await rejects(s.pool.query(q()), "origin");
	assert.deepEqual(s.pool.stats(), { since: zero.since, open: 0,
	    opened: 7, queries: 13, answered: 4, retried: 3, closed: { idle: 1,
	    drained: 1, origin: 2, bad: 1, unanswered: 1, write: 1 } });
});

test("a query too long for keepalive goes as it is, framed right", async () => {
	/* FakeConn checks each frame's length against its prefix. */
	const { pool, conns } = setup();
	const fixed = msg({ additional: [opt([[12, []]])] }).length;
	for (const over of [0, 3, 4, 5]) {
		const n = conns[0]?.frames.length ?? 0;
		const p = pool.query(msg({ additional: [opt([[12,
		    new Array(65535 - over - fixed).fill(0)]])] }));
		await flush();
		assert.equal(conns[0].frames.length, n + 1);
		assert.equal(conns[0].frames[n].length, over < 4 ?
		    65535 - over : 65535 - over + 4);
		conns[0].answer(n);
		await p;
	}
});

test("a compressed question answered uncompressed is the same", async () => {
	const { pool, conns } = setup();
	/* The name is a pointer to a zero octet of the header. */
	const odd = Uint8Array.from([0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0,
	    0xc0, 4, 0, 1, 0, 1]);
	const a = pool.query(odd);
	await flush();
	const b = pool.query(q());
	await flush();
	const f = conns[0].frames[0];
	conns[0].send(reply(Uint8Array.from([f[0], f[1], 1, 0, 0, 1, 0, 0, 0, 0,
	    0, 0, 0, 0, 1, 0, 1])));
	conns[0].answer(1);
	await Promise.all([a, b]);
	assert.equal(conns[0].closed, false);
});

test("an answer to the wrong question fails its own query only", async () => {
	const { pool, conns } = setup();
	const a = rejects(pool.query(q("a.example.org")), "origin");
	await flush();
	const b = pool.query(q("b.example.org"));
	await flush();
	const f = conns[0].frames[0];
	conns[0].send(reply(msg({ id: (f[0] << 8) | f[1],
	    qname: "c.example.org" })));
	await flush();
	assert.equal(conns[0].closed, true);
	await a;
	/* The other goes to a new session, without the first. */
	assert.equal(conns[1].frames.length, 1);
	conns[1].answer(0);
	await b;
});

test("queries let go together keep to perSession", async () => {
	const { pool, conns } = setup({ perSession: 2, sessions: 3 });
	const all = Array.from({ length: 6 }, (_, i) =>
	    pool.query(q(`q${i}.example.org`)));
	for (let i = 0; i < 6; i++)
		await flush();
	assert.deepEqual(conns.map((c) => c.frames.length), [2, 2, 2]);
	for (const c of conns)
		for (let i = 0; i < 2; i++)
			c.answer(i);
	await Promise.all(all);
	assert.equal(pool.size, 3);
});
