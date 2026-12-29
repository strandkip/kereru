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
 * Option B (design, "The pool, in detail"): a bundle of TCP sessions to
 * one origin address, with queries pipelined on them (RFC 7766 section
 * 6.2.1.1) and answers matched by ID, growing with load and shrinking
 * to nothing. It runs inside a Durable Object (counter.ts), which is
 * what lets sockets outlive a request; this file knows nothing of
 * Workers, so that the tests can drive it with a fake socket and a fake
 * clock.
 */

import { addKeepalive, id, keepaliveMs, setId } from
    "./msg.ts";
import { matches } from "./origin.ts";

/* An open connection, as the pool sees it. */
export interface Conn {
	write(b: Uint8Array): Promise<void>;
	close(): void;
}

/*
 * Opens a connection. onData gets bytes as they arrive; onClose is
 * called once, when the connection ends for any reason. Resolves when
 * the connection is open, rejects if it cannot be opened.
 */
export type Dial = (address: string, port: number,
    onData: (b: Uint8Array) => void, onClose: () => void) => Promise<Conn>;

export interface Clock {
	now(): number;
	set(ms: number, f: () => void): unknown;
	clear(h: unknown): void;
}

export interface PoolOptions {
	perSession: number;	/* queries in flight per session */
	sessions: number;	/* sessions at most */
	idleMs: number;		/* when the origin gives no timeout */
	maxQueries: number;	/* per session, then drain */
	maxAgeMs: number;	/* per session, then drain */
	deadlineMs: number;	/* per query */
	backoffMs: number;	/* after a failure to connect */
	waiting: number;	/* queries that may wait for a session to open */
}

export const POOL_DEFAULTS: PoolOptions = {
	perSession: 32,
	sessions: 4,
	idleMs: 10_000,
	maxQueries: 10_000,
	/* Under the 15 minutes an open socket keeps the object alive. */
	maxAgeMs: 600_000,
	deadlineMs: 2_000,
	backoffMs: 60_000,
	waiting: 64,
};

/* Closing this much before the origin's own idle timer fires. */
const IDLE_MARGIN_MS = 1_000;
/* Deadlines missed in a row before a session is taken to be dead. */
const DEAD_AFTER = 3;

/* Why a query failed: the caller maps these to answers. */
export type Failure = "busy" | "backoff" | "rate" | "limiter" | "origin";

export class PoolError extends Error {
	kind: Failure;

	constructor(kind: Failure, message: string) {
		super(message);
		this.name = "PoolError";
		this.kind = kind;
	}
}

interface Pending {
	sent: Uint8Array;
	resolve: (b: Uint8Array) => void;
	reject: (e: PoolError) => void;
	timer: unknown;
	retried: boolean;
}

class Session {
	conn: Conn | undefined;
	opening: Promise<void> | undefined;
	pending = new Map<number, Pending>();
	/* Queries that have been given this session but are not sent yet. */
	reserved = 0;
	/* IDs whose queries timed out: reserved until the session closes. */
	expired = new Set<number>();
	buf = new Uint8Array(0);
	sent = 0;
	missed = 0;
	opened: number;
	idleMs: number;
	idleTimer: unknown = undefined;
	draining = false;
	closed = false;

	constructor(opened: number, idleMs: number) {
		this.opened = opened;
		this.idleMs = idleMs;
	}

	get inFlight(): number {
		return this.pending.size + this.reserved;
	}
}

/*
 * Counts since the pool was made, for the front page: how many
 * sessions were opened and why they closed, and how many queries they
 * carried. Nothing about any one query.
 */
export interface PoolStats {
	since: number;		/* when the pool was made, ms */
	open: number;		/* sessions open or opening now */
	opened: number;		/* connections made */
	queries: number;	/* queries sent, retries included */
	answered: number;
	retried: number;
	closed: Record<CloseReason, number>;
}

export type CloseReason = "idle" | "drained" | "origin" | "bad" |
    "unanswered" | "write";

/*
 * What a pool is made for: a change to any of it, in the dashboard,
 * means a new pool, so that the new settings take effect.
 */
export function poolKey(address: string, port: number, o: {
    origin: string; sessions: number; perSession: number;
    connectionsPerSecond: number }): string {
	return `${o.origin}:${address}:${port}:${o.sessions}:` +
	    `${o.perSession}:${o.connectionsPerSecond}`;
}

export class Pool {
	private sessions: Session[] = [];
	private counts: PoolStats;
	private backoffUntil = 0;
	private waiters = 0;
	private address: string;
	private port: number;
	private dial: Dial;
	private clock: Clock;
	private o: PoolOptions;
	private random16: () => number;
	/* Asked before each new connection: the per-origin limit. */
	private admit: () => Promise<boolean>;

	constructor(address: string, port: number, dial: Dial, clock: Clock,
	    random16: () => number, o: Partial<PoolOptions> = {},
	    admit: () => Promise<boolean> = async () => true) {
		this.address = address;
		this.port = port;
		this.dial = dial;
		this.clock = clock;
		this.random16 = random16;
		this.o = { ...POOL_DEFAULTS, ...o };
		this.admit = admit;
		this.counts = { since: clock.now(), open: 0, opened: 0, queries: 0,
		    answered: 0, retried: 0, closed: { idle: 0, drained: 0,
		    origin: 0, bad: 0, unanswered: 0, write: 0 } };
	}

	stats(): PoolStats {
		return { ...this.counts, open: this.sessions.length,
		    closed: { ...this.counts.closed } };
	}

	/*
	 * For a pool being replaced, its settings changed: each open
	 * session takes no more queries, and closes once its answers are
	 * in. A session still opening is left to its idle timer.
	 */
	drain(): void {
		for (const s of [...this.sessions]) {
			if (s.closed || s.conn === undefined)
				continue;
			s.draining = true;
			this.settle(s);
		}
	}

	/* For the tests and the page: sessions open or opening. */
	get size(): number {
		return this.sessions.length;
	}

	/*
	 * Sends a query on some session and resolves to the origin's answer,
	 * carrying the ID the pool chose; the caller restores its own.
	 * Rejects with a PoolError.
	 */
	async query(q: Uint8Array): Promise<Uint8Array> {
		const s = await this.pick();
		return this.send(s, addKeepalive(q), false);
	}

	private usable(s: Session): boolean {
		return !s.closed && !s.draining && s.inFlight < this.o.perSession;
	}

	/*
	 * Counts the query about to be sent at once: the sender runs only
	 * after others may have looked for a place too.
	 */
	private reserve(s: Session): Session {
		s.reserved++;
		return s;
	}

	/* A session with a place reserved on it, which send() takes up. */
	private async pick(): Promise<Session> {
		const open = this.sessions.filter((s) => s.conn !== undefined &&
		    this.usable(s));
		if (open.length > 0)
			return this.reserve(open.reduce((a, b) =>
			    b.inFlight < a.inFlight ? b : a));
		/* One session opens at a time; others wait for it, a few. */
		const opening = this.sessions.find((s) => s.opening !== undefined &&
		    !s.closed);
		if (opening !== undefined) {
			if (this.waiters >= this.o.waiting)
				throw new PoolError("busy", "too many queries waiting");
			this.waiters++;
			try {
				await opening.opening;
			} finally {
				this.waiters--;
			}
			if (!this.usable(opening))
				return this.pick();
			return this.reserve(opening);
		}
		const live = this.sessions.filter((s) => !s.closed &&
		    !s.draining).length;
		if (live >= this.o.sessions)
			throw new PoolError("busy", `all ${live} sessions to ` +
			    `${this.address} are full`);
		return this.open();
	}

	/*
	 * The session is in the list from the start, before the limiter is
	 * asked, so that queries arriving meanwhile wait for it rather than
	 * open more.
	 */
	private async open(): Promise<Session> {
		/*
		 * Back-off stops new connections only: sessions already open
		 * go on taking queries.
		 */
		if (this.clock.now() < this.backoffUntil)
			throw new PoolError("backoff", `${this.address} is in ` +
			    "back-off after failing to connect");
		const s = new Session(this.clock.now(), this.o.idleMs);
		this.sessions.push(s);
		let failure: PoolError | undefined;
		s.opening = (async () => {
			try {
				let ok: boolean;
				try {
					ok = await this.admit();
				} catch (e) {
					/* Fail closed: the limit protects the origin. */
					failure = new PoolError("limiter", e instanceof Error ?
					    e.message : String(e));
					return;
				}
				if (!ok) {
					failure = new PoolError("rate", "the origin's " +
					    "connection limit is reached");
					return;
				}
				try {
					s.conn = await this.opened(this.dial(this.address,
					    this.port, (b) => this.data(s, b),
					    () => this.ended(s, "origin")));
					this.counts.opened++;
				} catch {
					this.backoffUntil = this.clock.now() +
					    this.o.backoffMs;
					failure = new PoolError("origin", "could not " +
					    `connect to ${this.address}`);
				}
			} finally {
				s.opening = undefined;
				if (s.conn === undefined)
					this.ended(s);
			}
		})();
		await s.opening;
		if (failure !== undefined)
			throw failure;
		if (s.closed || s.conn === undefined)
			throw new PoolError("origin", "the origin closed the " +
			    "connection at once");
		return this.reserve(s);
	}

	private freshId(s: Session): number {
		for (;;) {
			const v = this.random16();
			if (!s.pending.has(v) && !s.expired.has(v))
				return v;
		}
	}

	private send(s: Session, q: Uint8Array, retried: boolean):
	    Promise<Uint8Array> {
		s.reserved--;
		const sent = setId(q, this.freshId(s));
		const qid = id(sent);
		this.clock.clear(s.idleTimer);
		s.idleTimer = undefined;
		s.sent++;
		this.counts.queries++;
		if (retried)
			this.counts.retried++;
		if (s.sent >= this.o.maxQueries ||
		    this.clock.now() - s.opened >= this.o.maxAgeMs)
			s.draining = true;
		return new Promise<Uint8Array>((resolve, reject) => {
			const p: Pending = { sent, resolve, reject, retried,
			    timer: this.clock.set(this.o.deadlineMs, () => {
				s.pending.delete(qid);
				s.expired.add(qid);
				reject(new PoolError("origin", "no answer within " +
				    `${this.o.deadlineMs} ms`));
				if (++s.missed >= DEAD_AFTER)
					this.close(s, "unanswered");
				else
					this.settle(s);
			}) };
			s.pending.set(qid, p);
			const framed = new Uint8Array(sent.length + 2);
			framed[0] = sent.length >> 8;
			framed[1] = sent.length & 0xff;
			framed.set(sent, 2);
			s.conn!.write(framed).catch(() => this.close(s, "write"));
		});
	}

	private data(s: Session, b: Uint8Array): void {
		if (s.closed)
			return;
		const next = new Uint8Array(s.buf.length + b.length);
		next.set(s.buf);
		next.set(b, s.buf.length);
		s.buf = next;
		while (s.buf.length >= 2) {
			const n = (s.buf[0] << 8) | s.buf[1];
			if (s.buf.length < n + 2)
				break;
			const m = s.buf.slice(2, n + 2);
			s.buf = s.buf.slice(n + 2);
			if (m.length < 2) {
				this.close(s, "bad");
				return;
			}
			const mid = id(m);
			if (s.expired.has(mid))
				continue;	/* a late answer to a query given up on */
			const p = s.pending.get(mid);
			if (p !== undefined && matches(p.sent, m) !== null) {
				/*
				 * Its own query fails, and is not tried again: on
				 * another session it could take the queries there
				 * down with it as well.
				 */
				s.pending.delete(mid);
				this.clock.clear(p.timer);
				p.reject(new PoolError("origin", "the origin's " +
				    "answer did not match the query"));
				this.close(s, "bad");
				return;
			}
			if (p === undefined) {
				/* An answer to nothing we asked: trust nothing here. */
				this.close(s, "bad");
				return;
			}
			s.pending.delete(mid);
			this.clock.clear(p.timer);
			s.missed = 0;
			const k = keepaliveMs(m);
			if (k !== undefined)
				s.idleMs = Math.max(0, k - IDLE_MARGIN_MS);
			this.counts.answered++;
			p.resolve(m);
		}
		/* Never more than a frame: the length field is 16 bits. */
		this.settle(s);
	}

	/* After an answer or an expiry: drain, or start the idle timer. */
	private settle(s: Session): void {
		if (s.closed || s.inFlight > 0)
			return;
		if (s.draining) {
			this.close(s, "drained");
			return;
		}
		this.clock.clear(s.idleTimer);
		s.idleTimer = this.clock.set(s.idleMs, () => {
			if (s.inFlight === 0)
				this.close(s, "idle");
		});
	}

	private close(s: Session, why: CloseReason): void {
		if (s.closed)
			return;
		s.conn?.close();
		this.ended(s, why);
	}

	/*
	 * A connection that has not opened within a query's deadline is
	 * given up, so that the queries waiting for it are not held for
	 * ever, and closed if it opens later.
	 */
	private opened(p: Promise<Conn>): Promise<Conn> {
		return new Promise((resolve, reject) => {
			let late = false;
			const timer = this.clock.set(this.o.deadlineMs, () => {
				late = true;
				reject(new Error("the connection did not open in time"));
			});
			p.then((c) => {
				if (late)
					c.close();
				else {
					this.clock.clear(timer);
					resolve(c);
				}
			}, (e: unknown) => {
				this.clock.clear(timer);
				reject(e);
			});
		});
	}

	/*
	 * The session is over, by our hand or the origin's. Queries still
	 * waiting are sent once more on another session; a query already
	 * retried fails.
	 */
	private ended(s: Session, why?: CloseReason): void {
		if (s.closed)
			return;
		s.closed = true;
		if (why !== undefined)
			this.counts.closed[why]++;
		this.clock.clear(s.idleTimer);
		this.sessions = this.sessions.filter((x) => x !== s);
		const left = [...s.pending.values()];
		s.pending.clear();
		for (const p of left) {
			this.clock.clear(p.timer);
			if (p.retried) {
				p.reject(new PoolError("origin", "the origin closed the " +
				    "connection twice"));
				continue;
			}
			this.retry(p);
		}
	}

	private retry(p: Pending): void {
		this.pick().then((s) => this.send(s, p.sent, true))
		    .then(p.resolve, (e: unknown) => p.reject(e instanceof PoolError ?
		    e : new PoolError("origin", String(e))));
	}
}
