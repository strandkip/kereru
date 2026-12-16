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
 * The Durable Objects. QueryCounter is the service-wide query
 * counter: one object, one fixed hourly
 * window, held in memory and never written to storage. If the object
 * is evicted, which happens only after a minute or more with no
 * reports, the count starts again; at the rates where the ceiling
 * matters, reports arrive far more often than that. Like net.ts, this
 * is the only file that imports its runtime module, so the tests never
 * load it.
 */

import { DurableObject } from "cloudflare:workers";
import { type Env, type PoolCall, type PoolResult, hintFor } from
    "./app.ts";
import { limiterName } from "./config.ts";
import { type Stored, isStored } from "./consent.ts";
import { Batch, FLUSH_MS, HISTORY_DAYS, type OutcomeTotals, type Row,
    type View, originSeries, outcomeTotals, view } from "./history.ts";
import { type ErrorNote, RECENT_ERRORS, isErrorNote } from "./errors.ts";
import { type Lease, Tokens, Window } from "./lease.ts";
import { poolDial } from "./net.ts";
import { Pool, PoolError, type PoolStats, poolKey } from "./pool.ts";

export class QueryCounter extends DurableObject {
	private hour = 0;
	private count = 0;

	async admit(n: number, limit: number): Promise<boolean> {
		const hour = Math.floor(Date.now() / 3600000);
		if (hour !== this.hour) {
			this.hour = hour;
			this.count = 0;
		}
		this.count += n;
		return this.count <= limit;
	}
}

/*
 * One per origin server, named for it: the per-origin connection limit's
 * windows (lease.ts). Memory only, like the counter: an object evicted
 * after a quiet spell has nothing worth keeping.
 */
export class OriginLimiter extends DurableObject {
	private window = new Window();

	async lease(want: number, perSecond: number): Promise<Lease> {
		return this.window.lease(Date.now(), want, perSecond);
	}
}

/*
 * One per origin address and shard, named pool:ADDRESS:PORT:N: the
 * pool of pipelined sessions (option B, pool.ts). Sockets opened here
 * outlive the request that opened them, which is the point; each keeps
 * the object alive for at most 15 minutes, and the pool drains sessions
 * well before that. Nothing is written to its own storage; it reports
 * its origin's connections and queries to History, in batches.
 */
export class OriginPool extends DurableObject<Env> {
	private pool: Pool | undefined;
	private key = "";
	private tokens = new Tokens();
	private batch = new Batch();
	private reported = { opened: 0, queries: 0 };
	private flushTimer: ReturnType<typeof setTimeout> | undefined;

	/*
	 * Moves what the pool has counted since the last report into the
	 * batch, and sends the batch to History when it is due; while
	 * anything is left unsent, tries again a second later.
	 */
	private report(origin: string): void {
		const s = this.pool?.stats();
		if (s !== undefined) {
			const c = { connections: s.opened - this.reported.opened,
			    originQueries: s.queries - this.reported.queries };
			if (c.connections > 0 || c.originQueries > 0)
				this.batch.add(originSeries(origin), Date.now(), c);
			this.reported = { opened: s.opened, queries: s.queries };
		}
		this.send(this.batch.take(Date.now()));
		if (this.flushTimer === undefined)
			this.flushTimer = setTimeout(() => {
				this.flushTimer = undefined;
				this.send(this.batch.take(Date.now(), true));
			}, FLUSH_MS);
	}

	private send(rows: Row[] | undefined): void {
		const h = this.env.HISTORY;
		if (rows === undefined || h === undefined)
			return;
		h.get(h.idFromName("history")).add(rows).catch(() => {});
	}

	/* For the front page; undefined until this object has had a query. */
	async stats(): Promise<PoolStats | undefined> {
		return this.pool?.stats();
	}

	async query(address: string, port: number, q: Uint8Array,
	    o: PoolCall): Promise<PoolResult> {
		/* Settings changed in the dashboard reach a pool already made. */
		const key = poolKey(address, port, o);
		if (this.pool === undefined || key !== this.key) {
			/* The old pool's sessions close as their answers come. */
			this.pool?.drain();
			const limiter = this.env.ORIGINS;
			const admit = limiter === undefined ? undefined :
			    () => this.tokens.take(o.origin, o.connectionsPerSecond,
			    Date.now(), (origin, want, limit) =>
			    limiter.get(limiter.idFromName(limiterName(origin,
			    o.locationHint)), hintFor(o.locationHint))
			    .lease(want, limit));
			this.key = key;
			this.reported = { opened: 0, queries: 0 };
			this.pool = new Pool(address, port, poolDial, {
				now: () => Date.now(),
				set: (ms, f) => setTimeout(f, ms),
				clear: (h) => clearTimeout(h as
				    ReturnType<typeof setTimeout>),
			}, () => crypto.getRandomValues(new Uint16Array(1))[0],
			    { sessions: o.sessions, perSession: o.perSession }, admit);
		}
		try {
			return { ok: true, answer: await this.pool.query(q) };
		} catch (e) {
			return e instanceof PoolError ?
			    { ok: false, kind: e.kind, why: e.message } :
			    { ok: false, kind: "origin", why: String(e) };
		} finally {
			this.report(o.origin);
		}
	}
}

/*
 * The one History object: per-minute totals for each lookaside name
 * and each origin, kept for HISTORY_DAYS in its SQLite storage. Counts
 * only; no address, no name asked about, nothing per query.
 */
export class History extends DurableObject<Env> {
	private lastPrune = 0;

	constructor(ctx: DurableObjectState, env: Env) {
		super(ctx, env);
		ctx.storage.sql.exec("CREATE TABLE IF NOT EXISTS counts (" +
		    "series TEXT NOT NULL, minute INTEGER NOT NULL, " +
		    "queries INTEGER NOT NULL DEFAULT 0, " +
		    "origin_queries INTEGER NOT NULL DEFAULT 0, " +
		    "connections INTEGER NOT NULL DEFAULT 0, " +
		    "PRIMARY KEY (series, minute))");
		/*
		 * Added 8 December 2026. SQLite has no ADD COLUMN IF NOT
		 * EXISTS, so a column already there is the one error allowed.
		 */
		try {
			ctx.storage.sql.exec("ALTER TABLE counts ADD COLUMN " +
			    "early_data INTEGER NOT NULL DEFAULT 0");
		} catch (e) {
			if (!/duplicate column/i.test(String(e)))
				throw e;
		}
	}

	async add(rows: Row[]): Promise<void> {
		const sql = this.ctx.storage.sql;
		for (const r of rows.slice(0, 1000)) {
			if (typeof r.series !== "string" || r.series.length > 300 ||
			    !Number.isInteger(r.minute))
				continue;
			sql.exec("INSERT INTO counts (series, minute, queries, " +
			    "early_data, origin_queries, connections) " +
			    "VALUES (?, ?, ?, ?, ?, ?) " +
			    "ON CONFLICT (series, minute) DO UPDATE SET " +
			    "queries = queries + excluded.queries, " +
			    "early_data = early_data + excluded.early_data, " +
			    "origin_queries = origin_queries + excluded.origin_queries, " +
			    "connections = connections + excluded.connections",
			    r.series, r.minute, r.queries | 0, r.earlyData | 0,
			    r.originQueries | 0,
			    r.connections | 0);
		}
		const now = Math.floor(Date.now() / 60_000);
		if (now - this.lastPrune >= 60) {
			this.lastPrune = now;
			sql.exec("DELETE FROM counts WHERE minute < ?",
			    now - HISTORY_DAYS * 1440);
		}
	}

	async view(lookaside: string | string[], origin: string):
	    Promise<View> {
		const now = Math.floor(Date.now() / 60_000);
		const las = (typeof lookaside === "string" ? [lookaside] :
		    lookaside).slice(0, 4);
		const marks = [...las, origin].map(() => "?").join(", ");
		const rows = this.ctx.storage.sql.exec<{ series: string;
		    minute: number; queries: number; early_data: number;
		    origin_queries: number; connections: number }>(
		    "SELECT series, minute, queries, early_data, " +
		    "origin_queries, connections FROM counts WHERE series IN " +
		    `(${marks}) AND minute > ?`, ...las, origin,
		    now - HISTORY_DAYS * 1440).toArray().map((r) => ({
		    series: r.series, minute: r.minute, queries: r.queries,
		    earlyData: r.early_data,
		    originQueries: r.origin_queries, connections: r.connections }));
		return view(rows, las, origin, now);
	}

	/* What became of a lookaside name's requests: outcomeTotals. */
	async outcomes(host: string): Promise<OutcomeTotals[]> {
		const now = Math.floor(Date.now() / 60_000);
		const prefix = `outcome:${host}:`;
		const rows = this.ctx.storage.sql.exec<{ series: string;
		    minute: number; queries: number }>("SELECT series, minute, " +
		    "queries FROM counts WHERE series >= ? AND series < ? AND " +
		    "minute > ?", prefix, prefix + "\uffff",
		    now - HISTORY_DAYS * 1440).toArray().map((r) => ({
		    series: r.series, minute: r.minute, queries: r.queries,
		    earlyData: 0, originQueries: 0, connections: 0 }));
		return outcomeTotals(rows, host, now);
	}
}

/*
 * The one Consent object: the last consent verdict any isolate
 * reached for each lookaside name and origin, with when it lapses
 * (consent.ts). A verdict, its reason and two times; nothing about
 * any query. Verdicts a day past their time are dropped.
 */
export class Consent extends DurableObject<Env> {
	async get(keys: string[]): Promise<Record<string, Stored>> {
		const ks = keys.filter((k) => typeof k === "string" &&
		    k.length <= 300).slice(0, 16);
		const got = await this.ctx.storage.get<Stored>(ks);
		return Object.fromEntries(got);
	}

	async put(key: string, s: Stored): Promise<void> {
		if (typeof key !== "string" || key.length > 300 || !isStored(s))
			return;
		await this.ctx.storage.put(key, s);
		const old = Date.now() - 86_400_000;
		const all = await this.ctx.storage.list<Stored>({ limit: 1000 });
		const gone = [...all].filter(([, v]) => !isStored(v) ||
		    v.until < old).map(([k]) => k);
		if (gone.length > 0)
			await this.ctx.storage.delete(gone);
	}
}

/*
 * The one Errors object: the last RECENT_ERRORS errors any isolate or
 * pool object noted (errors.ts), newest last, for the page.
 */
export class Errors extends DurableObject<Env> {
	async add(notes: ErrorNote[]): Promise<void> {
		const got = (await this.ctx.storage.get<ErrorNote[]>("recent")) ??
		    [];
		const all = [...got, ...notes.filter(isErrorNote)]
		    .sort((a, b) => a.at - b.at).slice(-RECENT_ERRORS);
		await this.ctx.storage.put("recent", all);
	}

	async list(): Promise<ErrorNote[]> {
		return (await this.ctx.storage.get<ErrorNote[]>("recent")) ?? [];
	}
}
