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
import type { Env, PoolCall, PoolResult } from "./app.ts";
import { type Lease, Tokens, Window } from "./lease.ts";
import { poolDial } from "./net.ts";
import { Pool, PoolError, type PoolStats } from "./pool.ts";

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
 * well before that. Nothing is written to storage.
 */
export class OriginPool extends DurableObject<Env> {
	private pool: Pool | undefined;
	private key = "";
	private tokens = new Tokens();

	/* For the front page; undefined until this object has had a query. */
	async stats(): Promise<PoolStats | undefined> {
		return this.pool?.stats();
	}

	async query(address: string, port: number, q: Uint8Array,
	    o: PoolCall): Promise<PoolResult> {
		const key = `${address}:${port}:${o.sessions}:${o.perSession}`;
		if (this.pool === undefined || key !== this.key) {
			const limiter = this.env.ORIGINS;
			const admit = limiter === undefined ? undefined :
			    () => this.tokens.take(o.origin, o.connectionsPerSecond,
			    Date.now(), (origin, want, limit) =>
			    limiter.get(limiter.idFromName(origin)).lease(want, limit));
			this.key = key;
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
		}
	}
}
