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
 * The per-origin rate limit (Joe, 5 December 2026): at most a
 * configured number of new TCP connections a second to each origin
 * server, across the whole service. Connections, not queries: the
 * origin already has its own controls for queries on an established
 * connection, and with one connection per query the two are the same
 * apart from retries, which this counts too.
 *
 * Workers' rate limiting bindings have their limits fixed in
 * wrangler.jsonc, so this one is kept by a Durable Object per origin,
 * which hands out tokens in small batches, one-second window at a
 * time. Each isolate spends its batch and asks for more when it runs
 * out. The object never grants more than the limit in a window, so the
 * origin never sees more than that; tokens an isolate does not spend
 * lapse with the window, so the service may forward a little less.
 *
 * Window is what the object runs; Tokens is what an isolate keeps.
 * Both are plain classes so that the tests can drive them.
 */

export interface Lease {
	granted: number;
	/* How long the grant is good for: the rest of the window. */
	validMs: number;
}

export class Window {
	private second = -1;
	private used = 0;

	lease(nowMs: number, want: number, perSecond: number): Lease {
		const second = Math.floor(nowMs / 1000);
		if (second !== this.second) {
			this.second = second;
			this.used = 0;
		}
		const granted = Math.max(0, Math.min(want, perSecond - this.used));
		this.used += granted;
		return { granted, validMs: (second + 1) * 1000 - nowMs };
	}
}

/* How many tokens an isolate asks for at once. */
export function batchFor(perSecond: number): number {
	return Math.max(1, Math.min(10, Math.ceil(perSecond / 20)));
}

export type Leaser = (origin: string, want: number, perSecond: number) =>
    Promise<Lease>;

export class Tokens {
	private held = new Map<string, { left: number; until: number }>();
	/* Origins a batch has been asked for, and until when to believe it. */
	private asking = new Map<string, number>();

	/*
	 * Takes one token for the origin, asking for a batch if none are
	 * held. Resolves to false if the origin's limit for this second is
	 * reached. Rejects if the leaser does.
	 *
	 * While one query's batch is on its way, others ask for one token
	 * each, their own: a burst that each asked for a batch would use up
	 * the origin's limit on tokens no one spends. They do not wait for
	 * the first query's batch, since the runtime may drop that query,
	 * and its waiting with it, if its client goes away.
	 */
	async take(origin: string, perSecond: number, nowMs: number,
	    leaser: Leaser): Promise<boolean> {
		const h = this.held.get(origin);
		if (h !== undefined && h.left > 0 && nowMs < h.until) {
			h.left--;
			return true;
		}
		const first = nowMs >= (this.asking.get(origin) ?? 0);
		if (first)
			this.asking.set(origin, nowMs + 1000);
		let l: Lease;
		try {
			l = await leaser(origin, first ? batchFor(perSecond) : 1,
			    perSecond);
		} finally {
			if (first)
				this.asking.delete(origin);
		}
		if (l.granted === 0)
			return false;
		if (l.granted > 1)
			this.held.set(origin, { left: l.granted - 1,
			    until: nowMs + l.validMs });
		return true;
	}
}
