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
import { type Lease, Window } from "./lease.ts";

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
