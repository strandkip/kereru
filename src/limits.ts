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
 * kereru's limits, in one place for the pages and the code. The
 * per-client one is enforced by the rate limiting binding in
 * wrangler.jsonc, which must agree with QUERIES_PER_MINUTE.
 */

/*
 * DoH queries per client, per minute (LIMITER), and as many page views
 * counted apart. A client is an IPv4 address or an IPv6 /64.
 */
export const QUERIES_PER_MINUTE = 600;

/* Queries for the whole service, per hour (counter.ts). */
export const QUERIES_PER_HOUR = 1000000;

/* How many queries an isolate counts before asking the counter. */
export const COUNT_BATCH = 100;

/* How long an isolate stays closed when the counter cannot be reached. */
export const COUNTER_RETRY = 60_000;

/* TCP connections open at once to each origin, per isolate. */
export const ORIGIN_CONNECTIONS = 32;

/* How long to wait for an origin's answer, and how many tries. */
export const ORIGIN_TIMEOUT_MS = 2000;
export const ORIGIN_TRIES = 2;

/* How long to wait for the resolver when checking consent. */
export const RESOLVER_TIMEOUT_MS = 3000;

/* How long a consent check is believed, in seconds. */
export const CONSENT_MIN_S = 60;
export const CONSENT_MAX_S = 3600;
export const CONSENT_RETRY_S = 60;
