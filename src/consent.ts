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
 * Consent (design, "Consent: the origin must name us"): a lookaside
 * answers for an origin only while the SVCB RRset at _dns.<origin>
 * names it, with that origin's dohpath. The answer is looked up through a validating resolver over
 * DoH and kept for the RRset's TTL, between CONSENT_MIN_S and
 * CONSENT_MAX_S; a lookup that fails counts as no consent and is tried
 * again after CONSENT_RETRY_S.
 */

import type { Config, Lookaside } from "./config.ts";
import { CONSENT_MAX_S, CONSENT_MIN_S, CONSENT_RETRY_S,
    RESOLVER_TIMEOUT_MS } from "./limits.ts";
import { T_SVCB, adBit, buildQuery, canonicalName, id, isResponse, rcode,
    svcbAnswers } from "./msg.ts";
import type { Transport } from "./transport.ts";

export interface Verdict {
	ok: boolean;
	reason: string;		/* for the refusal's EXTRA-TEXT and the page */
	checked: number;	/* when, in milliseconds */
}

interface Entry {
	verdict: Promise<Verdict>;
	until: number;
}

const RCODES = ["NOERROR", "FORMERR", "SERVFAIL", "NXDOMAIN", "NOTIMP",
    "REFUSED"];

export class ConsentCache {
	private entries = new Map<string, Entry>();
	private settled = new Map<string, Verdict>();

	/* The last verdict reached for an origin, for the page. */
	last(la: Lookaside): Verdict | undefined {
		return this.settled.get(cacheKey(la));
	}

	check(t: Transport, cfg: Config, la: Lookaside): Promise<Verdict> {
		const now = t.now();
		const k = cacheKey(la);
		const e = this.entries.get(k);
		if (e !== undefined && now < e.until)
			return e.verdict;
		const entry: Entry = {
			/* Until it settles, callers share the one lookup. */
			until: Infinity,
			verdict: lookup(t, cfg, la).then(([v, ttl]) => {
				entry.until = t.now() + ttl * 1000;
				this.settled.set(k, v);
				return v;
			}),
		};
		this.entries.set(k, entry);
		return entry.verdict;
	}
}

const cacheKey = (la: Lookaside) => `${la.host}/${la.key}`;

async function lookup(t: Transport, cfg: Config, la: Lookaside):
    Promise<[Verdict, number]> {
	const owner = "_dns." + la.origin;
	const no = (reason: string): [Verdict, number] =>
	    [{ ok: false, reason, checked: t.now() }, CONSENT_RETRY_S];
	let ans: Uint8Array;
	const qid = t.random16();
	try {
		ans = await t.doh(cfg.resolver, buildQuery(owner, T_SVCB, qid),
		    RESOLVER_TIMEOUT_MS);
	} catch {
		return no(`could not look up ${owner} SVCB`);
	}
	try {
		if (ans.length < 12 || !isResponse(ans) || id(ans) !== qid)
			return no(`the resolver's answer for ${owner} SVCB ` +
			    "did not match the question");
		if (rcode(ans) !== 0)
			return no(`${owner} SVCB: ` +
			    (RCODES[rcode(ans)] ?? `RCODE ${rcode(ans)}`));
		if (la.requireValidation && !adBit(ans))
			return no(`${owner} SVCB is not DNSSEC-validated`);
		const set = svcbAnswers(ans).filter((r) => r.owner === owner);
		const me = canonicalName(la.host);
		const hit = set.find((r) => r.priority > 0 && r.target === me &&
		    (r.alpn.includes("h2") || r.alpn.includes("h3")) &&
		    r.dohpath === la.dohpath);
		if (hit === undefined)
			return no(`no ${owner} SVCB record names ${la.host} ` +
			    `with alpn h2 or h3 and dohpath ${la.dohpath}`);
		const ttl = Math.min(...set.map((r) => r.ttl));
		return [{ ok: true, reason: `${owner} SVCB names ${la.host}` +
		    (adBit(ans) ? ", validated" : ", not validated"),
		    checked: t.now() },
		    Math.max(CONSENT_MIN_S, Math.min(CONSENT_MAX_S, ttl))];
	} catch {
		return no(`the resolver's answer for ${owner} SVCB could not ` +
		    "be read");
	}
}
