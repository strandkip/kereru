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
 *
 * Each isolate keeps its verdicts in memory, and shares them through a
 * Shared store (the Consent object), so that an isolate new to an
 * origin need not look it up again while another's verdict holds, and
 * the page shows the last verdict any isolate reached. The store only
 * ever holds verdicts this code reached itself; if it cannot be
 * reached, the isolate looks the record up as before.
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

/* A verdict and when it lapses, in milliseconds. */
export interface Stored {
	verdict: Verdict;
	until: number;
}

export interface Shared {
	get(keys: string[]): Promise<Record<string, Stored>>;
	put(key: string, s: Stored): Promise<void>;
}

export const consentKey = (la: Lookaside) => `${la.host}/${la.key}`;

export function isStored(s: unknown): s is Stored {
	const o = s as Stored;
	return typeof o === "object" && o !== null &&
	    typeof o.until === "number" && typeof o.verdict === "object" &&
	    o.verdict !== null && typeof o.verdict.ok === "boolean" &&
	    typeof o.verdict.reason === "string" &&
	    typeof o.verdict.checked === "number";
}

const RCODES = ["NOERROR", "FORMERR", "SERVFAIL", "NXDOMAIN", "NOTIMP",
    "REFUSED"];

export class ConsentCache {
	private entries = new Map<string, Entry>();
	private settled = new Map<string, Verdict>();

	/*
	 * The last verdict reached for each origin, for the page: the
	 * shared one if it is newer than this isolate's own.
	 */
	async last(las: Lookaside[], shared?: Shared):
	    Promise<(Verdict | undefined)[]> {
		let got: Record<string, Stored> = {};
		if (shared !== undefined && las.length > 0) {
			try {
				got = await shared.get(las.map(consentKey));
			} catch {
				/* This isolate's own, then. */
			}
		}
		return las.map((la) => {
			const mine = this.settled.get(consentKey(la));
			const s = got[consentKey(la)];
			const theirs = isStored(s) ? s.verdict : undefined;
			return mine === undefined || (theirs !== undefined &&
			    theirs.checked > mine.checked) ? theirs : mine;
		});
	}

	check(t: Transport, cfg: Config, la: Lookaside, shared?: Shared):
	    Promise<Verdict> {
		const now = t.now();
		const k = consentKey(la);
		const e = this.entries.get(k);
		if (e !== undefined && now < e.until)
			return e.verdict;
		const entry: Entry = {
			/* Until it settles, callers share the one lookup. */
			until: Infinity,
			verdict: this.find(t, cfg, la, shared).then((s) => {
				entry.until = s.until;
				this.settled.set(k, s.verdict);
				return s.verdict;
			}),
		};
		this.entries.set(k, entry);
		return entry.verdict;
	}

	/* Another isolate's verdict while it holds, else a lookup. */
	private async find(t: Transport, cfg: Config, la: Lookaside,
	    shared?: Shared): Promise<Stored> {
		const k = consentKey(la);
		if (shared !== undefined) {
			try {
				const s = (await shared.get([k]))[k];
				if (isStored(s) && t.now() < s.until &&
				    s.until - t.now() <= CONSENT_MAX_S * 1000)
					return s;
			} catch {
				/* Look it up ourselves. */
			}
		}
		const [verdict, ttl] = await lookup(t, cfg, la);
		const s = { verdict, until: t.now() + ttl * 1000 };
		if (shared !== undefined)
			await shared.put(k, s).catch(() => {});
		return s;
	}
}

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
