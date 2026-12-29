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
 *
 * The origin's addresses come from here too, from its A and AAAA
 * records, looked up with the SVCB and believed as long. The resolver
 * validates, so an answer that is bogus never comes back; with
 * requireAuthenticData, each answer must also be authentic (AD set),
 * which an unsigned zone's cannot be. Addresses that are Cloudflare's
 * or special-purpose are left out. Consent without addresses is still
 * consent; the query gets SERVFAIL instead, as for an origin that
 * cannot be reached.
 */

import { type Config, type Lookaside, addressBytes, addressText,
    unusable } from "./config.ts";
import { CONSENT_MAX_S, CONSENT_MIN_S, CONSENT_RETRY_S,
    RESOLVER_TIMEOUT_MS } from "./limits.ts";
import { T_A, T_AAAA, T_SVCB, adBit, addressAnswers, buildQuery,
    canonicalName, id, isResponse, rcode, svcbAnswers } from "./msg.ts";
import type { Transport } from "./transport.ts";

export interface Verdict {
	ok: boolean;
	reason: string;		/* for the refusal's EXTRA-TEXT and the page */
	checked: number;	/* when, in milliseconds */
	/* With consent: the addresses found, port 53, and if none, why. */
	addresses?: string[];
	noAddresses?: string;
}

/*
 * The lookaside as a query or the page should see it: with the
 * addresses its verdict found, none if there is no verdict yet.
 */
export function withAddresses(la: Lookaside, v: Verdict | undefined):
    Lookaside {
	return { ...la, addresses: (v?.addresses ?? [])
	    .map((address) => ({ address, port: 53 })) };
}

/* At most this many addresses from DNS are used, A first. */
export const MAX_DNS_ADDRESSES = 8;

interface Entry {
	verdict: Promise<Verdict>;
	until: number;
}

/* How long a lookup is shared: the resolver's time limit, and some. */
const LOOKUP_MS = RESOLVER_TIMEOUT_MS + 2000;

/* A verdict and when it lapses, in milliseconds. */
export interface Stored {
	verdict: Verdict;
	until: number;
	/* Whether every answer had to be authentic (requireAuthenticData). */
	authentic?: boolean;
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
	    typeof o.verdict.checked === "number" &&
	    /* Consent always comes with addresses, since 8 December 2026. */
	    (o.verdict.addresses === undefined ? !o.verdict.ok :
	    (Array.isArray(o.verdict.addresses) &&
	    o.verdict.addresses.length <= MAX_DNS_ADDRESSES &&
	    o.verdict.addresses.every((a) => typeof a === "string" &&
	    usable(a)))) &&
	    (o.verdict.noAddresses === undefined ||
	    typeof o.verdict.noAddresses === "string");
}

function usable(a: string): boolean {
	const b = addressBytes(a);
	return b !== undefined && unusable(b) === undefined;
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

	/*
	 * The verdict for an origin. Callers share one lookup, which is
	 * the first one's: wait (the Worker's waitUntil) sees it through if
	 * that client goes away, and no caller joins it once it has been
	 * going on for longer than it should take.
	 */
	check(t: Transport, cfg: Config, la: Lookaside, shared?: Shared,
	    wait: (p: Promise<unknown>) => void = () => {}):
	    Promise<Verdict> {
		const now = t.now();
		const k = consentKey(la);
		const e = this.entries.get(k);
		if (e !== undefined && now < e.until)
			return e.verdict;
		const entry: Entry = {
			until: now + LOOKUP_MS,
			verdict: this.find(t, cfg, la, shared).then((s) => {
				entry.until = s.until;
				this.settled.set(k, s.verdict);
				return s.verdict;
			}),
		};
		this.entries.set(k, entry);
		wait(entry.verdict.catch(() => {}));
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
				    s.until - t.now() <= CONSENT_MAX_S * 1000 &&
				    (s.authentic === true || !la.requireAuthenticData))
					return s;
			} catch {
				/* Look it up ourselves. */
			}
		}
		const [verdict, ttl] = await lookup(t, cfg, la);
		const s = { verdict, until: t.now() + ttl * 1000,
		    authentic: la.requireAuthenticData };
		if (shared !== undefined)
			await shared.put(k, s).catch(() => {});
		return s;
	}
}

/*
 * One question to the resolver: its answer, or why there is none. With
 * authentic, an answer without AD counts as none.
 */
async function ask(t: Transport, cfg: Config, name: string, type: number,
    label: string, authentic: boolean): Promise<Uint8Array | string> {
	const what = `${name} ${label}`;
	let ans: Uint8Array;
	const qid = t.random16();
	try {
		ans = await t.doh(cfg.resolver, buildQuery(name, type, qid),
		    RESOLVER_TIMEOUT_MS);
	} catch {
		return `could not look up ${what}`;
	}
	if (ans.length < 12 || !isResponse(ans) || id(ans) !== qid)
		return `the resolver's answer for ${what} did not match the ` +
		    "question";
	if (rcode(ans) !== 0)
		return `${what}: ` + (RCODES[rcode(ans)] ?? `RCODE ${rcode(ans)}`);
	if (authentic && !adBit(ans))
		return `${what} is not authenticated by DNSSEC (AD clear)`;
	return ans;
}

async function lookup(t: Transport, cfg: Config, la: Lookaside):
    Promise<[Verdict, number]> {
	const owner = "_dns." + la.origin;
	const no = (reason: string): [Verdict, number] =>
	    [{ ok: false, reason, checked: t.now() }, CONSENT_RETRY_S];
	const v = la.requireAuthenticData;
	const [ans, a, aaaa] = await Promise.all([
	    ask(t, cfg, owner, T_SVCB, "SVCB", v),
	    ask(t, cfg, la.origin, T_A, "A", v),
	    ask(t, cfg, la.origin, T_AAAA, "AAAA", v)]);
	if (typeof ans === "string")
		return no(ans);
	let ttl: number;
	let verdict: Verdict;
	try {
		const set = svcbAnswers(ans).filter((r) => r.owner === owner);
		const me = canonicalName(la.host);
		const hit = set.find((r) => r.priority > 0 && r.target === me &&
		    (r.alpn.includes("h2") || r.alpn.includes("h3")) &&
		    r.dohpath === la.dohpath);
		if (hit === undefined)
			return no(`no ${owner} SVCB record names ${la.host} ` +
			    `with alpn h2 or h3 and dohpath ${la.dohpath}`);
		ttl = Math.min(...set.map((r) => r.ttl));
		verdict = { ok: true, reason: `${owner} SVCB names ${la.host}` +
		    (adBit(ans) ? ", authenticated" : ", not authenticated"),
		    checked: t.now() };
	} catch {
		return no(`the resolver's answer for ${owner} SVCB could not ` +
		    "be read");
	}
	{
		const found: string[] = [], why: string[] = [];
		let failed = false;
		for (const [got, type, label] of [[a, T_A, "A"],
		    [aaaa, T_AAAA, "AAAA"]] as const) {
			if (typeof got === "string") {
				why.push(got);
				failed = true;
				continue;
			}
			try {
				for (const r of addressAnswers(got, la.origin, type)) {
					const text = addressText(r.address);
					const bad = unusable(r.address);
					ttl = Math.min(ttl, r.ttl);
					if (bad !== undefined)
						why.push(`${text} is ${bad}`);
					else if (!found.includes(text))
						found.push(text);
				}
			} catch {
				why.push(`the resolver's answer for ${la.origin} ` +
				    `${label} could not be read`);
				failed = true;
			}
		}
		verdict.addresses = found.slice(0, MAX_DNS_ADDRESSES);
		if (found.length === 0)
			verdict.noAddresses = why.length > 0 ? why.join("; ") :
			    `${la.origin} has no A or AAAA records`;
		/* A failed lookup is tried again soon, as a refusal is. */
		if (failed)
			ttl = Math.min(ttl, CONSENT_RETRY_S);
	}
	return [verdict, Math.max(CONSENT_MIN_S, Math.min(CONSENT_MAX_S, ttl))];
}
