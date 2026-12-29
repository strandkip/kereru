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
 * HTTP: DoH at /ORIGIN/dns-query (RFC 8484), the description at / and
 * /llms.txt, and the limits.
 */

import { type Config, ConfigError, DOH_SUFFIX, type LocationHint,
    type Lookaside, addressBytes, addressText, limiterName, parseConfig,
    poolName } from
    "./config.ts";
import { ConsentCache, type Shared, type Stored, withAddresses } from
    "./consent.ts";
import { COUNT_BATCH, COUNTER_RETRY, QUERIES_PER_HOUR } from
    "./limits.ts";
import { EDE_NETWORK_ERROR, EDE_NO_REACHABLE_AUTHORITY, EDE_PROHIBITED,
    HEADER, MAX_MESSAGE, RCODE_REFUSED, RCODE_SERVFAIL, T_AXFR, T_IXFR, id,
    isResponse, localAnswer, minTtl, pad, questionType, setId, stripHopByHop } from "./msg.ts";
import { type Lease, Tokens } from "./lease.ts";
import { type Admit, OriginError, RateLimited, type Send, forward,
    perQuery } from "./origin.ts";
import type { Failure, PoolStats } from "./pool.ts";
import { Batch, type Outcome, type OutcomeTotals, type Row, type View,
    lookasideSeries, oldLookasideSeries, originSeries, outcomeSeries } from
    "./history.ts";
import { type ErrorNote, Notes, describe } from "./errors.ts";
import { type PoolSummary, aboutHtml, aboutText, wantsHtml } from
    "./page.ts";
import type { Transport } from "./transport.ts";

interface RateLimit {
	limit(o: { key: string }): Promise<{ success: boolean }>;
}

export interface Env {
	/* Text from a secret or text variable; an object from a JSON one. */
	KERERU_CONFIG?: unknown;
	/* Absent in the tests and in wrangler dev without bindings. */
	LIMITER?: RateLimit;
	QUERIES?: {
		idFromName(name: string): unknown;
		get(id: unknown): { admit(n: number, limit: number):
		    Promise<boolean> };
	};
	HISTORY?: {
		idFromName(name: string): unknown;
		get(id: unknown): { add(rows: Row[]): Promise<void>;
		    view(lookaside: string | string[], origin: string):
		    Promise<View>;
		    outcomes(host: string): Promise<OutcomeTotals[]> };
	};
	ERRORS?: {
		idFromName(name: string): unknown;
		get(id: unknown): { add(notes: ErrorNote[]): Promise<void>;
		    list(): Promise<ErrorNote[]> };
	};
	POOLS?: {
		idFromName(name: string): unknown;
		get(id: unknown, o?: { locationHint?: string }): {
		    query(address: string, port: number,
		    q: Uint8Array, o: PoolCall): Promise<PoolResult>;
		    stats(): Promise<PoolStats | undefined> };
	};
	CONSENT?: {
		idFromName(name: string): unknown;
		get(id: unknown): { get(keys: string[]):
		    Promise<Record<string, Stored>>;
		    put(key: string, s: Stored): Promise<void> };
	};
	ORIGINS?: {
		idFromName(name: string): unknown;
		get(id: unknown, o?: { locationHint?: string }): {
		    lease(want: number, perSecond: number):
		    Promise<Lease> };
	};
}

/* What the front Worker tells a pool object with each query. */
export interface PoolCall {
	origin: string;
	locationHint?: LocationHint;	/* for the origin's limiter */
	connectionsPerSecond: number;
	sessions: number;
	perSession: number;
}

export type PoolResult = { ok: true; answer: Uint8Array } |
    { ok: false; kind: Failure; why: string };

/*
 * How queries reach the origin: through the address's pool object if
 * the lookaside has a pool (option B), else a connection per query
 * (option A), which is also the fallback when a pool object cannot be
 * reached.
 */
function send(env: Env, st: State, t: Transport, la: Lookaside,
    admit: Admit | undefined): Send {
	/* A connection of our own: one connection, one origin query. */
	const direct = perQuery(t, la.origin, admit, () => st.history.add(
	    originSeries(la.origin), t.now(), { connections: 1,
	    originQueries: 1 }));
	const pools = env.POOLS;
	const p = la.pool;
	if (pools === undefined || p === undefined)
		return direct;
	return async (a, q) => {
		const shard = t.random16() % p.shards;
		let r: PoolResult;
		try {
			r = await pools.get(pools.idFromName(poolName(la, a, shard)),
			    hintFor(la.locationHint)).query(a.address, a.port, q, {
			    origin: la.origin, ...hintFor(la.locationHint),
			    connectionsPerSecond: la.connectionsPerSecond,
			    sessions: p.sessions, perSession: p.perSession });
		} catch (e) {
			st.notes.note("a pool object (the query went direct)", e,
			    t.now());
			return direct(a, q);
		}
		if (r.ok)
			return r.answer;
		if (r.kind === "rate")
			throw new RateLimited(r.why);
		if (r.kind === "limiter")
			throw new Error(r.why);
		throw new OriginError(r.why);
	};
}

/*
 * What an isolate keeps between requests: the parsed configuration,
 * the consent verdicts, and the service-wide count not yet reported.
 * None of it is about any one query.
 */
export class State {
	raw: string | undefined = undefined;
	config: Config | undefined = undefined;
	broken = false;
	/* Why it did not parse, addresses masked, for the page. */
	why = "";
	consent = new ConsentCache();
	tokens = new Tokens();
	/* Counts for History not yet reported (history.ts). */
	history = new Batch();
	/* Errors for the Errors object not yet reported (errors.ts). */
	notes = new Notes();
	unreported = 0;
	closedUntil = 0;
	closedWhy = "";

	load(env: Env): Config | undefined {
		/* A JSON variable may be a new object each time: compare text. */
		const v = env.KERERU_CONFIG;
		const raw = v === undefined || typeof v === "string" ? v :
		    JSON.stringify(v);
		if (this.raw !== raw || (this.config === undefined &&
		    !this.broken)) {
			this.raw = raw;
			try {
				this.config = parseConfig(env.KERERU_CONFIG);
				this.broken = false;
				this.why = "";
			} catch (e) {
				this.config = undefined;
				this.broken = true;
				this.why = brokenWhy(v, e);
			}
			this.consent = new ConsentCache();
		}
		return this.config;
	}
}

/*
 * What the page says about a configuration that did not parse: what
 * the variable arrived as, and the parser's reason, with anything like
 * an address masked, since the configuration may be hiding some.
 */
export function brokenWhy(v: unknown, e: unknown): string {
	const as = v === undefined ? "nothing (not set)" :
	    typeof v === "string" ? `text, ${v.length} characters` :
	    Array.isArray(v) ? "a list" : `a JSON ${v === null ? "null" :
	    typeof v}`;
	const msg = e instanceof ConfigError ? e.message :
	    `an unexpected ${e instanceof Error ? e.name : "error"}`;
	return `KERERU_CONFIG arrived as ${as}: ` + msg
	    .replace(/\b\d{1,3}(\.\d{1,3}){3}(:\d+)?\b/g, "(address)")
	    .replace(/\[?[0-9A-Fa-f]{0,4}(:[0-9A-Fa-f]{0,4}){2,}\]?(:\d+)?/g,
	    "(address)");
}

const CSP = "default-src 'none'; style-src 'unsafe-inline'; " +
    "base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

function text(status: number, body: string, extra: HeadersInit = {}):
    Response {
	return new Response(body + "\n", { status, headers: {
	    "content-type": "text/plain; charset=utf-8",
	    "cache-control": "no-store", ...extra } });
}

function dns(body: Uint8Array, maxAge: number | null): Response {
	return new Response(body, { headers: {
	    "content-type": "application/dns-message",
	    "cache-control": maxAge === null ? "no-store" :
	    `max-age=${maxAge}` } });
}

/*
 * The outcome of a response that its status alone does not tell
 * (outcome()): the answers kereru makes itself, and the origin's 429.
 */
const outcomes = new WeakMap<Response, Outcome>();

function tag(r: Response, o: Outcome): Response {
	outcomes.set(r, o);
	return r;
}

/* What became of a DoH request, for the counts on the page. */
export function outcome(r: Response): Outcome {
	const o = outcomes.get(r);
	if (o !== undefined)
		return o;
	if (r.status === 200)
		return "answered";
	if (r.status === 429)
		return "rate-client";
	if (r.status === 503)
		return "unavailable";
	if (r.status >= 500)
		return "internal-error";
	return "bad-request";
}

/* base64url without padding (RFC 8484 section 4.1, RFC 4648 section 5). */
export function fromBase64url(s: string): Uint8Array | undefined {
	if (!/^[A-Za-z0-9_-]*$/.test(s) || s.length % 4 === 1)
		return undefined;
	const b = atob(s.replace(/-/g, "+").replace(/_/g, "/") +
	    "=".repeat((4 - s.length % 4) % 4));
	return Uint8Array.from(b, (c) => c.charCodeAt(0));
}

/*
 * The service-wide ceiling: each isolate reports its count in batches,
 * and closes for the rest of the hour if the counter says no. A counter
 * that cannot be reached closes the isolate too, for COUNTER_RETRY, and
 * keeps the count to report next time: the ceiling protects the bill,
 * and a flood is the likeliest thing to overwhelm the one counter
 * (Joe, issue 19). Returns why a query is refused, or undefined.
 */
async function admitted(env: Env, st: State, now: number):
    Promise<string | undefined> {
	if (now < st.closedUntil)
		return st.closedWhy;
	if (++st.unreported < COUNT_BATCH || env.QUERIES === undefined)
		return undefined;
	const n = st.unreported;
	st.unreported = 0;
	let ok: boolean;
	try {
		ok = await env.QUERIES.get(env.QUERIES.idFromName("global"))
		    .admit(n, QUERIES_PER_HOUR);
	} catch (e) {
		st.notes.note("the service's query counter", e, now);
		st.unreported += n;
		st.closedUntil = now + COUNTER_RETRY;
		st.closedWhy = "the service's query counter cannot be reached";
		return st.closedWhy;
	}
	if (ok)
		return undefined;
	st.closedUntil = (Math.floor(now / 3600000) + 1) * 3600000;
	st.closedWhy = "the service's hourly query limit is reached";
	return st.closedWhy;
}

async function answer(env: Env, st: State, t: Transport, named: Lookaside,
    query: Uint8Array, early: boolean, wait: Wait): Promise<Response> {
	let la = named;
	const cfg = st.config;
	if (cfg === undefined)
		return dns(localAnswer(query, { rcode: RCODE_SERVFAIL }), null);
	st.history.add(lookasideSeries(la.host, la.key), t.now(),
	    { queries: 1, earlyData: early ? 1 : 0 });
	const closed = await admitted(env, st, t.now());
	if (closed !== undefined)
		return tag(dns(localAnswer(query, { rcode: RCODE_SERVFAIL, ede: {
		    code: EDE_NETWORK_ERROR, text: closed } }), null),
		    "servfail-limit");
	const v = await st.consent.check(t, cfg, la, shared(env, st, t), wait);
	if (!v.ok)
		return tag(dns(localAnswer(query, { rcode: RCODE_REFUSED, ede: {
		    code: EDE_PROHIBITED, text: v.reason } }), null),
		    "refused-consent");
	const qtype = questionType(query);
	if (qtype === T_AXFR || qtype === T_IXFR)
		return tag(dns(localAnswer(query, { rcode: RCODE_REFUSED, ede: {
		    code: EDE_PROHIBITED,
		    text: "zone transfers are not offered by this lookaside" } }),
		    null), "refused-transfer");
	/* An origin with consent but no addresses cannot be reached. */
	la = withAddresses(la, v);
	if (la.addresses.length === 0)
		return tag(dns(localAnswer(query, { rcode: RCODE_SERVFAIL, ede: {
		    code: EDE_NO_REACHABLE_AUTHORITY, text: v.noAddresses ??
		    `no addresses for ${la.origin}` } }), null),
		    "servfail-address");
	const o = env.ORIGINS;
	const admit = o === undefined ? undefined : () => st.tokens.take(
	    la.origin, la.connectionsPerSecond, t.now(), (origin, want, limit) =>
	    o.get(o.idFromName(limiterName(origin, la.locationHint)),
	    hintFor(la.locationHint)).lease(want, limit));
	const out = stripHopByHop(query);
	let got: Uint8Array;
	try {
		got = await forward(t, la, out.message, send(env, st, t, la, admit));
	} catch (e) {
		/*
		 * The origin's connection limit: a transport-level "slow
		 * down", not a DNS answer, so that resolvers neither cache it
		 * nor hold it against the name server. If the limiter itself
		 * cannot be reached, fail closed: it protects the origin.
		 */
		if (e instanceof RateLimited)
			return tag(text(429, `${e.message}; try again in a second`,
			    { "retry-after": "1" }), "rate-origin");
		if (!(e instanceof OriginError)) {
			st.notes.note("the origin's connection limiter", e, t.now());
			return text(503, "the origin's connection limit cannot be " +
			    "checked; try again shortly", { "retry-after": "1" });
		}
		return tag(dns(localAnswer(query, { rcode: RCODE_SERVFAIL }),
		    null), "servfail-origin");
	}
	let reply = setId(stripHopByHop(got).message, id(query));
	if (out.padding)
		reply = pad(reply);
	return dns(reply, la.experiments.includes("no-store") ? null :
	    minTtl(reply));
}

const POOLS_SHOWN = 24;

/* A Durable Object's location hint, as get() takes it. */
export const hintFor = (h?: LocationHint) =>
    h === undefined ? undefined : { locationHint: h };

/*
 * The Consent object, which shares verdicts between isolates. consent.ts
 * carries on without it when it fails; the failure is noted.
 */
function shared(env: Env, st: State, t: Transport): Shared | undefined {
	const c = env.CONSENT;
	if (c === undefined)
		return undefined;
	const o = () => c.get(c.idFromName("consent"));
	const noted = <T>(p: Promise<T>) => p.catch((e: unknown) => {
		st.notes.note("the shared consent verdicts", e, t.now());
		throw e;
	});
	return { get: (keys) => noted(o().get(keys)),
	    put: (k, s) => noted(o().put(k, s)) };
}

/* The counts over time, for the front page, if History answers. */
async function history(env: Env, la: Lookaside, only: boolean):
    Promise<View | undefined> {
	const h = env.HISTORY;
	if (h === undefined)
		return undefined;
	const series = lookasideSeries(la.host, la.key);
	try {
		return await h.get(h.idFromName("history")).view(only ?
		    [series, oldLookasideSeries(la.host)] : series,
		    originSeries(la.origin));
	} catch {
		return undefined;
	}
}

/* What became of a name's requests, for the page, if History answers. */
async function health(env: Env, host: string):
    Promise<OutcomeTotals[] | undefined> {
	const h = env.HISTORY;
	if (h === undefined)
		return undefined;
	try {
		return await h.get(h.idFromName("history")).outcomes(host);
	} catch {
		return undefined;
	}
}

/* The last few internal errors, for the page, if Errors answers. */
async function recentErrors(env: Env): Promise<ErrorNote[] | undefined> {
	const e = env.ERRORS;
	if (e === undefined)
		return undefined;
	try {
		return await e.get(e.idFromName("errors")).list();
	} catch {
		return undefined;
	}
}

/*
 * Each pool object's counts, for the front page, one per address and
 * shard; null where an object could not be reached.
 */
async function poolStats(env: Env, la: Lookaside, budget: { n: number }):
    Promise<PoolSummary[] | undefined> {
	const pools = env.POOLS;
	const p = la.pool;
	if (pools === undefined || p === undefined)
		return undefined;
	const out: Promise<PoolSummary>[] = [];
	la.addresses.forEach((a) => {
		for (let shard = 0; shard < p.shards; shard++) {
			/*
			 * Within the Worker's subrequest limit (wrangler.jsonc),
			 * for all of the page's origins together.
			 */
			if (budget.n <= 0)
				return;
			budget.n--;
			const id = poolName(la, a, shard);
			const name = `${a.address}:${a.port}:${shard}`;
			out.push(pools.get(pools.idFromName(id),
			    hintFor(la.locationHint)).stats()
			    .then((stats) => ({ name, stats: stats ?? null }),
			    () => ({ name, stats: null })));
		}
	});
	return Promise.all(out);
}

/*
 * Handles a request, then sends History the isolate's counts if a
 * batch is due, after the response, through wait (the Worker's
 * waitUntil).
 */
export async function handleRequest(req: Request, env: Env, t: Transport,
    st: State, wait: Wait = () => {}): Promise<Response> {
	let r: Response;
	try {
		r = await respond(req, env, t, st, wait);
	} catch (e) {
		/*
		 * Nothing in kereru means to throw this far. Say so, with the
		 * error's class and message, which name no client or query.
		 */
		st.notes.note("a request", e, t.now());
		r = text(500, `kereru: internal error (${describe(e)})`);
	}
	count(st, t, req, r);
	const rows = st.history.take(t.now());
	const h = env.HISTORY;
	if (rows !== undefined && h !== undefined)
		wait(h.get(h.idFromName("history")).add(rows).catch((e) => {
			st.notes.note("History, the counts over time", e, t.now());
			st.history.restore(rows);
		}));
	const er = env.ERRORS;
	const notes = er === undefined ? undefined : st.notes.take(t.now());
	if (er !== undefined && notes !== undefined)
		wait(er.get(er.idFromName("errors")).add(notes).catch(() =>
		    st.notes.restore(notes)));
	return r;
}

/*
 * Counts what became of a DoH request to a lookaside name, under that
 * name: requests to other names, and pages, are not counted.
 */
function count(st: State, t: Transport, req: Request, r: Response): void {
	let host: string;
	let path: string;
	try {
		const url = new URL(req.url);
		host = url.hostname.toLowerCase();
		path = url.pathname;
	} catch {
		return;
	}
	if (!path.endsWith(DOH_SUFFIX) || st.config?.lookaside.get(host) ===
	    undefined)
		return;
	st.history.add(outcomeSeries(host, outcome(r)), t.now(), { queries: 1 });
}
/*
 * Which origin a DoH path is for: /KEY/dns-query, KEY the origin in
 * lowercase without its final dot. A Response if there is none;
 * undefined if the configuration is broken, so that the query gets
 * SERVFAIL, as every query does then.
 */
function route(st: State, host: string, path: string):
    Lookaside | Response | undefined {
	if (st.config === undefined)
		return undefined;
	const h = st.config.lookaside.get(host);
	if (h === undefined)
		return text(421, `${host} is not a lookaside name here`);
	const m = /^\/([^/]+)\/dns-query$/.exec(path);
	const la = m === null ? undefined : h.origins.get(m[1].toLowerCase()
	    .replace(/\.$/, ""));
	if (la !== undefined)
		return la;
	return text(404, "DoH URLs here name the origin: " +
	    [...h.origins.values()].map((o) => `https://${host}` +
	    `${o.dohpath}`).join(", ") + "; see / for what this is");
}

/*
 * The body, read no further than max octets: a chunked body has no
 * Content-Length to refuse it by. undefined if it is longer.
 */
async function bounded(req: Request, max: number):
    Promise<Uint8Array | undefined> {
	if (req.body === null)
		return new Uint8Array(0);
	const reader = req.body.getReader();
	const parts: Uint8Array[] = [];
	let n = 0;
	for (;;) {
		const { value, done } = await reader.read();
		if (done)
			break;
		n += value.length;
		if (n > max) {
			await reader.cancel().catch(() => {});
			return undefined;
		}
		parts.push(value);
	}
	const out = new Uint8Array(n);
	let o = 0;
	for (const p of parts) {
		out.set(p, o);
		o += p.length;
	}
	return out;
}

/* The Worker's waitUntil: work to see through after the response. */
type Wait = (p: Promise<unknown>) => void;

/*
 * Who a request is counted against: an IPv4 address, or the /64 an
 * IPv6 address is in, since one host can have all of a /64.
 */
export function clientKey(address: string | null): string {
	if (address === null)
		return "unknown";
	const b = address.includes(":") ? addressBytes(address) : undefined;
	return b === undefined || b.length !== 16 ? address :
	    addressText(Uint8Array.from(b, (x, i) => i < 8 ? x : 0)) + "/64";
}

/* The per-client limit: a Response if the request is over it. */
async function limited(req: Request, env: Env, t: Transport, st: State,
    what: string): Promise<Response | undefined> {
	if (env.LIMITER === undefined)
		return undefined;
	const key = what + clientKey(req.headers.get("cf-connecting-ip"));
	try {
		if ((await env.LIMITER.limit({ key })).success)
			return undefined;
	} catch (e) {
		/* Fail closed, as the origin's limiter does. */
		st.notes.note("the client rate limiter", e, t.now());
		return text(503, "the rate limit cannot be checked; try again " +
		    "shortly", { "retry-after": "1" });
	}
	return text(429, "rate limit exceeded; try again in a minute",
	    { "retry-after": "60" });
}

async function respond(req: Request, env: Env, t: Transport, st: State,
    wait: Wait): Promise<Response> {
	st.load(env);
	const url = new URL(req.url);
	const host = url.hostname.toLowerCase();
	if (url.pathname.endsWith(DOH_SUFFIX)) {
		const r = route(st, host, url.pathname);
		if (r instanceof Response)
			return r;
		const ex = r?.experiments ?? [];
		const only = ex.includes("post-only") ? "POST" :
		    ex.includes("get-only") ? "GET" : undefined;
		if (only !== undefined && req.method !== only &&
		    (req.method === "GET" || req.method === "POST"))
			return text(405, `this lookaside takes ${only} only, as ` +
			    "an experiment; see / for what this is", { allow: only });
		let query: Uint8Array | undefined;
		if (req.method === "GET") {
			const p = url.searchParams.get("dns");
			if (p === null)
				return text(400, "this is a DoH endpoint: send a DNS " +
				    "query (RFC 8484); see / for what this is");
			query = fromBase64url(p);
			if (query === undefined)
				return text(400, "the dns parameter is not base64url");
		} else if (req.method === "POST") {
			const ct = (req.headers.get("content-type") ?? "")
			    .split(";")[0].trim().toLowerCase();
			if (ct !== "application/dns-message")
				return text(415, "send application/dns-message");
			if (Number(req.headers.get("content-length") ?? "0") >
			    MAX_MESSAGE)
				return text(413, "a DNS message is at most 65535 octets");
			query = await bounded(req, MAX_MESSAGE);
			if (query === undefined)
				return text(413, "a DNS message is at most 65535 octets");
		} else {
			return text(405, "use GET or POST", { allow: "GET, POST" });
		}
		if (query.length > MAX_MESSAGE)
			return text(413, "a DNS message is at most 65535 octets");
		if (query.length < HEADER || isResponse(query))
			return text(400, "not a DNS query");
		const no = await limited(req, env, t, st, "");
		if (no !== undefined)
			return no;
		if (r === undefined)
			return dns(localAnswer(query, { rcode: RCODE_SERVFAIL }), null);
		/*
		 * Cloudflare marks a request that came as TLS 1.3 early data
		 * (0-RTT), which it accepts for GET only.
		 */
		return answer(env, st, t, r, query,
		    req.headers.get("early-data") === "1", wait);
	}
	if (url.pathname !== "/" && url.pathname !== "/llms.txt")
		return text(404, "not found; see / for what this is");
	if (req.method !== "GET" && req.method !== "HEAD")
		return text(405, "use GET", { allow: "GET, HEAD" });
	/* A page asks several Durable Objects, so it is limited too. */
	const no = await limited(req, env, t, st, "page:");
	if (no !== undefined)
		return no;
	const h = st.config?.lookaside.get(host);
	const budget = { n: POOLS_SHOWN };
	const las = h === undefined ? [] : [...h.origins.values()];
	const verdicts = await st.consent.last(las, shared(env, st, t));
	const origins = h === undefined ? undefined : await Promise.all(
	    las.map(async (named, i) => {
		const la = withAddresses(named, verdicts[i]);
		return { lookaside: la, consent: verdicts[i],
		    pools: await poolStats(env, la, budget),
		    history: await history(env, la, h.origins.size === 1) };
	    }));
	const [outcomes, errors] = h === undefined ? [undefined, undefined] :
	    await Promise.all([health(env, host), recentErrors(env)]);
	const about = { host, lookaside: h, origins, outcomes, errors,
	    contact: st.config?.contact ?? "jabley@strandkip.nl",
	    broken: st.broken, why: st.why, resolver: st.config?.resolver,
	    notices: st.config?.notices };
	const html = url.pathname === "/" && wantsHtml(req.headers.get("accept"));
	const headers: Record<string, string> = {
		"content-type": html ? "text/html; charset=utf-8" :
		    "text/plain; charset=utf-8",
		"cache-control": "no-store",
		"vary": "Accept",
	};
	if (html)
		headers["content-security-policy"] = CSP;
	return new Response(req.method === "HEAD" ? null :
	    html ? aboutHtml(about) : aboutText(about), { headers });
}
