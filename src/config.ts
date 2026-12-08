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
 * The configuration: which lookaside names this Worker answers to, and
 * the origin name servers each stands in for, each with its own path. It arrives in the
 * KERERU_CONFIG variable, set in the dashboard so that origin addresses
 * stay out of the repository: as text (a secret, or a text variable),
 * or as an object already parsed (a JSON variable). It is checked
 * strictly: an unknown key or a bad value
 * is an error, never ignored.
 */

import { CLOUDFLARE_PREFIXES } from "./cloudflare.ts";
import { canonicalName } from "./msg.ts";

export class ConfigError extends Error {
	constructor(message: string) {
		super(message);
		this.name = "ConfigError";
	}
}

export interface Address {
	address: string;	/* without brackets */
	port: number;
}

/*
 * One origin under one lookaside name: what a DoH URL names. The same
 * origin may be under several names.
 */
export interface Lookaside {
	host: string;		/* lowercase, no final dot */
	origin: string;		/* canonical, with its final dot */
	key: string;		/* the origin as the path has it: lowercase,
				   no final dot */
	addresses: Address[];
	dohpath: string;	/* /KEY/dns-query{?dns} */
	requireValidation: boolean;
	/* New TCP connections a second to the origin, service-wide. */
	connectionsPerSecond: number;
	/* Option B: pipelined sessions in pool objects; absent for A. */
	pool?: PoolConfig;
	/* The host's DoH experiments (design, "DoH experiments"). */
	experiments: Experiment[];
	/* Leave the origin's addresses off the pages, for a hidden origin. */
	hideAddresses: boolean;
	/*
	 * Where to create the origin's Durable Objects (its pool objects
	 * and connection limiter), near the origin; absent for wherever
	 * the first request for each happens to come from.
	 */
	locationHint?: LocationHint;
}

/* Cloudflare's Durable Object location hints, December 2026. */
export const LOCATION_HINTS = ["wnam", "enam", "sam", "weur", "eeur",
    "apac", "apac-ne", "apac-se", "oc", "afr", "me"] as const;
export type LocationHint = typeof LOCATION_HINTS[number];

/*
 * The origin's objects. With a hint, the names carry it: a hint only
 * places an object when it is first made, so objects made before the
 * hint was set are left behind rather than reused where they are.
 */
export const poolName = (la: Lookaside, address: Address, shard: number) =>
    `pool:${la.locationHint === undefined ? "" : la.locationHint + ":"}` +
    `${address.address}:${address.port}:${shard}`;
export const limiterName = (origin: string, hint?: LocationHint) =>
    hint === undefined ? origin : `${hint}:${origin}`;

/*
 * post-only and get-only: the other method gets 405, to see what
 * resolvers send. no-store: answers carry Cache-Control: no-store
 * instead of a max-age from their TTLs.
 */
export const EXPERIMENTS = ["post-only", "get-only", "no-store"] as const;
export type Experiment = typeof EXPERIMENTS[number];

export interface PoolConfig {
	shards: number;		/* pool objects per origin address */
	sessions: number;	/* sessions per object */
	perSession: number;	/* queries in flight per session */
}

/* A lookaside name, and the origins it stands in for, by key. */
export interface Host {
	host: string;
	experiments: Experiment[];
	origins: Map<string, Lookaside>;
}

export interface Config {
	resolver: string;
	lookaside: Map<string, Host>;
	contact: string;
}

export const DEFAULT_RESOLVER = "https://cloudflare-dns.com/dns-query";
/*
 * Every DoH URL names its origin, so that a lookaside name may stand
 * in for more than one without any doubt about which a query is for.
 */
export const DOH_SUFFIX = "/dns-query";
export const dohPath = (key: string) => `/${key}${DOH_SUFFIX}`;
/* Within the Worker's subrequest limit, for the front page. */
export const MAX_ORIGINS = 8;
export const DEFAULT_CONNECTIONS_PER_SECOND = 100;

function ipv4(s: string): Uint8Array | undefined {
	const p = s.split(".");
	if (p.length !== 4 || !p.every((x) => /^(0|[1-9][0-9]{0,2})$/.test(x)))
		return undefined;
	const v = p.map(Number);
	return v.every((x) => x <= 255) ? Uint8Array.from(v) : undefined;
}

function ipv6(s: string): Uint8Array | undefined {
	if (!/^[0-9a-fA-F:]+$/.test(s) || s.split("::").length > 2)
		return undefined;
	const [h, t] = s.split("::");
	const g = (x: string | undefined) => x ? x.split(":") : [];
	const head = g(h), tail = g(t);
	if (![...head, ...tail].every((x) => /^[0-9a-fA-F]{1,4}$/.test(x)))
		return undefined;
	const n = head.length + tail.length;
	if (t === undefined ? n !== 8 : n > 7)
		return undefined;
	const groups = t === undefined ? head : [...head,
	    ...Array(8 - n).fill("0"), ...tail];
	const out = new Uint8Array(16);
	groups.forEach((x, i) => {
		const v = parseInt(x, 16);
		out[2 * i] = v >> 8;
		out[2 * i + 1] = v & 0xff;
	});
	return out;
}

/* An address's bytes: 4 for IPv4, 16 for IPv6, undefined if neither. */
export function addressBytes(s: string): Uint8Array | undefined {
	return s.includes(":") ? ipv6(s) : ipv4(s);
}

function inPrefix(a: Uint8Array, prefix: string): boolean {
	const [p, l] = prefix.split("/");
	const pb = addressBytes(p);
	if (pb === undefined || pb.length !== a.length)
		return false;
	for (let i = 0; i < Number(l); i++) {
		const bit = 0x80 >> (i % 8);
		if ((a[i >> 3] & bit) !== (pb[i >> 3] & bit))
			return false;
	}
	return true;
}

export function onCloudflare(a: Uint8Array): boolean {
	return CLOUDFLARE_PREFIXES.some((p) => inPrefix(a, p));
}

/*
 * "192.0.2.1", "192.0.2.1:5353", "2001:db8::1" or "[2001:db8::1]:5353".
 * The port is 53, or 1024 and up, so that a lookaside cannot be aimed
 * at other services.
 */
export function parseAddress(s: string): Address {
	let host = s, port = 53;
	const v6 = /^\[([^\]]+)\](?::([0-9]+))?$/.exec(s);
	const v4 = /^([0-9.]+):([0-9]+)$/.exec(s);
	if (v6 !== null) {
		host = v6[1];
		port = v6[2] === undefined ? 53 : Number(v6[2]);
	} else if (v4 !== null) {
		host = v4[1];
		port = Number(v4[2]);
	}
	const bytes = addressBytes(host);
	if (bytes === undefined)
		throw new ConfigError(`${s}: not an IPv4 or IPv6 address`);
	if (!(port === 53 || (port >= 1024 && port <= 65535)))
		throw new ConfigError(`${s}: port must be 53, or 1024 to 65535`);
	if (onCloudflare(bytes))
		throw new ConfigError(`${s}: a Worker cannot reach Cloudflare's ` +
		    "own addresses");
	return { address: host.toLowerCase(), port };
}

const HOST = /^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]([a-z0-9-]{0,61}[a-z0-9])?$/;

function isObject(v: unknown): v is { [k: string]: unknown } {
	return typeof v === "object" && v !== null && !Array.isArray(v);
}

function onlyKeys(o: { [k: string]: unknown }, keys: string[], where: string):
    void {
	for (const k of Object.keys(o))
		if (!keys.includes(k))
			throw new ConfigError(`${where}: unknown key "${k}"`);
}

export function parseConfig(v: unknown): Config {
	if (v === undefined || v === "")
		throw new ConfigError("KERERU_CONFIG is not set");
	let j: unknown = v;
	if (typeof v === "string") {
		try {
			j = JSON.parse(v);
		} catch {
			throw new ConfigError("KERERU_CONFIG is not valid JSON");
		}
	}
	if (!isObject(j))
		throw new ConfigError("KERERU_CONFIG must be a JSON object");
	onlyKeys(j, ["resolver", "lookaside", "contact"], "KERERU_CONFIG");
	const resolver = j.resolver ?? DEFAULT_RESOLVER;
	if (typeof resolver !== "string")
		throw new ConfigError("resolver must be a string");
	let u: URL;
	try {
		u = new URL(resolver);
	} catch {
		throw new ConfigError(`resolver ${resolver} is not a URL`);
	}
	if (u.protocol !== "https:" || u.username !== "" || u.password !== "" ||
	    (u.port !== "" && u.port !== "443") || u.search !== "" ||
	    u.hash !== "")
		throw new ConfigError("resolver must be an https URL on port " +
		    "443, with no credentials, query or fragment");
	if (typeof j.contact !== "string" || j.contact === "")
		throw new ConfigError("contact must be a non-empty string");
	if (!isObject(j.lookaside) || Object.keys(j.lookaside).length === 0)
		throw new ConfigError("lookaside must be an object naming at " +
		    "least one host");
	const lookaside = new Map<string, Host>();
	const all: Lookaside[] = [];
	for (const [h, v] of Object.entries(j.lookaside)) {
		const host = h.toLowerCase().replace(/\.$/, "");
		if (!HOST.test(host))
			throw new ConfigError(`${h}: not a host name`);
		if (lookaside.has(host))
			throw new ConfigError(`${h}: listed twice`);
		if (!isObject(v))
			throw new ConfigError(`${h}: must be an object`);
		if ("origin" in v || "addresses" in v)
			throw new ConfigError(`${h}: origins now go under ` +
			    "\"origins\", each with its own settings");
		onlyKeys(v, ["origins", "experiments"], h);
		const experiments = parseExperiments(v.experiments ?? [], h);
		if (!isObject(v.origins) || Object.keys(v.origins).length === 0)
			throw new ConfigError(`${h}: origins must be an object ` +
			    "naming at least one origin");
		if (Object.keys(v.origins).length > MAX_ORIGINS)
			throw new ConfigError(`${h}: at most ${MAX_ORIGINS} origins`);
		const origins = new Map<string, Lookaside>();
		for (const [o, ov] of Object.entries(v.origins)) {
			const key = o.toLowerCase().replace(/\.$/, "");
			const where = `${h}: ${o}`;
			if (!HOST.test(key))
				throw new ConfigError(`${where}: not a host name`);
			if (origins.has(key))
				throw new ConfigError(`${where}: listed twice`);
			const la = parseOrigin(ov, host, key, experiments, where);
			for (const other of all)
				if (other.origin === la.origin &&
				    other.connectionsPerSecond !==
				    la.connectionsPerSecond)
					throw new ConfigError(`${where}: a different ` +
					    `connectionsPerSecond under ${other.host}; ` +
					    "one origin, one limit");
				else if (other.origin === la.origin &&
				    other.locationHint !== la.locationHint)
					throw new ConfigError(`${where}: a different ` +
					    `locationHint under ${other.host}; one origin, ` +
					    "one place");
			origins.set(key, la);
			all.push(la);
		}
		lookaside.set(host, { host, experiments, origins });
	}
	return { resolver, lookaside, contact: j.contact };
}

function parseOrigin(v: unknown, host: string, key: string,
    experiments: Experiment[], where: string): Lookaside {
	if (!isObject(v))
		throw new ConfigError(`${where}: must be an object`);
	onlyKeys(v, ["addresses", "requireValidation", "connectionsPerSecond",
	    "pool", "hideAddresses", "locationHint"], where);
	const hint = v.locationHint;
	if (hint !== undefined &&
	    !(LOCATION_HINTS as readonly unknown[]).includes(hint))
		throw new ConfigError(`${where}: locationHint must be one of ` +
		    LOCATION_HINTS.join(", "));
	if (!Array.isArray(v.addresses) || v.addresses.length === 0 ||
	    !v.addresses.every((x) => typeof x === "string"))
		throw new ConfigError(`${where}: addresses must be a list of ` +
		    "addresses");
	const addresses = (v.addresses as string[]).map((a) => {
		try {
			return parseAddress(a);
		} catch (e) {
			throw new ConfigError(`${where}: ${(e as Error).message}`);
		}
	});
	return { host, origin: canonicalName(key), key, addresses,
	    dohpath: dohPath(key) + "{?dns}",
	    requireValidation: bool(v.requireValidation,
	    `${where}: requireValidation`),
	    connectionsPerSecond: whole(v.connectionsPerSecond,
	    DEFAULT_CONNECTIONS_PER_SECOND, 1, 100000,
	    `${where}: connectionsPerSecond`),
	    pool: v.pool === undefined ? undefined : parsePool(v.pool, where),
	    experiments,
	    hideAddresses: bool(v.hideAddresses, `${where}: hideAddresses`),
	    ...(hint === undefined ? {} : { locationHint: hint as LocationHint })
	    };
}

function whole(v: unknown, d: number, lo: number, hi: number, what: string):
    number {
	const n = v ?? d;
	if (typeof n !== "number" || !Number.isInteger(n) || n < lo || n > hi)
		throw new ConfigError(`${what} must be a whole number from ${lo} ` +
		    `to ${hi}`);
	return n;
}

/*
 * "pool": {} turns option B on with the defaults; each number may be
 * given. The defaults are the design's: one object per address, four
 * sessions each, 32 queries in flight per session.
 */
function parsePool(v: unknown, h: string): PoolConfig {
	if (!isObject(v))
		throw new ConfigError(`${h}: pool must be an object`);
	onlyKeys(v, ["shards", "sessions", "perSession"], `${h}: pool`);
	return {
		shards: whole(v.shards, 1, 1, 16, `${h}: pool.shards`),
		sessions: whole(v.sessions, 4, 1, 16, `${h}: pool.sessions`),
		perSession: whole(v.perSession, 32, 1, 256,
		    `${h}: pool.perSession`),
	};
}

function parseExperiments(v: unknown, h: string): Experiment[] {
	if (!Array.isArray(v))
		throw new ConfigError(`${h}: experiments must be a list`);
	const out: Experiment[] = [];
	for (const x of v) {
		if (!(EXPERIMENTS as readonly unknown[]).includes(x))
			throw new ConfigError(`${h}: unknown experiment ` +
			    `${JSON.stringify(x)}; known: ${EXPERIMENTS.join(", ")}`);
		if (out.includes(x as Experiment))
			throw new ConfigError(`${h}: experiment ${x} listed twice`);
		out.push(x as Experiment);
	}
	if (out.includes("post-only") && out.includes("get-only"))
		throw new ConfigError(`${h}: post-only and get-only together ` +
		    "would refuse every query");
	return out;
}

function bool(v: unknown, what: string): boolean {
	if (v === undefined)
		return false;
	if (typeof v !== "boolean")
		throw new ConfigError(`${what} must be true or false`);
	return v;
}
