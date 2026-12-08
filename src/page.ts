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
 * What anything that is not a DoH query gets: a description, as HTML
 * for people with browsers and as plain text for programs and agents.
 */

import type { Host, Lookaside } from "./config.ts";
import type { Verdict } from "./consent.ts";
import type { PoolStats } from "./pool.ts";
import { type View, viewCharts, viewText } from "./history.ts";
import { QUERIES_PER_MINUTE } from "./limits.ts";

export const VERSION = "0.1.0";
export const REPOSITORY = "https://github.com/strandkip/kereru";

export interface About {
	host: string;
	lookaside?: Host;
	origins?: OriginAbout[];	/* in the configuration's order */
	contact: string;
	broken: boolean;	/* the configuration did not parse */
	why?: string;		/* and why, addresses masked */
	resolver?: string;	/* where consent is looked up */
}

/* What the page says about one origin. */
export interface OriginAbout {
	lookaside: Lookaside;
	consent?: Verdict;
	pools?: PoolSummary[];	/* with a pool: each object's counts */
	history?: View;		/* counts over time, if History answered */
}

/*
 * This lookaside's configuration as kereru understood it, defaults
 * filled in, as JSON in KERERU_CONFIG's shape: the part that concerns
 * this name, and nothing about other lookaside names.
 */
export function configJson(a: About): string | undefined {
	const h = a.lookaside;
	if (h === undefined)
		return undefined;
	const origins: Record<string, unknown> = {};
	for (const la of h.origins.values()) {
		const o: Record<string, unknown> = {
			addresses: la.hideAddresses ? "(not shown)" :
			    la.addresses.map((x) => x.address.includes(":") ?
			    `[${x.address}]:${x.port}` : `${x.address}:${x.port}`),
			requireValidation: la.requireValidation,
			connectionsPerSecond: la.connectionsPerSecond,
		};
		if (la.pool !== undefined)
			o.pool = la.pool;
		origins[la.key] = o;
	}
	const out: Record<string, unknown> = {};
	if (a.resolver !== undefined)
		out.resolver = a.resolver;
	out.lookaside = { [a.host]: { origins, experiments: h.experiments } };
	return JSON.stringify(out, null, 2);
}

/* One pool object: ADDRESS:PORT:SHARD, and its counts if it has any. */
export interface PoolSummary {
	name: string;
	stats: PoolStats | null;
}

function poolLine(p: PoolSummary, now: number): string {
	const s = p.stats;
	if (s === null)
		return `${p.name}: no queries yet, or not reachable`;
	const c = s.closed;
	const per = s.opened === 0 ? 0 : Math.round(s.queries / s.opened);
	return `${p.name}: ${s.open} open now; since ` +
	    `${new Date(s.since).toISOString()} ` +
	    `(${Math.round((now - s.since) / 60_000)} minutes), ${s.opened} ` +
	    `opened, ${s.queries} queries sent (${s.retried} of them ` +
	    `retries), ${s.answered} answered, about ${per} a connection. ` +
	    `Closed: ${c.idle} idle, ${c.drained} drained, ${c.origin} by ` +
	    `the origin, ${c.bad} for a bad answer, ${c.unanswered} ` +
	    `unanswered, ${c.write} on a failed write.`;
}

/* As korimako: HTML only if the client prefers it to plain text. */
export function wantsHtml(accept: string | null): boolean {
	if (accept === null)
		return false;
	let html = 0, text = 0;
	for (const part of accept.split(",")) {
		const [type, ...params] = part.trim().toLowerCase().split(";");
		let q = 1;
		for (const p of params) {
			const [k, v] = p.trim().split("=");
			if (k === "q") {
				const n = Number(v);
				q = Number.isFinite(n) ? Math.min(Math.max(n, 0), 1) :
				    0;
			}
		}
		if (type === "text/html" || type === "application/xhtml+xml")
			html = Math.max(html, q);
		else if (type === "text/plain" || type === "text/markdown")
			text = Math.max(text, q);
	}
	return html > 0 && html > text;
}

const svcbRecord = (la: Lookaside) => `_dns.${la.origin} 3600 IN SVCB 1 ` +
    `${la.host}. alpn=h2,h3 dohpath=${la.dohpath}`;

function status(v: Verdict | undefined): string {
	if (v === undefined)
		return "not checked yet: the first query will check it";
	return (v.ok ? "found" : "not found") + ` (${v.reason})` +
	    `, checked ${new Date(v.checked).toISOString()}`;
}

/* One section of the page; charts go with it in the HTML. */
interface Section {
	heading: string;
	paras: string[];
	charts?: View;
}

function originSection(o: OriginAbout): Section {
	const la = o.lookaside;
	return { heading: `Origin ${la.key}`, charts: o.history, paras: [
		`DoH URL template: https://${la.host}${la.dohpath}`,
		"The record that gives consent:",
		svcbRecord(la),
		`That record is ${status(o.consent)}.`,
		la.pool === undefined ?
		    "A new TCP connection for every query." :
		    `Queries are pipelined on up to ` +
		    `${la.pool.sessions} TCP sessions to each origin address, in ` +
		    `each of ${la.pool.shards} pool objects per address, with up ` +
		    `to ${la.pool.perSession} queries in flight on each. Sessions ` +
		    "open as load grows and close when idle. Counts, which say " +
		    "nothing about any one query:",
		...(o.pools ?? []).map((p) => poolLine(p, Date.now())),
		...(o.history === undefined ?
		    ["No counts over time are available just now."] :
		    viewText(o.history)),
	] };
}

/* Paragraphs shared by both forms. */
function sections(a: About): Section[] {
	const out: [string, string[]][] = [];
	const intro = [
		"kereru is a DNS over HTTPS (RFC 8484) lookaside server for " +
		"authoritative DNS. It stands in for ordinary name servers, " +
		"its origins, for resolvers taking part in experiments with " +
		"draft-johani-dnsop-transport-signaling. It forwards each query " +
		"to the origin over DNS over TCP and returns the origin's answer " +
		"unchanged, apart from the message ID and the EDNS options that " +
		"belong to a connection (COOKIE, edns-tcp-keepalive, Padding).",
		"It is not a resolver. Names the origin is not authoritative for " +
		"get the origin's own answer, normally REFUSED.",
	];
	out.push(["What this is", intro]);
	if (a.broken) {
		out.push(["Status", ["This server's configuration is invalid, " +
		    "so every query gets SERVFAIL until its operator fixes it.",
		    ...(a.why ? [a.why] : [])]]);
	} else if (a.lookaside !== undefined) {
		const h = a.lookaside;
		const names = [...h.origins.keys()];
		out.push(["This lookaside", [
			(names.length === 1 ? `${a.host} stands in for the name ` +
			`server ${names[0]}. Its DoH URL names it in the path, ` +
			"and its operator gives consent with an SVCB record. " :
			`${a.host} stands in for ${names.length} name servers: ` +
			`${names.join(", ")}. Each has its own DoH URL, which ` +
			"names it in the path, and its own SVCB record giving " +
			"consent. ") + "Without the record, every query for that " +
			"origin gets REFUSED, with Extended DNS Error 18 " +
			"(Prohibited) saying what is missing.",
			"Counts over time are totals per minute, kept for a week: " +
			"queries taken for each origin, and queries sent to it with " +
			"the TCP connections they went over. No client addresses " +
			"and no names asked about are kept. An instance of the " +
			"Worker may hold back a few queries' counts for a while, so " +
			"recent figures can be a little low.",
		]]);
		const rest: Section[] = (a.origins ?? []).map(originSection);
		rest.push({ heading: "Configuration", paras: [
			"As this server read it, with defaults filled in:",
			configJson(a) ?? "",
		] });
		if (h.experiments.length > 0)
			rest.push({ heading: "Experiments", paras: [
				"Switched on for this lookaside: " +
				h.experiments.join(", ") + ". post-only and get-only " +
				"answer the other method with 405; no-store gives " +
				"answers Cache-Control: no-store instead of a max-age.",
			] });
		return [...out.map(([heading, paras]) => ({ heading, paras })),
		    ...rest, ...tail(a)];
	} else {
		out.push(["This host", [
			`${a.host} is not a lookaside name, so DoH queries sent ` +
			"here get 421 Misdirected Request.",
		]]);
	}
	return [...out.map(([heading, paras]) => ({ heading, paras })),
	    ...tail(a)];
}

/* The sections every page ends with. */
function tail(a: About): Section[] {
	const out: [string, string[]][] = [];
	out.push(["What it keeps", [
		"Nothing: no queries, answers or addresses are logged or " +
		"stored. A rate limiter counts queries per client address for a " +
		"minute, a counter totals queries per hour, and pool objects " +
		"count their connections and queries. Cloudflare keeps " +
		"its own aggregate request counts for the service, which kereru " +
		"cannot switch off.",
	]]);
	out.push(["Limits", [
		`${QUERIES_PER_MINUTE} queries a minute per client address; ` +
		"over that, HTTP 429. Zone transfers (AXFR, IXFR) are refused.",
	]]);
	out.push(["Problems and suggestions", [
		`GitHub issues or pull requests at ${REPOSITORY}, or mail to ` +
		`${a.contact}.`,
	]]);
	return out.map(([heading, paras]) => ({ heading, paras }));
}

export function aboutText(a: About): string {
	const lines = [`kereru ${VERSION}`, ""];
	for (const { heading, paras } of sections(a)) {
		lines.push(`## ${heading}`, "");
		for (const p of paras)
			lines.push(p, "");
	}
	return lines.join("\n");
}

const esc = (s: string) => s.replace(/&/g, "&amp;").replace(/</g, "&lt;")
    .replace(/>/g, "&gt;").replace(/"/g, "&quot;");

export function aboutHtml(a: About): string {
	const body = sections(a).map((s) => `<h2>${esc(s.heading)}</h2>\n` +
	    (s.charts !== undefined ? viewCharts(s.charts) + "\n" : "") +
	    s.paras.map((p) => p.startsWith("_dns.") || p.startsWith("DoH URL") ||
	    p.startsWith("{") || p.startsWith("Hour ending") ?
	    `<pre>${esc(p)}</pre>` : `<p>${esc(p)}</p>`).join("\n")).join("\n");
	return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>kereru: ${esc(a.host)}</title>
<link rel="alternate" type="text/plain" href="/llms.txt">
<style>
:root { color-scheme: light dark; }
body { font-family: system-ui, sans-serif; max-width: 42rem;
  margin: 2rem auto; padding: 0 1rem; line-height: 1.5; }
pre { white-space: pre-wrap; word-break: break-all; padding: 0.5rem;
  border: 1px solid #8884; border-radius: 4px; }
figure { margin: 1rem 0; }
.chart { width: 100%; height: auto; font-size: 10px; }
.chart rect { fill: currentColor; opacity: 0.6; }
.chart text { fill: currentColor; opacity: 0.7; }
figcaption { font-size: 0.85rem; opacity: 0.8; }
footer { margin-top: 2rem; font-size: 0.85rem; opacity: 0.7; }
</style>
</head>
<body>
<h1>kereru</h1>
${body}
<footer>kereru ${VERSION}. <a href="${REPOSITORY}">Source</a>.</footer>
</body>
</html>
`;
}
