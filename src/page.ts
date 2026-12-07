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

import type { Lookaside } from "./config.ts";
import type { Verdict } from "./consent.ts";
import type { PoolStats } from "./pool.ts";
import { type View, viewCharts, viewText } from "./history.ts";
import { QUERIES_PER_MINUTE } from "./limits.ts";

export const VERSION = "0.1.0";
export const REPOSITORY = "https://github.com/strandkip/kereru";

export interface About {
	host: string;
	lookaside?: Lookaside;
	consent?: Verdict;
	contact: string;
	broken: boolean;	/* the configuration did not parse */
	pools?: PoolSummary[];	/* with a pool: each object's counts */
	resolver?: string;	/* where consent is looked up */
	history?: View;		/* counts over time, if History answered */
}

/*
 * This lookaside's configuration as kereru understood it, defaults
 * filled in, as JSON: the part of KERERU_CONFIG that concerns it, and
 * nothing about other lookaside names.
 */
export function configJson(a: About): string | undefined {
	const la = a.lookaside;
	if (la === undefined)
		return undefined;
	const out: Record<string, unknown> = {
		origin: la.origin,
		addresses: la.hideAddresses ? "(not shown)" :
		    la.addresses.map((x) => x.address.includes(":") ?
		    `[${x.address}]:${x.port}` : `${x.address}:${x.port}`),
		dohpath: la.dohpath,
		requireValidation: la.requireValidation,
		connectionsPerSecond: la.connectionsPerSecond,
	};
	if (la.pool !== undefined)
		out.pool = la.pool;
	out.experiments = la.experiments;
	if (a.resolver !== undefined)
		out.resolver = a.resolver;
	return JSON.stringify({ [a.host]: out }, null, 2);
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

function svcbRecord(a: About): string | undefined {
	if (a.lookaside === undefined)
		return undefined;
	return `_dns.${a.lookaside.origin} 3600 IN SVCB 1 ${a.host}. ` +
	    `alpn=h2,h3 dohpath=${a.lookaside.dohpath}`;
}

function status(a: About): string {
	if (a.consent === undefined)
		return "not checked yet: the first query will check it";
	return (a.consent.ok ? "found" : "not found") + ` (${a.consent.reason})` +
	    `, checked ${new Date(a.consent.checked).toISOString()}`;
}

/* Paragraphs shared by both forms, as [heading, text] pairs. */
function sections(a: About): [string, string[]][] {
	const out: [string, string[]][] = [];
	const intro = [
		"kereru is a DNS over HTTPS (RFC 8484) lookaside server for " +
		"authoritative DNS. It stands in for one ordinary name server, " +
		"its origin, for resolvers taking part in experiments with " +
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
		    "so every query gets SERVFAIL until its operator fixes it."]]);
	} else if (a.lookaside !== undefined) {
		out.push(["This lookaside", [
			`${a.host} stands in for the name server ` +
			`${a.lookaside.origin}`,
			`DoH URL template: https://${a.host}${a.lookaside.dohpath}`,
			"It answers only while the origin's operator publishes an " +
			"SVCB record naming it. Without one, every query gets " +
			"REFUSED, with Extended DNS Error 18 (Prohibited) saying " +
			"what is missing. The record:",
			svcbRecord(a) ?? "",
			`That record is ${status(a)}.`,
		]]);
		const la = a.lookaside;
		out.push(["Connections to the origin", la.pool === undefined ? [
			"A new TCP connection for every query.",
		] : [
			`Queries are pipelined on up to ${la.pool.sessions} TCP ` +
			`sessions to each origin address, in each of ` +
			`${la.pool.shards} pool objects per address, with up to ` +
			`${la.pool.perSession} queries in flight on each. Sessions ` +
			"open as load grows and close when idle. Counts, which say " +
			"nothing about any one query:",
			...(a.pools ?? []).map((p) => poolLine(p, Date.now())),
		]]);
		out.push(["Activity", a.history === undefined ? [
			"No counts over time are available just now.",
		] : [
			"Totals per minute, kept for a week: queries this lookaside " +
			"took, and queries sent to the origin with the TCP " +
			"connections they went over. No client addresses and no " +
			"names asked about are kept. An instance of the Worker may " +
			"hold back a few queries' counts for a while, so recent " +
			"figures can be a little low.",
			...viewText(a.history),
		]]);
		out.push(["Configuration", [
			"As this server read it, with defaults filled in:",
			configJson(a) ?? "",
		]]);
		if (la.experiments.length > 0)
			out.push(["Experiments", [
				"Switched on for this lookaside: " +
				la.experiments.join(", ") + ". post-only and get-only " +
				"answer the other method with 405; no-store gives " +
				"answers Cache-Control: no-store instead of a max-age.",
			]]);
	} else {
		out.push(["This host", [
			`${a.host} is not a lookaside name, so DoH queries sent ` +
			"here get 421 Misdirected Request.",
		]]);
	}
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
	return out;
}

export function aboutText(a: About): string {
	const lines = [`kereru ${VERSION}`, ""];
	for (const [h, ps] of sections(a)) {
		lines.push(`## ${h}`, "");
		for (const p of ps)
			lines.push(p, "");
	}
	return lines.join("\n");
}

const esc = (s: string) => s.replace(/&/g, "&amp;").replace(/</g, "&lt;")
    .replace(/>/g, "&gt;").replace(/"/g, "&quot;");

export function aboutHtml(a: About): string {
	const body = sections(a).map(([h, ps]) => `<h2>${esc(h)}</h2>\n` +
	    (h === "Activity" && a.history !== undefined ?
	    viewCharts(a.history) + "\n" : "") +
	    ps.map((p) => p.startsWith("_dns.") || p.startsWith("DoH URL") ||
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
