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
import { OUTCOMES, type Outcome, type OutcomeTotals, type View, mergeViews,
    viewCharts, viewText } from "./history.ts";
import type { ErrorNote } from "./errors.ts";
import { QUERIES_PER_MINUTE } from "./limits.ts";

export const VERSION = "0.1.0";
export const REPOSITORY = "https://github.com/strandkip/kereru";
const WORKERS = "https://developers.cloudflare.com/workers/";

export interface About {
	host: string;
	lookaside?: Host;
	origins?: OriginAbout[];	/* in the configuration's order */
	contact: string;
	broken: boolean;	/* the configuration did not parse */
	why?: string;		/* and why, addresses masked */
	resolver?: string;	/* where consent is looked up */
	notices?: string[];	/* retired keys in the configuration */
	outcomes?: OutcomeTotals[];	/* hour, day, week; if History answered */
	errors?: ErrorNote[];	/* oldest first; if the Errors object answered */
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
			requireAuthenticData: la.requireAuthenticData,
			connectionsPerSecond: la.connectionsPerSecond,
		};
		if (la.pool !== undefined)
			o.pool = la.pool;
		if (la.locationHint !== undefined)
			o.locationHint = la.locationHint;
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
	    `retries), ${s.answered} answered, about ${per} per connection. ` +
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

/*
 * One section of the page; a table comes first, then the charts, in
 * the HTML, then the paragraphs, or the charts last if chartsLast. A
 * section with an id can be linked to; a table row with a link links
 * its link column there. A collapsed section is a <details> element,
 * closed until clicked: no script. level 3 is a subsection.
 */
interface Section {
	heading: string;
	paras: string[];
	id?: string;
	table?: Table;
	charts?: View;
	chartsLast?: boolean;
	collapsed?: boolean;
	level?: 2 | 3;
}

interface Table {
	head: string[];
	wrap?: boolean;		/* cells may wrap */
	/* The link covers the start of its cell: linkText, or all of it. */
	rows: { cells: string[]; link?: string; linkText?: string }[];
	linkColumn: number;
}

const anchor = (la: Lookaside) => `origin-${la.key}`;

function consentWord(v: Verdict | undefined): string {
	return v === undefined ? "unknown" : v.ok ? "yes" : "no";
}



/* What anyone who does not scroll should see: the service, live. */
function serverStatus(a: About): Section {
	/* All origins together, from those whose counts came back. */
	const all = mergeViews((a.origins ?? []).flatMap((o) =>
	    o.history === undefined ? [] : [o.history]));
	return { heading: "Server Status", table: { linkColumn: 2,
	    head: ["DoH URL template", "Origin Consent", "Origin server"],
	    rows: (a.origins ?? []).map((o) => ({ link: anchor(o.lookaside),
	    linkText: o.lookaside.key,
	    cells: [`https://${a.host}${o.lookaside.dohpath}`,
	    consentWord(o.consent), o.lookaside.key] })) }, paras: [
		`${a.host} receives queries over DoH and proxies them to the ` +
		"nameservers above over TCP. Origin Consent is whether an SVCB " +
		`record naming ${a.host} was found at the last check: unknown ` +
		"until the first query for it. Without it, every query for that " +
		"origin gets REFUSED, with Extended DNS Error 18 (Prohibited) " +
		"saying what is missing. More information about queries to each " +
		"origin server can be found in the sections below.",
		...(all === undefined ? [] : viewText(all).slice(0, all.totals.length)
		    .map((l) => l.replace(/ sent to the origin /,
		    " sent to origins "))),
		health(a),
	], charts: all, chartsLast: true };
}

const ANSWERED: Outcome = "answered";
const ERROR: Outcome = "internal-error";

/* One line on how the service is doing; the detail is further down. */
function health(a: About): string {
	const hour = a.outcomes?.[0]?.counts;
	const total = hour === undefined ? 0 :
	    Object.values(hour).reduce((n, c) => n + c, 0);
	const requests = hour === undefined ?
	    "Counts of what became of requests are not available just now." :
	    `In the last hour: ${total} DoH ` +
	    `request${total === 1 ? "" : "s"}, ${hour[ANSWERED]} ` +
	    `answered by origins, ${total - hour[ANSWERED]} not ` +
	    `(${hour[ERROR]} of them internal errors).`;
	const last = a.errors?.at(-1);
	const errors = a.errors === undefined ?
	    "The record of internal errors is not available just now." :
	    last === undefined ? "No internal errors are recorded." :
	    `The last internal error was at ${iso(last.at)}.`;
	return `${requests} ${errors} See Outcomes and Recent Errors below.`;
}

const iso = (ms: number) => new Date(ms).toISOString()
    .replace(/\.\d{3}Z$/, "Z");

function outcomesSection(a: About): Section {
	const t = a.outcomes;
	return { heading: "Outcomes", id: "outcomes", level: 3,
	    collapsed: true,
	    table: t === undefined ? undefined : { linkColumn: -1,
	    head: ["Outcome", ...t.map((x) => x.label.replace(/^the l/, "L"))],
	    rows: (Object.keys(OUTCOMES) as Outcome[]).map((k) => ({
	    cells: [OUTCOMES[k], ...t.map((x) => String(x.counts[k]))] })) },
	    paras: [
		"What became of DoH requests to this name, counted per minute " +
		"and kept for a week. Answers kereru makes itself, without " +
		"asking the origin, carry an Extended DNS Error saying why; " +
		"HTTP errors carry a line of text. An internal error is a 500 " +
		"from kereru itself, which names the error.",
		...(t === undefined ? ["No counts are available just now."] : []),
	    ] };
}

function errorsSection(a: About): Section {
	const e = a.errors;
	return { heading: "Recent Errors", id: "errors", level: 3,
	    collapsed: true,
	    table: e === undefined || e.length === 0 ? undefined : {
	    linkColumn: -1, wrap: true, head: ["When (UTC)", "Where", "Error"],
	    rows: [...e].reverse().map((n) => ({
	    cells: [iso(n.at), n.where, n.what] })) },
	    paras: [
		"The last few errors inside kereru or the services it uses, " +
		"for all of this server's names, newest first: where they " +
		"happened, and the error's own words. Nothing about the " +
		"request is kept.",
		...(e === undefined ? ["The record is not available just now."] :
		    e.length === 0 ? ["None are recorded."] : []),
	    ] };
}

function originSection(o: OriginAbout): Section {
	const la = o.lookaside;
	return { heading: `Origin server ${la.key}`, id: anchor(la), level: 3,
	    collapsed: true,
	    charts: o.history, paras: [
		`DoH URL template: https://${la.host}${la.dohpath}`,
		"The record that gives consent:",
		svcbRecord(la),
		`That record is ${status(o.consent)}.`,
		`The origin's addresses come from its A and AAAA records, ` +
		    "looked up with that record through the validating " +
		    "resolver. " + (o.consent === undefined ?
		    "They have not been looked up yet." : !o.consent.ok ||
		    o.consent.addresses === undefined ?
		    "Without consent, none are used." :
		    o.consent.noAddresses !== undefined ? "None can be used: " +
		    `${o.consent.noAddresses}. Queries get SERVFAIL, with ` +
		    "Extended DNS Error 22 (No Reachable Authority) saying why." :
		    `In use: ${o.consent.addresses.join(", ")}.`),
		...(la.requireAuthenticData ? ["A, AAAA and SVCB records must " +
		    "be authenticated by DNSSEC (the response obtained must have " +
		    "the AD bit set)."] : []),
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
		    ["No counts over time are available just now."] : [
		    "Activity: totals per minute, kept for a week, of queries " +
		    "received over DoH, of those that came as TLS 1.3 early data " +
		    "(0-RTT), and of queries sent to the origin with the " +
		    "TCP " +
		    "connections they went over. No client addresses and no " +
		    "names asked about are kept. An instance of the Worker may " +
		    "hold back a few queries' counts for a while, so recent " +
		    "figures can be a little low.",
		    ...viewText(o.history)]),
	] };
}

/* Paragraphs shared by both forms. */
function sections(a: About): Section[] {
	const intro = [
		"kereru is a DNS over HTTPS (RFC 8484) lookaside server for " +
		"authoritative DNS. It stands in for ordinary name servers, " +
		"its origins, for resolvers taking part in experiments with " +
		"draft-johani-dnsop-transport-signaling. It forwards each query " +
		"to the origin over DNS over TCP and returns the origin's answer " +
		"unchanged, apart from the message ID and the EDNS options that " +
		"belong to a connection (COOKIE, edns-tcp-keepalive, Padding).",
		"kereru is not a resolver. Names the origin is not authoritative " +
		"for get the origin's own answer, normally REFUSED. kereru is " +
		`written to run in [Cloudflare Workers](${WORKERS}) and is ` +
		`maintained in [GitHub](${REPOSITORY}).`,
	];
	const what: Section = { heading: "Software", paras: intro };
	if (a.broken)
		return [{ heading: "Server Status", paras: [
		    "This server's configuration is invalid, so every query gets " +
		    "SERVFAIL until its operator fixes it.",
		    ...(a.why ? [a.why] : [])] }, what, ...tail(a)];
	const h = a.lookaside;
	if (h === undefined)
		return [what, { heading: "This host", paras: [
		    `${a.host} is not a lookaside name, so DoH queries sent here ` +
		    "get 421 Misdirected Request."] }, ...tail(a)];
	const out: Section[] = [serverStatus(a), what,
	    { heading: "More Information", paras: [] },
	    { heading: "Configuration", level: 3, collapsed: true,
	    paras: [
		"As this server read it, with defaults filled in:",
		configJson(a) ?? "",
		...(a.notices ?? []).filter((n) => n.startsWith(`${a.host}: `))
		    .map((n) => `Note: ${n.slice(a.host.length + 2)}.`),
	    ] },
	    ...(a.origins ?? []).map(originSection),
	    outcomesSection(a), errorsSection(a)];
	if (h.experiments.length > 0)
		out.push({ heading: "Experiments", paras: [
			"Switched on for this lookaside: " +
			h.experiments.join(", ") + ". post-only and get-only " +
			"answer the other method with 405; no-store gives " +
			"answers Cache-Control: no-store instead of a max-age.",
		] });
	return [...out, ...tail(a)];
}

/* The sections every page ends with. */
function tail(a: About): Section[] {
	const out: [string, string[]][] = [];
	out.push(["Data Retention", [
		"Nothing: no queries, answers or addresses are logged or " +
		"stored. A rate limiter counts requests per client, an IPv4 " +
		"address or an IPv6 /64, for a minute, a counter totals " +
		"queries per hour, and pool objects count their connections and queries. The last consent " +
		"verdict for each origin is kept, and dropped a day after it " +
		"lapses. What became of requests is counted per minute, and " +
		"the last few internal errors are kept, without anything " +
		"about the requests. Cloudflare keeps its own aggregate request counts " +
		"for the service, which kereru cannot switch off.",
	]]);
	out.push(["Limits", [
		`${QUERIES_PER_MINUTE} queries a minute per client, an IPv4 ` +
		"address or an IPv6 /64; over that, HTTP 429. Zone transfers (AXFR, IXFR) are refused.",
	]]);
	out.push(["Problems and suggestions", [
		`GitHub issues or pull requests at ${REPOSITORY}, or mail to ` +
		`${a.contact}.`,
	]]);
	return out.map(([heading, paras]) => ({ heading, paras }));
}

/* kereru is the software; the host is the server it is running as. */
const title = (a: About) => `kereru running as ${a.host}`;

export function aboutText(a: About): string {
	const lines = [`# ${title(a)}`, "", `kereru ${VERSION}`, ""];
	for (const { heading, paras, table, level } of sections(a)) {
		lines.push(`${"#".repeat(level ?? 2)} ${heading}`, "");
		if (table !== undefined)
			lines.push(...textTable(table), "");
		for (const p of paras)
			lines.push(p, "");
	}
	return lines.join("\n");
}

/* A Markdown table, for agents and for people reading the text. */
function textTable(t: Table): string[] {
	const row = (c: string[]) => `| ${c.join(" | ")} |`;
	return [row(t.head), row(t.head.map(() => "---")),
	    ...t.rows.map((r) => row(r.cells))];
}

/*
 * Cells keep to one line, but for URLs, which may break after a slash
 * and nowhere else.
 */
function htmlTable(t: Table): string {
	const cell = (c: string, i: number, link?: string, text = c) =>
	    c.startsWith("https://") ? `<td class="url">${(c.match(
	    /https:\/\/[^/]*\/?|[^/]+\/?/g) ?? []).map((p) =>
	    `<span>${esc(p)}</span>`).join("<wbr>")}</td>` :
	    `<td>${i === t.linkColumn && link !== undefined &&
	    c.startsWith(text) ? `<a href="#${esc(link)}">${esc(text)}</a>` +
	    esc(c.slice(text.length)) : esc(c)}</td>`;
	return `<div class="scroll"><table${t.wrap ? ' class="wrap"' : ""}>` +
	    "\n<thead><tr>" + t.head.map((h) =>
	    `<th>${esc(h)}</th>`).join("") + "</tr></thead>\n<tbody>\n" +
	    t.rows.map((r) => "<tr>" + r.cells.map((c, i) =>
	    cell(c, i, r.link, r.linkText)).join("") + "</tr>").join("\n") +
	    "\n</tbody>\n</table></div>\n";
}

/*
 * A paragraph's [text](https://...) as a link in the HTML; the text
 * form keeps it as Markdown. Run on escaped text.
 */
const links = (s: string) => s.replace(
    /\[([^\]]+)\]\((https:\/\/[^)\s"]+)\)/g, '<a href="$2">$1</a>');

const esc = (s: string) => s.replace(/&/g, "&amp;").replace(/</g, "&lt;")
    .replace(/>/g, "&gt;").replace(/"/g, "&quot;");

function sectionHtml(s: Section): string {
	const h = `h${s.level ?? 2}`;
	const id = s.id === undefined ? "" : ` id="${esc(s.id)}"`;
	const heading = `<${h}>${esc(s.heading)}</${h}>`;
	const charts = s.charts !== undefined ? viewCharts(s.charts) + "\n" : "";
	const inner = (s.table !== undefined ? htmlTable(s.table) : "") +
	    (s.chartsLast ? "" : charts) +
	    s.paras.map((p) => p.startsWith("_dns.") || p.startsWith("DoH URL") ||
	    p.startsWith("{") || p.startsWith("Hour ending") ?
	    `<pre>${esc(p)}</pre>` : `<p>${links(esc(p))}</p>`).join("\n") +
	    (s.chartsLast ? "\n" + charts : "");
	return s.collapsed ? `<details${id}>\n<summary>${heading}</summary>\n` +
	    `${inner}\n</details>` : `${heading.replace(`<${h}>`,
	    `<${h}${id}>`)}\n${inner}`;
}

export function aboutHtml(a: About): string {
	const body = sections(a).map(sectionHtml).join("\n");
	return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${esc(title(a))}</title>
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
table { border-collapse: collapse; width: 100%; font-size: 0.9rem; }
th, td { text-align: left; vertical-align: top; padding: 0.3rem 0.5rem;
  border-bottom: 1px solid #8884; white-space: nowrap; }
td.url, table.wrap td { white-space: normal; }
td.url span { white-space: nowrap; }
.scroll { overflow-x: auto; }
details { margin: 0.5rem 0; }
summary { cursor: pointer; }
summary h2, summary h3 { display: inline; }
footer { margin-top: 2rem; font-size: 0.85rem; opacity: 0.7; }
</style>
</head>
<body>
<h1>${esc(title(a))}</h1>
${body}
<footer>kereru ${VERSION}. <a href="${REPOSITORY}">Source</a>.</footer>
</body>
</html>
`;
}
