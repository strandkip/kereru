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
 * Counts over time, for the front page: per minute, for each lookaside
 * name and origin, the DoH queries it took; for each origin, the queries sent to
 * it and the TCP connections they went over. Totals only: never a
 * client's address, never a name asked about (Joe, 7 December 2026).
 * The History object (counter.ts) keeps them for a week; this file
 * holds what the tests can reach: the batching, the views and the
 * pictures.
 */

export const HISTORY_DAYS = 7;
/* Report a batch at least this often, or once it holds this many. */
export const FLUSH_MS = 1_000;
export const FLUSH_COUNT = 100;

/* One series' counts for one minute (or a bucket of minutes). */
export interface Counts {
	queries: number;	/* DoH queries taken (lookaside series) */
	earlyData: number;	/* of those, sent as TLS 1.3 early data */
	originQueries: number;	/* queries sent to the origin, retries too */
	connections: number;	/* TCP connections opened to the origin */
}

export interface Row extends Counts {
	series: string;		/* "lookaside:HOST/KEY" or "origin:NAME" */
	minute: number;		/* minutes since the epoch */
}

export const lookasideSeries = (host: string, key: string) =>
    `lookaside:${host}/${key}`;
/*
 * The name before origins were named in the path (8 December 2026).
 * A name with one origin reads its rows too, so that queries received
 * and queries sent cover the same time. Remove once they have been
 * pruned, after 15 December 2026.
 */
export const oldLookasideSeries = (host: string) => `lookaside:${host}`;
export const originSeries = (origin: string) => `origin:${origin}`;

/*
 * What became of each DoH request to a lookaside name, by kind, counted
 * as queries in a series of its own per name and kind. The kinds are a
 * fixed list, so the series are few; nothing about the request itself
 * is kept.
 */
export const OUTCOMES = {
	"answered": "Answered by the origin",
	"refused-consent": "REFUSED: no consent",
	"refused-transfer": "REFUSED: zone transfer",
	"servfail-origin": "SERVFAIL: the origin did not answer",
	"servfail-address": "SERVFAIL: no usable origin address",
	"servfail-limit": "SERVFAIL: the hourly limit",
	"rate-client": "HTTP 429: the client's rate limit",
	"rate-origin": "HTTP 429: the origin's connection limit",
	"unavailable": "HTTP 503: a limiter cannot be reached",
	"bad-request": "HTTP 4xx: not a DoH query kereru takes",
	"internal-error": "HTTP 500: an internal error",
} as const;
export type Outcome = keyof typeof OUTCOMES;

export const outcomeSeries = (host: string, o: Outcome) =>
    `outcome:${host}:${o}`;

export interface OutcomeTotals {
	label: string;			/* "the last hour" and so on */
	counts: Record<Outcome, number>;
}

/* Each outcome's total for the last hour, day and week. */
export function outcomeTotals(rows: Row[], host: string,
    nowMinute: number): OutcomeTotals[] {
	const spans = [["the last hour", 60], ["the last day", 1440],
	    ["the last week", HISTORY_DAYS * 1440]] as const;
	const out = spans.map(([label]) => ({ label, counts: Object.fromEntries(
	    Object.keys(OUTCOMES).map((k) => [k, 0])) as Record<Outcome,
	    number> }));
	const prefix = `outcome:${host}:`;
	for (const r of rows) {
		const age = nowMinute - r.minute;
		const k = r.series.slice(prefix.length);
		if (!r.series.startsWith(prefix) || !(k in OUTCOMES) || age < 0)
			continue;
		spans.forEach(([, m], i) => {
			if (age < m)
				out[i].counts[k as Outcome] += r.queries;
		});
	}
	return out;
}

const zero = (): Counts => ({ queries: 0, earlyData: 0,
    originQueries: 0, connections: 0 });

/*
 * What one isolate, or one pool object, has counted and not yet
 * reported. take() hands over the rows when a batch is due: once it
 * holds FLUSH_COUNT events, or FLUSH_MS after the last report. Counts
 * an isolate holds when it is evicted are lost; at low rates that is a
 * query or two, which the page owns up to.
 */
export class Batch {
	private rows = new Map<string, Row>();
	private events = 0;
	private last = 0;

	add(series: string, nowMs: number, c: Partial<Counts>): void {
		const minute = Math.floor(nowMs / 60_000);
		const key = `${series} ${minute}`;
		let r = this.rows.get(key);
		if (r === undefined) {
			r = { series, minute, ...zero() };
			this.rows.set(key, r);
		}
		r.queries += c.queries ?? 0;
		r.earlyData += c.earlyData ?? 0;
		r.originQueries += c.originQueries ?? 0;
		r.connections += c.connections ?? 0;
		this.events++;
	}

	take(nowMs: number, force = false): Row[] | undefined {
		if (this.rows.size === 0)
			return undefined;
		if (!force && this.events < FLUSH_COUNT &&
		    nowMs - this.last < FLUSH_MS)
			return undefined;
		const out = [...this.rows.values()];
		this.rows.clear();
		this.events = 0;
		this.last = nowMs;
		return out;
	}

	/* Rows handed over but not stored: put them back for next time. */
	restore(rows: Row[]): void {
		for (const r of rows) {
			const { series, minute, ...c } = r;
			this.add(series, minute * 60_000, c);
		}
	}
}

/* Buckets of minutes, oldest first, and the totals over spans. */
export interface View {
	now: number;		/* the minute the view was made */
	step: number;		/* minutes a bucket */
	lookaside: Counts[];	/* one per bucket, for the last day */
	origin: Counts[];
	totals: { label: string; lookaside: Counts; origin: Counts }[];
}

/*
 * Turns stored rows into a view: the last day in buckets of step
 * minutes, ending with the current minute, and totals for the last
 * hour, day and week. Rows outside the week are ignored.
 */
export function view(rows: Row[], lookaside: string | string[],
    origin: string, nowMinute: number, step = 10): View {
	const las = typeof lookaside === "string" ? [lookaside] : lookaside;
	const n = Math.ceil(1440 / step);
	const first = nowMinute - n * step + 1;
	const la: Counts[] = Array.from({ length: n }, zero);
	const or: Counts[] = Array.from({ length: n }, zero);
	const spans = [["the last hour", 60], ["the last day", 1440],
	    ["the last week", HISTORY_DAYS * 1440]] as const;
	const totals = spans.map(([label]) => ({ label, lookaside: zero(),
	    origin: zero() }));
	for (const r of rows) {
		const age = nowMinute - r.minute;
		if (age < 0 || age >= HISTORY_DAYS * 1440)
			continue;
		const which = las.includes(r.series) ? "lookaside" :
		    r.series === origin ? "origin" : undefined;
		if (which === undefined)
			continue;
		if (r.minute >= first) {
			const b = (which === "lookaside" ? la : or)[
			    Math.floor((r.minute - first) / step)];
			addTo(b, r);
		}
		spans.forEach(([, m], i) => {
			if (age < m)
				addTo(totals[i][which], r);
		});
	}
	return { now: nowMinute, step, lookaside: la, origin: or, totals };
}

/*
 * Several views as one, bucket by bucket, for the whole server: the
 * views are made within moments of each other, so their buckets line
 * up. undefined if there are none.
 */
export function mergeViews(vs: View[]): View | undefined {
	if (vs.length === 0)
		return undefined;
	const sum = (pick: (v: View) => Counts[]) => pick(vs[0]).map((_, i) => {
		const c = zero();
		for (const v of vs)
			if (pick(v)[i] !== undefined)
				addTo(c, pick(v)[i]);
		return c;
	});
	return { now: vs[0].now, step: vs[0].step,
	    lookaside: sum((v) => v.lookaside), origin: sum((v) => v.origin),
	    totals: vs[0].totals.map((t, i) => {
		const la = zero(), or = zero();
		for (const v of vs) {
			addTo(la, v.totals[i].lookaside);
			addTo(or, v.totals[i].origin);
		}
		return { label: t.label, lookaside: la, origin: or };
	    }) };
}

function addTo(a: Counts, b: Counts): void {
	a.queries += b.queries;
	a.earlyData += b.earlyData;
	a.originQueries += b.originQueries;
	a.connections += b.connections;
}

/* Origin queries per connection, to one decimal place; "-" for none. */
export function perConnection(c: Counts): string {
	return c.connections === 0 ? "-" :
	    (Math.round(c.originQueries / c.connections * 10) / 10).toString();
}

const hhmm = (minute: number) => new Date(minute * 60_000).toISOString()
    .slice(11, 16);

/* The view as plain text, for /llms.txt: totals, then hourly rows. */
export function viewText(v: View): string[] {
	const out = v.totals.map((t) => `In ${t.label}: ${t.lookaside.queries} ` +
	    `queries received over DoH, ${t.lookaside.earlyData} of them as ` +
	    `0-RTT early data; ${t.origin.originQueries} sent to ` +
	    `the origin over ${t.origin.connections} connections, ` +
	    `${perConnection(t.origin)} ` +
	    "per connection.");
	const per = Math.max(1, Math.round(60 / v.step));
	const lines = ["Hour ending (UTC)  queries  early data  to origin  " +
	    "connections  per connection"];
	for (let i = per - 1; i < v.lookaside.length; i += per) {
		const la = zero(), or = zero();
		for (let j = i - per + 1; j <= i; j++) {
			addTo(la, v.lookaside[j]);
			addTo(or, v.origin[j]);
		}
		const end = v.now - (v.lookaside.length - 1 - i) * v.step;
		lines.push(`${hhmm(end).padEnd(17)}  ${String(la.queries)
		    .padStart(7)}  ${String(la.earlyData).padStart(10)}  ` +
		    `${String(or.originQueries).padStart(9)}  ` +
		    `${String(or.connections).padStart(11)}  ` +
		    `${perConnection(or).padStart(14)}`);
	}
	out.push(lines.join("\n"));
	return out;
}

const W = 600, H = 120, PAD = 24;

/*
 * A bar chart as inline SVG: no script, nothing fetched, so it passes
 * the page's Content-Security-Policy. Each bar has a title, which
 * browsers show on hover.
 */
export function bars(values: (number | null)[], labels: string[],
    title: string, unit: string): string {
	const max = Math.max(1, ...values.map((v) => v ?? 0));
	const w = (W - PAD) / values.length;
	const rects = values.map((v, i) => {
		if (v === null || v === 0)
			return "";
		const h = Math.max(1, v / max * (H - PAD));
		return `<rect x="${(PAD + i * w).toFixed(1)}" y="` +
		    `${(H - PAD / 2 - h).toFixed(1)}" width="` +
		    `${Math.max(1, w - 1).toFixed(1)}" height="${h.toFixed(1)}">` +
		    `<title>${labels[i]}: ${v} ${unit}</title></rect>`;
	}).join("");
	const axis = [0, Math.floor(values.length / 2), values.length - 1]
	    .map((i) => `<text x="${(PAD + i * w).toFixed(1)}" y="${H - 1}">` +
	    `${labels[i]}</text>`).join("");
	return `<figure><svg viewBox="0 0 ${W} ${H}" role="img" ` +
	    `aria-label="${title}" class="chart">` +
	    `<text x="0" y="12">${max}</text>${rects}${axis}</svg>` +
	    `<figcaption>${title}</figcaption></figure>`;
}

/* The view's two charts, for the HTML page. */
export function viewCharts(v: View): string {
	const labels = v.lookaside.map((_, i) =>
	    hhmm(v.now - (v.lookaside.length - 1 - i) * v.step));
	const q = bars(v.lookaside.map((c) => c.queries), labels,
	    `Queries received over DoH, per ${v.step} minutes, over the last ` +
	    "day (UTC)",
	    "queries");
	const pc = bars(v.origin.map((c) => c.connections === 0 ? null :
	    Math.round(c.originQueries / c.connections * 10) / 10), labels,
	    `Origin queries per TCP connection, per ${v.step} minutes`,
	    "per connection");
	return q + "\n" + pc;
}
