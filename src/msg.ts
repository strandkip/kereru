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
 * DNS messages at the level kereru needs: enough to find the question
 * and the OPT record, to change EDNS options that belong to a hop, to
 * build the few answers kereru makes itself, and to read TTLs and SVCB
 * records. Everything else passes through as the bytes it arrived as.
 *
 * Every read is bounds-checked. Functions that look inside a message
 * throw only MessageError; callers decide what a malformed message
 * means.
 */

export class MessageError extends Error {
	constructor(message: string) {
		super(message);
		this.name = "MessageError";
	}
}

export const HEADER = 12;
export const MAX_MESSAGE = 65535;

/* RR types, classes and EDNS option codes used here. */
export const T_A = 1;
export const T_CNAME = 5;
export const T_SOA = 6;
export const T_AAAA = 28;
export const T_OPT = 41;
export const T_SVCB = 64;
export const T_IXFR = 251;
export const T_AXFR = 252;
export const C_IN = 1;
export const O_COOKIE = 10;		/* RFC 7873 */
export const O_KEEPALIVE = 11;		/* RFC 7828 */
export const O_PADDING = 12;		/* RFC 7830 */
export const O_EDE = 15;		/* RFC 8914 */

/* Options that describe a connection, not a query (design, step 3). */
export const HOP_BY_HOP = [O_COOKIE, O_KEEPALIVE, O_PADDING];

export const RCODE_SERVFAIL = 2;
export const RCODE_REFUSED = 5;

/* Extended DNS Error codes, RFC 8914 section 4. */
export const EDE_PROHIBITED = 18;
export const EDE_NO_REACHABLE_AUTHORITY = 22;
export const EDE_NETWORK_ERROR = 23;

/* RFC 8467 section 4.1: pad responses to a multiple of 468 octets. */
export const RESPONSE_BLOCK = 468;

const u16 = (b: Uint8Array, o: number) => (b[o] << 8) | b[o + 1];
const u32 = (b: Uint8Array, o: number) =>
    ((b[o] << 24) | (b[o + 1] << 16) | (b[o + 2] << 8) | b[o + 3]) >>> 0;

function need(b: Uint8Array, o: number, n: number): void {
	if (o + n > b.length)
		throw new MessageError(`message ends at ${b.length}, ` +
		    `needed ${o + n}`);
}

export function id(b: Uint8Array): number {
	need(b, 0, 2);
	return u16(b, 0);
}

export function setId(b: Uint8Array, v: number): Uint8Array {
	const out = b.slice();
	out[0] = v >> 8;
	out[1] = v & 0xff;
	return out;
}

export const isResponse = (b: Uint8Array) => (b[2] & 0x80) !== 0;
export const opcode = (b: Uint8Array) => (b[2] >> 3) & 0x0f;
export const rcode = (b: Uint8Array) => b[3] & 0x0f;
export const qdcount = (b: Uint8Array) => u16(b, 4);
export const adBit = (b: Uint8Array) => (b[3] & 0x20) !== 0;

/*
 * Skips a name, compressed or not, and returns the offset after it. A
 * pointer must point strictly backwards, which rules out loops.
 */
export function skipName(b: Uint8Array, o: number): number {
	const start = o;
	let total = 1;
	for (;;) {
		need(b, o, 1);
		const len = b[o];
		if (len === 0)
			return o + 1;
		if ((len & 0xc0) === 0xc0) {
			need(b, o, 2);
			if ((u16(b, o) & 0x3fff) >= start)
				throw new MessageError("forward compression pointer");
			return o + 2;
		}
		if ((len & 0xc0) !== 0)
			throw new MessageError(`unknown label type ${len >> 6}`);
		total += len + 1;
		if (total > 255)
			throw new MessageError("name longer than 255 octets");
		need(b, o + 1, len);
		o += len + 1;
	}
}

/*
 * Reads a name into lowercase presentation-ish form for comparison:
 * labels joined with dots, ending in a dot. Labels holding a dot or a
 * byte outside printable ASCII are escaped as \DDD, so that no two
 * names compare equal unless they are.
 */
export function readName(b: Uint8Array, o: number): string {
	const labels: string[] = [];
	let total = 1;
	let pos = o;
	let limit = o;		/* pointers must go below this */
	for (let hops = 0; ; hops++) {
		need(b, pos, 1);
		const len = b[pos];
		if (len === 0)
			break;
		if ((len & 0xc0) === 0xc0) {
			need(b, pos, 2);
			const to = u16(b, pos) & 0x3fff;
			if (to >= limit)
				throw new MessageError("forward compression pointer");
			limit = to;
			pos = to;
			continue;
		}
		if ((len & 0xc0) !== 0)
			throw new MessageError(`unknown label type ${len >> 6}`);
		total += len + 1;
		if (total > 255)
			throw new MessageError("name longer than 255 octets");
		need(b, pos + 1, len);
		let s = "";
		for (const c of b.subarray(pos + 1, pos + 1 + len)) {
			const l = c >= 0x41 && c <= 0x5a ? c + 32 : c;
			s += l > 0x20 && l < 0x7f && l !== 0x2e && l !== 0x5c ?
			    String.fromCharCode(l) :
			    "\\" + String(l).padStart(3, "0");
		}
		labels.push(s);
		pos += len + 1;
	}
	return labels.join(".") + ".";
}

/* A name in presentation form, lowercased, with its final dot. */
export function canonicalName(n: string): string {
	const s = n.toLowerCase();
	return s.endsWith(".") ? s : s + ".";
}

export interface Rr {
	start: number;		/* where the owner name begins */
	type: number;
	class: number;
	ttl: number;
	rdata: number;		/* where the RDATA begins */
	rdlength: number;
	section: number;	/* 1 answer, 2 authority, 3 additional */
}

export interface Layout {
	/* The question section's bytes, [12, questionEnd), if QDCOUNT is 1. */
	questionEnd: number;
	qtype?: number;
	qclass?: number;
	rrs: Rr[];
	/* The single OPT record, if there is exactly one in the additional
	 * section; undefined if there is none or more than one. */
	opt?: Rr;
	optCount: number;
}

/* Walks a whole message. Throws MessageError if it does not add up. */
export function layout(b: Uint8Array): Layout {
	need(b, 0, HEADER);
	const counts = [u16(b, 4), u16(b, 6), u16(b, 8), u16(b, 10)];
	let o = HEADER;
	let qtype: number | undefined, qclass: number | undefined;
	for (let i = 0; i < counts[0]; i++) {
		o = skipName(b, o);
		need(b, o, 4);
		if (i === 0) {
			qtype = u16(b, o);
			qclass = u16(b, o + 2);
		}
		o += 4;
	}
	const questionEnd = o;
	const rrs: Rr[] = [];
	let opt: Rr | undefined;
	let optCount = 0;
	for (let s = 1; s <= 3; s++) {
		for (let i = 0; i < counts[s]; i++) {
			const start = o;
			o = skipName(b, o);
			need(b, o, 10);
			const rr: Rr = {
				start,
				type: u16(b, o),
				class: u16(b, o + 2),
				ttl: u32(b, o + 4),
				rdlength: u16(b, o + 8),
				rdata: o + 10,
				section: s,
			};
			need(b, rr.rdata, rr.rdlength);
			o = rr.rdata + rr.rdlength;
			rrs.push(rr);
			if (rr.type === T_OPT) {
				optCount++;
				opt = s === 3 ? rr : opt;
			}
		}
	}
	if (o !== b.length)
		throw new MessageError(`${b.length - o} octets after the ` +
		    "last record");
	return {
		questionEnd: counts[0] === 1 ? questionEnd : HEADER,
		qtype: counts[0] === 1 ? qtype : undefined,
		qclass: counts[0] === 1 ? qclass : undefined,
		rrs,
		opt: optCount === 1 ? opt : undefined,
		optCount,
	};
}

export interface Option {
	code: number;
	data: Uint8Array;
}

/* The options in an OPT record's RDATA. */
export function options(b: Uint8Array, opt: Rr): Option[] {
	const out: Option[] = [];
	let o = opt.rdata;
	const end = opt.rdata + opt.rdlength;
	while (o < end) {
		if (o + 4 > end)
			throw new MessageError("truncated EDNS option header");
		const code = u16(b, o), len = u16(b, o + 2);
		if (o + 4 + len > end)
			throw new MessageError(`EDNS option ${code} overruns ` +
			    "its record");
		out.push({ code, data: b.subarray(o + 4, o + 4 + len) });
		o += 4 + len;
	}
	return out;
}

function encodeOptions(opts: Option[]): Uint8Array {
	let n = 0;
	for (const x of opts)
		n += 4 + x.data.length;
	const out = new Uint8Array(n);
	let o = 0;
	for (const x of opts) {
		out[o] = x.code >> 8;
		out[o + 1] = x.code & 0xff;
		out[o + 2] = x.data.length >> 8;
		out[o + 3] = x.data.length & 0xff;
		out.set(x.data, o + 4);
		o += 4 + x.data.length;
	}
	return out;
}

/* Replaces the OPT record's RDATA, keeping everything else. */
function withOptRdata(b: Uint8Array, opt: Rr, rdata: Uint8Array):
    Uint8Array {
	const before = b.subarray(0, opt.rdata - 2);
	const after = b.subarray(opt.rdata + opt.rdlength);
	const out = new Uint8Array(before.length + 2 + rdata.length +
	    after.length);
	out.set(before);
	out[before.length] = rdata.length >> 8;
	out[before.length + 1] = rdata.length & 0xff;
	out.set(rdata, before.length + 2);
	out.set(after, before.length + 2 + rdata.length);
	return out;
}

export interface Edited {
	message: Uint8Array;
	/* Whether the message carried the Padding option before. */
	padding: boolean;
}

/*
 * Removes the hop-by-hop options from the message's OPT record. A
 * message that cannot be walked, or that has no OPT or several, or
 * whose options do not add up, is returned unchanged: it goes on as it
 * came, and the origin answers it as it sees fit.
 */
export function stripHopByHop(b: Uint8Array): Edited {
	let l: Layout;
	try {
		l = layout(b);
	} catch {
		return { message: b, padding: false };
	}
	if (l.opt === undefined)
		return { message: b, padding: false };
	let opts: Option[];
	try {
		opts = options(b, l.opt);
	} catch {
		return { message: b, padding: false };
	}
	const padding = opts.some((x) => x.code === O_PADDING);
	const kept = opts.filter((x) => !HOP_BY_HOP.includes(x.code));
	if (kept.length === opts.length)
		return { message: b, padding };
	return { message: withOptRdata(b, l.opt, encodeOptions(kept)),
	    padding };
}

/*
 * Adds a Padding option so that the whole message is a multiple of
 * RESPONSE_BLOCK octets. A message without a single OPT record, or one
 * that would grow past MAX_MESSAGE, is returned unchanged.
 */
export function pad(b: Uint8Array, block = RESPONSE_BLOCK): Uint8Array {
	let l: Layout;
	let opts: Option[];
	try {
		l = layout(b);
		if (l.opt === undefined)
			return b;
		opts = options(b, l.opt);
	} catch {
		return b;
	}
	const bare = b.length + 4;
	const want = Math.ceil(bare / block) * block;
	if (want > MAX_MESSAGE)
		return b;
	opts.push({ code: O_PADDING, data: new Uint8Array(want - bare) });
	return withOptRdata(b, l.opt, encodeOptions(opts));
}

/*
 * The smallest TTL in the answer and authority sections, for HTTP
 * caching (RFC 8484 section 5.1). For an SOA in the authority section,
 * its MINIMUM counts too, as negative caching uses the smaller of the
 * two (RFC 2308 section 5). Zero if there is nothing to go on.
 */
export function minTtl(b: Uint8Array): number {
	let l: Layout;
	try {
		l = layout(b);
	} catch {
		return 0;
	}
	let min = Infinity;
	for (const rr of l.rrs) {
		if (rr.section === 3)
			continue;
		min = Math.min(min, rr.ttl);
		if (rr.type === T_SOA && rr.section === 2) {
			try {
				let o = skipName(b, rr.rdata);
				o = skipName(b, o);
				need(b, o, 20);
				min = Math.min(min, u32(b, o + 16));
			} catch {
				return 0;
			}
		}
	}
	/* TTLs with the top bit set are treated as zero (RFC 2181 8). */
	return min === Infinity || min > 0x7fffffff ? 0 : min;
}

export interface LocalAnswer {
	rcode: number;
	ede?: { code: number; text?: string };
}

/*
 * An answer kereru makes itself, for a query it will not forward or
 * could not get answered: the query's ID, opcode, RD and question (if
 * it has exactly one that can be read), AA and RA clear, and an OPT
 * record only if the query had one, carrying the EDE if any, and
 * Padding if the query asked for it.
 */
export function localAnswer(q: Uint8Array, a: LocalAnswer): Uint8Array {
	let question = new Uint8Array(0);
	let edns = false, padding = false, doBit = false;
	try {
		const l = layout(q);
		question = q.slice(HEADER, l.questionEnd);
		if (l.opt !== undefined) {
			edns = true;
			/* The flags are the TTL's last two octets. */
			doBit = (q[l.opt.rdata - 4] & 0x80) !== 0;
			padding = options(q, l.opt).some((x) =>
			    x.code === O_PADDING);
		}
	} catch {
		/* Unreadable beyond the header: answer with the header alone. */
	}
	const opts: Option[] = [];
	if (edns && a.ede !== undefined) {
		const text = new TextEncoder().encode(a.ede.text ?? "");
		const data = new Uint8Array(2 + text.length);
		data[0] = a.ede.code >> 8;
		data[1] = a.ede.code & 0xff;
		data.set(text, 2);
		opts.push({ code: O_EDE, data });
	}
	const rdata = encodeOptions(opts);
	const optRr = edns ? Uint8Array.from([
		0,			/* root */
		0, T_OPT,
		0x04, 0xd0,		/* 1232, the usual size today */
		0, 0,			/* extended RCODE, version 0 */
		doBit ? 0x80 : 0, 0,
		rdata.length >> 8, rdata.length & 0xff,
	]) : new Uint8Array(0);
	const out = new Uint8Array(HEADER + question.length + optRr.length +
	    (edns ? rdata.length : 0));
	need(q, 0, 4);
	out[0] = q[0];
	out[1] = q[1];
	out[2] = 0x80 | (q[2] & 0x78) | (q[2] & 0x01);	/* QR, opcode, RD */
	out[3] = a.rcode & 0x0f;
	out[5] = question.length > 0 ? 1 : 0;
	out[11] = edns ? 1 : 0;
	out.set(question, HEADER);
	out.set(optRr, HEADER + question.length);
	if (edns)
		out.set(rdata, HEADER + question.length + optRr.length);
	return padding ? pad(out) : out;
}

/* The question section's bytes, if the message has exactly one. */
export function questionBytes(b: Uint8Array): Uint8Array | undefined {
	try {
		const l = layout(b);
		return l.questionEnd > HEADER ? b.subarray(HEADER, l.questionEnd) :
		    undefined;
	} catch {
		return undefined;
	}
}

/*
 * The type the question asks for, if the message has exactly one,
 * whatever follows it: a name server may answer a query that has
 * octets after its last record, so a check on the type must not be
 * put off by them.
 */
export function questionType(b: Uint8Array): number | undefined {
	try {
		if (qdcount(b) !== 1)
			return undefined;
		return u16(b, skipName(b, HEADER));
	} catch {
		return undefined;
	}
}

/*
 * Whether an answer's question is the one sent. Byte for byte will do
 * unless the query's name was compressed, which a name server may
 * undo when it repeats the question: then the names are compared.
 */
export function sameQuestion(sent: Uint8Array, got: Uint8Array): boolean {
	try {
		const s = skipName(sent, HEADER), g = skipName(got, HEADER);
		if (s + 4 > sent.length || g + 4 > got.length)
			return false;
		for (let i = 0; i < 4; i++)
			if (sent[s + i] !== got[g + i])
				return false;
		if (s !== g)
			return readName(sent, HEADER) === readName(got, HEADER);
		for (let i = HEADER; i < s; i++)
			if (sent[i] !== got[i])
				return false;
		return true;
	} catch {
		return false;
	}
}

/* A query for one name and type, RD clear, with EDNS and the DO bit. */
export function buildQuery(name: string, type: number, qid: number,
    rd = true): Uint8Array {
	const labels = canonicalName(name).split(".").slice(0, -1);
	const enc = new TextEncoder();
	const parts: number[] = [];
	for (const l of labels) {
		const b = enc.encode(l);
		if (b.length === 0 || b.length > 63)
			throw new MessageError(`bad label in ${name}`);
		parts.push(b.length, ...b);
	}
	parts.push(0);
	if (parts.length > 255)
		throw new MessageError(`${name} is too long`);
	return Uint8Array.from([
		qid >> 8, qid & 0xff, rd ? 0x01 : 0x00, 0x00,
		0, 1, 0, 0, 0, 0, 0, 1,
		...parts, type >> 8, type & 0xff, 0, C_IN,
		0, 0, T_OPT, 0x04, 0xd0, 0, 0, 0x80, 0, 0, 0,
	]);
}

export interface Svcb {
	owner: string;
	ttl: number;
	priority: number;
	target: string;
	alpn: string[];
	dohpath?: string;
}

/*
 * The SVCB records in the answer section (RFC 9460 section 2.2). The
 * target is never compressed (RFC 9460 section 2.2), so it is read as
 * a plain name; a record whose RDATA does not add up throws.
 */
export function svcbAnswers(b: Uint8Array): Svcb[] {
	const l = layout(b);
	const out: Svcb[] = [];
	for (const rr of l.rrs) {
		if (rr.section !== 1 || rr.type !== T_SVCB || rr.class !== C_IN)
			continue;
		const end = rr.rdata + rr.rdlength;
		const rd = b.subarray(0, end);
		need(rd, rr.rdata, 2);
		const priority = u16(rd, rr.rdata);
		let o = rr.rdata + 2;
		for (let p = o; ; ) {
			need(rd, p, 1);
			if ((rd[p] & 0xc0) !== 0)
				throw new MessageError("compressed SVCB target");
			if (rd[p] === 0)
				break;
			p += rd[p] + 1;
		}
		const target = readName(rd, o);
		o = skipName(rd, o);
		const svcb: Svcb = { owner: readName(b, rr.start), ttl: rr.ttl,
		    priority, target, alpn: [] };
		while (o < end) {
			need(rd, o, 4);
			const key = u16(rd, o), len = u16(rd, o + 2);
			need(rd, o + 4, len);
			const v = rd.subarray(o + 4, o + 4 + len);
			if (key === 1) {	/* alpn */
				for (let i = 0; i < v.length; ) {
					const n = v[i];
					if (n === 0 || i + 1 + n > v.length)
						throw new MessageError("bad alpn");
					svcb.alpn.push(new TextDecoder().decode(
					    v.subarray(i + 1, i + 1 + n)));
					i += 1 + n;
				}
			} else if (key === 7) {	/* dohpath, RFC 9461 */
				try {
					svcb.dohpath = new TextDecoder("utf-8",
					    { fatal: true, ignoreBOM: false }).decode(v);
				} catch {
					throw new MessageError("dohpath is not UTF-8");
				}
			}
			o += 4 + len;
		}
		out.push(svcb);
	}
	return out;
}

/*
 * The addresses (A or AAAA, by type) at owner in the answer section,
 * following a CNAME chain from it, as a resolver gives it, for up to
 * MAX_CNAMES links; with each record's TTL, and the CNAMEs' TTLs
 * folded in. A record whose RDATA is the wrong length throws.
 */
const MAX_CNAMES = 8;

export function addressAnswers(b: Uint8Array, owner: string, type: number):
    { address: Uint8Array; ttl: number }[] {
	const l = layout(b);
	const an = l.rrs.filter((rr) => rr.section === 1 && rr.class === C_IN);
	let name = canonicalName(owner), ttl = Infinity;
	for (let hop = 0; hop <= MAX_CNAMES; hop++) {
		const at = an.filter((rr) => readName(b, rr.start) === name);
		const cname = at.find((rr) => rr.type === T_CNAME);
		if (cname === undefined) {
			const want = type === T_A ? 4 : 16;
			return at.filter((rr) => rr.type === type).map((rr) => {
				if (rr.rdlength !== want)
					throw new MessageError("bad address length");
				return { address: b.slice(rr.rdata, rr.rdata + want),
				    ttl: Math.min(ttl, rr.ttl) };
			});
		}
		ttl = Math.min(ttl, cname.ttl);
		name = readName(b, cname.rdata);
	}
	throw new MessageError("CNAME chain too long");
}

/*
 * Adds an empty edns-tcp-keepalive option (RFC 7828 section 3.1), so
 * that the origin says how long it keeps idle connections. Only to a
 * message with a single OPT record: kereru does not add EDNS to a
 * query that had none. Anything it cannot walk is returned unchanged.
 */
export function addKeepalive(b: Uint8Array): Uint8Array {
	if (b.length + 4 > MAX_MESSAGE)
		return b;
	try {
		const l = layout(b);
		if (l.opt === undefined)
			return b;
		const opts = options(b, l.opt);
		if (opts.some((x) => x.code === O_KEEPALIVE))
			return b;
		opts.push({ code: O_KEEPALIVE, data: new Uint8Array(0) });
		return withOptRdata(b, l.opt, encodeOptions(opts));
	} catch {
		return b;
	}
}

/*
 * The idle timeout an answer's edns-tcp-keepalive option gives, in
 * milliseconds (the option counts units of 100 ms), or undefined if it
 * gives none.
 */
export function keepaliveMs(b: Uint8Array): number | undefined {
	try {
		const l = layout(b);
		if (l.opt === undefined)
			return undefined;
		const k = options(b, l.opt).find((x) => x.code === O_KEEPALIVE);
		if (k === undefined || k.data.length !== 2)
			return undefined;
		return ((k.data[0] << 8) | k.data[1]) * 100;
	} catch {
		return undefined;
	}
}
