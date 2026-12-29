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
 * Sending a query to the origin and checking what comes back (design,
 * steps 4 and 5): option A, one TCP connection per query.
 */

import type { Address, Lookaside } from "./config.ts";
import { ORIGIN_CONNECTIONS, ORIGIN_TIMEOUT_MS, ORIGIN_TRIES } from
    "./limits.ts";
import { HEADER, id, isResponse, opcode, qdcount, questionBytes, rcode,
    sameQuestion, setId } from "./msg.ts";
import type { Transport } from "./transport.ts";

export class OriginError extends Error {
	constructor(message: string) {
		super(message);
		this.name = "OriginError";
	}
}

/* The origin's connection limit is reached (lease.ts). */
export class RateLimited extends Error {
	constructor(message: string) {
		super(message);
		this.name = "RateLimited";
	}
}

/*
 * Asked before each connection is opened: resolves to false if the
 * origin's connection limit is reached. The default admits everything.
 */
export type Admit = () => Promise<boolean>;

/*
 * Connections open, or about to be, from this isolate to each origin,
 * so that a slow origin holds up no queries but its own.
 */
const open = new Map<string, number>();

export function openConnections(origin: string): number {
	return open.get(origin) ?? 0;
}

/*
 * Whether an answer belongs to the query sent: QR set, the same ID and
 * opcode, and the same question. An origin may answer a
 * query it could not handle with an error and no question; that is
 * accepted too.
 */
export function matches(sent: Uint8Array, got: Uint8Array): string | null {
	if (got.length < HEADER)
		return `answer of ${got.length} octets`;
	if (!isResponse(got))
		return "answer has QR clear";
	if (id(got) !== id(sent))
		return "answer has the wrong ID";
	if (opcode(got) !== opcode(sent))
		return "answer has the wrong opcode";
	const q = questionBytes(sent);
	if (q === undefined)
		return null;
	if (qdcount(got) === 0 && rcode(got) !== 0)
		return null;
	if (qdcount(got) !== 1 || !sameQuestion(sent, got))
		return "answer has a different question";
	return null;
}

function shuffled(a: Address[], t: Transport): Address[] {
	const out = a.slice();
	for (let i = out.length - 1; i > 0; i--) {
		const j = t.random16() % (i + 1);
		[out[i], out[j]] = [out[j], out[i]];
	}
	return out;
}

/*
 * Sends a query to one origin address and resolves to an answer that
 * matches it, with whatever ID it was sent with; throws RateLimited if
 * the origin's connection limit is reached, OriginError otherwise.
 */
export type Send = (a: Address, query: Uint8Array) => Promise<Uint8Array>;

/* Option A: a new connection to the origin for every query. */
export function perQuery(t: Transport, origin: string, admit: Admit = async () => true,
    onConnect: () => void = () => {}): Send {
	return async (a, query) => {
		if (openConnections(origin) >= ORIGIN_CONNECTIONS)
			throw new OriginError("too many origin connections");
		const sent = setId(query, t.random16());
		let got: Uint8Array;
		/* Counted before anything is awaited: others are checking too. */
		open.set(origin, openConnections(origin) + 1);
		try {
			if (!(await admit()))
				throw new RateLimited("the origin's connection limit " +
				    "is reached");
			onConnect();
			try {
				got = await t.tcp(a.address, a.port, sent,
				    ORIGIN_TIMEOUT_MS);
			} catch (e) {
				throw new OriginError(e instanceof Error ? e.message :
				    String(e));
			}
		} finally {
			const n = openConnections(origin) - 1;
			if (n > 0)
				open.set(origin, n);
			else
				open.delete(origin);
		}
		const bad = matches(sent, got);
		if (bad !== null)
			throw new OriginError(bad);
		return got;
	};
}

/*
 * Asks the origin, trying up to ORIGIN_TRIES of its addresses in random
 * order, each through send. Resolves to the origin's answer, with the
 * ID it was sent with; the caller restores the client's. Throws
 * RateLimited at once if the origin's connection limit is reached, any
 * other error from the limiter at once too, and OriginError if no
 * address gave a good answer.
 */
export async function forward(t: Transport, la: Lookaside,
    query: Uint8Array, send: Send = perQuery(t, la.origin)): Promise<Uint8Array> {
	const tries = shuffled(la.addresses, t).slice(0, ORIGIN_TRIES);
	const why: string[] = [];
	for (const a of tries) {
		try {
			return await send(a, query);
		} catch (e) {
			/* RateLimited, or the limiter unreachable: not this address. */
			if (!(e instanceof OriginError))
				throw e;
			why.push(e instanceof Error ? e.message : String(e));
		}
	}
	throw new OriginError(why.join("; "));
}
