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
 * Errors worth a look, kept so that the page can show the last few:
 * when, where in kereru, and the error's class and message. Nothing
 * about the request is kept: no client address, no query name. The
 * messages are kereru's own or the platform's, cut short.
 */

export const RECENT_ERRORS = 20;
/* An isolate reports what it has noted at most this often. */
export const ERRORS_FLUSH_MS = 10_000;
const MAX_TEXT = 300;

export interface ErrorNote {
	at: number;		/* milliseconds */
	where: string;		/* the part of kereru, a fixed phrase */
	what: string;		/* the error's class and message */
}

export function isErrorNote(n: unknown): n is ErrorNote {
	const o = n as ErrorNote;
	return typeof o === "object" && o !== null &&
	    typeof o.at === "number" && typeof o.where === "string" &&
	    o.where.length <= 100 && typeof o.what === "string" &&
	    o.what.length <= MAX_TEXT;
}

/* An error as the page shows it: "TypeError: x", cut short. */
export function describe(e: unknown): string {
	const s = e instanceof Error ? `${e.name}: ${e.message}` :
	    `thrown: ${String(e)}`;
	return s.length > MAX_TEXT ? s.slice(0, MAX_TEXT - 1) + "…" : s;
}

/*
 * What one isolate has noted and not yet reported: at most
 * RECENT_ERRORS, the newest kept, so that a storm of errors costs one
 * report every ERRORS_FLUSH_MS, not one a request.
 */
export class Notes {
	private notes: ErrorNote[] = [];
	private last = -Infinity;

	note(where: string, e: unknown, now: number): void {
		this.notes.push({ at: now, where, what: describe(e) });
		if (this.notes.length > RECENT_ERRORS)
			this.notes.shift();
	}

	/*
	 * Notes that could not be reported go back, ahead of any noted
	 * since, to go with the next report; the newest are kept.
	 */
	restore(notes: ErrorNote[]): void {
		this.notes = [...notes, ...this.notes].slice(-RECENT_ERRORS);
	}

	take(now: number): ErrorNote[] | undefined {
		if (this.notes.length === 0 || now - this.last < ERRORS_FLUSH_MS)
			return undefined;
		const out = this.notes;
		this.notes = [];
		this.last = now;
		return out;
	}
}
