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
 * Checks a configuration file as the Worker would, and says what is
 * wrong with it, since the Worker itself only says that it is broken.
 * usage: node --experimental-strip-types tools/check-config.ts FILE
 */

import { readFileSync } from "node:fs";
import { parseConfig } from "../src/config.ts";

const file = process.argv[2];
if (file === undefined) {
	process.stderr.write("usage: check-config FILE\n");
	process.exit(2);
}
try {
	const c = parseConfig(readFileSync(file, "utf8"));
	for (const h of c.lookaside.values())
		for (const la of h.origins.values())
			process.stdout.write(`https://${la.host}${la.dohpath}: ` +
			    `stands in for ${la.origin}, at its A and AAAA ` +
			    "addresses" + (la.requireAuthenticData ?
			    ", authenticated by DNSSEC" : "") + "\n");
	for (const n of c.notices)
		process.stdout.write(`note: ${n}\n`);
} catch (e) {
	process.stderr.write(`${file}: ${(e as Error).message}\n`);
	process.exit(1);
}
