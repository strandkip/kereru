# kereru: context for agents

Read the [Strandkip conventions](https://github.com/strandkip/conventions)
first. This file covers what is specific to kereru. The design is in
[docs/decisions/0002-design.md](docs/decisions/0002-design.md); read it
before changing behaviour.

## What it is for

A DoH lookaside server for experiments with
draft-johani-dnsop-transport-signaling ("OOTS"), an individual draft
whose authors are open to changes. kereru is a way to try ideas for the
draft, so findings about the draft belong in the design's "Ideas for
the draft" section. The maintainer works on DNS for a living: get
flags, RCODEs, EDNS and padding right to the RFC.

## Layout

- `src/msg.ts`: the message code: walking a message, finding the
  question and the OPT record, removing hop-by-hop options, padding,
  answers kereru makes itself, TTLs, SVCB.
- `src/config.ts`: the KERERU_CONFIG variable (JSON, or text from a
  secret), checked strictly.
- `src/consent.ts`: the `_dns` SVCB check and its cache.
- `src/origin.ts`: forwarding to the origin and checking the answer
  (option A, one connection per query).
- `src/lease.ts`: the per-origin connection limit's token windows.
- `src/pool.ts`: option B, the pool of pipelined sessions to one
  origin address. It knows nothing of Workers: `counter.ts` runs it in
  a Durable Object with `net.ts`'s socket, and the tests with a fake
  socket and clock.
- `src/history.ts`: counts over time: batching, views, the text table
  and the SVG charts. The History object in `counter.ts` stores them.
- `src/app.ts`: HTTP: DoH, the pages, the limits, the order of checks,
  and what became of each request (`outcome`).
- `src/errors.ts`: noting errors for the page's Recent Errors; the
  Errors object in `counter.ts` keeps the last 20.
- `src/page.ts`: the description, HTML and text.
- `src/net.ts`: the Workers transport, the only file that imports
  `cloudflare:sockets`. `src/counter.ts`: the Durable Objects, the only
  file that imports `cloudflare:workers`. The tests load neither.
- `src/cloudflare.ts`: Cloudflare's prefixes, copied from korimako's
  registry; no origin may be in them.
- `test/helpers.ts`: building messages by hand, and a fake network.

## Rules learnt so far

- Pass the origin's bytes through. The only changes to an answer are
  the ID, the three hop-by-hop options and padding. kereru builds an
  answer itself only for: no consent (REFUSED, EDE 18), zone transfers
  (REFUSED, EDE 18), the origin failing (SERVFAIL), no usable origin
  address (SERVFAIL, EDE 22), the hourly ceiling
  (SERVFAIL, EDE 23), a broken configuration (SERVFAIL). Anything else
  the origin judges, malformed queries included.
- Limits that say "slow down" are HTTP 429, not DNS answers (Joe, 5
  December 2026): resolvers must not cache them or hold them against
  the name server. The per-origin limit counts connections, not
  queries, since the origin controls queries on its own connections.
- Fail closed where a check protects someone else: no consent if the
  resolver cannot be reached; 503 if the per-origin limiter cannot be.
  The hourly ceiling fails closed too, though it protects only the
  bill: SERVFAIL with EDE 23 for a minute when its counter cannot be
  reached (Joe, 12 December 2026, issue 19).
- Everything from the network is hostile. Functions in `msg.ts` that
  read throw only `MessageError`; the ones that edit never throw and
  return the input unchanged when they cannot walk it. The fuzzer holds
  them to that, and found that a non-UTF-8 dohpath escaped as another
  error.
- From korimako: `connect()` cannot reach Cloudflare's own addresses,
  and Workers send no UDP. A stateless Worker cannot share a socket
  between requests, so pipelining to origins needs a Durable Object
  (option B in the design). A socket opened in one call to an object
  served later calls, under wrangler dev and then in production
  (7 December 2026: 12 queries in two bursts on one session per
  address).
- An error kereru catches and carries on from is noted with
  `st.notes.note(where, e, now)`, `where` a fixed phrase, so that it
  reaches the page's Recent Errors (Joe, 16 December 2026). Never put
  anything from the request into a note or an error message.
- In the pool, a session is in the list before the limiter is asked,
  so that queries arriving together wait for one connection rather
  than each open their own. A test holds it to that.
- The tests run under plain Node.js with type stripping: erasable
  TypeScript only (no enums, namespaces or parameter properties), and
  imports name the `.ts` file.
- Counts over time are totals per minute, and only these: queries per
  lookaside name, and origin queries and connections per origin. Never
  store client addresses or query names (Joe, 7 December 2026). Since
  16 December 2026 (Joe agreed), also what became of each DoH request
  to a lookaside name, by the fixed kinds in `OUTCOMES`.
- No runtime dependencies. Development dependencies are pinned exactly.
- No real host names, origin addresses or keys in the repository: the
  configuration is a dashboard variable, kept across deploys by
  `keep_vars` (a JSON variable since 7 December 2026, so that the
  maintainer can read it there).

- Every DoH URL is `/<origin>/dns-query`, the origin in lowercase
  without its final dot, and there is no bare `/dns-query` (Joe, 8
  December 2026): with several origins under one name, a bare path
  would be ambiguous. The configuration lists origins under each
  name's `origins`; experiments belong to the name.

- Origin addresses come from DNS, never the configuration (Joe, 8
  December 2026): A and AAAA, looked up with the `_dns` SVCB through
  the validating resolver, and cached and shared with it.
  `requireAuthenticData` insists on AD for all three. Keys from
  before (`addresses`, `hideAddresses`, `requireValidation`) are
  accepted and ignored, with a note on the page, until the live
  configuration has none; then remove `RETIRED` in `config.ts`.

## Build and test

    make test      # Node.js 22.6 or later, nothing else
    npm ci && make check

When adding tests, break the code on purpose and check that they
notice; a mutant that loops for ever (a compression-pointer check
weakened) shows as a hang, not a failure.

## Review

`.github/workflows/review.yml` has Lumo review each pull request once,
when it is opened or marked ready, as strandkip/conventions decision
0011 describes. Check each finding against the code and answer it by
number before changing anything; add the label `review` to ask again.
Once every finding is answered, add the label `answered`: Lumo then
checks the answers against the code, once, and labels the pull
request `consensus` or `no-consensus` (decision 0012).
