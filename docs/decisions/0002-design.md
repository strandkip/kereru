# kereru: a DoH lookaside for authoritative DNS, on Cloudflare Workers

- **Status:** Accepted (Joe, 5 December 2026); option A built first.
- **Written:** 5 December 2026, revised the same day.

This is shaped to become `docs/decisions/0001-design.md` in its own
repository, with a decision record for TypeScript on Workers copied
from korimako's 0001.

## What it is

A **lookaside server** for experiments with
draft-johani-dnsop-transport-signaling ("OOTS"). The operator of an
authoritative name server publishes SVCB records at `_dns.<ns name>`,
one per encrypted transport, whose target names a separate server that
offers that transport on the name server's behalf. This Worker is that
server, for DoH, and only DoH (Joe, 5 December 2026).

Each lookaside name stands in for **one** port-53 name server, its
origin. The proxy forwards everything it receives to that origin over
plain DNS over TCP, and returns the origin's answer. It keeps no list
of zones: if the origin is not authoritative for a name, the origin
says so (REFUSED), and that answer goes back as it is. To a resolver
the lookaside should be indistinguishable from the origin: same flags,
same RCODEs, same records, same TTLs, same signatures.

It keeps no logs. Anything arriving over HTTPS that is not a DoH query
gets a description of what this is, for people and for programs.

## How resolvers find it

The draft as it stands (-03, 2 November 2026, individual, open to
change) puts SVCB records at `_dns.<ns name>`, returned in the
Additional section when the resolver sends an empty OOTS EDNS option,
or found by asking for them directly. -03 uses `.` as the target (the
name server itself) and an experimental `oots` key carrying weights per
transport, and has little to say about DoH.

The current thinking, one SVCB record per transport with the target as
an optional lookaside server, can already be written with RFC 9461's
keys, which were made for DNS servers and include the DoH path:

```
_dns.ns1.example.org. 3600 IN SVCB 1 ns1-doh.example.net. (
        alpn=h2,h3 dohpath=/ns1.example.org/dns-query{?dns} )
```

`dohpath` is a relative URI template that must contain the `dns`
variable (RFC 9461 section 5); `alpn` comes from RFC 9460. So the DoH
path needs no new work: borrow `dohpath`.

Because the lookaside has its own name and its own addresses, it does
not share an IP address with the name server, unlike RFC 9539 probing.
Because its name is a real host name under a real zone, it carries an
ordinary WebPKI certificate, which the resolver can check against the
SVCB target.

## Why DoH only, and on Workers

DoH is the transport the draft says least about, so it is where a test
lookaside is most useful, and it is the one Workers serve completely:
the edge terminates TLS and QUIC, so HTTP/2 and HTTP/3 come free with
Workers Paid and a custom domain on any plan.

DoT and DoQ are out of scope (Joe, 5 December 2026). For the record,
as checked on 5 December 2026: DoT to a Worker is possible only through
a Spectrum application with a Worker origin (public beta), and Spectrum
terminates TLS for those only with Spectrum Enterprise; DoQ is not
possible, since Workers take no UDP.

Two korimako lessons apply unchanged: `connect()` cannot reach
Cloudflare's own addresses, so **no origin may be hosted on
Cloudflare** (which rules out standing in for Cloudflare's name
servers, and so for strandkip.nl as it is now); and Workers cannot send
UDP, which suits an origin side that is TCP only.

## Consent: the origin must name us

A lookaside serves an origin only while the origin's operator says it
should (Joe, 5 December 2026). The proof is the signal itself: the
SVCB RRset at `_dns.<origin name>` must contain a record whose
TargetName is this lookaside's name, with an `alpn` that includes `h2`
or `h3`, and a `dohpath` that is the path this lookaside serves for that origin.
Without it, every query to that lookaside name gets REFUSED.

This also means nobody can point the proxy at a name server whose
operator has not asked for it, not even the proxy's own operator by
mistake in the configuration.

- **The lookup.** The `_dns` name is usually in a zone the origin does
  not serve (`_dns.ns1.example.org` lives in `example.org`), so the
  proxy cannot simply ask the origin. It asks a validating resolver
  over DoH, as korimako does, with the DO bit set.
- **DNSSEC.** If the answer is validated (AD set), good. If the zone is
  unsigned, the record is accepted, as the draft's opportunistic stance
  would have it; a flag per origin can require AD for anyone
  who wants the stricter rule. A bogus answer (SERVFAIL from a
  validating resolver) counts as no consent.
- **Caching.** The result is kept for the RRset's TTL, held between
  60 seconds and an hour, in each isolate and, since 8 December 2026,
  in one Consent object that every isolate asks before looking the
  record up itself, so that a new isolate takes a verdict another has
  reached and the page shows the latest. The object holds only
  verdicts the Worker reached; if it cannot be reached, the isolate
  looks the record up as before. A lookup that fails (timeout, SERVFAIL) counts as no
  consent and is retried after 60 seconds, so the proxy fails closed
  without hammering the resolver. Withdrawing consent therefore takes
  effect within the record's TTL, at most an hour.
- **The refusal.** REFUSED, with EDE 18 (Prohibited) and EXTRA-TEXT
  saying "no _dns SVCB record at ns1.example.org names this server",
  so that someone setting up an experiment can see what is missing.
  It is the one place where the proxy says it is a proxy, and the only
  time it is useful to.
- **The page.** The front page shows, for each origin under a lookaside name, the
  record to publish and whether it was found at the last check.
- **Origin addresses.** Since the proxy asks a resolver anyway, the
  origin's A and AAAA are looked up with the consent record, from the
  same zone through the same validating resolver, and believed as
  long (Joe, 8 December 2026). The trust is the same: anyone who could
  forge the addresses could forge consent. The baseline is that
  neither answer is bogus, which a validating resolver ensures by
  answering SERVFAIL; `requireAuthenticData` insists on AD as well, for
  all three answers, and replaces `requireValidation`, which only
  covered the consent record and was misnamed, since validation
  succeeds for unsigned data too. Addresses on Cloudflare's prefixes
  or in special-purpose ranges are left out, and at most eight are
  used. With consent but no usable address, a query gets SERVFAIL with
  EDE 22 (No Reachable Authority) saying why. Configured addresses,
  which this draft first had, are gone, and with them other ports and
  hidden addresses; nothing needed either.

## The query path

For every DoH request, once consent is established:

1. **Take the message** from the request (POST body, or GET's `dns`
   parameter, base64url). It must be 12 to 65,535 octets with QR clear;
   otherwise HTTP 400. Nothing else is judged here: opcode, QDCOUNT,
   class, name and type are the origin's to answer, FORMERR and NOTIMP
   included.
2. **The one local refusal: zone transfers.** AXFR and IXFR answers can
   span several messages, which DoH cannot carry in one response, and
   the origin would see Cloudflare's address, not the client's, when
   applying its transfer ACL. So AXFR and IXFR get REFUSED with EDE 18
   (Prohibited), built by the proxy. If the question cannot be parsed,
   the query goes to the origin, which will answer FORMERR.
3. **EDNS, hop by hop.** If there is an OPT record, remove the options
   that belong to the connection, not the query: COOKIE (RFC 7873: a
   server cookie is bound to the client's address, which the origin
   never sees), edns-tcp-keepalive (RFC 7828) and Padding (RFC 7830).
   Everything else is left alone: NSID, ECS, the OOTS option, unknown
   options, the DO bit, the EDNS version (so the origin gives BADVERS
   itself) and the advertised UDP size. A malformed OPT is not mended:
   the query goes as it came, and the origin answers FORMERR.
4. **Forward** to one of the origin's addresses over TCP with a fresh
   random ID (see "Connections to the origin").
5. **Check the answer:** QR set, ID as sent, and the question section
   byte for byte as sent where there was one (0x20 case survives).
   Anything else, a timeout or a closed connection: try the origin's
   next address, at most two tries in all, then SERVFAIL.
6. **Return it** with the client's ID restored, the origin's COOKIE,
   keepalive and Padding removed, and Padding added to a 468-octet
   block (RFC 8467) when the client sent the Padding option. Every
   other octet is the origin's: flags, AA, RCODE, EDE, TTLs, RRSIGs,
   NSEC and NSEC3, compression.

Nothing is validated and nothing is re-signed: DNSSEC passes through
untouched, so the lack of Ed448 in Workers does not matter here.

No caching. An authority's TTLs do not count down, and a cache would
serve old data after a zone change, since the proxy hears no NOTIFY.

### REFUSED, from the right place

Names the origin is not authoritative for get the origin's own answer,
which from nsd, BIND or Knot is REFUSED; RFC 8914 asks such a server to
add EDE 20 (Not Authoritative), and RFC 8906 section 1 asks it to
answer rather than drop. Whether the origin does either is the
origin's business, and the lookaside reproduces it faithfully. The proxy
builds a REFUSED itself only for zone transfers.

### Edge cases worth a test each

- An origin's REFUSED, FORMERR, NOTIMP and BADVERS come back unchanged.
- A query with QDCOUNT 0 (a bare cookie query, say) is forwarded, and
  matched to its answer by ID alone.
- A query whose only option is COOKIE leaves an OPT with no options.
- The origin answers with a different question, a different ID, more
  than one message, or 70,000 octets.
- Origins on non-standard ports are allowed (port 53, or 1024 up, as in
  korimako, so the proxy cannot be pointed at other services).

## What clients see over HTTPS

### DoH (RFC 8484)

- `/<origin>/dns-query`, the origin in lowercase without its final
  dot, GET with `?dns=` (base64url, no padding) and POST with
  `application/dns-message`. The ID is the client's (RFC 8484 says 0;
  whatever it is, it comes back).
- HTTP/2 and HTTP/3 come from the edge; enable HTTP/3 on the zone.
- `Cache-Control: max-age` is the smallest TTL in the answer, as
  RFC 8484 section 5.1 asks. The Worker never puts a response in
  Cloudflare's cache.
- Bodies over 65,535 octets: 413. Wrong content type: 415. Over the
  rate limit: 429 with `Retry-After`.
- The `Host` picks the lookaside name and the path its origin. A host
  that is not a configured lookaside name gets 421 Misdirected
  Request; a path naming no origin configured under it, `/dns-query`
  included, gets 404 with the URLs there are.

### DoH experiments

DoH is the transport the draft says least about, so this is the place
to try DoH-specific ideas. Each is a flag per lookaside name, off by
default (conventions 0006), so the default stays plain RFC 8484 and any
change in what resolvers see is deliberate:

- **The origin in the path,** `dohpath=/ns1.example.org/dns-query{?dns}`,
  so that one lookaside name can stand in for several name servers, as
  an alternative to one name each. Built (8 December 2026) not as a
  flag but as the only form: every DoH URL names its origin, and a bare
  `/dns-query` is not served, since with several origins under one
  name it would be ambiguous (Joe, 8 December 2026). Consent is per
  origin, so each origin's record carries its own `dohpath`.
- **Connection coalescing.** Lookaside names on one Cloudflare zone
  share edge addresses and can share a certificate, so an HTTP/2 or
  HTTP/3 client may reuse one connection for all of them (RFC 9113
  section 9.1.1, RFC 9114 section 3.3). For a resolver talking to many
  name servers of one operator, that saves a connection per name
  server. Worth measuring, and worth a sentence in the draft if it
  holds.
- **Method.** GET only, POST only, or both, to see what resolvers send.
  Built (7 December 2026) as `post-only` and `get-only`; the other
  method gets 405 with `Allow`.
- **HTTP caching.** `Cache-Control` from the answer's TTLs (RFC 8484's
  advice), or `no-store`, since a resolver talking to an authority has
  no use for an HTTP cache in between. Built as `no-store`.
- **0-RTT.** TLS 1.3 early data is safe for DNS queries, which are
  idempotent. It is a zone setting at Cloudflare, so it applies to all
  lookaside names on that zone at once. Cloudflare takes early data
  only for GET, and marks such requests `Early-Data: 1`; kereru counts
  them beside the queries received (8 December 2026), to see which
  resolvers use it.
- **h3 only, or h2 only,** through the `alpn` in the SVCB record.

### Everything else over HTTPS

Any request that is not a DoH query gets a description:

- `/` with `Accept: text/html`: a page in korimako's style. What this
  is (a DoH lookaside for draft-johani-dnsop-transport-signaling,
  standing in for the name server named), the SVCB record to publish,
  the DoH URL template, what it keeps (nothing; see below), its limits,
  and where to report problems: GitHub issues or pull requests at the
  repository, or mail to jabley@strandkip.nl.
- `/` otherwise, and `/llms.txt`: the same as plain text, written for an
  agent.
- `/<origin>/dns-query` without a query: 400, with a one-line text
  body pointing at `/`.
- Anything else: 404, with the same line.
- No JavaScript; the same Content-Security-Policy as korimako's front
  page.

## Configuration

One JSON document, held as a Worker variable set in the dashboard
(type JSON, so that it can be read there; Joe, 7 December 2026), not
in the repository,
since the conventions keep the maintainer's real hosts out of
repositories. The repository holds an example with RFC 2606 names:

```json
{
  "lookaside": {
    "ns1-doh.example.net": {
      "origins": {
        "ns1.example.org": { "requireAuthenticData": true }
      },
      "experiments": ["no-store"]
    }
  },
  "contact": "jabley@strandkip.nl"
}
```

One Worker serves any number of lookaside names, each a custom domain
on the Worker, each with up to eight origins (a limit that keeps the
front page within the Worker's subrequests). The origin's settings
(pool, connection limit, authentic data, location hint) belong to the
origin; experiments belong to the name. The origin's addresses are not
configured: they come from DNS with its consent (see "Consent").

The Worker parses the configuration once per isolate, refuses to answer
if it is malformed (every query gets SERVFAIL and the page says why).
Origin addresses on Cloudflare's published prefixes, which korimako's
registry already lists, are left out when they are looked up.

## Connections to the origin

### The constraint

DoH carries one query per HTTP request, and each request is its own
Worker invocation. A stateless Worker cannot share a socket between
invocations: I/O objects belong to the request that made them ("Cannot
perform I/O on behalf of a different request"). So queries can only
share a TCP session to the origin if something that outlives a request
owns it: on Workers, a Durable Object.

What Cloudflare says (changelogs of 19 June and 1 October 2026):
outbound TCP sockets keep a Durable Object alive, each for at most 15
minutes, after which the socket stays open but no longer prevents
eviction; with nothing open and nothing pending, the object is evicted
after 70 to 140 seconds; duration is billed while it is kept alive.
That is close to a pool that scales to zero by itself. A spike under
wrangler dev (7 December 2026) confirmed that a socket opened while
serving one call can be used while serving later calls to the same
object, with queries pipelined and answered out of order; production
is still to be seen.

### Two options

**A. A connection per query (the baseline).** The Worker opens a TCP
connection to an origin address, sends one query, reads one answer,
closes. No state, scales to anything, and is what korimako's `stream()`
already does. Each query costs the origin a TCP setup and teardown, and
the client a round trip from wherever the Worker runs to the origin.
Smart Placement, or a placement hint near the origin, keeps that short.

**B. A pool per origin address, in a Durable Object.** The front Worker
takes the query and passes it by RPC to the object named for the
origin address. The object keeps a bundle of TCP sessions to the
address, pipelines queries on them (RFC 7766 section 6.2.1.1), matches
answers by ID, and scales the bundle with load, down to nothing.

What B buys:

- **For the origin, a lot.** Thousands of TCP setups a second become a
  handful of long-lived sessions, closer to how a well-behaved resolver
  uses TCP.
- **One place for the origin's limits.** The ceiling on queries in
  flight and the back-off when the origin stops answering are exact in
  the object, and only approximate per isolate in A.
- **For latency, not much over A with good placement.** The object
  lives in one place, ideally near the origin (a location hint at
  creation), so a distant client's query crosses Cloudflare's network
  to it and makes a short hop on a warm session. A with the Worker near
  the origin makes the same crossing and adds a short handshake.

What B costs: an extra RPC per query, a single-threaded object with a
throughput ceiling (hence shards), duration charges while sessions are
open, and a few hundred lines of careful code with timers in it.

**Recommendation:** build A first, with "send this query to this
origin address" as one interface; add B behind it, switched per
lookaside name, and keep A as the fallback when the object is
unavailable or overloaded. That also gives a like-for-like comparison.

### The pool, in detail

One Durable Object per origin address and port, or several shards for
a busy origin, named `pool:<address>:<port>:<n>`; the front Worker
picks a shard at random. Each shard runs its own bundle, so the origin
sees at most shards times the session limit.

Each session has its socket; a map from ID to the pending query (its
question bytes, deadline, and the promise to settle); counts of queries
sent and in flight; when it opened and was last used; and the origin's
idle timeout, if the origin gave one.

- **Sending.** Pick the open session with fewest queries in flight,
  below the per-session cap (default 32). Allocate an ID not in use on
  that session, at random. Write the length and the query in one write.
  Out-of-order answers are expected (RFC 7766 section 7).
- **Scaling up.** If every session is at its cap and there are fewer
  than the maximum (default 4 per shard), open one more. One session
  opens at a time per shard; queries arriving meanwhile wait for it, up
  to a small bound. At the maximum with every session full, the query
  fails at once (SERVFAIL, so the resolver falls back to Do53) rather
  than queueing.
- **Reading.** One read loop per session reassembles messages, finds
  the ID, and checks the question against what was sent. An unknown ID
  or a mismatched question means the session cannot be trusted: close
  it and retry what was in flight.
- **Learning the origin's timeout.** Queries to the origin carry
  edns-tcp-keepalive (RFC 7828), added by the proxy and stripped from
  the answer. If the origin answers with a timeout, the session's idle
  limit is that, less a margin; otherwise 10 seconds. Closing first
  avoids racing a query against the origin's own close.
- **Scaling down, to zero.** A session idle past its limit is closed.
  One that has carried 10,000 queries, or is 10 minutes old (under the
  15-minute keep-alive cap), is drained: no new queries, closed after
  its last answer. With no sessions and no calls the object is evicted
  after 70 to 140 seconds, and leaves nothing behind: no storage is
  written.
- **When the origin closes first,** as RFC 7766 allows at any time,
  unanswered queries are sent once more on another session; a query
  already retried fails, and so does one whose own answer did not match
  it, which could take the next session down as well.
- **Timeouts.** Each query has a deadline (default 2 seconds). On
  expiry it fails, its ID stays reserved until the session closes (so
  a late answer cannot match a new query), and several expiries in a
  row close the session as probably dead.
- **Back-off.** A connection that fails to open puts the address into
  back-off for a minute: no new connections, so a query that needs one
  fails at once and the front Worker tries the origin's next address.
  Sessions already open go on taking queries. Sessions that time out
  are closed, as above, but do not start a back-off.
- **The origin's connection limit** is asked before each new session,
  as for each connection in A; a pool object takes its tokens in
  batches from the same per-origin limiter.
- **Failure of the object itself.** If the RPC fails, the front Worker
  falls back to option A for that query, within the same limits. An
  object that is full says so, and the front Worker tries the next
  address, then answers SERVFAIL, as above: falling back to A there
  would undo the cap.
- **Configuration.** `pool` in a lookaside's configuration switches it
  to B, with `shards`, `sessions` and `perSession` (defaults 1, 4 and
  32); without it, the lookaside uses A. `locationHint` on an origin
  (built 8 December 2026) names the Cloudflare region to make its pool
  objects and its limiter in, so that they sit near it. A hint counts
  only when an object is first made, and objects never move, so the
  hint is part of each object's name: a new hint means new objects.

### Watching it

With a pool, the front page shows each object's counts since it was
made: sessions open, connections made, queries sent and answered,
retries, and how many sessions closed for each reason (idle, drained,
by the origin, a bad answer, unanswered, a failed write). Counts only:
nothing about any one query. Queries a connection is the measure of
whether sockets really outlive calls in production.

### What to measure

Whether sockets survive across calls as described; each shard's
throughput for this workload; the latency of A, A with placement, and
B, for clients near and far from the origin; and how often sessions
are lost to the origin's idle timer.

## Limits

Each lookaside name forwards only to the one origin it was configured
for, so it cannot be pointed at arbitrary servers on the Internet, and
DoH runs over TCP, so it cannot be spoofed or used to amplify. What
remains is protecting the origin, and the bill:

- **Per client:** a Workers rate limiting binding, keyed on
  `CF-Connecting-IP`, or on the /64 it is in for IPv6, since one host
  can use all of a /64: 600 queries a minute, and as many views of the
  pages, counted apart (resolvers are large
  clients, and public resolvers share addresses). Over it: 429 with
  `Retry-After`. Every client reaches the origin from Cloudflare's
  egress addresses, so this also keeps one heavy client from tripping
  the origin's own response rate limiting for everyone.
- **Per origin: new connections a second,** `connectionsPerSecond` in
  the configuration (default 100), across the whole service (Joe,
  5 December 2026). Connections rather than queries, because the
  origin already has its own controls for queries on an established
  connection; with one connection per query the two are the same,
  apart from retries, which this counts too, and with the pool it is
  the limit that matters. Workers' rate limiting bindings have fixed
  limits, so this one is kept by a Durable Object per origin, which
  hands each isolate tokens in small batches, a one-second window at a
  time, and never grants more than the limit in a window. When the
  limit is reached the client gets **HTTP 429 with `Retry-After: 1`**
  (Joe, 5 December 2026): a transport-level "slow down", not a DNS
  answer, so that resolvers neither cache it as a failure for the name
  nor hold it against the name server. If the limiter cannot be
  reached, the proxy fails closed with HTTP 503.
- **Per isolate:** at most 32 connections open at once to each origin,
  so that a slow origin does not hold up the others; beyond that,
  SERVFAIL rather than queueing.
- **Service-wide:** a ceiling per hour in a Durable Object, as
  korimako's audit counter, checked once per 100 queries per isolate,
  not per query. Over it: SERVFAIL with EDE 23 until the hour turns.
  Proposed: 1,000,000 an hour.
  If the counter cannot be reached, the isolate fails closed in the
  same way for a minute, keeps the count it could not report, and then
  asks again (Joe, 12 December 2026, issue 19). The ceiling protects
  the bill, and a flood is the likeliest thing to overwhelm the one
  counter object: failing open would lift the ceiling just when it
  matters.
- **A budget alert** on the account (Billing, Billable Usage). Spend
  Management's hard limits for Workers and Durable Objects are
  account-wide, so one would stop every Worker on the account, not
  only this one.
- `limits` in wrangler.jsonc: CPU 50 ms per request, subrequests 40,
  for the front page's calls to the pools.

## No logs

- `observability.enabled: false`; no `console` calls in the code; no
  tail consumers, no Logpush, no Analytics Engine, no KV or D1.
- One exception, agreed with Joe on 7 December 2026: a History object
  keeps per-minute totals in its Durable Object storage for a week,
  for the front page's graphs. For each lookaside name and origin,
  the queries it took; for each origin, the queries sent to it and the
  connections they went over. Never a client's address, never a name asked about,
  nothing per query.
- Added on 16 December 2026, when Joe saw occasional HTTP 500s that
  nothing recorded: History also counts what became of each DoH
  request to a lookaside name, by a fixed list of kinds (answered by
  the origin; REFUSED for consent or a zone transfer; SERVFAIL for
  the origin, its addresses or the hourly limit; HTTP 429 for the
  client's or the origin's limit; 503 when a limiter cannot be
  reached; another 4xx; 500). An Errors object keeps the last 20
  errors that kereru caught or did not expect, each as a time, a fixed
  phrase for where it happened, and the error's class and message, cut
  to 300 characters. Isolates report them at most every 10 seconds.
  The front page has one line on the last hour near the top and the
  rest in folded sections, so that it stays readable, and llms.txt
  carries the same for robots. An error's message is the platform's or
  kereru's own; none of kereru's names a client or a query.
- Anything that escapes is caught at the top: HTTP 500, with the
  error's class and message in the body, noted as above. The client
  rate limiter, which was not guarded, now fails closed with 503, as
  the origin's limiter does.
- The rate limiter and the counter hold counts: per address for at
  most a minute, and one hourly total. The pool holds queries only
  while they are in flight. The Consent object holds the last consent
  verdict for each origin: yes or no, the reason, and two times.
- Not ours to switch off, and the page says so plainly: Cloudflare's
  own aggregate metrics for the zone, the Worker and the objects
  (request counts, errors).

## Ideas for the draft

The authors are open to ideas. These are what a lookaside runs into,
each a candidate for a sentence in the draft; the proxy is a way to try
them.

1. **Use RFC 9461's keys** (`alpn`, `port`, `dohpath`) in one record per
   transport, rather than (or alongside) the `oots` weights. SvcPriority
   then gives the operator's order, and a resolver that knows RFC 9461
   already knows how to parse it.
2. **Say what a lookaside promises:** the same answers as the name
   server at the owner name, for every query. A resolver should account
   for the lookaside's failures and timings against that name server,
   and fall back to Do53 at that name server when the lookaside fails,
   as -03 section 7 already requires.
3. **Authentication.** With a separate target, a DNSSEC-validated SVCB
   plus a certificate for the target name gives a chain that `.` as the
   target cannot: something closer to Strict than the draft's current
   "opportunistic only". Worth a paragraph, even if opportunistic stays
   the default.
4. **Loops.** The lookaside's own name must not be resolved through
   itself. Say so.
5. **The OOTS option passes through.** The origin decides whether to
   attach SVCB records; the lookaside must not invent them.
6. **A lookaside serves only a name server that names it.** Before
   answering for a name server, a lookaside checks that the `_dns`
   SVCB RRset at that name server's name targets it, and refuses
   otherwise. That makes the signal double as consent, and stops a
   lookaside from being set up in front of a name server whose operator
   never asked for one.

### Changes that would make the proxy simpler

1. **One target per name server, identified by the target.** That is
   this design's model, and the draft saying so would settle Host
   against path: the proxy maps host name to origin and nothing else.
2. **Name the hop-by-hop EDNS options.** A sentence saying that a
   lookaside is a transport relay, that COOKIE, edns-tcp-keepalive and
   Padding are between resolver and lookaside, and that everything
   else passes through untouched, turns the EDNS surgery from judgement
   into specification. Better still: resolvers MUST NOT send COOKIE to
   a lookaside, since it means nothing there.
3. **Say what failure looks like.** If a lookaside that cannot reach
   its name server answers SERVFAIL with EDE 23, and a resolver then
   falls back to Do53 without counting it against the name server, the
   proxy needs only bounded retries, and open question 3 disappears.
4. **Make shedding load cheap.** If HTTP 429 or 503, a refused or reset
   connection, and any SERVFAIL from a lookaside all mean "use Do53
   instead, for a while", the proxy can protect itself and its origin
   by saying no, with no queueing and no fairness logic.
5. **DoH: POST only, `Cache-Control: no-store`.** HTTP caching has no
   role between a resolver and an authority, and GET exists for caches.
   POST only removes base64url decoding, the TTL scan for `max-age`,
   and a cache to reason about. (Kept as an experiment until the
   authors decide.)
6. **Say the resolver ignores SVCB received from a lookaside.** In
   passive mode the origin may attach SVCB records pointing back at the
   lookaside; if the draft says those are ignored, nobody needs to think
   about loops, and the proxy still just passes bytes.
7. **Zone transfers are out of scope for lookasides.** Then the proxy's
   one local refusal is the draft's rule, not a judgement.

With 1 to 4 the proxy is: check the size and QR bit, refuse transfers,
strip three options, forward with a new ID, check the answer, restore
the ID, pad if asked.

## Tests

As korimako: plain Node.js with type stripping, a fake origin speaking
TCP, and the HTTP side driven directly. Golden answers byte for byte
for each step of the query path, including the EDNS surgery, the
padding lengths, and an origin that misbehaves (wrong ID, wrong
question, closes early, sends 70,000 octets). For the pool, a fake
origin that pipelines, answers out of order, closes on its own idle
timer and stops answering; and a fake clock. The parser keeps
korimako's fuzz test.

## Open questions for Joe

1. Which name server to stand in for first, and where is it? It may not
   be on Cloudflare.
2. Which zone carries the lookaside names? Any plan will do.
3. Origin failure: plain SERVFAIL, as an authority with a broken zone
   would give, or SERVFAIL with EDE 23 (Network Error), which is more
   useful but shows there is a proxy? This draft adds EDE 23 only when
   the service-wide ceiling is reached.
4. Which resolver will be the client? Something has to implement the
   draft's DoH case (TDNS, per the draft's implementation section, or
   an Unbound or Knot patch).
5. Which ideas are worth taking to the authors, and which DoH
   experiments matter most?
6. Pooling: option A first, then B (Joe, 5 December 2026). Are the
   pool's defaults (32 in flight per session, 4 sessions per shard,
   10-second idle, 2-second deadline) sensible for the origin you have
   in mind?
7. Consent: is accepting an unsigned `_dns` RRset right by default, with
   validation required only by a flag? And is EXTRA-TEXT on the
   refusal acceptable, given that it shows there is a proxy?
8. The per-client limit (600 queries a minute) and the default
   `connectionsPerSecond` (100): right for the first origin?

## References

RFC 1035; RFC 7766 (TCP); RFC 7828 (keepalive); RFC 7830 and 8467
(padding); RFC 7873 (cookies); RFC 8484 (DoH); RFC 8906 (failure to
communicate); RFC 8914 (EDE); RFC 9113 and RFC 9114 (connection reuse);
RFC 9460 and RFC 9461 (SVCB, and SVCB for DNS servers, `dohpath`);
RFC 9539 (unilateral probing); draft-johani-dnsop-transport-signaling-03;
draft-ietf-deleg-13. Cloudflare, all read 5 December 2026: "Route TCP
traffic to a Worker" (Spectrum), the `connect()` handler reference,
Spectrum's configuration options, and the changelogs "Outbound
connections keep Durable Objects alive" (19 June 2026) and "Pending
I/O operations allow Durable Objects to continue" (1 October 2026).

Report problems or suggestions with this design as GitHub issues or
pull requests, once it has a repository, or by mail to
jabley@strandkip.nl.
