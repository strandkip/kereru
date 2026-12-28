# kereru

Volcanoes and pirates and OOTS! Oh my.

kereru is a DNS over HTTPS ([RFC 8484](https://www.rfc-editor.org/rfc/rfc8484))
lookaside server for authoritative DNS, on Cloudflare Workers. It
stands in for one ordinary name server, its *origin*, for resolvers
taking part in experiments with
[draft-johani-dnsop-transport-signaling](https://datatracker.ietf.org/doc/draft-johani-dnsop-transport-signaling/),
which lets a name server's operator say, with SVCB records at
`_dns.<name server>`, that a separate server offers an encrypted
transport on its behalf. kereru is such a server, for DoH.

The kereru is the New Zealand wood pigeon, and pigeons carry other
people's messages.

## What it does

- It forwards every DoH query to its origin over DNS over TCP and
  returns the origin's answer as it came: flags, RCODE, records, TTLs
  and signatures. It changes only the message ID and the EDNS options
  that belong to a connection rather than a query (COOKIE,
  edns-tcp-keepalive, Padding), and pads answers as RFC 8467 asks when
  the client asked for padding.
- It keeps no list of zones. Names the origin is not authoritative for
  get the origin's own answer, normally REFUSED.
- It answers only while the origin's operator publishes an SVCB record
  naming it, such as

      _dns.ns1.example.org. 3600 IN SVCB 1 doh.example.net. alpn=h2,h3 dohpath=/ns1.example.org/dns-query{?dns}

  checked through a validating resolver and believed for the record's
  TTL, between a minute and an hour. Without one, every query gets
  REFUSED with Extended DNS Error 18 saying what is missing. Nobody can
  point kereru at a name server whose operator did not ask for it.
- It refuses zone transfers itself, since one DoH answer cannot carry
  several messages.
- Anything over HTTPS that is not a DoH query gets a description of
  what this is, as HTML for browsers and plain text for programs, at
  `/` and `/llms.txt`, including the lookaside's configuration.
- It says how it is doing on the same page: one line near the top
  for the last hour, then, folded away further down, what became of
  requests over the last hour, day and week (answered, refused,
  SERVFAIL, HTTP 429, 503 or 500, and why), and the last 20 errors
  inside kereru or the services it uses. An error kereru did not
  expect gets HTTP 500 with the error's class and message, so that the
  client sees it too.

Each origin's addresses come from its own A and AAAA records, looked
up through the validating resolver with the consent record and
believed as long. With `requireAuthenticData`, both lookups must come
back authenticated by DNSSEC (AD set), which an unsigned zone's cannot.

Every DoH URL names its origin in the path,
`https://doh.example.net/ns1.example.org/dns-query`, so one lookaside
name can stand in for several origins with no doubt about which a
query is for; there is no bare `/dns-query`. One Worker can carry many
lookaside names, each a custom domain. The design, and why, is in
[docs/decisions/0002-design.md](docs/decisions/0002-design.md).

## Limits

- 600 queries a minute per client, an IPv4 address or an IPv6 /64;
  over that, HTTP 429. The same goes for views of the pages.
- New connections to each origin, a configured number a second across
  the whole service (`connectionsPerSecond`, default 100); over that,
  HTTP 429 with `Retry-After: 1`, so that resolvers fall back to
  ordinary DNS for a moment rather than caching a failure.
- A ceiling of 1,000,000 queries an hour for the whole service.

## Connections to the origin

By default each query has a TCP connection of its own. With `pool` in
a lookaside's configuration, queries are pipelined instead on a few
long-lived sessions per origin address, held by Durable Objects, which
open sessions as load grows and close them when idle, down to none.
The origin's own edns-tcp-keepalive timeout, which kereru asks for,
decides how long an idle session stays open. If a pool object cannot
be reached, the query gets a connection of its own. The front page
then shows each pool object's counts: sessions open, opened, queries
sent, and why sessions closed. `locationHint` on an origin makes its
pool objects in the Cloudflare region named, near the origin.

## Experiments

Each lookaside can switch on DoH experiments, all off by default:
`post-only` and `get-only`, to see which method resolvers use, and
`no-store`, which replaces the TTL-derived `Cache-Control: max-age`
with `no-store`, since a resolver talking to an authority has no use
for an HTTP cache in between. The front page lists those in force.

## Privacy and retention

Nothing is kept. No queries, answers or addresses are logged or
stored: Workers Logs are off and nothing is written anywhere. A rate
limiter counts requests per client, an IPv4 address or an IPv6 /64, for a
minute, and counters
in memory total the service's queries per hour and each origin's
connections per second, and pool objects count their connections and
the queries on them. For the front page's graphs, one object stores
totals per minute for a week: queries taken, how many came as 0-RTT early data, and queries sent to the
origin with the connections they went over, and what became of each
request to each lookaside name, by kind. Another keeps the last 20
internal errors: when, where in kereru, and the error's class and
message. No client addresses and
no names asked about are kept anywhere. Cloudflare keeps its own aggregate request
counts for the service, which kereru cannot switch off.

## Problems and suggestions

If it doesn't seem to work, or you have an idea, open an
[issue](https://github.com/strandkip/kereru/issues) or a pull request,
or send e-mail to jabley@strandkip.nl. The front page says the same.

## Building and testing

    make test        # Node.js 22.6 or later, nothing else
    npm ci && make check

`make test` runs the tests, including a short fuzzing run, and checks
the licence headers; `make fuzz` fuzzes for longer. `make check` adds
the type check and a dry-run build. `make check-config
CONFIG=file.json` checks a configuration before it goes into the
Worker. Deploying is described in [docs/setup.md](docs/setup.md).

## Licence

ISC; see [LICENCE](LICENCE). The code was written mostly with an AI
model (Claude, by Anthropic), and it is not settled whether copyright
applies to such code. Where it does, these are the terms, and where it
does not, nothing restricts its use: the end of LICENCE says so.

This repository follows the
[Strandkip conventions](https://github.com/strandkip/conventions),
except where [docs/decisions](docs/decisions/) says otherwise.
