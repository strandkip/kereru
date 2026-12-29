# Deploying kereru

kereru runs on Cloudflare Workers, on an account with Workers Paid
(Durable Objects need it). Every step below is done once.

1. **The Worker.** In the Cloudflare dashboard, Workers & Pages,
   create a Worker named `kereru` (the Hello World template will do; the
   first deploy replaces it). Under its Settings, Builds, "API token
   for external CI/CD", create a token scoped to that Worker.
2. **GitHub secrets.** In github.com/strandkip/kereru, Settings,
   Environments, New environment, make one named `production`. Under
   Deployment branches and tags, choose Selected branches and tags, and
   add a rule for the branch `main`, so that a workflow on another branch
   cannot use the token. Under Environment secrets, add
   `CLOUDFLARE_API_TOKEN` (the token) and `CLOUDFLARE_ACCOUNT_ID` (on the
   Worker's overview page). If Secrets and variables, Actions, still has
   repository secrets with these names, delete them once a deploy has
   worked: a workflow on any branch can use those.
   From then on, the deploy job in `.github/workflows/ci.yml`
   deploys every push to `main` that passes the tests.
3. **The configuration.** Write it in a file outside the repository,
   check it with `make check-config CONFIG=that-file.json`, then
   paste it in the dashboard: the Worker's Settings, Variables and
   Secrets, Add variable, type JSON, name `KERERU_CONFIG`, then
   Deploy. A JSON variable can be read back in the dashboard, and
   nothing in it needs hiding; type Secret works too (or `npx wrangler
   secret put KERERU_CONFIG < that-file.json`). Deploys leave either alone,
   since `wrangler.jsonc` has `keep_vars`; ignore the dashboard's
   suggestion to copy the variable into it. Its form,
   with placeholder names:

       {
         "lookaside": {
           "doh.example.net": {
             "origins": {
               "ns1.example.org": {
                 "connectionsPerSecond": 100,
                 "requireAuthenticData": false,
                 "pool": { "shards": 1, "sessions": 4, "perSession": 32 }
               }
             },
             "experiments": []
           }
         },
         "resolver": "https://cloudflare-dns.com/dns-query",
         "contact": "hostmaster@example.org"
       }

   `contact` is the address the pages give for problems. Each
   lookaside name lists the origins it stands in for under `origins`,
   up to eight, each with its own settings; each origin's DoH URL is
   `https://NAME/ORIGIN/dns-query`, and there is no other. An origin
   may be under more than one name, with the same
   `connectionsPerSecond` under each, since the limit is the origin's.
   `resolver`, `connectionsPerSecond`, `requireAuthenticData` and
   `experiments` may be left out; those are the defaults, so an
   origin may be just `{}`. Its addresses come from its A and AAAA
   records, port 53, looked up through `resolver` with the consent
   record and believed as long; Cloudflare's own and special-purpose
   ones (private, loopback, link local, multicast and the like) are
   left out, and at most eight are used. The resolver must validate,
   so that a bogus answer never comes back; `requireAuthenticData`
   insists that both the consent record and the addresses are
   authenticated by DNSSEC as well (AD set), which an unsigned zone's
   cannot be. Before 8 December 2026 origins listed `addresses`,
   `hideAddresses` and `requireValidation`; those are accepted and
   ignored for now, `requireValidation` as `requireAuthenticData`,
   and the page says they can go. `pool` switches the
   lookaside to pipelined sessions held by pool objects (option B in
   the design); without it, each query has a connection of its own
   (option A). `"pool": {}` takes the defaults shown: shards are pool
   objects per origin address (1 to 16), sessions per shard (1 to 16),
   and queries in flight per session (1 to 256), so the origin sees at
   most shards times sessions connections from the pool.
   `experiments` is a list of DoH experiments to switch on for the
   lookaside name, for all its origins, none by default: `post-only` or `get-only` (the other
   method gets 405), and `no-store` (answers carry
   `Cache-Control: no-store` rather than a max-age).
   Each lookaside's front page shows its configuration, defaults
   filled in.
   `"locationHint"` in an origin places its pool objects and its
   connection limiter in one of Cloudflare's regions, ideally the one
   the origin is in: `wnam`, `enam`, `sam`, `weur`, `eeur`, `apac`,
   `apac-ne`, `apac-se`, `oc`, `afr` or `me` (`weur` for Amsterdam).
   Without it, each object is made near whichever request first needs
   it. An origin listed under two names takes the same hint under
   both. Objects never move, so the hint is part of their names:
   changing it makes new objects, empty, and leaves the old ones idle.
4. **Each lookaside name** is a custom domain on the Worker: Settings,
   Domains & Routes, Add, Custom domain. The zone may be on any plan.
   Enable HTTP/3 on the zone (Speed, Optimization, Protocol).
5. **Consent.** Each origin's operator publishes the SVCB record the
   front page shows, at `_dns.<origin>`, with that origin's `dohpath`. Until it is found, every query
   gets REFUSED, and the front page says why.
6. **A budget alert,** under Manage Account, Billing, Billable Usage,
   Create budget alert: one e-mail when the account's usage-based
   spend for the month crosses a threshold. Billing, Spend Management
   can also set a hard monthly limit for Workers and for Durable
   Objects, but each is account-wide: reaching it stops every Worker
   on the account, not only this one.

Try it with a DoH client, for example:

    kdig @doh.example.net example.org SOA \
        +https=/ns1.example.org/dns-query +tls-hostname=doh.example.net

`+https` alone asks for `/dns-query`, which gets 404 here, with a
message naming the URLs there are.

Without `+tls-hostname`, kdig from MacPorts failed the TLS handshake
with Cloudflare over IPv6 (December 2026), though IPv4 worked.

The front page, `https://doh.example.net/` or `/llms.txt`, says how
queries reach the origin; with a pool, it gives each pool object's
counts: sessions open, opened, queries, and why sessions closed.
