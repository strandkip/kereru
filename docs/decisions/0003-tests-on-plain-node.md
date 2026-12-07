# 0003. Tests on plain Node.js, so they run on OpenBSD

- **Status:** Proposed
- **Recorded:** 5 December 2026

## Decision

As korimako's decision 0004: `make test` runs the tests with Node.js's
own test runner and its type stripping, with no packages installed.
The Workers runtime is kept out of the tests by the `Transport`
interface (`src/transport.ts`): only `src/net.ts` imports
`cloudflare:sockets`, and only `src/counter.ts` imports
`cloudflare:workers`; the tests stand in for both.

## Reason

The conventions (0007) want the tests to run on Linux and on OpenBSD.
wrangler's runtime, workerd, has no OpenBSD build. What the tests
cannot cover is the thin layer in `src/net.ts` and the Durable Object
wrappers in `src/counter.ts`, which `make dev` and the deployed Worker
exercise; the logic those wrappers call (`src/lease.ts`) is tested
directly. Since there is no C here to run under ASan, the conventions'
fuzzing rule is met by a mutation fuzzer over messages.
