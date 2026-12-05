# 0001. TypeScript on Cloudflare Workers

- **Status:** Proposed
- **Recorded:** 5 December 2026

## Decision

kereru is written in TypeScript and runs on Cloudflare Workers, as
korimako does (korimako's decision 0001). It has no runtime
dependencies; its DNS message code is its own, small, and written for
the job.

## Reason

The conventions call for C and POSIX sh, because most Strandkip tools
are meant to feel like part of OpenBSD. kereru is a hosted service
instead: a DoH endpoint at a public name, with Cloudflare's edge
terminating TLS, HTTP/2 and HTTP/3, and no machine to look after. The
maintainer chose Workers. TypeScript is what the platform, wrangler and
korimako use, so lessons and code carry over between the two.

kereru does not share code with korimako as a package: korimako's
decoder turns whole messages into presentation format, and kereru
needs only to find the question and the OPT record and pass every
other octet through. A dependency between the two would tie their
releases together for a few dozen lines.

The parts of the conventions that still apply are kept: the ISC licence
in every source file, the disclosure, `make test`, POSIX make, and no
GNU extensions in the Makefile.
