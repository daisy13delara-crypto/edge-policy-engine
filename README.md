# edge-policy-engine
A Java policy engine that evaluates API request traces using per-IP rate limiting, authorization, and schema validation.

# Edge Security Policy Engine

A valid token tells you who sent a request, but not whether that person can
access someone else’s data. For CSC 138, I implemented a Java policy engine
that reads requests from a trace and decides which ones an API gateway
should allow or deny.

## What I implemented

I implemented the four policy methods in `EdgePolicy.java`: `allowRateLimit`,
`checkAuthAndBola`, `validateSchema`, and `evaluate`. The course provided
the starter data structures, `Main.java` trace runner, Makefile, and test
traces. This project simulates gateway decisions; it does not run a live
HTTP server.

## How a request is evaluated

1. **Rate limit:** Each client IP has its own token bucket. A request needs
   one full token to continue. Otherwise, it gets `429 RATE_LIMIT`.
2. **Identity and ownership:** A missing or unknown token gets `401`.
   A recognized user requesting another user's resource gets `403` unless
   the caller has the admin role. Unknown routes are also denied.
3. **Request validation:** A GET must have no body. An order POST must have
   exactly one `item` and one `amount`; the amount must be an integer from
   1 to 10000. Invalid requests get `400`. A request that passes all three
   stages gets `200`.

The order matters: a request spends its token before ownership or body
validation. That keeps repeated invalid requests from getting unlimited
attempts at the later checks.

## Build and run

With a Java JDK and `make` installed, run these commands from the repository root:

```sh
make
java Main test_tr/mixed.trace
make test
```

## Verification: why did a valid request get denied?

In `mixed.trace`, one IP starts with two tokens. Its first request spends
one token but fails the ownership check (`403`). Its second spends the
other token but has an invalid order body (`400`). The third request is
valid, but only 20 milliseconds have passed since the first request.
At one token per second, the balance is just 0.02, so it gets `429`.
A request from a different IP still succeeds because it has its own bucket.

My run produced this summary:

```text
STATS total=4 allowed=1 denied=3 rate_limited=1 auth_denied=1 schema_denied=1
```

## Limitation and next step

The trace runner processes requests sequentially. Before using this policy
with concurrent request handlers, I would make each bucket's refill,
balance check, and token deduction one atomic operation. Otherwise, two
requests could both see the same last token and both be allowed.
