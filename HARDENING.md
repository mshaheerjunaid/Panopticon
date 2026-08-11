# Hardening

Every security control in the codebase, why it exists, and the test that proves
it works. If a control has no test, it is not listed here.

## Trust of client-supplied headers

**Forwarded address.** `X-Forwarded-For` is set by the client, so reading it
naively lets an attacker forge any address, either to evade a ban or to get an
innocent party blamed. The resolver walks the chain from our side outward, peels
off hops inside `PANOPTICON_TRUSTED_PROXIES`, and takes the first address it did
not vouch for. If the request did not arrive from a trusted proxy, the header is
ignored entirely and the socket peer is used. With no trusted proxies configured
the header is never believed, so the default configuration is the safe one.

Proven by `tests/test_net.py` (forged prefix ignored, forged internal-looking
entry ignored, untrusted peer falls back to the socket address, chain broken by
a malformed hop stops rather than trusting past it) and end to end in
`tests/test_middleware.py`.

**TLS fingerprint.** JA4 is the strongest clustering signal, so a client that
could set it would break the engine outright, either by sending a fresh random
value per request or by copying a legitimate user's fingerprint to poison their
cluster. Two independent controls apply. The application accepts the header only
from a trusted proxy and only when it matches the expected shape. The edge
deletes any client-supplied value before setting its own, so a forgery does not
survive even if the application is misconfigured.

Proven by `tests/test_security.py`, `tests/test_hardening.py`, and
`edge/proxy_test.go::TestEdgeStripsClientSuppliedFingerprint`.

**Correlation id.** A client-chosen request id could be reused to confuse or
forge records, so the server always generates its own and ignores any supplied
value. Proven by `tests/test_hardening.py`.

## The server must not rewrite the socket peer

This one was found by testing the live system rather than by reading the code,
and it is the most instructive finding in the project.

Every trust decision here rests on the socket peer being the address the
connection actually came from. Uvicorn enables proxy header handling by default,
which replaces that value with whatever `X-Forwarded-For` says before the
application sees it. Running under a default uvicorn, the application was handed
a peer of `185.199.0.7` for a connection that came from the loopback, and
correctly refused the accompanying fingerprint because that address is not a
trusted proxy. Right answer, corrupted input.

The escalation is the serious part. A deployment using the widely copied
`--forwarded-allow-ips="*"` lets any client choose its own apparent peer. A
client sends `X-Forwarded-For: 10.0.0.5`, the server rewrites the peer to a
trusted-looking internal address, and a forged fingerprint header would then be
accepted. That is a full bypass of the trust boundary, introduced by the server
layer rather than by the application.

Three responses, so the safe path is the default path:

- `panopticon.serve` runs the server with proxy headers disabled, leaving the
  decision to `panopticon.net`, which is tested against forged chains.
- The middleware detects the condition at runtime. A proxy appends the client's
  address to the chain and never inserts its own, so finding the socket peer
  inside `X-Forwarded-For` means something upstream replaced it. That logs a
  warning once, naming the fix.
- The failure mode is closed rather than open. When the peer is rewritten it
  looks like an ordinary untrusted client, so the fingerprint is dropped and
  detection degrades rather than being poisoned.

Proven by `tests/test_trust_boundary.py`.

## Analysis must not run on the event loop

Found by measurement during the final audit, not by reading the code.

Clustering is CPU bound. With the analysis endpoint declared `async`, that work
ran directly on the event loop, so every other request waited for it. Measured on
a window of roughly 5,800 sources: ordinary request latency went from 2ms to
399ms, a stall of about 196 times, and only one request completed during the
whole 400ms analysis. Because the console refreshes every few seconds, the tool
would stop ingesting exactly while it was busiest, blinding itself under the load
it exists to watch. A self-inflicted denial of service.

The analysis now runs in a worker thread. Re-measured on the same load, the worst
ordinary request during analysis fell to 30ms and nine requests completed rather
than one.

## Authentication reads the configuration it serves

The token guard resolved settings through a separate dependency while the routes
used the settings the router was constructed with. Those two can disagree, so a
dashboard mounted with an explicit configuration could have been checked against
a different one. The guard now closes over the same settings object the routes
use, which makes the disagreement impossible rather than unlikely. Proven by
`tests/test_dashboard.py::test_auth_uses_the_settings_the_router_was_built_with`.

## The edge discards what a client claims about itself

Found by running the real edge binary in front of the real application and
sending forged headers through it, which is the only way this one shows up.

A client sent `X-Forwarded-For: 8.8.8.8` and the application recorded the source
as 8.8.8.8. The reverse proxy appends to that header rather than replacing it, so
the request reached the application as `8.8.8.8, <real address>`. The resolver
walks the chain from the trusted side outward and stops at the first address it
did not vouch for, which is correct, but any trusted range wide enough to contain
the real address peels it away and leaves the forgery standing.

The edge is the outermost hop facing untrusted clients, so nothing a client says
about its own identity should survive it. `X-Forwarded-For`, `Forwarded` and
`X-Real-IP` are now cleared before the proxy adds its own entry, exactly as the
fingerprint header already was. The application therefore receives a chain with
one entry, added by the edge, which is the address the connection came from.

Verified end to end through the compiled edge: forged public addresses, forged
internal addresses, forged chains and a forged fingerprint were all discarded,
and every request was attributed to the real client. Regression covered by
`edge/proxy_test.go::TestEdgeDropsClientSuppliedAddressClaims`.

## The analysis budget is a security decision

Clustering is capped for cost, and how the cap chooses what to keep turned out to
matter more than the cap itself. Three versions, each broken by testing.

**Choosing the busiest sources.** Wrong, and dangerously so. Volume is the one
thing an attacker controls freely, and a campaign is deliberately quiet. Padding
the window with 5,000 noisier sources pushed a real campaign of sixty out of the
analysis completely, and it was never clustered. The tool reported nothing while
looking at the attack.

**Choosing the largest groups.** Better, since coordination is what is being
looked for, but one very large manufactured group could take the whole budget
from a smaller real one.

**Sharing the budget.** Sources are grouped by the signals a campaign has in
common. Groups too small to form a cluster do not compete with groups that can,
because they cannot produce a cluster whatever budget they receive. The rest take
turns, a cluster's worth at a time, so no group monopolises. A campaign of sixty
now survives 8,000 unrelated sources, 9,000 sources in groups of a thousand, and
a single manufactured group of five thousand.

**What is left.** Filling the budget now requires more distinct coordinated
groups than it can hold: 25,000 addresses in 5,000 groups, half a million
requests. The campaign is then reported without all of its members, and the
population layer scores the window at 50 on rules that stand on their own, so the
traffic is still visible as something no audience produces. Unattributed, not
invisible.

## Population statistics are measured on everything

They are counting, so they cost little, and they are taken across every source
before the cap applies. Measuring them on the capped subset instead let the cap
decide what the population looked like, which is exactly backwards: this layer
exists to see what the cap had to leave out. Found by a test that expected a
score and got a tenth of it.

## Analysis cost is bounded against a hostile window

The clustering features include values the client picks, so an attacker can
attack the analysis rather than evade it. Three separate limits, each found by
measurement.

**Feature width.** One-hot encoding added a column for every distinct value seen,
and two of those features, header order and request sequence, are chosen by the
client. A campaign randomising them per source turned a 5000 source window into a
5000 by 15008 matrix: 1202 MB and 4.6 seconds, triggered whenever an operator
opened the console. Values shared by more than one source now get an exact
column, since only shared values can group anything, and the rest are hashed
across a fixed set of buckets. The same window is now 168 columns and 13.6 MB,
and 100,000 invented values produce the same width as 5000.

The hashing matters. The first attempt put every rare value in one shared column,
which made sources that were each unique look identical to one another and
clustered ordinary users together. The test suite caught it.

**Neighbourhood graph.** A uniform campaign produces many sources with identical
features, and every one sits within the clustering radius of every other, so the
graph grows with the square of the count. Six thousand such sources cost 930 MB
and 2.1 seconds. Identical rows are now collapsed and weighted by how often they
occur, which is exact rather than approximate: identical points always receive
the same label, and the weight preserves the density the algorithm measures. The
same window costs 55 MB and 0.32 seconds.

**Distance chunking.** The library's default working memory budget is a gigabyte.
It is now capped, which trades a little time for a bound that holds.

Measured end to end on a live instance under a flood of six thousand evasive
requests from five thousand sources: peak memory 234 MB, analysis 0.5 seconds,
ordinary requests still served in under 3 milliseconds. Before these fixes the
same flood peaked at 855 MB.

Proven by `tests/test_dos.py`.

## Repeated and concurrent analysis

Analysis is the most expensive operation in the service. Several open consoles
polling together would each have started their own pass, multiplying memory and
processor time for no extra information. Results are now computed under a lock
and reused for a few seconds.

## Content Security Policy

The console carries its own script and style rather than loading files, which
previously required allowing inline content in general. The policy now names both
blocks by SHA-256 hash, computed from the page itself so it cannot go stale, and
inline content is otherwise forbidden. Also set: no base URI, no form action, and
`default-src 'none'`.

## Shared state across workers

The in-process event window belongs to one worker. Running several without shared
storage gives each a fraction of the traffic, so coordination that is obvious
across the whole stream can fall below the threshold in every individual worker.
That failure is silent, so `PANOPTICON_REDIS_URL` selects shared storage and a
production start without it logs a warning.

## Slow handshakes at the edge

Reading the ClientHello holds a connection open for up to the handshake grace
period. Without a ceiling, a client opening many connections and sending nothing
consumes one slot each, which is slowloris against the edge itself. Concurrent
handshake reads are now capped, so slow clients queue rather than accumulate.

## Input handling

**Control characters.** User agents and paths are stripped of control
characters before storage. Without this, a newline in a user agent can forge a
log line, and an escape sequence can inject colour or cursor control into a
terminal reading the logs.

**Chain length.** The forwarded header is written by proxies, and real
deployments have a handful of hops, but the header is client-settable so its
length is attacker-controlled too. The walk reads at most the rightmost hops,
which are the only ones that can affect the result. The server caps header size
as well, but relying on someone else's limit is not a defence.

**Length bounds.** Paths, user agents and fingerprints are truncated to fixed
limits. An attacker sending megabyte-long headers should not be able to consume
memory or bloat storage in proportion to their effort.

**Fingerprint shape.** The JA4 value is matched against a strict alphabet before
it is accepted, so nothing resembling markup or a query fragment reaches storage
or the dashboard.

Proven by `tests/test_security.py` and `tests/test_hardening.py`.

## Resource limits

**Analysis cost.** Clustering cost grows with the square of the source count, so
a very wide campaign could otherwise turn the analysis pass itself into the
target. Each pass is capped at `max_sources_per_analysis`, keeping the busiest
sources, which is where coordination shows.

**Storage bounds.** Both stores are capped. The in-memory store is a bounded
deque; the Redis list is trimmed on every write and carries an expiry.

**Edge memory.** The fingerprint computed while accepting a connection is
attached to that connection and travels with it, so there is nothing to
accumulate and nothing to expire. An earlier version kept a map keyed by remote
address, which grew under load and, worse, could hand one client's fingerprint to
another once an address was reused. Holding the value on the connection removes
both problems rather than managing them.

**Handshake deadline.** The edge sets a read deadline before reading the
ClientHello, so a client that opens a connection and sends nothing cannot hold a
slot open.

Proven by `tests/test_store.py` (capacity bounds) and by inspection for the Go
paths, which are exercised by `edge/proxy_test.go`.

## Parser safety

The ClientHello parser reads attacker-controlled bytes, so it is the most
exposed code in the project. Every length field is bounds-checked against the
remaining buffer before use, and the Go parser returns an error rather than
panicking on truncated input. A panic in the edge would be a denial of service
against the proxy itself.

Proven by `edge/ja4/ja4_test.go::TestParserRejectsTruncated` and by the Python
parser's own tests in `tests/test_ja4.py`.

## Dashboard

**Closed by default.** With no token configured the dashboard returns 503 rather
than serving telemetry. There is no default token to forget to change.

**Constant-time comparison.** The token is compared with `hmac.compare_digest`,
so response timing does not leak how much of a guess was correct.

**Output encoding.** All values reach the page through `textContent`, never
`innerHTML`, so a hostile user agent string cannot execute as script in an
operator's browser. This matters more than usual: the data on this page is
supplied by attackers by definition.

**Response headers.** A restrictive Content Security Policy, `nosniff`,
`DENY` framing, `no-referrer`, and `no-store` on every response, so telemetry is
not cached by intermediaries.

Proven by `tests/test_dashboard.py`.

## The API schema is not published in production

The generated schema and its interactive explorer list every route, including
the dashboard ones, and they answer without a token. A scanner reading
`/openapi.json` was handed `/panopticon/api/state` and `/panopticon/api/source`
along with their parameters, which is a map of the privileged surface for free.
The endpoints themselves were still protected, so this was disclosure rather than
access, but a monitoring tool should not advertise its own control surface.

The schema, `/docs` and `/redoc` are served while developing and switched off
when the environment is production. Proven by
`tests/test_hardening.py::test_api_schema_is_not_published_in_production`.

## Configuration safety

`Settings.check()` runs at startup and refuses to boot in production when
pseudonymisation is enabled without a salt, or when the service sits behind a
proxy with no dashboard token set. Unsafe combinations fail loudly at start
rather than silently at runtime. Proven by `tests/test_security.py`.

## Secrets and repository hygiene

`.gitignore` excludes `.env`, `*.mmdb` geolocation databases, and local stores
and logs. Geolocation databases are large and licence-bound and must never be
committed. No credential, token or salt has a default value in code.

## Stored records cannot take the view down

One unreadable record in shared storage previously raised through the whole read,
which meant a single bad entry cost the entire window and left the console blind.
Shared storage can hold records this process did not write: a truncated write
from a crash, an operator's edit, an older format after an upgrade. Reads now
skip what they cannot parse, log how many were skipped, and return the rest.
Records written by a newer version load rather than failing, since unknown fields
are ignored.

## Text shown to an operator cannot lie about itself

The console displays attacker-supplied user agents to a person making decisions
from them. Unicode bidi overrides change how text renders without being visible,
so a value can display as something other than what it is. That is the Trojan
Source trick pointed at a dashboard rather than a code review. Bidi controls,
zero width characters, invisible operators and the byte order mark are stripped
alongside the C0 and C1 control ranges. Ordinary international text is unaffected
and tested for.

## Fuzzing

The ClientHello parser reads attacker-controlled bytes before TLS has validated
anything, so a crash there takes the edge down. It is fuzzed in both languages:
the Go parser under the native fuzzer, which ran 907,645 executions without a
crash and now runs for sixty seconds on every build, and the Python parser
against random bytes, truncations of a valid message, and bit flips. A separate
heavier run of 70,000 inputs produced no unexpected failures. The header
resolution paths are fuzzed with the same approach.

## Checks that were measured rather than assumed

- **Token comparison timing.** A near miss differing only in the final character
  and a token differing immediately were timed over sixty requests each. The
  median difference was 0.01ms, so the comparison leaks nothing usable.
- **Error handling.** Malformed types, unknown routes and unknown sources return
  generic responses with no stack traces or internal paths.
- **HTTP abuse.** A five megabyte body, unusual methods, and sixty headers on one
  request were all handled without a server error.
- **Concurrency.** Three hundred and twenty writes across eight threads produced
  no errors and left the analysis coherent.
- **Storage injection.** Carriage returns and command-like text in a stored value
  round-trip as data. The Redis key is fixed rather than built from input.
- **Supply chain.** Dependencies are audited for known vulnerabilities on every
  build, and the build fails on a finding.
- **Types.** The package type checks cleanly, enforced in the build.

## Known gaps

- The dashboard has no per-token rate limiting. It is intended to sit behind an
  authenticated network position, not on the public internet.
- There is no audit log of dashboard access.
- The edge does not yet support proxy protocol, so it must terminate TLS itself
  rather than sit behind another terminator.
- The population thresholds are reasoned from how real browser populations behave
  rather than fitted to a production corpus, so a deployment should confirm them
  against its own traffic.
- The dashboard has no per-token rate limiting and no audit log of access.
- Stored records are not encrypted at rest. A Redis deployment holding connection
  telemetry should be on a private network with authentication enabled.
- An attacker who copies a legitimate visitor's fingerprint and behaviour can
  raise that visitor's score. Because the engine reports rather than blocks, the
  cost of that is a misleading row rather than a denied user, but anything built
  on top of it should weigh that before acting automatically.
- The Content Security Policy hashes are computed correctly but have not been
  checked in a browser, only asserted in tests.
