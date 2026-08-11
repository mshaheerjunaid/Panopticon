# Testing

## Running the suite

```bash
pip install -e ".[dev]"
pytest                 # Python
cd edge && go test ./...   # Go edge and JA4 package
```

Neither suite needs a network connection or an external service. Redis behaviour
is tested against `fakeredis`, and the geolocation providers are tested with
injected readers rather than database files.

## What is covered

| File | Covers |
| --- | --- |
| `test_net.py` | Address resolution, including forged forwarded headers and malformed chains |
| `test_security.py` | Fingerprint trust, sanitisation, token comparison, pseudonymisation, startup checks |
| `test_hardening.py` | The same controls driven through the real request path, and schema exposure |
| `test_models.py` | Record serialisation, including nested enrichment |
| `test_geo.py` | Field mapping, confidence derivation, graceful degradation when a database is broken or absent |
| `test_store.py` | Both backends: ordering, capacity, round-trip |
| `test_middleware.py` | Ingestion end to end through the application |
| `test_features.py` | Path templating, sequence signatures, per-source grouping |
| `test_cluster.py` | Coordinated groups collapse, drifting signals still cluster, ordinary users stay separate |
| `test_scoring.py` | Score composition, reasons, capping |
| `test_engine.py` | Full analysis, and the naive-limiter comparison |
| `test_dashboard.py` | Authentication, security headers, reported state, defence comparison, source timeline |
| `test_trust_boundary.py` | Detection of a rewritten socket peer, and the demonstration geolocation provider |
| `test_ja4.py` | JA4 against the published specification values |
| `test_population.py` | Detection of campaigns that evade clustering by making every source unique |
| `test_dos.py` | Bounded feature width, collapsing of identical sources, analysis under attack |
| `test_evasion.py` | Hiding a campaign by padding the analysis budget with cover traffic |
| `test_fuzz.py` | Random bytes, truncations and bit flips against the parser and header paths |
| `edge/ja4/fuzz_test.go` | Native Go fuzzing of the ClientHello parser |
| `edge/ja4/ja4_test.go` | The same JA4 vectors in Go, on the identical ClientHello bytes |
| `edge/proxy_test.go` | A real TLS handshake through the edge, and forged-header stripping |

## The tests that matter most

Three of them carry the project's claims.

**`test_cluster.py::test_campaign_is_isolated_from_the_crowd`** mixes a
coordinated group into ordinary traffic and requires exactly one cluster
containing exactly the coordinated sources. If that fails, the central thesis
does not hold.

**`test_engine.py::test_naive_per_ip_limiter_waves_the_swarm_through`** asserts
that a per-address cap blocks nothing on traffic where Panopticon finds the whole
campaign. That is the comparison the project exists to make, so it is asserted
rather than described.

**`test_dashboard.py::test_defence_comparison_is_the_headline`** asserts through
the API the console reads that the per-address cap blocks nothing while the
campaign is still found, so the headline claim cannot rot without a test failing.

**`test_population.py::test_evasive_campaign_defeats_clustering_but_not_the_population_check`**
builds the attack that beats clustering, asserts that clustering finds nothing,
and then asserts the population layer still reports it. It is the test that
proves the two layers cover each other.

**`edge/proxy_test.go::TestEdgeComputesJA4FromRealHandshake`** performs a genuine
TLS handshake and checks that the backend receives a real fingerprint. The JA4
implementation is separately checked against the published specification values
in both languages, on the same ClientHello bytes, so the edge and the reference
cannot silently diverge.

## What is not tested

Stated plainly, because a test suite that implies more coverage than it has is
worse than a small one.

- **No production traffic.** Everything is synthetic or simulated. Clustering
  parameters are demonstrated, not validated against real user behaviour.
- **No adversarial machine learning evaluation.** The evasive case is
  constructed by hand rather than searched for, so there is no measurement of the
  minimum variation needed to defeat clustering. That would need a real corpus.
- **No load or performance testing.** Ingestion overhead and analysis latency at
  scale are unmeasured.
- **No browser testing of the dashboard.** The endpoint contract and headers are
  tested; the rendered page is not driven by a browser test.
- **No MaxMind database integration test.** Field mapping is tested against
  realistic record shapes, but no real `.mmdb` file is opened, since those files
  are licence-bound and cannot be committed.
- **No TLS interoperability matrix.** The edge is proven against Go's TLS client.
  Fingerprints from browsers and other stacks are not enumerated here.

## Checks run in the final audit

Beyond the suite, the running system was probed directly: authentication bypass
attempts including malformed and partial tokens, forged forwarded and fingerprint
headers, raw-socket header injection with carriage returns and terminal escape
sequences, oversized header values, a forwarded chain of five hundred entries,
null bytes and right-to-left overrides, four-thousand character paths, and path
traversal, injection and markup payloads against the source lookup. Everything
was rejected, truncated or neutralised, and the service stayed healthy. The event
loop blocking described in `HARDENING.md` was found by timing measurement during
this pass.

## Conventions

Tests state a behaviour in the name and assert one thing where practical. The
synthetic traffic generators live in `tests/synth.py` and the ClientHello builder
in `tests/tls_build.py`, neither of which is collected as a test module. Any
security control listed in `HARDENING.md` has a test; if a control is added, its
test is added with it.
