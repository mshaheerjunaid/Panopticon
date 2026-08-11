<img src="docs/logo.png" alt="Panopticon" width="120">

# Panopticon

A behavioural abuse-detection engine for APIs. It finds the attacks that slip
past rate limiters and web application firewalls: distributed campaigns that
rotate through thousands of addresses while every single request looks valid.

The idea in one line: stop treating the IP address as the unit of identity.
Cluster on behaviour and on the fingerprints a client cannot easily change, so a
thousand-address campaign is seen as one entity while a thousand real users stay
separate. It scores intent, not identity.

## Why per-IP defences miss this

A per-IP rate limiter asks one question: has this address sent too many requests?
A campaign spread over 1,000 addresses sending 12 requests each never triggers
it. Every address looks like a light, ordinary user. Running the included
simulator on that exact traffic, a per-IP cap of 100 requests blocks nothing at
all, while Panopticon collapses all 1,000 into one cluster and scores it.

## What it does

- Resolves the true client address behind a proxy, without trusting a header a
  client can forge.
- Enriches each request with network context: ASN and network owner, connection
  type, and a location estimate carrying an honest confidence value.
- Captures a JA4 TLS fingerprint at the edge, which identifies the client's TLS
  stack and stays constant across the addresses a campaign rotates through.
- Builds a behavioural profile per source: request cadence, route sequence,
  sequential-id walking, error ratio, endpoint breadth.
- Clusters those profiles so coordinated sources collapse into one entity.
- Scores every source and cluster from 0 to 100, with a plain reason attached to
  every point awarded.
- Serves a dashboard showing clusters, flagged sources, and why each was flagged.

## What it is not

Panopticon observes, scores, and reports. It does not block, ban, or throttle,
and it is not volumetric DDoS mitigation, which belongs upstream at the network
provider. Enforcement stays a separate concern so the engine remains a clean
analytics layer that a gateway or WAF can act on.

## Two layers, and why evasion is expensive

Clustering compares sources to each other, so an attacker who varies fingerprint,
cadence, sequence and network for every source is never grouped. That evasion has
a cost they cannot avoid: it makes the population itself impossible.

Real traffic shares fingerprints heavily, because there are only so many browser
builds in circulation, so a hundred visitors present a handful of distinct TLS
fingerprints between them. A campaign randomising to defeat clustering drives
that ratio towards one fingerprint per source, which no genuine audience
produces. The population layer measures exactly that, needs no learned baseline,
and so has no cold start.

The attacker is left with two bad options. Look alike and be clustered, or look
unique and be visible as a population that cannot be real.

| traffic | clustering | population |
| --- | --- | --- |
| 60 ordinary visitors | no clusters | 0, correctly quiet |
| 60 source campaign | one cluster | 25 |
| 200 source campaign varying everything | no clusters, evasion works | 95, caught |

## Two kinds of distributed attack

Cheap botnets concentrate on a few hosting-provider ASNs, and ASN analysis
catches those immediately. Sophisticated ones spread deliberately across
thousands of networks and route through mainstream clouds to blend in, which
defeats ASN analysis by design. Those are caught by the behavioural layer: the
shared TLS fingerprint, the cadence, and the request sequence give the
coordination away even when the addresses look unrelated. The behavioural layer
is primary. ASN analysis sits underneath it as a cheaper first filter.

## Architecture

```
client ---TLS---> edge (Go)              ---> application (FastAPI)
                  computes JA4                 ingestion middleware
                  strips forged headers        enrichment, storage
                                               |
                                               v
                                        analysis engine
                                        profiles, clustering, scoring
                                               |
                                               v
                                          dashboard
```

The JA4 fingerprint has to be computed at the edge, because the ClientHello only
exists before the TLS handshake completes. By the time the application sees a
request, the handshake is over and those bytes are gone. The edge computes the
fingerprint and forwards it over the internal hop, and the application only
believes that header when a trusted proxy sent it.

| Component | File | Purpose |
| --- | --- | --- |
| Address resolution | `src/panopticon/net.py` | True client address behind a proxy |
| Ingestion | `src/panopticon/middleware.py` | Capture, sanitise, enrich, record |
| Enrichment | `src/panopticon/geo.py` | ASN, network, location with confidence |
| Storage | `src/panopticon/store.py` | Bounded window, memory or Redis |
| Profiling | `src/panopticon/features.py` | Behavioural feature extraction |
| Clustering | `src/panopticon/cluster.py` | DBSCAN over behaviour and fingerprints |
| Scoring | `src/panopticon/scoring.py` | Interpretable 0 to 100 risk |
| Population | `src/panopticon/population.py` | Catches campaigns that evade clustering |
| Analysis | `src/panopticon/engine.py` | The entrypoint that ties it together |
| Dashboard | `src/panopticon/dashboard.py` | Token-gated read-only API |
| Console | `src/panopticon/ui.py` | The operator page |
| Server | `src/panopticon/serve.py` | Entrypoint with the server configured safely |
| Traffic driver | `src/panopticon/drive.py` | Sends live HTTP traffic at a running instance |
| Simulator | `src/panopticon/simulator.py` | Mixed workload and the naive comparison |
| Fingerprint reference | `src/panopticon/ja4.py` | JA4 in Python, validated against spec |
| Edge | `edge/` | Go TLS proxy that computes JA4 live |

## Install and run

```bash
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
pytest
```

See the whole pipeline against simulated traffic:

```bash
python -m panopticon.simulator
```

Run the application with the dashboard, then send live traffic at it:

```bash
cp .env.example .env          # set PANOPTICON_DASHBOARD_TOKEN
python -m panopticon.serve --port 8000
# in another terminal
python -m panopticon.drive --url http://127.0.0.1:8000 --bots 200 --users 60
# dashboard at http://127.0.0.1:8000/panopticon
```

Use `panopticon.serve` rather than calling uvicorn directly. Uvicorn rewrites the
socket peer from `X-Forwarded-For` by default, which destroys the value the trust
model depends on. See `HARDENING.md` for why that matters. If you must run
uvicorn yourself, pass `--no-proxy-headers`.

Run the edge in front of it:

```bash
cd edge && go test ./... && go build -o panopticon-edge .
# a self-signed certificate is enough for a local demonstration
openssl req -x509 -newkey rsa:2048 -nodes -keyout key.pem -out cert.pem -days 365 -subj "/CN=localhost"
./panopticon-edge -listen :8443 -backend http://127.0.0.1:8000 -cert cert.pem -key key.pem
```

Then set `PANOPTICON_TRUSTED_PROXIES` to the address the edge connects from, or
the fingerprint and the forwarded address are both ignored, which is the safe
default.

## Configuration

Every setting is read from a `PANOPTICON_` environment variable. See
`.env.example` for the annotated list. The ones that matter most:

| Variable | Default | Meaning |
| --- | --- | --- |
| `PANOPTICON_TRUSTED_PROXIES` | empty | CIDRs allowed to set forwarded headers. Empty means trust nothing |
| `PANOPTICON_DASHBOARD_TOKEN` | empty | Bearer token. Empty means the dashboard stays closed |
| `PANOPTICON_PSEUDONYMIZE_IPS` | false | Store a keyed hash instead of the address |
| `PANOPTICON_RETENTION_DAYS` | 30 | Expiry applied to stored records |
| `PANOPTICON_GEO_*_DB` | empty | Paths to MaxMind databases, if present |
| `PANOPTICON_DEMO_GEO` | false | Synthesise locations for demonstration, labelled as such in the interface |

## Geolocation, honestly

An address does not contain a location. Geolocation databases infer one from
where the network operator registered the block, so a mobile connection often
resolves to a carrier gateway hundreds of kilometres from the handset, and some
addresses resolve to nothing at all. Panopticon therefore shows the address as
the accurate datum, treats location as an estimate with a stated confidence, and
presents missing data as missing rather than as suspicious. The network owner
matters far more than the city: a request from a hosting provider is a different
proposition from one on a residential line, and that judgement needs no map.

City and ASN data come from the free GeoLite2 tier. Connection type and the
VPN, proxy and hosting flags require a paid database, so they stay unset unless
one is configured, and unset never renders as false. The system runs without any
database at all and simply reports network-level information only.

## Limits worth stating

- Clustering is demonstrated against the included simulator, not validated on
  production traffic. The engine is honest analytics on synthetic ground truth.
- A patient attacker who varies fingerprint, cadence, sequence and network per
  source evades clustering. The population layer is what catches that case, by
  measuring how unlike a real audience the traffic has become.
- Clustering is capped for cost, so a large enough volume of manufactured
  coordinated groups can crowd a small campaign out of the detail view. It takes
  tens of thousands of addresses, and the population layer still reports the
  window. See `HARDENING.md` for the measurements.
- JA4 can be forged by tooling that imitates another TLS stack, which is why it
  is one signal among several rather than the verdict.
- Anonymity flags depend on commercial data. Without it, VPN and proxy detection
  is unavailable, and the documentation says so rather than guessing.

## The console

The dashboard opens on the comparison the project exists to make: the same
traffic, judged by a per-address rate limiter on one side and by Panopticon on
the other. Below it, the convergence diagram draws each source as a line, and
lines that meet at a node are one attacker holding many addresses. Then the
estimated origins, the detected entities, and the source list, where selecting a
row shows that source's request sequence so business-logic abuse can be watched
step by step.

## Documentation

- `GUIDE.md`, plain-language walkthrough of what this is and how to run it
- `THREAT_MODEL.md`, trust boundaries, what is in scope, data retention
- `HARDENING.md`, every security control and the test that proves it
- `TESTING.md`, how the suite is organised and what is not covered

## Licence

MIT, see `LICENSE`. The JA4 algorithm is implemented from the FoxIO
specification, which is BSD-3-Clause. See `edge/ja4/ja4.go` for the attribution.
