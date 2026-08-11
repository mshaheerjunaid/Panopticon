# Threat model

What Panopticon defends, what it assumes, and what it deliberately leaves alone.
Written so that a reader can tell quickly whether it fits their situation.

## What it protects

An HTTP application from coordinated abuse that hides behind address diversity:
credential stuffing across a botnet, catalogue scraping, inventory and pricing
abuse, business-logic abuse, and enumeration of identifiers. The shared property
of these is that no single request is malformed. The attack lives in the pattern
across requests, and per-request or per-address defences cannot see a pattern
they never assemble.

## What it does not protect against

- Volumetric floods that saturate the link. That is handled upstream by the
  network or hosting provider, before traffic reaches this layer.
- Payload attacks such as SQL injection or cross-site scripting. That is a WAF's
  job, and Panopticon does not inspect bodies.
- A single-source flood, which an ordinary rate limiter already solves more
  cheaply.
- Attacks against the application's own authentication and session handling.

## Trust boundaries

There are three, and every security decision follows from them.

**1. The client is untrusted, completely.** Anything the client can set is a
claim, not a fact: the forwarded address header, the fingerprint header, the
user agent, the request path, the correlation id. Each is either validated,
sanitised, bounded, or discarded before it is stored.

**2. The edge is trusted only when it is configured.** The reverse proxy is the
only party permitted to assert the client's real address and the JA4
fingerprint. That trust is enforced by network position: the request must arrive
from a socket peer inside `PANOPTICON_TRUSTED_PROXIES`. With no trusted proxies
configured, no forwarded claim is believed at all. The default is empty, so the
safe configuration is also the default one.

**3. The dashboard is a privileged surface.** It exposes network telemetry about
identifiable people, so it requires a bearer token and stays closed when no
token is set. It is read-only and performs no enforcement action.

## What an attacker can do, and what happens

| Attacker action | Result |
| --- | --- |
| Rotate across thousands of addresses | Clustered as one entity by shared behaviour and fingerprint |
| Randomise the user agent per request | No effect, the user agent is not a clustering feature |
| Forge `X-Forwarded-For` to hide or to frame someone | Ignored unless the request came from a trusted proxy, and then only the untrusted portion of the chain is used |
| Send a forged JA4 header | Discarded unless it came from a trusted proxy, and the edge deletes any client-supplied value before setting its own |
| Send control characters or huge values in headers or paths | Stripped and truncated before storage, so logs and displays cannot be forged |
| Choose a correlation id to confuse records | Ignored, the server always generates its own |
| Open a very large number of distinct sources to slow analysis | Analysis is capped at a configured number of sources per pass, busiest first |
| Flood the edge with half-open connections | Fingerprint entries are bounded and expire, and handshake reads carry a deadline |
| Vary fingerprint, cadence, sequence and network per source | Evades behavioural clustering. This is the real limit, and the cost of doing it is the defence |

## Personal data

Connection telemetry is personal data in most jurisdictions, including under the
UK and EU General Data Protection Regulation, because an address plus a
behavioural fingerprint can identify a person. Three commitments follow.

**Lawful basis.** Processing rests on legitimate interest in securing the
service. That basis holds only while the data is used for security and is not
repurposed for profiling, advertising, or tracking.

**Retention.** Records expire. `PANOPTICON_RETENTION_DAYS` sets the window, the
Redis backend applies it as a key expiry, and the in-memory store is bounded by
capacity and lost on restart. Indefinite retention of visitor telemetry is not
a defensible position for a security tool and is not the default here.

**Minimisation.** Set `PANOPTICON_PSEUDONYMIZE_IPS` to store a keyed hash of the
address instead of the address itself. Clustering is unaffected, because the
address was never a clustering feature. The salt must be set and kept secret,
since the address space is small enough to brute force an unsalted hash.

Anyone deploying this should also say in their privacy notice that connection
telemetry is collected for security, and for how long it is kept.

## Ethical scope

The name is a deliberate reference and the irony is not lost. This is a
surveillance tool pointed at traffic, and the honest position is that it should
observe as little as it needs to, for as short a time as it needs to, and be
used to protect a service rather than to profile the people using it. That is
why enforcement is out of scope, retention is bounded, pseudonymisation is
supported, and location is reported as an estimate rather than a claim.

## Residual risks

- Commercial anonymity data is not present in the free configuration, so VPN and
  proxy traffic is not identified as such.
- Residential proxy networks route through real consumer addresses, so ASN
  reputation cannot see them. Behavioural clustering is the only layer that can,
  and it is the reason ASN is not the primary signal.
- Corporate secure web gateways and privacy relays make ordinary users look like
  datacentre traffic. Hosting is scored as one contributing signal, never as a
  verdict on its own.
- The clustering thresholds are tuned against simulated traffic. Any real
  deployment should expect to tune `eps` and `min_samples` against its own
  baseline before trusting the output.
