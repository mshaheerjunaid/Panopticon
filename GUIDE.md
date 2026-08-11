# Guide

A plain-language walkthrough. Read this one if you want to understand what
Panopticon is for before reading how it is built.

## The problem

**In plain words.** Imagine a shop with one security guard. His rule is simple:
if the same person comes through the door thirty times in an hour, stop them.
That rule works fine until a thousand different people walk in, each takes one
item, and they all turn out to be working for the same person. No individual
broke the rule. The shop still gets emptied.

**In detail.** Rate limiting counts requests per address. A distributed campaign
spreads its work across thousands of addresses so that no address exceeds any
threshold. Each request is well-formed and each source looks light and ordinary.
The attack exists only in the pattern across sources, and a defence that never
compares sources to each other cannot see it.

## The idea

**In plain words.** Stop asking who someone is and start asking how they behave.
A thousand people who walk the same route, at the same pace, wearing the same
shoes, arriving within the same minute, are not a thousand strangers.

**In detail.** Panopticon builds a behavioural profile for every source: how
fast it sends requests, how regular the gaps are, which routes it walks and in
what order, whether it is stepping through sequential identifiers, how often it
errors, and what its TLS fingerprint is. Then it clusters those profiles. The
address is deliberately not part of the profile, because the address is the
thing the attacker is changing. Sources that share behaviour land together and
are reported as one entity.

## Why the TLS fingerprint matters

**In plain words.** When any program opens a secure connection, it introduces
itself in a very particular way, like a handwriting sample. Different software
writes differently. An attacker can change their name and address easily, but
changing their handwriting means changing the software they are using.

**In detail.** JA4 is a fingerprint of the TLS ClientHello, the first message a
client sends. It reflects the client's TLS library, its cipher list, and its
extension set. A campaign running one tool across a thousand addresses produces
the same fingerprint a thousand times. It can be forged with effort, so
Panopticon treats it as one strong signal among several rather than as proof.

The fingerprint has to be captured before the secure connection is established,
which is why there is a small Go program in `edge/` that sits in front of the
application. By the time the application receives a request, that first message
is long gone.

## What the location column really means

**In plain words.** An address does not contain a location. Any map pin is a
guess based on where the internet provider registered that block of addresses.
Someone on a mobile phone in one city can appear in another city entirely,
because the traffic exits through the carrier's gateway there. Chasing an exact
location produces confident, wrong answers.

**In detail.** Panopticon always shows the address itself, which is the accurate
datum, and treats location as an estimate carrying a confidence value. It shows
who owns the network, which is far more useful: a request from a hosting company
is a different proposition from one on a home broadband line, and that judgement
needs no map at all. When location data is missing, it says so plainly instead of
displaying it as something suspicious.

## What you actually see

Run the simulator and it prints the whole argument in a few lines:

```
events: 2544  sources: 250
naive per-IP cap blocks: 0 requests
clusters found: 1
  cluster 0: 200 sources, risk 70, hosting 100%, shared {header_order_hash, ja4, asn, sequence}
flagged sources: 200
```

Two hundred addresses sending twelve requests each. The rate limiter blocks
nothing, because nobody broke its rule. Panopticon reports them as one group,
gives the group a risk score, and names the fingerprint they share.

The dashboard shows the same thing continuously: the clusters it has found, the
sources it has flagged, and for each one a plain list of reasons such as "part of
a coordinated cluster of 200 sources" or "machine-speed cadence, 0.40s between
requests".

## Running it

**Just the demonstration**, no setup beyond installing:

```bash
pip install -e ".[dev]"
python -m panopticon.simulator
```

**The console, with live traffic:**

```bash
cp .env.example .env
# set PANOPTICON_DASHBOARD_TOKEN to something long and random
# set PANOPTICON_TRUSTED_PROXIES=127.0.0.1/32 and PANOPTICON_DEMO_GEO=true for the demo
python -m panopticon.serve --port 8000
```

Open `http://127.0.0.1:8000/panopticon`, paste the token, press Connect. Then in
another terminal, send traffic at it:

```bash
python -m panopticon.drive --url http://127.0.0.1:8000 --bots 200 --users 60
```

Watch the top of the page. The left figure is what a per-address rate limiter
blocked, and it stays at zero. The right figure is how many sources Panopticon
identified as one coordinated entity, and it climbs to two hundred. Below that,
the convergence diagram draws every source as a line, and the lines that meet at
a single node are one attacker holding many addresses.

The dashboard stays closed until a token is set, on purpose. Start it with
`panopticon.serve` rather than uvicorn directly: uvicorn overwrites the address a
connection actually came from, which is the one fact the trust rules depend on.

**With the edge in front,** so real TLS fingerprints are captured:

```bash
cd edge && go build -o panopticon-edge .
# self-signed certificate for the local demo (use Git Bash or WSL on Windows)
openssl req -x509 -newkey rsa:2048 -nodes -keyout key.pem -out cert.pem -days 365 -subj "/CN=localhost"
./panopticon-edge -listen :8443 -backend http://127.0.0.1:8000 -cert cert.pem -key key.pem
```

Then set `PANOPTICON_TRUSTED_PROXIES` to the address the edge connects from.
Until you do, the application ignores the fingerprint and the forwarded address,
because a header nobody vouched for is a claim rather than a fact.

## The clever attacker, and why it still does not work

Suppose an attacker reads all of this and decides to make every one of their
sources look completely different: its own fingerprint, its own pace, its own
route, its own network. Clustering compares sources to each other, so it finds
nothing. That evasion works.

It also gives them away. A real audience shares fingerprints, because there are
only so many versions of Chrome and Safari in the world, so a hundred real
visitors show up as a handful of distinct fingerprints between them. An attacker
who makes all five thousand of their sources unique produces a crowd where every
single person is unlike every other, which no real audience has ever looked like.

So there are two ways to lose and no way to win. Look similar and get grouped.
Look unique and stand out as a population that cannot be real. That second check
is what the population panel shows, and it needs no training period, because the
ratio means something on its own.

## Honest limits

It does not block anything. It watches and reports, and something else decides
what to do about it.

It will not catch a patient attacker who varies pace, route, fingerprint and
network for every source. Making the attack that expensive is the point.

The clustering was demonstrated against simulated traffic, not proven on a busy
production site. Anyone deploying it should expect to tune the sensitivity
against their own normal traffic first.

Detecting VPNs and proxies needs a commercial data subscription. Without one,
those columns stay empty rather than guessing, and the system still works,
because the network owner and the behaviour carry most of the signal.

## Replacing the logo

The mark in the console header lives in `src/panopticon/ui.py`, in the element
with class `mark`, embedded as a base64 data URI so the page stays a single file.
The full resolution original is at `docs/logo.png`.

To replace it, encode the new image and swap the data URI:

```bash
python -c "import base64,pathlib; print('data:image/png;base64,' + base64.b64encode(pathlib.Path('new.png').read_bytes()).decode())"
```

Keep it square and around 64 pixels, which is twice the display size so it stays
sharp on a high density screen. The security policy is recalculated from the page
automatically, so nothing else needs changing.
