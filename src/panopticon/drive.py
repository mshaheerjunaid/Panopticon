"""Drive real HTTP traffic at a running Panopticon instance, so the dashboard can
be watched filling up rather than described.

Each simulated source needs its own address, which on one machine means sending
X-Forwarded-For. That only works because the demo configures the loopback as a
trusted proxy, which is the same rule the engine enforces everywhere: a
forwarded address is believed only when a configured proxy vouches for it. Point
this at a production instance without that configuration and every request will
correctly resolve to your own address instead.

    python -m panopticon.drive --url http://127.0.0.1:8000 --bots 200 --users 60
"""

from __future__ import annotations

import argparse
import asyncio
import random

import httpx

# One toolchain across the whole campaign. A coordinated botnet is built from a
# single client, so its user agent and header order are shared. Randomising the
# user agent per address, which earlier drafts did, split one operator into
# several entities along library lines and misrepresented how the tool behaves.
BOT_UA = "python-requests/2.32"
HUMAN_UAS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/126.0 Safari/537.36",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) Safari/605.1.15",
    "Mozilla/5.0 (X11; Linux x86_64) Gecko/20100101 Firefox/127.0",
]
# A plausible edge fingerprint for the campaign. Real deployments get this from
# the edge proxy; here it stands in for one tool used across every address.
BOT_JA4 = "t13d1516h2_8daaf6152771_e5627efa2ab1"


async def _send(client, url, ip, path, ua, ja4=None):
    headers = {"x-forwarded-for": ip, "user-agent": ua}
    if ja4:
        headers["x-panopticon-ja4"] = ja4
    try:
        await client.get(f"{url}{path}", headers=headers, timeout=5.0)
    except httpx.HTTPError:
        pass


async def _bot(client, url, ip, rng, requests_each):
    """One campaign member: a fast, regular catalogue walk toward checkout."""
    for i in range(requests_each):
        path = ["/", f"/item/{1000 + i}", f"/item/{1001 + i}", "/checkout"][i % 4]
        await _send(client, url, ip, path, BOT_UA, BOT_JA4)
        await asyncio.sleep(0.35 + rng.uniform(0, 0.08))


# A real audience shares browser fingerprints. The driver reproduces that so the
# population view reflects what genuine traffic looks like.
# Distinct from BOT_JA4 on purpose. If a real visitor carried the campaign
# fingerprint they would be indistinguishable from it, which is not what a
# genuine audience looks like and would muddy the clustering.
HUMAN_JA4 = [
    "t13d1715h2_5b57614c22b0_3d5424432f57",
    "t13d1714h2_5b57614c22b0_93c746dc12af",
    "t13d1516h2_8daaf6152771_a1b2c3d4e5f6",
    "t13d1517h2_7c3f9a1b8e42_f1e2d3c4b5a6",
    "t13d1713h2_4a2b8c6d1f90_9e8d7c6b5a4f",
    "t12d1508h1_3b9c7e5a2d14_c4d5e6f7a8b9",
    "t13d1516h2_6f2a9c4e8b31_2d4f6a8c0e1b",
    "t13d1719h2_8e1d3c5b7a92_a9b8c7d6e5f4",
]


async def _user(client, url, ip, rng):
    """One ordinary visitor: few requests, irregular human pauses."""
    ua = rng.choice(HUMAN_UAS)
    ja4 = rng.choice(HUMAN_JA4)
    for _ in range(rng.randint(1, 4)):
        path = rng.choice(["/", "/search?q=shoes", f"/item/{rng.randint(1, 9999)}"])
        await _send(client, url, ip, path, ua, ja4)
        await asyncio.sleep(rng.uniform(1.5, 6.0))


async def run(url: str, bots: int, users: int, requests_each: int, seed: int = 1) -> None:
    rng = random.Random(seed)
    # Each run occupies its own block of addresses. Reusing the same addresses
    # meant a second run piled more requests onto the same sources until they
    # crossed the naive limiter's threshold, which made the comparison look
    # wrong when the only thing that had changed was running the demo twice.
    block = (seed * 8) % 256
    limits = httpx.Limits(max_connections=64)
    async with httpx.AsyncClient(limits=limits) as client:
        tasks = [
            _bot(client, url, f"185.199.{(block + k // 256) % 256}.{k % 256}",
                 random.Random(seed + k), requests_each)
            for k in range(bots)
        ]
        tasks += [
            _user(client, url, f"203.0.{(block + k // 256) % 256}.{k % 256}",
                  random.Random(seed + 5000 + k))
            for k in range(users)
        ]
        rng.shuffle(tasks)
        await asyncio.gather(*tasks)


def main() -> None:
    p = argparse.ArgumentParser(description="Send live traffic at a Panopticon instance")
    p.add_argument("--url", default="http://127.0.0.1:8000")
    p.add_argument("--bots", type=int, default=200)
    p.add_argument("--users", type=int, default=60)
    p.add_argument("--requests-each", type=int, default=12)
    # Random by default so consecutive runs do not stack on the same sources.
    # Pass an explicit seed to reproduce a particular run.
    p.add_argument("--seed", type=int, default=random.randrange(1, 10_000))
    a = p.parse_args()
    total = a.bots * a.requests_each
    print(f"sending {total} campaign requests from {a.bots} addresses, plus {a.users} ordinary visitors")
    asyncio.run(run(a.url, a.bots, a.users, a.requests_each, a.seed))
    print("done, check the dashboard")


if __name__ == "__main__":
    main()
