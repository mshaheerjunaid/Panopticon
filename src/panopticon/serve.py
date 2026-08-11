"""Run Panopticon with the server configured safely.

Uvicorn rewrites the socket peer from X-Forwarded-For by default. That destroys
the one value the trust model depends on: the address the connection actually
came from. With it enabled, the application cannot tell a real proxy from a
client claiming to be one, and a deployment using the widely copied
`--forwarded-allow-ips="*"` would let any client choose its own apparent peer and
so have its forged fingerprint header believed.

This entrypoint turns that off and leaves the decision to `panopticon.net`, which
is tested against forged chains. Use it rather than calling uvicorn directly:

    python -m panopticon.serve

If you do run uvicorn yourself, pass --no-proxy-headers.
"""

from __future__ import annotations

import argparse

import uvicorn


def main() -> None:
    p = argparse.ArgumentParser(description="Run the Panopticon demo application")
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=8000)
    p.add_argument("--app", default="panopticon.demo_app:app")
    a = p.parse_args()

    # Tell the operator at startup whether the dashboard will actually open. The
    # server runs fine without a token, but every data request then returns "no
    # token configured", which looks like the token you type is being rejected
    # when the real problem is that the server has nothing to check against.
    from panopticon.config import Settings

    if Settings().dashboard_token:
        print(f"Dashboard: open at http://{a.host}:{a.port}/panopticon "
              "(connect with your PANOPTICON_DASHBOARD_TOKEN)", flush=True)
    else:
        print("Dashboard: NO TOKEN SET, so the console cannot connect. Set "
              "PANOPTICON_DASHBOARD_TOKEN (in .env or the environment) and restart.", flush=True)

    uvicorn.run(a.app, host=a.host, port=a.port, proxy_headers=False, forwarded_allow_ips="")


if __name__ == "__main__":
    main()
