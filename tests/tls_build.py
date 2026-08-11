"""Assemble a raw TLS ClientHello for tests. Not collected by pytest."""


def ext(etype: int, data: bytes = b"") -> tuple[int, bytes]:
    return (etype, data)


def sni_ext(host: bytes = b"example.com") -> tuple[int, bytes]:
    entry = b"\x00" + len(host).to_bytes(2, "big") + host      # name type 0 + name
    return (0x0000, len(entry).to_bytes(2, "big") + entry)


def alpn_ext(*protos: bytes) -> tuple[int, bytes]:
    items = b"".join(len(p).to_bytes(1, "big") + p for p in protos)
    return (0x0010, len(items).to_bytes(2, "big") + items)


def supported_versions_ext(*versions: int) -> tuple[int, bytes]:
    blob = b"".join(v.to_bytes(2, "big") for v in versions)
    return (0x002B, len(blob).to_bytes(1, "big") + blob)


def sig_algs_ext(*algs: int) -> tuple[int, bytes]:
    blob = b"".join(a.to_bytes(2, "big") for a in algs)
    return (0x000D, len(blob).to_bytes(2, "big") + blob)


def build_client_hello(version: int, ciphers: list[int], extensions: list[tuple[int, bytes]]) -> bytes:
    cs = b"".join(c.to_bytes(2, "big") for c in ciphers)
    ext_bytes = b"".join(t.to_bytes(2, "big") + len(d).to_bytes(2, "big") + d for t, d in extensions)
    body = (
        version.to_bytes(2, "big")
        + b"\x00" * 32                       # random
        + b"\x00"                            # session id length 0
        + len(cs).to_bytes(2, "big") + cs
        + b"\x01\x00"                        # 1 compression method, null
        + len(ext_bytes).to_bytes(2, "big") + ext_bytes
    )
    return b"\x01" + len(body).to_bytes(3, "big") + body
