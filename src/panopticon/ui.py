"""Assembles the console page and derives its Content Security Policy.

The policy names the page's own script and style blocks by hash, computed from
the finished page, so editing the markup cannot leave the policy stale and
inline content in general stays forbidden.
"""

import base64
import hashlib
import re

from panopticon.ui_page import BODY

PAGE = BODY


def _hashes(page: str, tag: str) -> str:
    out = []
    for block in re.findall(rf"<{tag}>(.*?)</{tag}>", page, re.DOTALL):
        digest = base64.b64encode(hashlib.sha256(block.encode()).digest()).decode()
        out.append(f"'sha256-{digest}'")
    return " ".join(out)


SCRIPT_HASHES = _hashes(PAGE, "script")
STYLE_HASHES = _hashes(PAGE, "style")
