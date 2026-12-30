#!/usr/bin/env python3
"""Download the IEEE MAC vendor list and put it where the builds embed it (optional, run before building).

    python3 tools/fetch_oui.py              download from IEEE
    python3 tools/fetch_oui.py oui.txt      use a copy you already downloaded

The lists are not part of this repository. Without them the apps still build; they know fewer vendor names.
"""
import re
import sys
import urllib.request
from pathlib import Path

URL = "https://standards-oui.ieee.org/oui/oui.txt"
ROOT = Path(__file__).resolve().parent.parent
TARGETS = [
    ROOT / "desktop/engine/res/oui_embedded.txt",
    ROOT / "desktop/src/NetReconDesk/engine/oui.txt",
    ROOT / "android/NetRecon.Core/Resources/oui_embedded.txt",
]


def main() -> int:
    if len(sys.argv) > 1:
        raw = Path(sys.argv[1]).read_bytes()
    else:
        print("Downloading", URL)
        req = urllib.request.Request(URL, headers={"User-Agent": "Mozilla/5.0 (fetch_oui.py)"})
        with urllib.request.urlopen(req, timeout=120) as r:
            raw = r.read()
    vendors = {}
    for line in raw.decode("utf-8", "replace").splitlines():
        m = re.match(r"([0-9A-Fa-f]{2})-([0-9A-Fa-f]{2})-([0-9A-Fa-f]{2})\s+\(hex\)\s+(.+)", line)
        if m:
            vendors[":".join(m.group(1, 2, 3)).lower()] = m.group(4).strip()
    if not vendors:
        print("No vendors found: this is not the IEEE oui.txt", file=sys.stderr)
        return 1
    text = "".join(f"{k}\t{v}\n" for k, v in sorted(vendors.items()))
    for t in TARGETS:
        t.parent.mkdir(parents=True, exist_ok=True)
        t.write_text(text, encoding="utf-8", newline="\n")
        print(f"{len(vendors)} vendors -> {t.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
