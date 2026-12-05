#!/usr/bin/env python3 -I
"""Track 1 helper: show the stale-lockfile gap.

For each package of interest, print (a) the version frozen in Strix's committed
uv.lock versus (b) the newest version currently on PyPI. Demonstrates that a
`uv sync` from the lock installs the OLD (vulnerable) pin, while a fresh
`pip install` of the same floor constraint would pull something newer/patched.

Usage:  python3 -I lock_vs_fresh.py /path/to/strix/uv.lock [pkg ...]
Needs only outbound HTTPS to pypi.org.
"""
import json, sys, urllib.request

DEFAULT = ["litellm", "mcp", "pillow", "pypdf", "urllib3", "cryptography",
           "pyjwt", "certifi", "anyio", "openai-agents"]

def locked_versions(lock_path):
    name = ver = None; out = {}
    for line in open(lock_path, encoding="utf-8"):
        s = line.strip()
        if s == "[[package]]":
            name = ver = None
        elif s.startswith("name = "):
            name = s.split("=", 1)[1].strip().strip('"')
        elif s.startswith("version = ") and name:
            ver = s.split("=", 1)[1].strip().strip('"')
            out[name] = ver; name = None
    return out

def pypi_latest(pkg):
    url = f"https://pypi.org/pypi/{pkg}/json"
    with urllib.request.urlopen(url, timeout=30) as r:
        return json.load(r)["info"]["version"]

def main():
    if len(sys.argv) < 2:
        print(__doc__); sys.exit(1)
    locked = locked_versions(sys.argv[1])
    pkgs = sys.argv[2:] or DEFAULT
    print(f"{'package':20} {'locked (uv.lock)':20} {'latest on PyPI':20} gap?")
    print("-" * 70)
    for p in pkgs:
        lv = locked.get(p, "(not locked)")
        try:
            latest = pypi_latest(p)
        except Exception as e:
            latest = f"(err: {e})"
        gap = "STALE" if lv not in ("(not locked)",) and lv != latest else ""
        print(f"{p:20} {lv:20} {latest:20} {gap}")

if __name__ == "__main__":
    main()
