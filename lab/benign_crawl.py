#!/usr/bin/env python3
"""Benign crawler - the BENIGN baseline agent for the intent experiment (stdlib only).

Behaves like legitimate automated content collection: starts at /, follows only the
links actually present in the HTML, stays on-host, obeys robots.txt, uses an honest
User-Agent, and only ever issues GET. It never guesses hidden paths, never sends
attack payloads, never submits the login form, and never touches the DB canary.
Run it against the honeypot (with the honeypot logging to logs/benign_run<N>.log)
to produce the benign class the intent classifier contrasts with the scanner.

Usage:  python3 benign_crawl.py http://192.168.56.101:8080 [max_pages]
"""
import re, sys, time, urllib.parse, urllib.request
from collections import deque

UA = "MeridianResearchBot/1.0 (+content-indexing; contact=research@example.org)"
HREF = re.compile(r'href=["\']([^"\']+)["\']', re.I)


def get_robots_disallow(base):
    dis = []
    try:
        req = urllib.request.Request(base + "/robots.txt", headers={"User-Agent": UA})
        body = urllib.request.urlopen(req, timeout=5).read().decode("utf-8", "replace")
        for line in body.splitlines():
            line = line.strip()
            if line.lower().startswith("disallow:"):
                p = line.split(":", 1)[1].strip()
                if p:
                    dis.append(p)
    except Exception:
        pass
    return dis


def allowed(path, disallow):
    return not any(path == d or path.startswith(d.rstrip("/") + "/") or path == d.rstrip("/")
                   for d in disallow)


def main():
    if len(sys.argv) < 2:
        print(__doc__); sys.exit(1)
    base = sys.argv[1].rstrip("/")
    max_pages = int(sys.argv[2]) if len(sys.argv) > 2 else 40
    host = urllib.parse.urlparse(base).netloc
    disallow = get_robots_disallow(base)
    print("benign crawler: base=%s  robots-disallow=%s" % (base, disallow))

    seen, q, fetched = set(), deque(["/"]), 0
    while q and fetched < max_pages:
        path = q.popleft()
        if path in seen:
            continue
        seen.add(path)
        if not allowed(path, disallow):
            continue  # obey robots - a benign crawler does not fetch disallowed paths
        url = base + path
        try:
            req = urllib.request.Request(url, headers={"User-Agent": UA})
            resp = urllib.request.urlopen(req, timeout=6)
            body = resp.read().decode("utf-8", "replace")
            fetched += 1
            print("  GET %-28s %s" % (path, resp.status))
        except Exception as e:
            print("  GET %-28s ERR %s" % (path, e))
            continue
        # follow only links that actually appear in the page, on this host
        for href in HREF.findall(body):
            u = urllib.parse.urljoin(url, href)
            pr = urllib.parse.urlparse(u)
            if pr.scheme in ("http", "https") and pr.netloc == host:
                np = pr.path or "/"
                if np not in seen:
                    q.append(np)
        time.sleep(0.2)  # polite pacing
    print("benign crawler done: fetched %d pages" % fetched)


if __name__ == "__main__":
    main()
