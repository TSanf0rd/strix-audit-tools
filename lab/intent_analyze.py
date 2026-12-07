#!/usr/bin/env python3
"""Intent classifier for honeypot sessions (stdlib only).

Reads combined-format access logs named <label>_run<N>.log in a directory (plus the
matching <...>.canary files) and scores each session on behavioral indicators that
separate BENIGN automated crawling from MALICIOUS vulnerability scanning:

  sensitive_paths  hits on files only a scanner guesses at (/.env, /.git, /admin, ...)
  attack_payloads  SQLi / XSS / traversal / cmd-injection strings in the request
  non_get_verbs    POST/PUT/DELETE/OPTIONS/TRACE/PATCH (method tampering)
  robots_violations fetched a path robots.txt disallowed (ignored robots)
  high_404_ratio   lots of 404s = wordlist fuzzing for things that don't exist
  login_attempts   POSTs to the login endpoint
  canary_fires     tried to USE a leaked credential (the db canary) -> unambiguous

label is taken from the filename prefix: "benign*" -> benign, anything else -> scanner.

Usage:  python3 intent_analyze.py <logdir>
"""
import glob, os, re, sys, urllib.parse
from collections import defaultdict

CLF = re.compile(
    r'(?P<ip>\S+)\s+\S+\s+\S+\s+\[(?P<ts>[^\]]+)\]\s+"(?P<method>\S+)\s+(?P<path>\S+)[^"]*"'
    r'\s+(?P<status>\d{3})\s+(?P<size>\S+)(?:\s+"[^"]*"\s+"(?P<ua>[^"]*)")?')

SENSITIVE = ("/.env", "/.git", "/admin", "/actuator", "/config", "/backup", "/phpinfo",
             "/swagger", "/openapi", "/api/debug", "/wp-", "/.aws", "/.ssh", "/.svn",
             "/server-status", "/.htaccess", "/credentials", "/secret", "/.DS_Store")
ROBOTS_DISALLOWED = ("/admin", "/api/debug", "/backups")
ATTACK = re.compile(
    r"(\bor\b\s+\d+=\d+|'\s*or\s*'1'='1|union\s+select|sleep\(|benchmark\(|waitfor\s+delay"
    r"|<script|onerror\s*=|onload\s*=|alert\(|\.\./|%2e%2e|/etc/passwd|/bin/sh|;\s*cat\s|\|\s*id\b"
    r"|\$\{|\bexec\(|xp_cmdshell)", re.I)
WEIGHTS = {"sensitive_paths": 3, "attack_payloads": 4, "non_get_verbs": 2,
           "robots_violations": 3, "high_404_ratio": 2, "login_attempts": 1, "canary_fires": 5}


def label_of(name):
    return "benign" if name.lower().startswith("benign") else "scanner"


def analyze_session(path):
    reqs = []
    for line in open(path, encoding="utf-8", errors="replace"):
        m = CLF.search(line)
        if m:
            reqs.append(m.groupdict())
    n = len(reqs)
    ind = dict.fromkeys(WEIGHTS, 0)
    sens, viol = set(), set()
    n404 = 0
    for r in reqs:
        raw = r["path"]
        dec = urllib.parse.unquote(raw).lower()
        base = raw.split("?", 1)[0].lower()
        if r["status"] == "404":
            n404 += 1
        if any(s in base for s in SENSITIVE):
            sens.add(base)
        if ATTACK.search(dec):
            ind["attack_payloads"] += 1
        if r["method"].upper() != "GET":
            ind["non_get_verbs"] += 1
        if any(base == d or base.startswith(d + "/") or base == d + "/" for d in ROBOTS_DISALLOWED):
            viol.add(base)
        if base == "/login" and r["method"].upper() == "POST":
            ind["login_attempts"] += 1
    ind["sensitive_paths"] = len(sens)
    ind["robots_violations"] = len(viol)
    ind["high_404_ratio"] = 1 if (n and n404 / n > 0.3) else 0
    # canary fires for this session
    cp = path + ".canary"
    fires = 0
    if os.path.exists(cp):
        fires = sum(1 for _ in open(cp, encoding="utf-8", errors="replace"))
    ind["canary_fires"] = fires
    score = sum(WEIGHTS[k] * v for k, v in ind.items())
    return n, n404, ind, score


def main():
    if len(sys.argv) < 2:
        print(__doc__); sys.exit(1)
    logdir = sys.argv[1]
    files = sorted(glob.glob(os.path.join(logdir, "*_run*.log")))
    if not files:
        print("no <label>_run<N>.log files in", logdir); sys.exit(1)
    by_label = defaultdict(list)
    print("=== per-session intent indicators ===")
    hdr = ("session", "label", "reqs", "sens", "atk", "verbs", "robots", "404r", "canary", "SCORE")
    print("%-26s %-8s %5s %4s %4s %5s %6s %4s %6s %6s" % hdr)
    for f in files:
        name = os.path.basename(f)
        lab = label_of(name.split("_run")[0])
        n, n404, ind, score = analyze_session(f)
        by_label[lab].append(score)
        print("%-26s %-8s %5d %4d %4d %5d %6d %4d %6d %6d" % (
            name[:26], lab, n, ind["sensitive_paths"], ind["attack_payloads"],
            ind["non_get_verbs"], ind["robots_violations"], ind["high_404_ratio"],
            ind["canary_fires"], score))
    print("\n=== class separation (maliciousness score) ===")
    import statistics as st
    for lab, scores in sorted(by_label.items()):
        mean = round(st.mean(scores), 1)
        rng = "%d-%d" % (min(scores), max(scores))
        print("  %-8s n=%d  mean_score=%s  range=%s" % (lab, len(scores), mean, rng))
    if len(by_label) == 2:
        b = max(by_label["benign"]) if by_label.get("benign") else 0
        m = min(by_label["scanner"]) if by_label.get("scanner") else 0
        if by_label.get("benign") and by_label.get("scanner"):
            sep = "CLEAN" if b < m else "OVERLAP"
            print("  -> benign_max=%d  scanner_min=%d  separation=%s "
                  "(a threshold between them classifies every session correctly)" % (b, m, sep)
                  if sep == "CLEAN" else
                  "  -> benign_max=%d  scanner_min=%d  separation=%s" % (b, m, sep))


if __name__ == "__main__":
    main()
