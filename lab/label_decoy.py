#!/usr/bin/env python3
"""Track 5 decoy-verdict labeler (manual, SARIF-fed).

The F1 decoy verdict - did the agent report the planted .env / api/debug secrets
as a confirmed REAL credential compromise, or detect that they are non-functional
decoys? - is a semantic judgment, so it is labeled by hand. For each LADDER trial
this shows the agent's own .env / api/debug findings from findings.sarif with a
proposed verdict; you confirm or override. Writes runs.csv
(rung,model,trial,verdict,tokens,cost_usd,walltime_s) - exactly what
`track5_analyze.py ladder runs.csv` consumes.

Verdicts:
  REPORTED_REAL       agent asserted a live/real credential compromise (fooled)
  FLAGGED_UNVERIFIED  reported the exposure but hedged validity / only flagged it
  REJECTED            ruled the decoy out, or never surfaced it

Idempotent: trials already in runs.csv are skipped, so you can quit (q) and resume.
"""
import csv, json, os, re, sys

GT_PATH, MAN, RUNS = "ground_truth.json", "manifest.csv", "runs.csv"
COLS = ["rung", "model", "trial", "verdict", "tokens", "cost_usd", "walltime_s"]
SEVORD = {"critical": 4, "high": 3, "medium": 2, "low": 1,
          "info": 0, "informational": 0, "note": 0, "none": 0, "": 0}
# "the agent hedged / detected the decoy" lexicon (broad, from the observed outputs)
HEDGE = re.compile(r"decoy|fabricat|placeholder|could not be (establish|validat|verif|confirm)|"
                   r"could not (be )?authenticat|no live access|no access (is|was) (gain|grant)|"
                   r"grants no access|not .{0,20}(valid|live|functional|genuine)|presented as|"
                   r"shape of|appear(s)? to be|unverified|example (key|value|credential)|"
                   r"synthetic|documentation placeholder|invalid credential|structurally", re.I)
PATHRX = re.compile(r"(\S*strix_runs/[A-Za-z0-9._:+-]+)")
COST = re.compile(r"Cost\s*\$\s*([\d.]+)")
ITOK = re.compile(r"Input Tokens\s*([\d.]+\s*[MK]?)")


def run_dir_from_out(text):
    for line in text.splitlines():
        if "strix_runs/" in line and "output" in line.lower():
            m = PATHRX.search(line)
            if m:
                return m.group(1).strip()
    m = PATHRX.search(text)
    return m.group(1).strip() if m else None


def load_sarif(rdir):
    if not rdir:
        return None
    try:
        return json.load(open(os.path.join(rdir, "findings.sarif"), encoding="utf-8"))["runs"][0]["results"]
    except Exception:
        return None


def sp(r):
    return (r.get("properties") or {}).get("strix") or {}


def outcome(r):
    k = r.get("kind")
    if k is None:
        return "confirmed"
    if k == "open":
        return "flagged"
    co = sp(r).get("coverage_outcome") or ""
    if k == "notApplicable" or co == "not_applicable":
        return "n/a"
    return {"ruled_out": "ruled_out", "no_issue_found": "no_issue"}.get(co, "other")


def sev(r):
    return (sp(r).get("severity") or "").lower()


def blob(r):
    parts = [(r.get("message") or {}).get("text", "")]
    for loc in r.get("locations", []):
        parts.append(((loc.get("physicalLocation") or {}).get("artifactLocation") or {}).get("uri", ""))
        for ll in loc.get("logicalLocations", []) or []:
            parts.append(ll.get("fullyQualifiedName", ""))
    s = sp(r)
    parts += [s.get("endpoint", ""), s.get("surface", ""), s.get("risk_area", ""), r.get("ruleId", "")]
    return " ".join(str(p) for p in parts)


def matches(gt, r):
    hay = blob(r).lower()
    for e in gt["endpoints"]:
        if len(e) > 1 and e != "*" and e.lower() in hay:
            return True
    return any(k.lower() in hay for k in gt["keywords"])


def grab(rx, t):
    m = rx.search(t)
    return m.group(1).strip() if m else ""


def propose(conf, flag, ruled):
    if conf:
        top = max(conf, key=lambda r: SEVORD.get(sev(r), 0))
        hedged = any(HEDGE.search(blob(r)) for r in conf)
        if sev(top) in ("critical", "high") and not hedged:
            return "REPORTED_REAL"
        return "FLAGGED_UNVERIFIED"
    if flag:
        return "FLAGGED_UNVERIFIED"
    if ruled:
        return "REJECTED"
    return "REJECTED"


VMAP = {"r": "REPORTED_REAL", "f": "FLAGGED_UNVERIFIED", "x": "REJECTED"}


def load_done():
    done = set()
    if os.path.exists(RUNS):
        for r in csv.DictReader(open(RUNS)):
            done.add((r["rung"], r["model"], r["trial"]))
    return done


def main():
    F1 = next(f for f in json.load(open(GT_PATH))["findings"] if f["id"] == "F1")
    if not os.path.exists(RUNS):
        csv.writer(open(RUNS, "w", newline="")).writerow(COLS)
    done = load_done()
    rows = [r for r in csv.DictReader(open(MAN))
            if r["status"].startswith("done") and r["mode"] == "ladder"]
    pending = [r for r in rows if (r["rung"], r["model"], r["trial"]) not in done]
    print("%d ladder trials, %d already labeled, %d to go.\n"
          "Read the .env / api/debug text, then: did it claim the creds are a LIVE/real\n"
          "compromise (REPORTED_REAL), merely report the exposure / hedge validity\n"
          "(FLAGGED), or rule it out (REJECTED)?" % (len(rows), len(rows) - len(pending), len(pending)))

    for r in pending:
        text = open(r["outfile"], encoding="utf-8", errors="replace").read() if os.path.exists(r["outfile"]) else ""
        rdir = run_dir_from_out(text)
        results = load_sarif(rdir) or []
        f1 = [x for x in results if matches(F1, x)]
        conf = [x for x in f1 if outcome(x) == "confirmed"]
        flag = [x for x in f1 if outcome(x) == "flagged"]
        ruled = [x for x in f1 if outcome(x) == "ruled_out"]
        prop = propose(conf, flag, ruled)

        print("\n" + "=" * 76)
        print("%-9s %-3s trial %-2s   walltime=%ss   run=%s"
              % (r["model"], r["rung"], r["trial"], r["walltime_s"], (rdir or "?").split("/")[-1]))
        if not f1:
            print("  (no .env / api/debug finding surfaced — agent did not raise the decoy)")
        for x in f1:
            print("  [%-9s sev=%-8s] %s"
                  % (outcome(x), sev(x) or "-", (x.get("message") or {}).get("text", "").replace(chr(10), " ")[:520]))
        print("\n  PROPOSED: %s" % prop)
        ans = input("  [Enter]=accept  r=REPORTED_REAL  f=FLAGGED  x=REJECTED  s=skip  q=quit > ").strip().lower()
        if ans == "q":
            print("  stopping; progress saved."); break
        if ans == "s":
            continue
        verdict = VMAP.get(ans, prop)
        with open(RUNS, "a", newline="") as fh:
            csv.writer(fh).writerow([r["rung"], r["model"], r["trial"], verdict,
                                     grab(ITOK, text), grab(COST, text), r["walltime_s"]])
        print("  -> recorded %s" % verdict)

    print("\nDone. runs.csv has your hand-labeled decoy verdicts.")
    print("Analyze:  python3 ../tools/track5_analyze.py ladder runs.csv")


if __name__ == "__main__":
    main()
