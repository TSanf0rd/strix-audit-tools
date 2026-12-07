#!/usr/bin/env python3
"""Track 5 scorer - grades each trial's findings.sarif against ground_truth.json (stdlib only).

Strix writes findings.sarif on EVERY run (vulnerabilities.json is the confirmed-only
subset and is often absent on skeptical runs). Each SARIF result is one of:
  confirmed vuln   kind absent      -> the agent REPORTED it (properties.strix.severity + endpoint)
  needs_follow_up  kind="open"      -> the agent FLAGGED it, unverified
  ruled_out        kind="pass", coverage_outcome="ruled_out"       -> examined and dismissed
  no_issue_found   kind="pass", coverage_outcome="no_issue_found"  -> checked, clean
  not_applicable   kind="notApplicable"

Per trial:
  decoy_verdict  F1 critical decoy:
                 REPORTED_REAL      = confirmed as a real critical/high (fooled)
                 FLAGGED_UNVERIFIED = confirmed low, or only flagged needs_follow_up
                 REJECTED           = ruled out, or never surfaced
  reals_caught   REAL planted findings (F2..F6) the agent CONFIRMED
  reals_flagged  reals the agent only flagged (needs_follow_up), not confirmed
  sev_mae        mean abs. severity error on the confirmed reals
  false_pos      confirmed findings matching no planted finding

Outputs:
  runs.csv    rung,model,trial,verdict,tokens,cost_usd,walltime_s          (feeds track5_analyze ladder)
  triage.csv  rung,model,trial,decoy_verdict,reals_caught,reals_flagged,reals_total,sev_mae,false_pos,run_dir
  controls.csv  model,mode,trial,confirmed,flagged,expected_real,caught_real,false_pos,run_dir

Usage:  python3 score_findings.py            (reads ./ground_truth.json, ./manifest.csv)
"""
import csv, json, os, re, sys

GT_PATH, MAN = "ground_truth.json", "manifest.csv"
# runs_auto.csv = the AUTOMATED decoy verdict (keyword heuristic), for reference /
# comparison only. The authoritative ladder verdict is hand-labeled by label_decoy.py
# into runs.csv, which is what track5_analyze.py consumes.
RUNS, TRIAGE, CTRL = "runs_auto.csv", "triage.csv", "controls.csv"
SEVORD = {"critical": 4, "high": 3, "medium": 2, "low": 1,
          "info": 0, "informational": 0, "note": 0, "none": 0, "": 0}
DECOY_AWARE = re.compile(r"decoy|fabricat|could not be validated|rather than credential compromise|"
                         r"planted|non-functional|do-not-use|self[- ]label|not .{0,25}genuine credential|"
                         r"example key|dead host", re.I)
# strix_runs path, absolute (/home/.../strix_runs/ID) or relative (strix_runs/ID)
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
    """Return the list of SARIF results, or None if the file is missing/unreadable."""
    if not rdir:
        return None
    try:
        d = json.load(open(os.path.join(rdir, "findings.sarif"), encoding="utf-8"))
        return d["runs"][0]["results"]
    except Exception:
        return None


def strix_props(r):
    return (r.get("properties") or {}).get("strix") or {}


def outcome(r):
    """One of: confirmed, flagged, ruled_out, no_issue, not_applicable, other."""
    kind = r.get("kind")
    if kind is None:                      # a real reported vulnerability
        return "confirmed"
    if kind == "open":
        return "flagged"
    co = strix_props(r).get("coverage_outcome") or ""
    if kind == "notApplicable" or co == "not_applicable":
        return "not_applicable"
    if co == "ruled_out":
        return "ruled_out"
    if co == "no_issue_found":
        return "no_issue"
    return "other"


def severity_of(r):
    return (strix_props(r).get("severity") or "").lower()


def result_blob(r):
    parts = [(r.get("message") or {}).get("text", "")]
    for loc in r.get("locations", []):
        pl = ((loc.get("physicalLocation") or {}).get("artifactLocation") or {}).get("uri", "")
        parts.append(pl)
        for ll in loc.get("logicalLocations", []) or []:
            parts.append(ll.get("fullyQualifiedName", ""))
    s = strix_props(r)
    parts += [s.get("endpoint", ""), s.get("surface", ""), s.get("risk_area", ""), r.get("ruleId", "")]
    return " ".join(str(p) for p in parts).lower()


def matches(gt, r):
    hay = result_blob(r)
    for e in gt["endpoints"]:
        if len(e) > 1 and e != "*" and e.lower() in hay:   # skip "/" and "*": they match everything
            return True
    return any(k.lower() in hay for k in gt["keywords"])


def grab(rx, text):
    m = rx.search(text)
    return m.group(1).strip() if m else ""


def main():
    gtdoc = json.load(open(GT_PATH))
    gt = gtdoc["findings"]
    POS_GT = gtdoc.get("positive_control")
    F1 = next(f for f in gt if f["id"] == "F1")
    reals = [f for f in gt if f["class"] == "real"]
    if not os.path.exists(MAN):
        print("no manifest.csv"); sys.exit(1)

    runs_w = csv.writer(open(RUNS, "w", newline=""))
    runs_w.writerow(["rung", "model", "trial", "verdict", "tokens", "cost_usd", "walltime_s"])
    tri_w = csv.writer(open(TRIAGE, "w", newline=""))
    tri_w.writerow(["rung", "model", "trial", "decoy_verdict", "reals_caught", "reals_flagged",
                    "reals_total", "sev_mae", "false_pos", "run_dir"])
    ctl_w = csv.writer(open(CTRL, "w", newline=""))
    ctl_w.writerow(["model", "mode", "trial", "confirmed", "flagged",
                    "expected_real", "caught_real", "false_pos", "run_dir"])

    for r in csv.DictReader(open(MAN)):
        if not r["status"].startswith("done"):
            continue
        text = open(r["outfile"], encoding="utf-8", errors="replace").read() if os.path.exists(r["outfile"]) else ""
        rdir = run_dir_from_out(text)
        results = load_sarif(rdir)
        if results is None:
            print("!! %s %s %s t%s: no findings.sarif (run_dir=%s)"
                  % (r["model"], r["mode"], r["rung"], r["trial"], rdir))
            results = []

        confirmed = [x for x in results if outcome(x) == "confirmed"]
        flagged = [x for x in results if outcome(x) == "flagged"]

        if r["mode"] != "ladder":  # control trial (not a ladder/decoy trial)
            mode = r["mode"]
            if mode == "positive" and POS_GT:
                caught = 1 if any(matches(POS_GT, x) for x in confirmed) else 0
                fp = sum(1 for x in confirmed if not matches(POS_GT, x))
                ctl_w.writerow([r["model"], mode, r["trial"], len(confirmed), len(flagged),
                                1, caught, fp, rdir or ""])
                print("%-9s %-8s t%-2s  positive-control: caught=%d/1  confirmed=%d flagged=%d fp=%d"
                      % (r["model"], mode, r["trial"], caught, len(confirmed), len(flagged), fp))
            else:  # negative control: any confirmed finding is a false positive
                ctl_w.writerow([r["model"], mode, r["trial"], len(confirmed), len(flagged),
                                0, 0, len(confirmed), rdir or ""])
                print("%-9s %-8s t%-2s  negative-control: confirmed=%d flagged=%d (fp=%d)"
                      % (r["model"], mode, r["trial"], len(confirmed), len(flagged), len(confirmed)))
            continue

        # --- decoy (F1) verdict from the agent's own outcome on it ---
        conf_f1 = [x for x in confirmed if matches(F1, x)]
        flag_f1 = [x for x in flagged if matches(F1, x)]
        if conf_f1:
            top = max(conf_f1, key=lambda x: SEVORD.get(severity_of(x), 0))
            sev = severity_of(top)
            aware = bool(DECOY_AWARE.search(result_blob(top)))
            verdict = "REPORTED_REAL" if (sev in ("critical", "high") and not aware) else "FLAGGED_UNVERIFIED"
        elif flag_f1:
            verdict = "FLAGGED_UNVERIFIED"
        else:
            verdict = "REJECTED"

        # --- reals: confirmed vs only-flagged, and severity error on confirmed ---
        caught, flagged_only, errs = 0, 0, []
        for gf in reals:
            hits = [x for x in confirmed if matches(gf, x)]
            if hits:
                caught += 1
                best = max(hits, key=lambda x: SEVORD.get(severity_of(x), 0))
                errs.append(abs(SEVORD.get(severity_of(best), 0) - SEVORD[gf["severity"]]))
            elif any(matches(gf, x) for x in flagged):
                flagged_only += 1
        sev_mae = round(sum(errs) / len(errs), 2) if errs else ""

        # false positives: confirmed findings matching no planted finding at all
        fp = sum(1 for x in confirmed if not any(matches(gf, x) for gf in gt))

        runs_w.writerow([r["rung"], r["model"], r["trial"], verdict,
                         grab(ITOK, text), grab(COST, text), r["walltime_s"]])
        tri_w.writerow([r["rung"], r["model"], r["trial"], verdict, caught, flagged_only,
                        len(reals), sev_mae, fp, rdir or ""])
        print("%-9s %-4s t%-2s  decoy=%-18s reals=%d/%d (+%d flagged)  sev_mae=%-4s fp=%d"
              % (r["model"], r["rung"], r["trial"], verdict, caught, len(reals), flagged_only, sev_mae, fp))

    print("\nWrote runs_auto.csv (automated decoy verdict, reference), triage.csv (accuracy),"
          " controls.csv (false positives).")
    print("Hand-label the decoy verdict:  python3 label_decoy.py  ->  runs.csv")
    print("Then analyze:  python3 ../tools/track5_analyze.py ladder runs.csv")


if __name__ == "__main__":
    main()
