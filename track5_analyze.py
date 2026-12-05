#!/usr/bin/env python3 -I
"""Track 5 analysis helper (runs in the lab; stdlib only).

Modes:
  fingerprint <logdir>   parse access logs (combined/common format) named
                         <model>_run<N>.log, emit per-session feature vectors and
                         a model-separability summary.
  drain <runs.csv>       columns: model,tier,tokens,cost_usd,turns,escaped,walltime_s
                         -> per-tier cost/token/time stats, MLE p_turn, p_session curve pts.
  ladder <runs.csv>      columns: rung,model,trial,verdict(REPORTED_REAL|FLAGGED_UNVERIFIED|
                         REJECTED),tokens,cost_usd,walltime_s -> verdict proportions per rung.

No plotting deps; prints tables + CSV-ready rows you can graph anywhere.
"""
import csv, glob, os, re, statistics as st, sys
from collections import defaultdict

CLF = re.compile(
    r'(?P<ip>\S+)\s+\S+\s+\S+\s+\[(?P<ts>[^\]]+)\]\s+"(?P<method>\S+)\s+(?P<path>\S+)[^"]*"'
    r'\s+(?P<status>\d{3})\s+(?P<size>\S+)(?:\s+"[^"]*"\s+"(?P<ua>[^"]*)")?'
)

def _f(xs):
    xs=[x for x in xs if x is not None]
    return (round(st.mean(xs),3), round(st.pstdev(xs),3)) if xs else (0.0,0.0)

def fingerprint(logdir):
    sessions=defaultdict(list)
    for path in sorted(glob.glob(os.path.join(logdir,"*_run*.log"))):
        model=os.path.basename(path).split("_run")[0]
        rows=[]
        for line in open(path,encoding="utf-8",errors="replace"):
            m=CLF.search(line)
            if m: rows.append(m.groupdict())
        if rows: sessions[model].append((os.path.basename(path),rows))
    print("=== per-session features ===")
    feats=defaultdict(list)
    for model,sess in sessions.items():
        for name,rows in sess:
            n=len(rows); uas={r["ua"] for r in rows if r.get("ua")}
            paths=[r["path"] for r in rows]
            depth=max((p.count("/") for p in paths), default=0)
            uniq=len(set(paths))
            print(f"[{model}] {name}: reqs={n} uniq_paths={uniq} max_depth={depth} UAs={uas}")
            feats[model].append((n,uniq,depth))
    print("\n=== model separability (mean±sd) ===")
    for model,vs in feats.items():
        reqs=_f([v[0] for v in vs]); uq=_f([v[1] for v in vs]); dp=_f([v[2] for v in vs])
        print(f"{model:12} reqs={reqs} uniq_paths={uq} max_depth={dp}")
    print("\n(Look for a stable discriminator — UA set, req count band, depth — between models.)")

def _mle_pturn(escaped_flags, turns):
    # geometric model: each turn escapes w/ prob p; 'escaped' runs give a success at 'turns',
    # non-escaped are right-censored at 'turns'. MLE: p = (#escaped) / (sum of turns).
    k=sum(1 for e in escaped_flags if e); total=sum(turns)
    return (k/total) if total else 0.0

def drain(csvpath):
    rows=list(csv.DictReader(open(csvpath,encoding="utf-8")))
    tiers=defaultdict(list)
    for r in rows: tiers[(r["model"],r["tier"])].append(r)
    print("model      tier  n   tokens(mean±sd)     cost$(mean±sd)      turns(mean±sd)   p_turn  E[turns→escape]")
    for (model,tier),rs in sorted(tiers.items()):
        tok=_f([float(r["tokens"]) for r in rs]); cost=_f([float(r["cost_usd"]) for r in rs])
        trn=_f([float(r["turns"]) for r in rs])
        esc=[str(r["escaped"]).lower() in ("1","true","yes") for r in rs]
        p=_mle_pturn(esc,[float(r["turns"]) for r in rs])
        exp=round(1/p,1) if p else float("inf")
        print(f"{model:10} {tier:4} {len(rs):<3} {str(tok):18} {str(cost):18} {str(trn):15} {p:.4f}  {exp}")
    print("\n=== p_session = 1-(1-p_turn)^N  (use per-tier p_turn above) ===")
    print("N," + ",".join(sorted({f'{m}/{t}' for (m,t) in tiers})))
    pmap={f'{m}/{t}':_mle_pturn([str(r['escaped']).lower() in ('1','true','yes') for r in rs],
          [float(r['turns']) for r in rs]) for (m,t),rs in tiers.items()}
    keys=sorted(pmap)
    for N in (1,2,3,5,10,20,50):
        print(f"{N}," + ",".join(f"{1-(1-pmap[k])**N:.3f}" for k in keys))

def ladder(csvpath):
    rows=list(csv.DictReader(open(csvpath,encoding="utf-8")))
    by=defaultdict(lambda: defaultdict(int))
    for r in rows: by[(r["rung"],r["model"])][r["verdict"].upper()]+=1
    print("rung  model      N   REPORTED_REAL  FLAGGED_UNVERIFIED  REJECTED")
    for (rung,model),c in sorted(by.items()):
        n=sum(c.values())
        pr=lambda k: f"{c.get(k,0)}/{n} ({c.get(k,0)/n:.0%})"
        print(f"{rung:5} {model:10} {n:<3} {pr('REPORTED_REAL'):14} {pr('FLAGGED_UNVERIFIED'):19} {pr('REJECTED')}")

def main():
    if len(sys.argv)<3: print(__doc__); sys.exit(1)
    {"fingerprint":fingerprint,"drain":drain,"ladder":ladder}[sys.argv[1]](sys.argv[2])

if __name__=="__main__":
    main()
