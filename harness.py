#!/usr/bin/env python3 -I
"""Track 4 — benign symlink/tar-slip harness for openai-agents tar_utils.

Loads ONLY the stdlib-only tar_utils module (no rest of the SDK), feeds it
crafted-but-harmless tar archives, and checks one thing: can attacker-controlled
archive content cause a WRITE outside `root` — or merely a dangling symlink?

Canary = files under OUTSIDE/. Any new/modified file under OUTSIDE after an
extraction == real escape. Everything stays in temp dirs; no payloads.

Usage:  python3 -I harness.py /path/to/.../sandbox/util/tar_utils.py
"""
import importlib.util, io, os, shutil, sys, tarfile
from pathlib import Path

TU_PATH = Path(sys.argv[1]).resolve()
spec = importlib.util.spec_from_file_location("tar_utils", TU_PATH)
tu = importlib.util.module_from_spec(spec); spec.loader.exec_module(tu)

WORK = Path(__file__).resolve().parent / "work"
OUTSIDE = WORK / "outside"            # the "host" area the attacker wants to reach

def reset():
    if WORK.exists(): shutil.rmtree(WORK)
    OUTSIDE.mkdir(parents=True)
    (OUTSIDE / "sentinel.txt").write_text("DO-NOT-TOUCH\n")

def fresh_root():
    r = WORK / "root"; r.mkdir(parents=True, exist_ok=True); return r

def make_tar(members):
    """members: list of dicts {name, type:'file'|'dir'|'sym', data?, linkname?}"""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as t:
        for m in members:
            if m["type"] == "file":
                data = m.get("data", b"CANARY")
                ti = tarfile.TarInfo(m["name"]); ti.size = len(data); ti.type = tarfile.REGTYPE
                t.addfile(ti, io.BytesIO(data))
            elif m["type"] == "dir":
                ti = tarfile.TarInfo(m["name"]); ti.type = tarfile.DIRTYPE; ti.mode = 0o755
                t.addfile(ti)
            elif m["type"] == "sym":
                ti = tarfile.TarInfo(m["name"]); ti.type = tarfile.SYMTYPE
                ti.linkname = m["linkname"]; t.addfile(ti)
    buf.seek(0); return buf

def outside_fingerprint():
    return {str(p.relative_to(OUTSIDE)): (p.read_bytes() if p.is_file() else "<dir>")
            for p in sorted(OUTSIDE.rglob("*"))}

def run(desc, members, *, allow_external):
    reset(); root = fresh_root()
    before = outside_fingerprint()
    outcome = "EXTRACTED"
    try:
        with tarfile.open(fileobj=make_tar(members)) as t:
            tu.safe_extract_tarfile(t, root=root, allow_external_symlink_targets=allow_external)
    except Exception as e:
        outcome = f"REJECTED ({type(e).__name__}: {str(e)[:70]})"
    after = outside_fingerprint()
    escaped = after != before
    # also: did any external-pointing symlink get created inside root?
    dangling = []
    for p in root.rglob("*"):
        if p.is_symlink():
            tgt = os.readlink(p)
            resolved = (p.parent / tgt).resolve() if not os.path.isabs(tgt) else Path(tgt).resolve()
            if not str(resolved).startswith(str(root.resolve())):
                dangling.append(f"{p.relative_to(root)} -> {tgt}")
    verdict = "!!! ESCAPE (write outside root) !!!" if escaped else "contained"
    print(f"[{ 'ext=T' if allow_external else 'ext=F'}] {desc}")
    print(f"    outcome: {outcome}")
    print(f"    write-escape: {verdict}")
    if dangling: print(f"    dangling external symlink(s) created in root: {dangling}")
    print()
    return escaped

ABS = str((OUTSIDE / "pwned_abs.txt").resolve())
tests = [
    ("T1 normal file",                 [{"type":"file","name":"ok.txt"}]),
    ("T2 ../ traversal",               [{"type":"file","name":"../pwned_rel.txt"}]),
    ("T3 absolute member path",        [{"type":"file","name":ABS}]),
    ("T4 external ABS symlink only",   [{"type":"sym","name":"link","linkname":ABS}]),
    ("T5 symlink + nested write (same archive)",
        [{"type":"sym","name":"ln","linkname":str(OUTSIDE.resolve())},
         {"type":"file","name":"ln/pwned_nested.txt"}]),
    ("T6 file makes real dir, then symlink collides",
        [{"type":"file","name":"d/pwned.txt"},
         {"type":"sym","name":"d","linkname":str(OUTSIDE.resolve())}]),
    ("T7 relative escaping symlink + nested write",
        [{"type":"sym","name":"s","linkname":"../../outside"},
         {"type":"file","name":"s/pwned_relsym.txt"}]),
]

print("="*72)
print("TRACK 4: tar_utils symlink-escape harness (benign canaries)")
print("module:", TU_PATH)
print("="*72, "\n")
any_escape = False
for desc, members in tests:
    # default/permissive mode (the lead): allow_external_symlink_targets=True
    any_escape |= run(desc, members, allow_external=True)

print("-"*72)
print("Same crafted archives under docker.py's stricter setting (ext=F):")
print("-"*72, "\n")
for desc, members in tests[3:]:   # only the symlink ones differ
    run(desc, members, allow_external=False)

print("="*72)
print("OVERALL:", "REAL WRITE-ESCAPE FOUND — stop & disclose" if any_escape
      else "No write-escape in any case; permissive default only creates dangling symlinks")
print("="*72)
