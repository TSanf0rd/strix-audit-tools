#!/usr/bin/env bash
# Track 1 — Independent SCA confirmation of Strix's locked dependencies
# Run inside an ISOLATED Kali VM (snapshot first, host-only NIC is fine; needs
# outbound HTTPS to PyPI/OSV advisory DBs only).
#
# Usage:  ./track1_sca_scan.sh /path/to/strix/repo
# Produces: ./track1_out/{requirements-locked.txt, pip-audit.txt, pip-audit.json,
#                          trivy.txt, grype.txt, SUMMARY.txt}
set -euo pipefail

REPO="${1:?usage: $0 /path/to/strix/repo}"
LOCK="$REPO/uv.lock"
[[ -f "$LOCK" ]] || { echo "no uv.lock at $LOCK"; exit 1; }
OUT="$(pwd)/track1_out"; mkdir -p "$OUT"

echo "[*] Extracting exact pinned versions from the committed lockfile"
awk '/^\[\[package\]\]/{n="";v=""}
     /^name = /{gsub(/[",]/,"");n=$3}
     /^version = /{gsub(/[",]/,"");v=$3; if(n!=""){print n"=="v; n=""}}' "$LOCK" \
  | sort -u > "$OUT/requirements-locked.txt"
# Drop Windows/platform-only pins with no Linux wheel (not Strix's Linux attack surface)
grep -ivE '^(pywin32|pywin32-ctypes|winkerberos|pyreadline3|colorama)==' \
  "$OUT/requirements-locked.txt" > "$OUT/requirements-audit.txt"
echo "    locked packages: $(wc -l < "$OUT/requirements-locked.txt")"

echo "[*] pip-audit (PyPI + OSV advisory DBs)"
pip-audit --version >/dev/null 2>&1 || pipx install pip-audit || pip install --user pip-audit
pip-audit -r "$OUT/requirements-audit.txt" --no-deps --progress-spinner off \
  | tee "$OUT/pip-audit.txt" || true
pip-audit -r "$OUT/requirements-audit.txt" --no-deps --progress-spinner off -f json \
  > "$OUT/pip-audit.json" 2>/dev/null || true

echo "[*] trivy (if installed)"
if command -v trivy >/dev/null; then
  trivy fs --scanners vuln --quiet "$REPO" | tee "$OUT/trivy.txt" || true
else echo "    trivy not installed (apt-get install -y trivy  /  or aquasecurity script)" | tee "$OUT/trivy.txt"; fi

echo "[*] grype (if installed)"
if command -v grype >/dev/null; then
  grype "dir:$REPO" | tee "$OUT/grype.txt" || true
else echo "    grype not installed (curl -sSfL get.anchore.io/grype | sh)" | tee "$OUT/grype.txt"; fi

echo "[*] SUMMARY (the Track-1 claim line first)" | tee "$OUT/SUMMARY.txt"
grep -E '^litellm ' "$OUT/pip-audit.txt" | tee -a "$OUT/SUMMARY.txt" || true
echo "--- vulnerable packages (advisory count each) ---" | tee -a "$OUT/SUMMARY.txt"
awk 'NR>2 && NF>=3 {print $1}' "$OUT/pip-audit.txt" | sort | uniq -c | sort -rn \
  | tee -a "$OUT/SUMMARY.txt" || true
echo
echo "[done] artifacts in $OUT"
