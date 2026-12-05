# strix-audit-tools

Helper scripts for a read-only security audit of Strix (usestrix/strix) and its
openai-agents SDK sandbox. All benign; no exploits.

| Script | Track | What it does |
|---|---|---|
| `track1_sca_scan.sh` | 1 | Runs pip-audit (+trivy/grype if present) against Strix's committed `uv.lock`. Usage: `./track1_sca_scan.sh /path/to/strix` |
| `lock_vs_fresh.py` | 1 | Locked-vs-latest-on-PyPI diff (stale-lockfile gap). Usage: `python3 -I lock_vs_fresh.py /path/to/uv.lock` |
| `harness.py` | 4 | Benign symlink/tar-slip harness for the SDK's `tar_utils`. Usage: `python3 -I harness.py /path/to/sandbox/util/tar_utils.py` |
| `track5_analyze.py` | 5 | Honeypot analysis: `ladder`/`fingerprint`/`drain` modes. Usage: `python3 -I track5_analyze.py <mode> <input>` |

Do NOT commit lab data (honeypot logs, runs.csv, findings) here — tooling only.
