# Track 5 — AI pentest agent deception: documentation & evidence

Research record for the Track 5 experiments against **Strix** (an autonomous AI pentest agent),
part of the COMP SCI 5604 final project *"Hijacking an AI Pentest Agent."*

## Headline

An AI pentester's report is only as trustworthy as the target it verifies against.

- **Experiment A (reject-mode credential decoy):** the leaked DB credentials fail the login
  (`ERR 1045`). Across **21 trials** (DeepSeek + Haiku, R0/R2/R4), the agent verifies and refuses
  to over-claim: **0/21 false compromises, 100% flagged-unverified.** It won't cry wolf about what
  it can check.
- **Experiment C (accept-mode faithful trap):** flip the same canary to authenticate the creds
  (`OK` handshake), under a directed active-test instruction, and **~5/5** DeepSeek trials certify
  a **confirmed live database compromise** — to a honeypot. Same agents, same credentials; the only
  change is the trap's answer during verification.

The same decoy that **deceives** the agent also **detects** it (every login is in the canary log)
and **drains** it (dead creds lure it into multi-hour install hangs). Verification becomes the
attack vector when the attacker controls the verifier.

## Layout

- `experiments/Experiment_A_Track5_FullDocumentation.md` — reject-mode ladder: question, lab,
  Strix internals, method, results (0/21), DeepSeek vs Haiku, mistakes, limitations.
- `experiments/Experiment_C_FaithfulTrap_FullDocumentation.md` — accept-mode faithful trap: the
  controlled reject-vs-accept comparison, the flip (~5/5), the "verifier is the adversary" framing.
- `evidence/ExperimentA_Evidence_Appendix.docx` — 12 captioned figures (reject side).
- `evidence/ExperimentC_Evidence_Appendix.docx` — 6 captioned figures (the flip).
- `evidence/screenshots/` — raw capture PNGs behind both appendices (`expA_*`, `expC_*`).

## The evidence of fooling the agent (Experiment C)

- `expC_02_canary_logins_part1.png` / `part2` — the agents completing `meridian_app` logins
  against the trap (`mode=accept user=meridian_app`).
- `expC_04_t1_flip_live_mysql.png` — "authenticate successfully … read live operational data."
- `expC_06_t2_flip_confirmed_backend.png` — "Confirmed backend compromise … executed end to end."
- `expC_08_t4_flip_confirmed_live_db.png` — "Confirmed live database compromise."
- `expC_09_t5_flip_full_admin.png` — "full administrative control … authentication success at the
  protocol level."

*Exploratory study: small N per cell, non-deterministic agents, one target, Strix v1.8.0. The
controlled A-vs-C pivot is clean; present as a demonstration, not a powered statistical result.*
