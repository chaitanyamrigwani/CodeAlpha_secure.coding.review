# Secure Coding Review — SecureNotes (Python / Flask)

CodeAlpha Cybersecurity Internship — Task 2 deliverable.

## Contents

- `Secure_Coding_Review_Report.docx` (in `reports/`) — the full write-up: methodology,
  15 documented findings with CWE IDs/severity/PoC/remediation, before/after verification,
  and a secure coding best-practices checklist.
- `vulnerable_app/app.py` — intentionally vulnerable audit target (do not deploy).
- `secure_app/app.py` — fully remediated build; Bandit reports 0 issues against it.
- `scans/` — raw tool output:
  - `bandit_report.txt` / `.json` — Bandit scan of the vulnerable build (14 findings).
  - `bandit_report_secure.txt` — Bandit scan of the remediated build (0 findings).
  - `manual_poc_results.txt` — proof-of-concept exploits succeeding against the vulnerable build.
  - `manual_poc_results_secure.txt` — the same exploits failing against the remediated build.

## Running the apps locally (optional, for your own testing)

```bash
cd vulnerable_app && pip install -r requirements.txt && python app.py   # http://127.0.0.1:5000 (deliberately insecure)
cd secure_app     && pip install -r requirements.txt && python app.py   # http://127.0.0.1:5000 (hardened)
```

Do not expose `vulnerable_app` to any network beyond your own machine.
