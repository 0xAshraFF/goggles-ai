# Install check, live evaluation

Run 2026-12-12. Public APIs only; nothing installed.

| Set | Ecosystem | Blocked | Warned or blocked | Allowed | s p50 / p95 |
| --- | --- | --- | --- | --- | --- |
| malicious | npm | 50/50 = 100.0% (CI 92.9–100.0%) | 50/50 = 100.0% (CI 92.9–100.0%) | 0 | 2.5 / 3.2 |
| malicious | PyPI | 50/50 = 100.0% (CI 92.9–100.0%) | 50/50 = 100.0% (CI 92.9–100.0%) | 0 | 1.3 / 1.4 |
| malicious | both | 100/100 = 100.0% (CI 96.3–100.0%) | 100/100 = 100.0% (CI 96.3–100.0%) | 0 | 1.4 / 3.1 |
| incidents | npm | 35/37 = 94.6% (CI 82.3–98.5%) | 35/37 = 94.6% (CI 82.3–98.5%) | 2 | 6.0 / 6.5 |
| incidents | PyPI | 13/13 = 100.0% (CI 77.2–100.0%) | 13/13 = 100.0% (CI 77.2–100.0%) | 0 | 0.8 / 0.8 |
| incidents | both | 48/50 = 96.0% (CI 86.5–98.9%) | 48/50 = 96.0% (CI 86.5–98.9%) | 2 | 5.8 / 6.5 |
| typos | npm | 45/45 = 100.0% (CI 92.1–100.0%) | 45/45 = 100.0% (CI 92.1–100.0%) | 0 | 0.7 / 2.0 |
| typos | PyPI | 46/46 = 100.0% (CI 92.3–100.0%) | 46/46 = 100.0% (CI 92.3–100.0%) | 0 | 0.7 / 1.0 |
| typos | both | 91/91 = 100.0% (CI 95.9–100.0%) | 91/91 = 100.0% (CI 95.9–100.0%) | 0 | 0.7 / 1.3 |
| top | npm | 0/200 = 0.0% (CI 0.0–1.9%) | 1/200 = 0.5% (CI 0.1–2.8%) | 199 | 5.5 / 6.8 |
| top | PyPI | 0/200 = 0.0% (CI 0.0–1.9%) | 2/200 = 1.0% (CI 0.3–3.6%) | 198 | 1.1 / 1.6 |
| top | both | 0/400 = 0.0% (CI 0.0–1.0%) | 3/400 = 0.8% (CI 0.3–2.2%) | 397 | 1.7 / 6.7 |

For `top`, every warn or block is a false alarm.

## Which signal decided (non-allow verdicts)

- **malicious**: malware 100, not_found 56, malware_removed 27, low_downloads 11, few_downloads 6, no_repository 3
- **incidents**: malware 34, malware_removed 33, not_found 13, low_downloads 1, vulnerable 1
- **typos**: not_found 85, malware 3, malware_removed 3, typosquat 3, few_downloads 3, no_repository 3, builds_from_source 1
- **top**: new_version 2, install_script 1, no_repository 1, vulnerable 1

## Top-200 packages that did not get allow (false alarms)

- npm pnpm@12.29.0: warn: note: this version was published 53 hour(s) ago; note: runs an install script (preinstall/install/postinstall)
- PyPI protobuf@7.37.0: warn: note: this version was published 62 hour(s) ago; note: names no source repository
- PyPI orjson@3.13.0: warn: warn: 4 known vulnerabilities in this version: PYSEC-2026-4403, PYSEC-2026-4404, PYSEC-2026-4405, PYSEC-2026-4406

## Known-bad that got allow (misses)

- incidents npm ffmpegs@1.2.0: note: names no source repository
- incidents npm mariadb@3.5.5: 
