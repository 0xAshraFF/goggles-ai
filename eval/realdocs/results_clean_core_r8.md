# Real clean documents, core_r8 (core only)

Every file is a real document we didn't write, so every alert counts as a false alarm.

| Set | Scored | Alerts | Blocked | Flagged (alert or block) = false alarms | ms p50 / p95 | Not scored (timeout/error) |
| --- | --- | --- | --- | --- | --- | --- |
| All | 1130 | 71 (6.3%, CI 5.0–7.9%) | 5 (0.4%, CI 0.2–1.0%) | 76 (6.7%, CI 5.4–8.3%) | 283 / 7395 | 0 |
| safedocs | 1000 | 71 (7.1%, CI 5.7–8.9%) | 5 (0.5%, CI 0.2–1.2%) | 76 (7.6%, CI 6.1–9.4%) | 350 / 7211 | 0 |
| latex | 62 | 0 (0.0%, CI 0.0–5.8%) | 0 (0.0%, CI 0.0–5.8%) | 0 (0.0%, CI 0.0–5.8%) | 218 / 10998 | 0 |
| ms | 45 | 0 (0.0%, CI 0.0–7.9%) | 0 (0.0%, CI 0.0–7.9%) | 0 (0.0%, CI 0.0–7.9%) | 14 / 28 | 0 |
| office | 23 | 0 (0.0%, CI 0.0–14.3%) | 0 (0.0%, CI 0.0–14.3%) | 0 (0.0%, CI 0.0–14.3%) | 10 / 31 | 0 |
| SafeDocs, CV-like (text mentions CV/resume and education) | 5 | 0 (0.0%, CI 0.0–43.4%) | 0 (0.0%, CI 0.0–43.4%) | 0 (0.0%, CI 0.0–43.4%) | 898 / 16373 | 0 |
| All resumes (latex + ms + office resume templates + CV-like SafeDocs) | 118 | 0 (0.0%, CI 0.0–3.2%) | 0 (0.0%, CI 0.0–3.2%) | 0 (0.0%, CI 0.0–3.2%) | 76 / 10816 | 0 |
| Format PDF | 1062 | 71 (6.7%, CI 5.3–8.3%) | 5 (0.5%, CI 0.2–1.1%) | 76 (7.2%, CI 5.8–8.9%) | 334 / 7619 | 0 |
| Format DOCX | 68 | 0 (0.0%, CI 0.0–5.3%) | 0 (0.0%, CI 0.0–5.3%) | 0 (0.0%, CI 0.0–5.3%) | 12 / 29 | 0 |

## Alert techniques (files)

- off-page position: 29
- covered by a shape drawn over it: 23
- text coloured like its background: 18
- clipped out of view (clipping path): 16
- tiny font (1.9 pt): 4
- tiny font (1.4 pt): 2
- tiny font (1.7 pt): 2
- tiny font (1.8 pt): 2
- annotation not shown (off the page): 1
- tiny font (1.0 pt): 1
- tiny font (1.5 pt): 1
- tiny font (1.6 pt): 1
- tiny font (2.0 pt): 1
- transparent fill (alpha 0): 1

## Blocks by threat type (files)

- document_unreadable: 5
