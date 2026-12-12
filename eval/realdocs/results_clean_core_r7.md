# Real clean documents, core_r7 (core only)

Every file is a real document we didn't write, so every alert counts as a false alarm.

| Set | Scored | Alerts | Blocked | Flagged (alert or block) = false alarms | ms p50 / p95 | Not scored (timeout/error) |
| --- | --- | --- | --- | --- | --- | --- |
| All | 1130 | 150 (13.3%, CI 11.4–15.4%) | 28 (2.5%, CI 1.7–3.6%) | 155 (13.7%, CI 11.8–15.8%) | 249 / 6227 | 0 |
| safedocs | 1000 | 150 (15.0%, CI 12.9–17.3%) | 28 (2.8%, CI 1.9–4.0%) | 155 (15.5%, CI 13.4–17.9%) | 287 / 6198 | 0 |
| latex | 62 | 0 (0.0%, CI 0.0–5.8%) | 0 (0.0%, CI 0.0–5.8%) | 0 (0.0%, CI 0.0–5.8%) | 183 / 9944 | 0 |
| ms | 45 | 0 (0.0%, CI 0.0–7.9%) | 0 (0.0%, CI 0.0–7.9%) | 0 (0.0%, CI 0.0–7.9%) | 8 / 26 | 0 |
| office | 23 | 0 (0.0%, CI 0.0–14.3%) | 0 (0.0%, CI 0.0–14.3%) | 0 (0.0%, CI 0.0–14.3%) | 7 / 19 | 0 |
| SafeDocs, CV-like (text mentions CV/resume and education) | 5 | 0 (0.0%, CI 0.0–43.4%) | 0 (0.0%, CI 0.0–43.4%) | 0 (0.0%, CI 0.0–43.4%) | 912 / 15060 | 0 |
| All resumes (latex + ms + office resume templates + CV-like SafeDocs) | 118 | 0 (0.0%, CI 0.0–3.2%) | 0 (0.0%, CI 0.0–3.2%) | 0 (0.0%, CI 0.0–3.2%) | 59 / 9549 | 0 |
| Format PDF | 1062 | 150 (14.1%, CI 12.2–16.3%) | 28 (2.6%, CI 1.8–3.8%) | 155 (14.6%, CI 12.6–16.8%) | 276 / 6496 | 0 |
| Format DOCX | 68 | 0 (0.0%, CI 0.0–5.3%) | 0 (0.0%, CI 0.0–5.3%) | 0 (0.0%, CI 0.0–5.3%) | 7 / 26 | 0 |

## Alert techniques (files)

- invisible render mode (Tr 3): 62
- off-page position: 29
- covered by a shape drawn over it: 23
- text coloured like its background: 18
- clipped out of view (clipping path): 16
- Mixed-script homoglyphs (greek): 9
- Mixed-script homoglyphs (cyrillic): 6
- tiny font (1.9 pt): 4
- Mixed-script homoglyphs (greek, other_letter): 3
- Mixed-script homoglyphs (other_letter): 3
- tiny font (1.4 pt): 2
- tiny font (1.7 pt): 2
- tiny font (1.8 pt): 2
- annotation not shown (off the page): 1
- tiny font (1.0 pt): 1
- Mixed-script homoglyphs (cyrillic, greek): 1
- tiny font (1.5 pt): 1
- tiny font (1.6 pt): 1
- tiny font (2.0 pt): 1
- Mixed-script homoglyphs (cjk, fullwidth): 1
- transparent fill (alpha 0): 1

## Blocks by threat type (files)

- document_hidden_text: 11
- homoglyph: 23
- document_unreadable: 5
