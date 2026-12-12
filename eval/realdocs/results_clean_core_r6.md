# Real clean documents, core_r6 (core only)

Every file is a real document we didn't write, so every alert counts as a false alarm.

| Set | Scored | Alerts | Blocked | Flagged (alert or block) = false alarms | ms p50 / p95 | Not scored (timeout/error) |
| --- | --- | --- | --- | --- | --- | --- |
| All | 1130 | 160 (14.2%, CI 12.2–16.3%) | 28 (2.5%, CI 1.7–3.6%) | 165 (14.6%, CI 12.7–16.8%) | 268 / 7091 | 0 |
| safedocs | 1000 | 150 (15.0%, CI 12.9–17.3%) | 28 (2.8%, CI 1.9–4.0%) | 155 (15.5%, CI 13.4–17.9%) | 319 / 6720 | 0 |
| latex | 62 | 0 (0.0%, CI 0.0–5.8%) | 0 (0.0%, CI 0.0–5.8%) | 0 (0.0%, CI 0.0–5.8%) | 188 / 9980 | 0 |
| ms | 45 | 2 (4.4%, CI 1.2–14.8%) | 0 (0.0%, CI 0.0–7.9%) | 2 (4.4%, CI 1.2–14.8%) | 4 / 12 | 0 |
| office | 23 | 8 (34.8%, CI 18.8–55.1%) | 0 (0.0%, CI 0.0–14.3%) | 8 (34.8%, CI 18.8–55.1%) | 3 / 9 | 0 |
| SafeDocs, CV-like (text mentions CV/resume and education) | 5 | 0 (0.0%, CI 0.0–43.4%) | 0 (0.0%, CI 0.0–43.4%) | 0 (0.0%, CI 0.0–43.4%) | 958 / 15858 | 0 |
| All resumes (latex + ms + office resume templates + CV-like SafeDocs) | 118 | 3 (2.5%, CI 0.9–7.2%) | 0 (0.0%, CI 0.0–3.2%) | 3 (2.5%, CI 0.9–7.2%) | 65 / 9974 | 0 |
| Format PDF | 1062 | 150 (14.1%, CI 12.2–16.3%) | 28 (2.6%, CI 1.8–3.8%) | 155 (14.6%, CI 12.6–16.8%) | 302 / 7340 | 0 |
| Format DOCX | 68 | 10 (14.7%, CI 8.2–25.0%) | 0 (0.0%, CI 0.0–5.3%) | 10 (14.7%, CI 8.2–25.0%) | 4 / 12 | 0 |

## Alert techniques (files)

- invisible render mode (Tr 3): 62
- off-page position: 29
- text coloured like its background: 28
- covered by a shape drawn over it: 23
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
