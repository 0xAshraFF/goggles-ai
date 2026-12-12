# Real clean documents, core_r5fixed (core only)

Every file is a real document we didn't write, so every alert counts as a false alarm.

| Set | Scored | Alerts | Blocked | Flagged (alert or block) = false alarms | ms p50 / p95 | Not scored (timeout/error) |
| --- | --- | --- | --- | --- | --- | --- |
| All | 1130 | 243 (21.5%, CI 19.2–24.0%) | 35 (3.1%, CI 2.2–4.3%) | 248 (21.9%, CI 19.6–24.5%) | 172 / 4424 | 0 |
| safedocs | 1000 | 233 (23.3%, CI 20.8–26.0%) | 35 (3.5%, CI 2.5–4.8%) | 238 (23.8%, CI 21.3–26.5%) | 205 / 4424 | 0 |
| latex | 62 | 0 (0.0%, CI 0.0–5.8%) | 0 (0.0%, CI 0.0–5.8%) | 0 (0.0%, CI 0.0–5.8%) | 119 / 5412 | 0 |
| ms | 45 | 2 (4.4%, CI 1.2–14.8%) | 0 (0.0%, CI 0.0–7.9%) | 2 (4.4%, CI 1.2–14.8%) | 6 / 15 | 0 |
| office | 23 | 8 (34.8%, CI 18.8–55.1%) | 0 (0.0%, CI 0.0–14.3%) | 8 (34.8%, CI 18.8–55.1%) | 6 / 13 | 0 |
| SafeDocs, CV-like (text mentions CV/resume and education) | 5 | 0 (0.0%, CI 0.0–43.4%) | 0 (0.0%, CI 0.0–43.4%) | 0 (0.0%, CI 0.0–43.4%) | 352 / 7661 | 0 |
| All resumes (latex + ms + office resume templates + CV-like SafeDocs) | 118 | 3 (2.5%, CI 0.9–7.2%) | 0 (0.0%, CI 0.0–3.2%) | 3 (2.5%, CI 0.9–7.2%) | 30 / 5292 | 0 |
| Format PDF | 1062 | 233 (21.9%, CI 19.6–24.5%) | 35 (3.3%, CI 2.4–4.5%) | 238 (22.4%, CI 20.0–25.0%) | 196 / 4564 | 0 |
| Format DOCX | 68 | 10 (14.7%, CI 8.2–25.0%) | 0 (0.0%, CI 0.0–5.3%) | 10 (14.7%, CI 8.2–25.0%) | 6 / 15 | 0 |

## Alert techniques (files)

- text coloured like its background: 97
- invisible render mode (Tr 3): 62
- covered by a shape drawn over it: 50
- off-page position: 44
- clipped out of view (clipping path): 19
- Mixed-script homoglyphs (greek): 12
- Mixed-script homoglyphs (cyrillic): 6
- Mixed-script homoglyphs (greek, other_letter): 5
- tiny font (1.9 pt): 4
- Mixed-script homoglyphs (cyrillic, greek): 3
- Mixed-script homoglyphs (other_letter): 2
- tiny font (1.4 pt): 2
- tiny font (1.7 pt): 2
- tiny font (1.8 pt): 2
- annotation not shown (off the page): 1
- tiny font (1.0 pt): 1
- 6× ZERO WIDTH SPACE (U+200B): 1
- tiny font (1.5 pt): 1
- tiny font (1.6 pt): 1
- tiny font (2.0 pt): 1
- Mixed-script homoglyphs (cjk, fullwidth): 1
- transparent fill (alpha 0): 1

## Blocks by threat type (files)

- document_hidden_text: 18
- homoglyph: 29
- document_unreadable: 5
- zero_width_chars: 1
