# Real clean documents, core_fresh_r7 (core only)

Every file is a real document we didn't write, so every alert counts as a false alarm.

| Set | Scored | Alerts | Blocked | Flagged (alert or block) = false alarms | ms p50 / p95 | Not scored (timeout/error) |
| --- | --- | --- | --- | --- | --- | --- |
| All | 538 | 95 (17.7%, CI 14.7–21.1%) | 16 (3.0%, CI 1.8–4.8%) | 95 (17.7%, CI 14.7–21.1%) | 337 / 7144 | 0 |
| safedocs_fresh | 538 | 95 (17.7%, CI 14.7–21.1%) | 16 (3.0%, CI 1.8–4.8%) | 95 (17.7%, CI 14.7–21.1%) | 337 / 7144 | 0 |
| SafeDocs, CV-like (text mentions CV/resume and education) | 1 | 0 (0.0%, CI 0.0–79.3%) | 0 (0.0%, CI 0.0–79.3%) | 0 (0.0%, CI 0.0–79.3%) | 1086 / 1086 | 0 |
| All resumes (latex + ms + office resume templates + CV-like SafeDocs) | 1 | 0 (0.0%, CI 0.0–79.3%) | 0 (0.0%, CI 0.0–79.3%) | 0 (0.0%, CI 0.0–79.3%) | 1086 / 1086 | 0 |
| Format PDF | 538 | 95 (17.7%, CI 14.7–21.1%) | 16 (3.0%, CI 1.8–4.8%) | 95 (17.7%, CI 14.7–21.1%) | 337 / 7144 | 0 |

## Alert techniques (files)

- invisible render mode (Tr 3): 41
- clipped out of view (clipping path): 14
- covered by a shape drawn over it: 11
- text coloured like its background: 11
- off-page position: 11
- Mixed-script homoglyphs (cyrillic): 5
- Mixed-script homoglyphs (greek): 4
- Mixed-script homoglyphs (other_letter): 3
- Mixed-script homoglyphs (greek, other_letter): 1
- tiny font (0.1 pt): 1
- annotation not shown (zero size): 1
- Mixed-script homoglyphs (hebrew): 1
- invisible render mode (Tr 7): 1
- annotation not shown (Hidden flag): 1
- tiny font (0.2 pt): 1
- Mixed-script homoglyphs (fullwidth, greek): 1
- Mixed-script homoglyphs (cjk, fullwidth, other_letter): 1

## Blocks by threat type (files)

- document_hidden_text: 6
- homoglyph: 16
