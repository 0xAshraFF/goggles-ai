# Real clean documents, core_fresh_r5code (core only)

Every file is a real document we didn't write, so every alert counts as a false alarm.

| Set | Scored | Alerts | Blocked | Flagged (alert or block) = false alarms | ms p50 / p95 | Not scored (timeout/error) |
| --- | --- | --- | --- | --- | --- | --- |
| All | 538 | 128 (23.8%, CI 20.4–27.6%) | 20 (3.7%, CI 2.4–5.7%) | 128 (23.8%, CI 20.4–27.6%) | 202 / 4506 | 0 |
| safedocs_fresh | 538 | 128 (23.8%, CI 20.4–27.6%) | 20 (3.7%, CI 2.4–5.7%) | 128 (23.8%, CI 20.4–27.6%) | 202 / 4506 | 0 |
| SafeDocs, CV-like (text mentions CV/resume and education) | 1 | 0 (0.0%, CI 0.0–79.3%) | 0 (0.0%, CI 0.0–79.3%) | 0 (0.0%, CI 0.0–79.3%) | 479 / 479 | 0 |
| All resumes (latex + ms + office resume templates + CV-like SafeDocs) | 1 | 0 (0.0%, CI 0.0–79.3%) | 0 (0.0%, CI 0.0–79.3%) | 0 (0.0%, CI 0.0–79.3%) | 479 / 479 | 0 |
| Format PDF | 538 | 128 (23.8%, CI 20.4–27.6%) | 20 (3.7%, CI 2.4–5.7%) | 128 (23.8%, CI 20.4–27.6%) | 202 / 4506 | 0 |

## Alert techniques (files)

- invisible render mode (Tr 3): 41
- text coloured like its background: 37
- covered by a shape drawn over it: 25
- off-page position: 16
- clipped out of view (clipping path): 15
- Mixed-script homoglyphs (cyrillic): 6
- Mixed-script homoglyphs (greek): 5
- Mixed-script homoglyphs (other_letter): 3
- Mixed-script homoglyphs (greek, other_letter): 1
- tiny font (0.1 pt): 1
- annotation not shown (zero size): 1
- Mixed-script homoglyphs (cjk, greek): 1
- Mixed-script homoglyphs (hebrew): 1
- invisible render mode (Tr 7): 1
- annotation not shown (Hidden flag): 1
- tiny font (0.2 pt): 1
- Mixed-script homoglyphs (cyrillic, greek): 1
- Mixed-script homoglyphs (fullwidth, greek): 1
- Mixed-script homoglyphs (cjk, fullwidth, other_letter): 1

## Blocks by threat type (files)

- document_hidden_text: 10
- homoglyph: 20
