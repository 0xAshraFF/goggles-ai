# Real clean documents, core_fresh_r8 (core only)

Every file is a real document we didn't write, so every alert counts as a false alarm.

| Set | Scored | Alerts | Blocked | Flagged (alert or block) = false alarms | ms p50 / p95 | Not scored (timeout/error) |
| --- | --- | --- | --- | --- | --- | --- |
| All | 538 | 43 (8.0%, CI 6.0–10.6%) | 2 (0.4%, CI 0.1–1.3%) | 43 (8.0%, CI 6.0–10.6%) | 357 / 7123 | 0 |
| safedocs_fresh | 538 | 43 (8.0%, CI 6.0–10.6%) | 2 (0.4%, CI 0.1–1.3%) | 43 (8.0%, CI 6.0–10.6%) | 357 / 7123 | 0 |
| SafeDocs, CV-like (text mentions CV/resume and education) | 1 | 0 (0.0%, CI 0.0–79.3%) | 0 (0.0%, CI 0.0–79.3%) | 0 (0.0%, CI 0.0–79.3%) | 859 / 859 | 0 |
| All resumes (latex + ms + office resume templates + CV-like SafeDocs) | 1 | 0 (0.0%, CI 0.0–79.3%) | 0 (0.0%, CI 0.0–79.3%) | 0 (0.0%, CI 0.0–79.3%) | 859 / 859 | 0 |
| Format PDF | 538 | 43 (8.0%, CI 6.0–10.6%) | 2 (0.4%, CI 0.1–1.3%) | 43 (8.0%, CI 6.0–10.6%) | 357 / 7123 | 0 |

## Alert techniques (files)

- clipped out of view (clipping path): 14
- covered by a shape drawn over it: 11
- text coloured like its background: 11
- off-page position: 11
- invisible render mode (Tr 3): 2
- tiny font (0.1 pt): 1
- annotation not shown (zero size): 1
- invisible render mode (Tr 7): 1
- annotation not shown (Hidden flag): 1
- tiny font (0.2 pt): 1
- Mixed-script homoglyphs (other_letter): 1
- Mixed-script homoglyphs (fullwidth): 1

## Blocks by threat type (files)

- document_hidden_text: 2
- homoglyph: 2
