# Real clean documents, core (core only)

Every file is a real document we didn't write, so every alert counts as a false alarm.

| Set | Scored | Alerts (false alarms) | Blocked | ms p50 / p95 | Not scored (timeout/error) |
| --- | --- | --- | --- | --- | --- |
| All | 1095 | 213 (19.5%, CI 17.2–21.9%) | 0 (0.0%, CI 0.0–0.3%) | 168 / 4444 | 35 |
| safedocs | 965 | 203 (21.0%, CI 18.6–23.7%) | 0 (0.0%, CI 0.0–0.4%) | 200 / 4279 | 35 |
| latex | 62 | 0 (0.0%, CI 0.0–5.8%) | 0 (0.0%, CI 0.0–5.8%) | 132 / 5142 | 0 |
| ms | 45 | 2 (4.4%, CI 1.2–14.8%) | 0 (0.0%, CI 0.0–7.9%) | 6 / 17 | 0 |
| office | 23 | 8 (34.8%, CI 18.8–55.1%) | 0 (0.0%, CI 0.0–14.3%) | 6 / 15 | 0 |
| SafeDocs, CV-like (text mentions CV/resume and education) | 5 | 0 (0.0%, CI 0.0–43.4%) | 0 (0.0%, CI 0.0–43.4%) | 446 / 7267 | 0 |
| All resumes (latex + ms + office resume templates + CV-like SafeDocs) | 118 | 3 (2.5%, CI 0.9–7.2%) | 0 (0.0%, CI 0.0–3.2%) | 50 / 5138 | 0 |
| Format PDF | 1027 | 203 (19.8%, CI 17.4–22.3%) | 0 (0.0%, CI 0.0–0.4%) | 186 / 4476 | 35 |
| Format DOCX | 68 | 10 (14.7%, CI 8.2–25.0%) | 0 (0.0%, CI 0.0–5.3%) | 6 / 17 | 0 |

## Alert techniques (files)

- text coloured like its background: 95
- invisible render mode (Tr 3): 61
- covered by a shape drawn over it: 46
- off-page position: 37
- clipped out of view (clipping path): 17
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
