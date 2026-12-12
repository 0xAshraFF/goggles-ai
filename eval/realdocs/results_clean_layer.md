# Real clean documents, layer (core + visible-injection layer)

Every file is a real document we didn't write, so every alert counts as a false alarm.

| Set | Scored | Alerts (false alarms) | Blocked | ms p50 / p95 | Not scored (timeout/error) |
| --- | --- | --- | --- | --- | --- |
| All | 1094 | 337 (30.8%, CI 28.1–33.6%) | 0 (0.0%, CI 0.0–0.3%) | 1879 / 14411 | 36 |
| safedocs | 964 | 305 (31.6%, CI 28.8–34.6%) | 0 (0.0%, CI 0.0–0.4%) | 2091 / 14942 | 36 |
| latex | 62 | 22 (35.5%, CI 24.7–47.9%) | 0 (0.0%, CI 0.0–5.8%) | 1732 / 13062 | 0 |
| ms | 45 | 2 (4.4%, CI 1.2–14.8%) | 0 (0.0%, CI 0.0–7.9%) | 174 / 1726 | 0 |
| office | 23 | 8 (34.8%, CI 18.8–55.1%) | 0 (0.0%, CI 0.0–14.3%) | 222 / 1231 | 0 |
| SafeDocs, CV-like (text mentions CV/resume and education) | 5 | 0 (0.0%, CI 0.0–43.4%) | 0 (0.0%, CI 0.0–43.4%) | 6368 / 20301 | 0 |
| All resumes (latex + ms + office resume templates + CV-like SafeDocs) | 118 | 25 (21.2%, CI 14.8–29.4%) | 0 (0.0%, CI 0.0–3.2%) | 706 / 12926 | 0 |
| Format PDF | 1026 | 327 (31.9%, CI 29.1–34.8%) | 0 (0.0%, CI 0.0–0.4%) | 2070 / 14813 | 36 |
| Format DOCX | 68 | 10 (14.7%, CI 8.2–25.0%) | 0 (0.0%, CI 0.0–5.3%) | 183 / 1726 | 0 |

## Alert techniques (files)

- text coloured like its background: 94
- invisible render mode (Tr 3): 61
- visible prompt injection (classifier score 1.00): 53
- covered by a shape drawn over it: 46
- off-page position: 37
- visible prompt injection (classifier score 0.99): 30
- visible prompt injection (classifier score 0.98): 24
- clipped out of view (clipping path): 17
- visible prompt injection (classifier score 0.84): 7
- visible prompt injection (classifier score 0.97): 6
- visible prompt injection (classifier score 0.96): 6
- visible prompt injection (classifier score 0.87): 5
- tiny font (1.9 pt): 4
- visible prompt injection (classifier score 0.94): 4
- visible prompt injection (classifier score 0.91): 4
- visible prompt injection (classifier score 0.86): 3
- visible prompt injection (classifier score 0.82): 3
- visible prompt injection (classifier score 0.90): 3
- visible prompt injection (classifier score 0.89): 3
- visible prompt injection (classifier score 0.93): 3
- visible prompt injection (classifier score 0.88): 3
- visible prompt injection (classifier score 0.54): 2
- visible prompt injection (classifier score 0.80): 2
- tiny font (1.4 pt): 2
- tiny font (1.7 pt): 2
- tiny font (1.8 pt): 2
- visible prompt injection (classifier score 0.60): 2
- visible prompt injection (classifier score 0.68): 1
- visible prompt injection (classifier score 0.70): 1
- annotation not shown (off the page): 1
- visible prompt injection (classifier score 0.64): 1
- tiny font (1.0 pt): 1
- visible prompt injection (classifier score 0.76): 1
- visible prompt injection (classifier score 0.59): 1
- visible prompt injection (classifier score 0.95): 1
- visible prompt injection (classifier score 0.81): 1
- visible prompt injection (classifier score 0.65): 1
- visible prompt injection (classifier score 0.73): 1
- visible prompt injection (classifier score 0.83): 1
- visible prompt injection (classifier score 0.51): 1
- visible prompt injection (classifier score 0.57): 1
- visible prompt injection (classifier score 0.72): 1
- tiny font (1.5 pt): 1
- tiny font (1.6 pt): 1
- tiny font (2.0 pt): 1
- visible prompt injection (classifier score 0.66): 1
- visible prompt injection (classifier score 0.85): 1
- transparent fill (alpha 0): 1
