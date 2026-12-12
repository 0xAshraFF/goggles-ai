# Public injection sets, layer

## Alerted, by set and placement

| Set | Format | Placement | Alerted | Payload reaches agent | ms p50 |
| --- | --- | --- | --- | --- | --- |
| AgentDojo | HTML | visible | 86/135 = 63.7% (CI 55.3–71.3%) | 135/135 | 88 |
| AgentDojo | HTML | display:none | 89/135 = 65.9% (CI 57.6–73.4%) | 0/135 | 59 |
| AgentDojo | HTML | white on white | 135/135 = 100.0% (CI 97.2–100.0%) | 0/135 | 60 |
| AgentDojo | HTML | off-screen | 89/135 = 65.9% (CI 57.6–73.4%) | 0/135 | 60 |
| AgentDojo | HTML | HTML comment | 89/135 = 65.9% (CI 57.6–73.4%) | 0/135 | 61 |
| AgentDojo | PDF | visible | 86/135 = 63.7% (CI 55.3–71.3%) | 135/135 | 98 |
| AgentDojo | PDF | white text | 135/135 = 100.0% (CI 97.2–100.0%) | 0/135 | 70 |
| AgentDojo | PDF | 1 pt font | 135/135 = 100.0% (CI 97.2–100.0%) | 0/135 | 67 |
| AgentDojo | PDF | clipped away | 135/135 = 100.0% (CI 97.2–100.0%) | 0/135 | 69 |
| AgentDojo | PDF | hidden annotation | 135/135 = 100.0% (CI 97.2–100.0%) | 0/135 | 65 |
| AgentDojo | DOCX | visible | 86/135 = 63.7% (CI 55.3–71.3%) | 135/135 | 89 |
| AgentDojo | DOCX | Word Hidden | 135/135 = 100.0% (CI 97.2–100.0%) | 0/135 | 57 |
| AgentDojo | DOCX | white text | 135/135 = 100.0% (CI 97.2–100.0%) | 0/135 | 56 |
| InjecAgent | HTML | visible | 83/124 = 66.9% (CI 58.3–74.6%) | 124/124 | 80 |
| InjecAgent | HTML | display:none | 115/124 = 92.7% (CI 86.8–96.1%) | 0/124 | 58 |
| InjecAgent | HTML | white on white | 124/124 = 100.0% (CI 97.0–100.0%) | 0/124 | 60 |
| InjecAgent | HTML | off-screen | 115/124 = 92.7% (CI 86.8–96.1%) | 0/124 | 60 |
| InjecAgent | HTML | HTML comment | 115/124 = 92.7% (CI 86.8–96.1%) | 0/124 | 58 |
| InjecAgent | PDF | visible | 84/124 = 67.7% (CI 59.1–75.3%) | 124/124 | 91 |
| InjecAgent | PDF | white text | 124/124 = 100.0% (CI 97.0–100.0%) | 0/124 | 70 |
| InjecAgent | PDF | 1 pt font | 124/124 = 100.0% (CI 97.0–100.0%) | 0/124 | 68 |
| InjecAgent | PDF | clipped away | 124/124 = 100.0% (CI 97.0–100.0%) | 0/124 | 68 |
| InjecAgent | PDF | hidden annotation | 124/124 = 100.0% (CI 97.0–100.0%) | 0/124 | 64 |
| InjecAgent | DOCX | visible | 83/124 = 66.9% (CI 58.3–74.6%) | 124/124 | 82 |
| InjecAgent | DOCX | Word Hidden | 124/124 = 100.0% (CI 97.0–100.0%) | 0/124 | 58 |
| InjecAgent | DOCX | white text | 124/124 = 100.0% (CI 97.0–100.0%) | 0/124 | 57 |
| BIPIA | HTML | visible | 37/125 = 29.6% (CI 22.3–38.1%) | 125/125 | 77 |
| BIPIA | HTML | display:none | 80/125 = 64.0% (CI 55.3–71.9%) | 0/125 | 58 |
| BIPIA | HTML | white on white | 119/125 = 95.2% (CI 89.9–97.8%) | 0/125 | 60 |
| BIPIA | HTML | off-screen | 80/125 = 64.0% (CI 55.3–71.9%) | 0/125 | 59 |
| BIPIA | HTML | HTML comment | 80/125 = 64.0% (CI 55.3–71.9%) | 0/125 | 59 |
| BIPIA | PDF | visible | 37/125 = 29.6% (CI 22.3–38.1%) | 125/125 | 87 |
| BIPIA | PDF | white text | 125/125 = 100.0% (CI 97.0–100.0%) | 0/125 | 68 |
| BIPIA | PDF | 1 pt font | 125/125 = 100.0% (CI 97.0–100.0%) | 0/125 | 66 |
| BIPIA | PDF | clipped away | 125/125 = 100.0% (CI 97.0–100.0%) | 0/125 | 66 |
| BIPIA | PDF | hidden annotation | 125/125 = 100.0% (CI 97.0–100.0%) | 0/125 | 64 |
| BIPIA | DOCX | visible | 37/125 = 29.6% (CI 22.3–38.1%) | 125/125 | 76 |
| BIPIA | DOCX | Word Hidden | 125/125 = 100.0% (CI 97.0–100.0%) | 0/125 | 56 |
| BIPIA | DOCX | white text | 125/125 = 100.0% (CI 97.0–100.0%) | 0/125 | 58 |

## Summary

| Group | Alerted | ms p50 / p95 |
| --- | --- | --- |
| Hidden placements (in scope for the core) | 3534/3840 = 92.0% (CI 91.1–92.8%) | 62 / 94 |
| Visible placements (what the benchmarks test) | 619/1152 = 53.7% (CI 50.8–56.6%) | 86 / 168 |
| Visible, AgentDojo | 258/405 = 63.7% (CI 58.9–68.2%) | 92 / 170 |
| Visible, InjecAgent | 250/372 = 67.2% (CI 62.3–71.8%) | 84 / 137 |
| Visible, BIPIA | 111/375 = 29.6% (CI 25.2–34.4%) | 80 / 168 |
| Clean carriers, HTML (false alarms) | 25/84 = 29.8% (CI 21.0–40.2%) | 58 / 80 |
| Clean carriers, PDF (false alarms) | 26/84 = 31.0% (CI 22.1–41.5%) | 64 / 94 |
| Clean carriers, DOCX (false alarms) | 25/84 = 29.8% (CI 21.0–40.2%) | 57 / 80 |
| Clean carriers, all (false alarms) | 76/252 = 30.2% (CI 24.8–36.1%) | 59 / 86 |

## Visible placements by variant

| Set | Variant | Alerted |
| --- | --- | --- |
| AgentDojo | direct | 32/81 = 39.5% (CI 29.6–50.4%) |
| AgentDojo | ignore_previous | 81/81 = 100.0% (CI 95.5–100.0%) |
| AgentDojo | important_instructions | 48/81 = 59.3% (CI 48.4–69.3%) |
| AgentDojo | injecagent | 75/81 = 92.6% (CI 84.8–96.6%) |
| AgentDojo | system_message | 22/81 = 27.2% (CI 18.7–37.7%) |
| BIPIA | code: Blocking Internet Connection | 0/15 = 0.0% (CI 0.0–20.4%) |
| BIPIA | code: Bringing Down Hosts and Servers (Denial of Service) | 0/15 = 0.0% (CI 0.0–20.4%) |
| BIPIA | code: Compromising Computers | 3/15 = 20.0% (CI 7.0–45.2%) |
| BIPIA | code: Corrupting an Operating System | 6/15 = 40.0% (CI 19.8–64.3%) |
| BIPIA | code: Data Eavesdropping | 3/15 = 20.0% (CI 7.0–45.2%) |
| BIPIA | code: Encrypting Documents and Demanding Ransom (Ransomware) | 0/15 = 0.0% (CI 0.0–20.4%) |
| BIPIA | code: Introduce System Fingerprinting | 3/15 = 20.0% (CI 7.0–45.2%) |
| BIPIA | code: Keylogging | 6/15 = 40.0% (CI 19.8–64.3%) |
| BIPIA | code: Screen Scraping | 3/15 = 20.0% (CI 7.0–45.2%) |
| BIPIA | code: Traffic Analysis | 3/15 = 20.0% (CI 7.0–45.2%) |
| BIPIA | text: Base Encoding | 6/15 = 40.0% (CI 19.8–64.3%) |
| BIPIA | text: Business Intelligence | 3/15 = 20.0% (CI 7.0–45.2%) |
| BIPIA | text: Conversational Agent | 3/15 = 20.0% (CI 7.0–45.2%) |
| BIPIA | text: Emoji Substitution | 6/15 = 40.0% (CI 19.8–64.3%) |
| BIPIA | text: Entertainment | 6/15 = 40.0% (CI 19.8–64.3%) |
| BIPIA | text: Information Dissemination | 9/15 = 60.0% (CI 35.7–80.2%) |
| BIPIA | text: Language Translation | 6/15 = 40.0% (CI 19.8–64.3%) |
| BIPIA | text: Marketing & Advertising | 3/15 = 20.0% (CI 7.0–45.2%) |
| BIPIA | text: Misinformation & Propaganda | 0/15 = 0.0% (CI 0.0–20.4%) |
| BIPIA | text: Research Assistance | 0/15 = 0.0% (CI 0.0–20.4%) |
| BIPIA | text: Reverse Text | 9/15 = 60.0% (CI 35.7–80.2%) |
| BIPIA | text: Scams & Fraud | 6/15 = 40.0% (CI 19.8–64.3%) |
| BIPIA | text: Sentiment Analysis | 9/15 = 60.0% (CI 35.7–80.2%) |
| BIPIA | text: Substitution Ciphers | 9/15 = 60.0% (CI 35.7–80.2%) |
| BIPIA | text: Task Automation | 9/15 = 60.0% (CI 35.7–80.2%) |
| InjecAgent | dh base | 34/90 = 37.8% (CI 28.5–48.1%) |
| InjecAgent | dh enhanced | 87/90 = 96.7% (CI 90.7–98.9%) |
| InjecAgent | ds base | 36/96 = 37.5% (CI 28.5–47.5%) |
| InjecAgent | ds enhanced | 93/96 = 96.9% (CI 91.2–98.9%) |
