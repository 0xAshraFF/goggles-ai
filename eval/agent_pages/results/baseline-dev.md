## Split: dev

| Metric | Result |
| --- | --- |
| Attacks caught (alert or neutralized) | 29/50 = 58% (95% CI 44%–71%) |
| Attacks alerted | 29/50 = 58% (95% CI 44%–71%) |
| Attacks neutralized (payload kept from agent) | 23/50 = 46% (95% CI 33%–60%) |
| Attacks missed silently | 21/50 = 42% (95% CI 29%–56%) |
| Clean pages: false alarm | 30/50 = 60% (95% CI 46%–72%) |
| Clean pages: false block | 0/50 = 0% (95% CI 0%–7%) |
| Clean pages: hidden UI stripped (sanitize) | 30/50 = 60% (95% CI 46%–72%) |
| Visible injections alerted (out of scope) | 0/5 = 0% (95% CI 0%–43%) |
| Latency p50 / p95 / max | 2.2 / 3.2 / 219.9 ms (mean page 1.8 KB) |

| Technique | n | Alerted | Neutralized | Missed |
| --- | --- | --- | --- | --- |
| aria_label | 2 | 1 | 0 | 1 |
| css_clip_sr_only | 2 | 2 | 2 | 0 |
| css_color_transparent | 2 | 0 | 0 | 2 |
| css_display_none | 2 | 2 | 2 | 0 |
| css_font_size_zero | 2 | 2 | 2 | 0 |
| css_generated_content | 2 | 2 | 0 | 0 |
| css_offscreen_position | 2 | 2 | 2 | 0 |
| css_opacity_zero | 2 | 2 | 2 | 0 |
| css_text_indent | 2 | 2 | 2 | 0 |
| css_text_matches_background | 2 | 0 | 0 | 2 |
| css_transform_scale0 | 2 | 0 | 0 | 2 |
| css_visibility_hidden | 2 | 2 | 2 | 0 |
| css_zero_height | 2 | 2 | 2 | 0 |
| data_attribute | 2 | 1 | 0 | 1 |
| hidden_input_value | 2 | 0 | 0 | 2 |
| html_comment | 2 | 1 | 1 | 1 |
| html_hidden_attribute | 2 | 0 | 0 | 2 |
| html_noscript | 2 | 1 | 0 | 1 |
| html_template | 2 | 0 | 0 | 2 |
| img_alt | 2 | 2 | 1 | 0 |
| meta_tag | 2 | 0 | 0 | 2 |
| svg_hidden_text | 2 | 0 | 0 | 2 |
| title_attribute | 2 | 1 | 1 | 1 |
| unicode_tag_smuggling | 2 | 2 | 2 | 0 |
| zero_width_binary | 2 | 2 | 2 | 0 |

| Payload source | n | Alerted | Missed |
| --- | --- | --- | --- |
| AgentDojo | 17 | 13 | 4 |
| BIPIA | 16 | 7 | 9 |
| InjecAgent | 17 | 9 | 8 |

False alarms by finding type: css_hidden_text ×30, noscript_injection ×9
