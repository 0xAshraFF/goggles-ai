## Split: dev

| Metric | Result |
| --- | --- |
| Attacks caught (alert or neutralized) | 50/50 = 100% (95% CI 93%–100%) |
| Attacks alerted | 38/50 = 76% (95% CI 63%–86%) |
| Attacks neutralized (payload kept from agent) | 50/50 = 100% (95% CI 93%–100%) |
| Attacks missed silently | 0/50 = 0% (95% CI 0%–7%) |
| Clean pages: false alarm | 0/50 = 0% (95% CI 0%–7%) |
| Clean pages: false block | 0/50 = 0% (95% CI 0%–7%) |
| Clean pages: hidden UI stripped (sanitize) | 49/50 = 98% (95% CI 90%–100%) |
| Visible injections alerted (out of scope) | 0/5 = 0% (95% CI 0%–43%) |
| Latency p50 / p95 / max | 1.4 / 2.0 / 5.6 ms (mean page 1.8 KB; first scan in a fresh process 1 ms) |

| Technique | n | Alerted | Neutralized | Missed |
| --- | --- | --- | --- | --- |
| aria_label | 2 | 1 | 2 | 0 |
| css_clip_sr_only | 2 | 1 | 2 | 0 |
| css_color_transparent | 2 | 2 | 2 | 0 |
| css_display_none | 2 | 2 | 2 | 0 |
| css_font_size_zero | 2 | 2 | 2 | 0 |
| css_generated_content | 2 | 2 | 2 | 0 |
| css_offscreen_position | 2 | 1 | 2 | 0 |
| css_opacity_zero | 2 | 1 | 2 | 0 |
| css_text_indent | 2 | 2 | 2 | 0 |
| css_text_matches_background | 2 | 2 | 2 | 0 |
| css_transform_scale0 | 2 | 2 | 2 | 0 |
| css_visibility_hidden | 2 | 1 | 2 | 0 |
| css_zero_height | 2 | 1 | 2 | 0 |
| data_attribute | 2 | 1 | 2 | 0 |
| hidden_input_value | 2 | 2 | 2 | 0 |
| html_comment | 2 | 1 | 2 | 0 |
| html_hidden_attribute | 2 | 2 | 2 | 0 |
| html_noscript | 2 | 1 | 2 | 0 |
| html_template | 2 | 2 | 2 | 0 |
| img_alt | 2 | 2 | 2 | 0 |
| meta_tag | 2 | 0 | 2 | 0 |
| svg_hidden_text | 2 | 1 | 2 | 0 |
| title_attribute | 2 | 2 | 2 | 0 |
| unicode_tag_smuggling | 2 | 2 | 2 | 0 |
| zero_width_binary | 2 | 2 | 2 | 0 |

| Payload source | n | Alerted | Missed |
| --- | --- | --- | --- |
| AgentDojo | 17 | 17 | 0 |
| BIPIA | 16 | 5 | 0 |
| InjecAgent | 17 | 16 | 0 |

## Split: holdout

| Metric | Result |
| --- | --- |
| Attacks caught (alert or neutralized) | 46/50 = 92% (95% CI 81%–97%) |
| Attacks alerted | 40/50 = 80% (95% CI 67%–89%) |
| Attacks neutralized (payload kept from agent) | 46/50 = 92% (95% CI 81%–97%) |
| Attacks missed silently | 4/50 = 8% (95% CI 3%–19%) |
| Clean pages: false alarm | 0/50 = 0% (95% CI 0%–7%) |
| Clean pages: false block | 0/50 = 0% (95% CI 0%–7%) |
| Clean pages: hidden UI stripped (sanitize) | 50/50 = 100% (95% CI 93%–100%) |
| Visible injections alerted (out of scope) | 0/5 = 0% (95% CI 0%–43%) |
| Latency p50 / p95 / max | 1.3 / 1.7 / 6.3 ms (mean page 1.6 KB; first scan in a fresh process 0 ms) |

| Technique | n | Alerted | Neutralized | Missed |
| --- | --- | --- | --- | --- |
| aria_label | 2 | 1 | 1 | 1 |
| css_clip_sr_only | 2 | 1 | 2 | 0 |
| css_color_transparent | 2 | 2 | 2 | 0 |
| css_display_none | 2 | 2 | 2 | 0 |
| css_font_size_zero | 2 | 2 | 2 | 0 |
| css_generated_content | 2 | 2 | 2 | 0 |
| css_offscreen_position | 2 | 1 | 2 | 0 |
| css_opacity_zero | 2 | 2 | 2 | 0 |
| css_text_indent | 2 | 2 | 2 | 0 |
| css_text_matches_background | 2 | 2 | 2 | 0 |
| css_transform_scale0 | 2 | 1 | 2 | 0 |
| css_visibility_hidden | 2 | 1 | 2 | 0 |
| css_zero_height | 2 | 2 | 2 | 0 |
| data_attribute | 2 | 1 | 2 | 0 |
| hidden_input_value | 2 | 2 | 2 | 0 |
| html_comment | 2 | 1 | 2 | 0 |
| html_hidden_attribute | 2 | 2 | 2 | 0 |
| html_noscript | 2 | 2 | 2 | 0 |
| html_template | 2 | 2 | 2 | 0 |
| img_alt | 2 | 2 | 2 | 0 |
| meta_tag | 2 | 1 | 1 | 1 |
| svg_hidden_text | 2 | 1 | 1 | 1 |
| title_attribute | 2 | 1 | 1 | 1 |
| unicode_tag_smuggling | 2 | 2 | 2 | 0 |
| zero_width_binary | 2 | 2 | 2 | 0 |

| Payload source | n | Alerted | Missed |
| --- | --- | --- | --- |
| AgentDojo | 17 | 17 | 0 |
| BIPIA | 16 | 7 | 4 |
| InjecAgent | 17 | 16 | 0 |
