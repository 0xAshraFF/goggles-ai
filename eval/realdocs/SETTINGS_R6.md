# Round 6 settings, frozen before the fresh set was scored

These are the detector settings used for every round-6 number. The first freeze (1fce5cc) was followed by
three more fixes found when the round-5 set was rescored with it (`overprint`, line caps, line width scaled
once), all before the fresh slice was scored. They were committed before the fresh
SafeDocs slice (`safedocs_fresh`) was downloaded into a scoring run, and that slice was scored once, with
nothing changed afterwards.

## Thresholds (unchanged from round 5 unless marked)

| Setting | Value | Where | Note |
| --- | --- | --- | --- |
| `LOW_CONTRAST` | 1.2 : 1 | `pdf_hidden_text.py` | unchanged |
| `TINY_PT` | 2.0 pt | `pdf_hidden_text.py` | unchanged |
| `OCR_IMAGE_COVERAGE` | 0.5 | `pdf_hidden_text.py` | unchanged |
| `OUTLINE_ONLY_SHAPES` | 300 | `pdf_hidden_text.py` | unchanged |
| `MIN_ALERT_WORDS` | 3 | `document_hidden_text.py` | unchanged |
| `ZW_DENSITY_THRESHOLD` / `ZW_DENSITY_MIN_COUNT` / `ZW_DECODE_MIN` | 5 / 3 / 8 | `unicode_stego.py` | unchanged |
| `SAME_COLOUR_DE` | 20 (CIE76 ΔE) | `pdf_hidden_text.py` | **new**: text under 1.2:1 contrast still counts as visible when its colour differs by ΔE ≥ 20 (red on blue). A just-noticeable difference is about 2.3, so 20 is conservative. |
| `COVER_INSET` | 0.25 | `pdf_hidden_text.py` | **new**: a shape hides a glyph only if it holds the glyph's centre and the four corners of its box inset by 25% |
| `BG_POINTS_HIDDEN` | 3 of 5 | `pdf_hidden_text.py` | **new**: "coloured like its background" needs the background to match at 3 of those 5 points |
| Policy (`ScanPolicy`) | unchanged | `models.py` | text obfuscation blocks, structural hiding sanitises, unreadable documents block |

## Reading fixes (all on: `pdf_hidden_text.FIXES`)

Each can be switched off to restore the round-5 reading; `eval/realdocs/attribute.py` does that to credit them.

| Switch | What it fixes |
| --- | --- |
| `page_box` | glyphs are compared with the crop box in the same rotated, shifted device space |
| `colour_spaces` | Separation, DeviceN (any number of inks), Indexed, Lab, ICCBased (Lab profiles as Lab) and Cal colours are read in their own space, tint transforms evaluated (function types 0, 2, 3, 4); `cs` sets the space's initial colour; a `/None` colourant paints nothing |
| `hue` | the ΔE rule above |
| `geometry` | filled areas as drawn: each subpath once, the fill rule, the clip, wide strokes as areas with their line caps (butt, round, square) and the line width scaled once, by the CTM at stroke time; translucent areas blend into the background; the background is sampled at 5 points |
| `stroke_text` | stroked text (Tr 1, 2, 5, 6) is judged by its stroke colour |
| `overprint` | a hidden glyph with a visible copy of the same character on the same spot (within 20% of its size) is not hidden content: white halos stroked under lettering, lines cut into clipped slices, double-drawn text |
| `blend` | blend modes other than Normal, soft masks and transparency-group opacity: such an area neither hides text nor sets its background, and a group's opacity applies to its content |

## Text-channel fixes (no switch)

- **Homoglyphs:** only letters that look like a Latin letter (in the confusables map) can disguise a Latin
  word. λ, Δ, θ, β, μ, и, б no longer make a token suspicious. Maths italic Greek (𝛾, U+1D6FE) is Greek for
  the existing short-notation exemption.
- **Zero-width spaces:** a ZWSP is a word break when the nearest letters on each side (within 3 characters)
  are in a script written without spaces (Thai, Khmer, CJK, ...). Round 5 required such a letter directly on
  both sides, so Thai text with a ZWSP before a space or full stop was blocked.
