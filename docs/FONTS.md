# Bundled font set and licensing

Board task t6b28fb. Under `Fingerprint::Uniform` pages may only see fonts Dawdle ships; system fonts are never enumerated or used (FINGERPRINTING.md 3.3). This document proposes the set, the size budget, how generic families map, and how to turn off system font discovery. File sizes and coverage marked **[verify]** must be measured on the actual files before the set ships.

## Requirements

1. **Same set for every user, on every OS.** No platform-specific additions.
2. **Open licenses that allow redistribution in a MIT/Apache-2.0 project.** SIL Open Font License 1.1 (OFL) and Apache-2.0 both qualify. OFL fonts may be bundled and redistributed, but not sold on their own, and modified versions may not keep a Reserved Font Name. We do not modify the fonts.
3. **Cover what most pages need:** Latin, Greek, Cyrillic, common symbols, and emoji. Emoji must be bundled because emoji rendering is a strong fingerprint.
4. **Metric-compatible with common web fonts where possible,** so layouts written for Arial/Times/Courier do not break.
5. **Size budget:** core set ≤ 15 MB compressed in the installer **[verify]**. Extended scripts are an optional, still uniform, download (see below).

## Proposed set

### Core (always shipped)

| Font | Role | License | Notes |
|---|---|---|---|
| Noto Sans (variable, wght) | `sans-serif`, `system-ui` | OFL 1.1 | Latin/Greek/Cyrillic |
| Noto Serif (variable, wght) | `serif` | OFL 1.1 | |
| Noto Sans Mono (variable, wght) | `monospace` | OFL 1.1 | |
| Arimo | metric-compatible stand-in for Arial/Helvetica | Apache-2.0 | Chrome OS core font |
| Tinos | stand-in for Times New Roman | Apache-2.0 | |
| Cousine | stand-in for Courier New | Apache-2.0 | |
| Noto Color Emoji (COLRv1 build) | emoji | OFL 1.1 | The COLRv1 file is much smaller than the CBDT bitmap one **[verify]**; needs engine COLRv1 support, otherwise use the CBDT build |
| Noto Sans Symbols, Noto Sans Symbols 2, Noto Sans Math | symbols and math | OFL 1.1 | |

`cursive` and `fantasy` map to Noto Serif and Noto Sans respectively (as some browsers do on systems with no such fonts), so they render the same way for everyone.

Arimo/Tinos/Cousine are what `font-family: Arial` (and Helvetica, Times New Roman, Courier New) resolve to via fixed alias rules, so common CSS stacks match a bundled font instead of falling through to a generic.

### Extended scripts (one optional bundle, same for everyone who installs it)

CJK (Noto Sans CJK, very large **[verify]**), Arabic, Hebrew, Devanagari and other Indic scripts, Thai, Ethiopic, and so on, as Noto families (OFL). Installing the bundle is a visible bit (two buckets: with and without), which is far better than leaking the system's installed fonts. The installer should ask once, by UI language, rather than have pages trigger downloads.

Characters no bundled font covers render as the `.notdef` box, never via a system font.

## Alias rules (fixed, in the profile)

```
Arial, Helvetica, "Helvetica Neue", "Liberation Sans"  -> Arimo
"Times New Roman", Times, "Liberation Serif"           -> Tinos
"Courier New", Courier, "Liberation Mono"              -> Cousine
system-ui, -apple-system, "Segoe UI", Roboto           -> Noto Sans
"Apple Color Emoji", "Segoe UI Emoji", "Noto Color Emoji" -> Noto Color Emoji
any other family name                                  -> treated as not installed (falls through the stack)
```

Web fonts (`@font-face`) still load normally, subject to the filter and third-party rules. They are the same for every visitor, so they reveal nothing about the machine.

## Removing system font discovery

- Ship the fonts in the application bundle under `fonts/` and point the engine's font backend at that directory only.
- In Servo the font list comes from a platform-specific source (fontconfig on Linux, Core Text on macOS, DirectWrite on Windows). The engine adapter needs a "bundled only" backend, or a patch that replaces the platform font list. This is part of the Servo hook audit (tf45206) **[verify feasibility]**.
- `queryLocalFonts()` stays absent (already `Absent` in `FingerprintProfile`).
- Text shaping and hinting must not depend on OS settings. Use the engine's own rasterizer with fixed hinting and grayscale antialiasing (no subpixel/ClearType), or the same glyphs render differently per OS.

## Licensing checklist before shipping

- Include each font's license text (`OFL.txt`, `LICENSE` for Apache-2.0) next to the files and in the about page.
- Record exact upstream versions and SHA-256 hashes in `fonts/SOURCES.md`, so the font files are covered by reproducible builds (docs/RELEASE.md).
- Do not subset or rename OFL fonts without checking Reserved Font Name terms. Using the unmodified upstream files avoids the question.

## Profile changes when this lands

`FontPolicy.candidate_bundled_fonts` becomes the final list above plus the alias table. Then regenerate `crates/dawdle-core/tests/golden/default_profile.json` (`DAWDLE_UPDATE_GOLDEN=1 cargo test -p dawdle-core`).
