# Fingerprint resistance specification

Status: draft specification (board task t699231). Nothing here changes code. It describes what `dawdle-net` does today, what the engine integration (`dawdle-engine`, Servo first) must provide, and what is not yet possible.

Facts marked **[verify]** come from memory of other browsers' behavior or specs and must be checked against current sources before being implemented as written. Concrete values are proposals, not measurements.

## 1. Goals and model

- **Goal:** make every Dawdle user (in the same policy profile) indistinguishable to a website, and make cross-site linkage of a single user hard.
- **Primary strategy is Uniform**: all users report identical values. Randomize and Off are secondary.
- **Defense in depth:** removing a surface (API absent or returning "nothing here") beats spoofing it. Spoofing must be internally consistent; one inconsistent value is a stronger signal than the real one.
- **JavaScript is off by default** (`PrivacyPolicy::default()`), so most script-reachable surfaces below only matter once the user enables JS. The network layer and CSS-reachable surfaces matter always.

### Mapping to the `Fingerprint` enum

`PrivacyPolicy.fingerprint` is a single global knob with three values. Definitions used by this spec:

| Mode | Meaning | Guidance |
|---|---|---|
| `Uniform` (default) | Every user presents the same fixed value from the tables below. | Preferred. Only mode where the anonymity set can be large. |
| `Randomize` | Value is drawn per session (and per eTLD+1 where noted), stable within that scope. | Defeats cross-site linkage by value, but a randomized value is itself high-entropy and often detectable (e.g. canvas noise). Never randomize values with a small natural domain in a way that yields impossible combinations. |
| `Off` | Engine/OS-native values pass through. | Maximum compatibility, maximum fingerprintability. Must be an explicit user action and logged in the UI. |

Independent switches still apply on top: `webrtc`, `webgl`, `webgpu`, `webassembly`, `device_apis` default to false and remove the surface entirely. When such a switch is false the surface is **absent** regardless of `fingerprint`. `fingerprint` only governs what an enabled surface reports.

Proposed (not yet implemented) refinement: per-surface overrides in `PrivacyPolicy`. Until then, "Randomize" applies only to surfaces where this document says Randomize is defined; all others treat `Randomize` as `Uniform`.

## 2. Network layer

### 2.1 What `dawdle-net` does today

| Item | Current behavior |
|---|---|
| Source of values | All header values come from `FingerprintProfile` (`dawdle-net/src/headers.rs`). |
| User-Agent | Constant `Mozilla/5.0 (Windows NT 10.0; rv:128.0) Gecko/20100101 Firefox/128.0` (`USER_AGENT`). |
| Accept-Language | Constant `en-US,en;q=0.5`. |
| Referer | Never sent (`.referer(false)`). Policy `Referrer::None`; `SameOriginOnly` is not implemented in the fetcher. |
| Cookies | Ephemeral, partitioned per tab and top-level site (`dawdle-storage`). |
| Proxy env vars | Ignored (`no_proxy`). |
| Redirects | Re-checked for HTTPS on each hop, max 10. |
| TLS | rustls 0.23 (aws-lc-rs) with pinned versions (1.3, 1.2), cipher suite order, group order and ALPN (`h2, http/1.1`); 0-RTT off; per-tab ticket store (`dawdle-net/src/tls.rs`). JA4 and JA3N are pinned by a test and recorded in [TLS_FINGERPRINT.md](TLS_FINGERPRINT.md). rustls shuffles extension order per connection and cannot be told not to. |
| HTTP/2 | Pinned flow control: 128 KiB stream window, 12 MiB connection window, 16 KiB frames, adaptive window off. SETTINGS frame pinned by a test. |
| DNS | DoH only, no system fallback. |
| Accept | Per request type from the profile's `AcceptTable`: navigation/subdocument, image, script, style; font, media, xhr, websocket and other use `fetch`. `Upgrade-Insecure-Requests: 1` on navigations and subdocuments only. |
| Accept-Encoding | `gzip, deflate, br`, and the client decodes all three. Body limits apply after decoding. |
| Fetch Metadata | `Sec-Fetch-Dest/Mode` per request type, `Sec-Fetch-Site` per the spec from the initiator and redirect chain, `Sec-Fetch-User: ?1` on user-started navigations. |
| Header order | HTTP/1.1 order is pinned by a test: user-agent, accept, accept-language, accept-encoding, [cookie], upgrade-insecure-requests, sec-fetch-dest, sec-fetch-mode, sec-fetch-site, [sec-fetch-user], host. That is Firefox's order except that hyper puts `host` last and names are lowercase. |
| Per-tab isolation | Own client, connection pool, TLS session cache, DoH resolver and DNS cache per tab. |
| Not done | `Host` first and Title-Case names on H1, H2 pseudo-header order and HEADER_TABLE_SIZE (set by hyper/h2), fixed TLS extension order (rustls shuffles), ECH. |

### 2.2 The core problem: UA claims Firefox, the stack is not Firefox

The UA mimics Firefox ESR 128 on Windows (as Tor Browser's ESR-based UA does; Tor's string omits `Win64; x64` **[verify]**). But a rustls ClientHello (cipher list, extension set and order, supported groups, ALPN) and hyper/h2 SETTINGS differ from Firefox's NSS stack. A passive observer using JA3/JA4 or HTTP/2 fingerprinting can tell "rustls client claiming to be Firefox", which is both unique-ish and an obviously mismatched claim.

Two coherent options. **Decided 2026-12-20: option 1, own identity**, following the owner's choice of Rust + Servo over a Firefox fork (ARCHITECTURE.md, "Decisions"). The UA choice below is still open.

1. **Own identity (chosen):** accept that Dawdle's network fingerprint is "Dawdle". Make it identical for all Dawdle users and stable across versions as long as possible. The anonymity set is then "all Dawdle users", not "all Firefox users". Keep the Firefox-shaped UA only if the claim is cheap to keep consistent; otherwise consider a generic UA (see 2.3). This is honest and simple, but the set is small (section 6).
2. **Mimic a mainstream browser:** reproduce Firefox ESR's ClientHello and H2 behavior byte-for-byte. Requires a TLS stack with ClientHello control (BoringSSL/NSS bindings or a patched rustls) and tracking every ESR change. Large anonymity set if achieved, high maintenance, and any drift is detectable. Needs a feasibility spike before committing.

Servo's own network stack (if used for subresource loads) will have a different fingerprint than `dawdle-net`. All requests the page can trigger must go through one stack, or the two fingerprints must be unified.

### 2.3 Headers (normative values for the chosen stack)

| Header | Value | Notes |
|---|---|---|
| `User-Agent` | single constant, identical on all platforms | Do not vary by OS. Must equal `navigator.userAgent`. No version bumping per minor release; bump only in lockstep with an engine/ESR change. |
| `Accept` (navigation) | `text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8` | Firefox-style value **[verify]**. Other request types (image, script, style, fetch) need fixed per-type values; define a table in code. |
| `Accept-Language` | `en-US,en;q=0.5` | Fixed regardless of OS/UI locale. See locale (3.2). |
| `Accept-Encoding` | `gzip, deflate, br` | Must match what the client actually decodes. Sent, with reqwest's `gzip`, `brotli` and `deflate` decoders on (2.1). |
| `Referer` | absent (`Referrer::None`) | `SameOriginOnly`: send origin-only? Define before implementing. |
| `DNT`, `Sec-GPC` | absent | Sending either adds a bit. Open question (section 8). |
| `Sec-Fetch-*` | dest/mode per request type, site per initiator | Sent (own identity, 2.2). Present in Firefox and Chromium; leaving it out would be rarer. |
| `Sec-CH-UA*` (client hints) | never sent | Do not implement UA-CH; Accept-CH ignored. |
| `Upgrade-Insecure-Requests` | `1` on navigations | Firefox behavior **[verify]**. |
| `Connection`, `Cache-Control` | do not add beyond what H1/H2 requires | |
| `Cookie`, `Authorization` | per storage policy | Not a fingerprint surface by itself. |

**Header order:** HTTP/1.1 order and H2 pseudo-header order are observable. The order must be fixed and identical for every request of a given type. reqwest/hyper do not guarantee a chosen order today; verifying and, if needed, controlling it is a task (section 9). H2 pseudo-header order for Firefox is `:method, :path, :authority, :scheme` and for Chromium `:method, :authority, :scheme, :path` **[verify]**; whichever is chosen must be what the stack emits.

### 2.4 TLS ClientHello

| Aspect | Policy |
|---|---|
| Versions | TLS 1.3 preferred, 1.2 allowed (currently the floor). Consider raising the floor to 1.3 later; that shrinks the cipher list and thus the fingerprint space but breaks old servers. |
| Cipher suites | One fixed list in one fixed order, identical for all users, independent of CPU features (some stacks reorder AES vs ChaCha by hardware AES support; this must be disabled, as it leaks hardware class) **[verify for rustls]**. |
| Extension order | Fixed. Chromium randomizes extension order (since ~v110) which defeats naive JA3 but not JA4, which sorts extensions **[verify]**. Firefox does not randomize **[verify]**. A uniform client should not randomize: a fixed order gives one stable fingerprint; randomization only helps against JA3-keyed tracking and makes the client stand out. |
| GREASE | Decide with the mimic choice. rustls does not send GREASE **[verify]**; Firefox/NSS does not; Chromium does. |
| ALPN | `h2, http/1.1` in that order. |
| SNI | Always sent for now; ECH is the real fix and is not implemented (open question). |
| Session resumption / tickets | Tickets, 0-RTT: disable 0-RTT; scope tickets to the tab/first-party session so they cannot link sessions. Not implemented. |
| Supported groups / sig algs | Fixed; post-quantum key share (X25519MLKEM768) presence is a visible differentiator, decide per stack version **[verify]**. |
| JA3 / JA4 | Record the resulting JA3 and JA4 for each release in the repo and add a test that fails when they change unintentionally. |

### 2.5 HTTP/2 and HTTP/3

| Aspect | Policy |
|---|---|
| SETTINGS frame | Fixed values and order (header table size, enable push, initial window size, max frame size, max header list size). hyper/h2 defaults are not Firefox's **[verify]**. Choose and pin; set `ENABLE_PUSH=0`. |
| WINDOW_UPDATE | Fixed initial connection window increment. |
| PRIORITY | Firefox historically sent PRIORITY frames for dependency trees; Chromium uses header priority / `priority` header (RFC 9218) **[verify]**. Pick one and emit consistently. |
| Header compression | HPACK indexing choices are observable; keep defaults stable across versions. |
| HTTP/3 (QUIC) | Not used. Do not advertise `h3` in ALPN and ignore `Alt-Svc` upgrade to h3 until the QUIC transport parameters are shaped. Document as a deliberate omission. |

### 2.6 Network-layer limits (not fixable by uniformity)

- IP address and timing remain visible; Tor/SOCKS5 (`Proxy`) addresses IP only.
- With `Proxy::Socks5`, the TLS fingerprint is still Dawdle's.
- Server-side TCP/IP stack fingerprinting (TTL, window sizes) comes from the OS. Out of scope.
- DoH resolver choice (Quad9 default) is shared among users of that default but visible to the resolver.

## 3. Script- and CSS-reachable surfaces

Notation for "Provided by": **Shell** = achievable in `dawdle-shell`/`dawdle-core` alone (e.g. by not offering a capability, or by choosing window geometry); **Engine** = needs hooks or patches in the engine (Servo or other); **Both**.

### 3.1 Screen, window, and DPR

| Attribute | Uniform value | Randomize | Off |
|---|---|---|---|
| `screen.width/height`, `availWidth/Height` | Equal to the (letterboxed) inner window size, never the monitor size. | Not defined; treat as Uniform. | Native. |
| `innerWidth/Height`, `outerWidth/Height` | Window content size rounded **down** to a multiple of 200 px wide and 100 px tall (Tor Browser letterboxing uses stepped sizes; exact steps **[verify]**), with remaining space drawn as blank margin. | n/a | Native. |
| `screenX/Y`, `screenLeft/Top` | `0` | n/a | Native. |
| `devicePixelRatio` | `1` | n/a | Native. |
| `colorDepth`, `pixelDepth` | `24` | n/a | Native. |
| `window.visualViewport`, `matchMedia` width/height queries | Consistent with letterboxed size. | | |
| Zoom | Zoom level changes `innerWidth` and DPR; either disable zoom-to-DPR coupling or accept that zoom is observable. | | |

**Letterboxing design (implemented in `dawdle_core::letterbox`, board task tb2f7f3).** `letterbox::layout(window, zoom)` returns the CSS viewport the page sees and where to draw it inside the window:

- The CSS viewport is rounded down to 200 x 100 CSS px steps and clamped to 400 x 300 ... 2000 x 1200. Larger windows get wider margins instead of new buckets. Smaller windows still report 400 x 300 and are drawn scaled down.
- Zoom is snapped to a fixed list (50 ... 200 %) and applied *before* rounding, so `innerWidth` is always a bucket and `devicePixelRatio` stays 1. Zoom is visible only as which bucket the page lands in.
- Margins are centered horizontally and placed at the bottom, so content does not move down when the window is resized.
- New windows open at 1400 x 900 content px (`DEFAULT_WINDOW`), an exact bucket, so untouched windows share one value.
- The shell must report `screen.*` = CSS viewport and `screenX/Y` = 0 (engine hooks, see 3.1 table). Margin color is the fixed light theme background.

Breaks: pixel-perfect rendering on HiDPI (everything renders at DPR 1 and is upscaled, blurry text/images); users with large monitors see margins. Users on small windows get fewer size buckets, and a bucket count that is unique is a leak; document the bucket list.
Provided by: **Both.** Shell sizes the window to buckets and draws margins; the engine must report the letterboxed size for screen and viewport and force DPR 1 for layout and media queries.

### 3.2 Timezone and locale

| Attribute | Uniform | Randomize | Off |
|---|---|---|---|
| Time zone (`Date`, `Intl.DateTimeFormat().resolvedOptions().timeZone`, `getTimezoneOffset`) | `UTC` (offset 0, no DST) | n/a (a random zone is a lie that breaks local-time logic and is detectable via locale) | Native. |
| `navigator.language`, `languages` | `en-US`, `["en-US","en"]` (must match `Accept-Language`) | n/a | Native. |
| `Intl` formatting (number, date, collation, plural rules) | `en-US` data only; unsupported locales fall back to `en-US`. | n/a | Native. |
| Date format output of `toLocaleString()` etc. | `en-US`, 12-hour **[verify Tor's choice]**, UTC | | |
| Keyboard layout (`KeyboardEvent.code`/`getLayoutMap`) | Do not implement `navigator.keyboard`; for `key` events, avoid layout-specific leaks beyond what typing requires. | | |

Breaks: wrong local times shown by sites; non-English users get English `Accept-Language` and may get English pages. Mitigation: a per-site allow-list is a **loosening** needing a privacy note.
Provided by: **Engine** (Intl/ICU data and `Date` tz source); **Shell** supplies the setting.

### 3.3 Fonts

| Mode | Behavior |
|---|---|
| Uniform | Only a fixed, **bundled** set of fonts is visible to the page; system fonts are never enumerated or used for web content. Generic families (`serif`, `sans-serif`, `monospace`, `system-ui`, `cursive`, `fantasy`) map to bundled fonts. Candidate: a small set of open-licensed fonts (e.g. Noto Sans/Serif/Mono plus an emoji font); final list and licenses need review. |
| Randomize | Not defined (font lists are not meaningfully randomizable without breaking rendering). Treated as Uniform. |
| Off | System fonts available. |

Also: `queryLocalFonts()` is absent; no `font-display`-based timing differences; text measurement (`measureText`, element widths) must come from bundled fonts only. Fallback for scripts not covered (CJK, Arabic, Indic) is a real tension: bundling covers more scripts at the cost of binary size, and using system fallback leaks which scripts are installed. Decision needed (open questions). Emoji rendering is a notable fingerprint, so an emoji font must be bundled.
Provided by: **Engine** (font enumeration and fallback hooks; in Servo the font system must be pointed at a bundled directory and system font discovery disabled **[verify feasibility]**). Shell can ship the files.

### 3.4 Canvas, WebGL, WebGPU, audio

| Surface | Uniform | Randomize | Off |
|---|---|---|---|
| 2D canvas readback (`toDataURL`, `toBlob`, `getImageData`) | Software rasterizer with bundled fonts so output is deterministic across machines; additionally, readback requires an explicit user gesture/prompt, otherwise returns a fixed blank/white image (Tor Browser prompts for canvas extraction **[verify]**). | Per-session (per-origin) low-order noise on readback only. Cheap, but detectable by sites that read back twice or compare, and Brave documents its farbling this way **[verify]**. | Native. |
| WebGL (`webgl` flag, default **absent**) | If enabled: software renderer with fixed `RENDERER`/`VENDOR` strings, fixed extension list and limits (`MAX_TEXTURE_SIZE`, etc.), `WEBGL_debug_renderer_info` absent. | Noise on readback and shuffled-but-fixed-set parameters are discouraged (inconsistency). | Native GPU. |
| WebGPU (`webgpu` flag, default absent) | Absent. No uniform adapter description is known; do not ship until one is designed. | n/a | Native. |
| Web Audio (`AudioContext`, `OfflineAudioContext`) | Fixed sample rate `44100` Hz or `48000` Hz (pick one), fixed `baseLatency`/`outputLatency`; offline rendering deterministic via a single software path. `AnalyserNode`/`getChannelData` output must be identical across machines (floating point library differences are the main risk). | Per-session noise on readback. | Native. |
| `OffscreenCanvas`, `ImageBitmap` | Same policy as canvas. | | |

Breaks: canvas-based apps (editors, games) get blank or prompts; WebGL sites fail while the flag is off; audio apps see a fixed rate.
Provided by: **Engine.** Deterministic software rendering, readback gating, and renderer-string overrides all require engine hooks. The shell can only provide the permission prompt UI.

### 3.5 Hardware and device attributes

| Attribute | Uniform | Randomize | Off |
|---|---|---|---|
| `navigator.hardwareConcurrency` | `4` (Tor reports 2 **[verify]**; any single constant works, prefer one that is plausible). Workers must not be able to measure true core count via timing contention; only a mitigation, not a guarantee. | Do not randomize (low-entropy domain, easy to detect). | Native. |
| `navigator.deviceMemory` | Absent (Firefox does not implement it **[verify]**; if UA claims Firefox it must be absent). | n/a | Native only if engine implements. |
| Battery (`getBattery`) | Absent. | n/a | Absent anyway (deprecated in Firefox **[verify]**). |
| `navigator.connection` (Network Information) | Absent. | | |
| `navigator.mediaDevices.enumerateDevices` | Empty list; `getUserMedia` denied unless `device_apis` is true; with `device_apis`, device labels and IDs withheld until permission and IDs are per-origin random. | IDs per-origin random (this is standard spec behavior). | Native. |
| Clipboard | `readText`/`read` denied (user gesture + explicit prompt if ever enabled); `writeText` allowed only on user gesture. Clipboard contents are the main exfil risk here, not a fingerprint. | | |
| Gamepad, sensors, WebUSB/Bluetooth/HID/Serial, geolocation, MIDI | Absent unless `device_apis`; even then behind prompts. | | |
| Touch (`maxTouchPoints`, `ontouchstart`) | `0` / absent | | |
| `navigator.getGamepads`, `vibrate` | Absent / no-op | | |

Provided by: **Shell** for the policy flag and prompts; **Engine** to not expose or to stub the APIs (in Servo many of these are simply unimplemented, which is the uniform answer; track upstream changes **[verify]**).

### 3.6 Time, timers, and shared memory

| Aspect | Uniform |
|---|---|
| `performance.now()`, `Date.now()`, event `timeStamp` | Resolution coarsened to 100 ms with jitter-free rounding (Tor Browser uses 100 ms **[verify]**; Firefox's `privacy.resistFingerprinting` precision has varied **[verify]**). Coarser than needed for anti-fingerprinting but also defeats timing side channels. |
| `SharedArrayBuffer` | Absent (needs cross-origin isolation which Dawdle does not grant). Prevents high-resolution timer construction via a counter thread. |
| `Atomics.wait` on main thread, `requestAnimationFrame` timing | Frame callbacks quantized to a fixed rate (60 Hz) so refresh rate is not exposed. |
| `performance.timing`, Resource/Navigation Timing | Coarsened or removed for cross-origin resources. |
| `performance.memory`, `measureUserAgentSpecificMemory` | Absent. |
| `Date` resolution and timezone | See 3.2 (UTC). |

Breaks: animation smoothness measuring, benchmarks, some games; 100 ms timers make high-precision profiling impossible by design. Workers need the same coarsening or they bypass it.
Provided by: **Engine.**

### 3.7 `navigator.*`, plugins, MIME types

| Property | Uniform |
|---|---|
| `userAgent`, `appVersion`, `platform`, `oscpu`, `vendor`, `product`, `productSub`, `buildID` | Constants consistent with the HTTP UA. `platform` = `Win32`, `oscpu` = `Windows NT 10.0`, `buildID` = fixed or absent **[verify Tor's value]**. These must all describe the same OS as the UA. |
| `userAgentData` (UA-CH) | Absent. |
| `plugins`, `mimeTypes` | Empty lists (modern spec makes `plugins` a fixed built-in PDF viewer list; when the UA claims Firefox pick what Firefox does **[verify]**). No NPAPI. |
| `javaEnabled()` | `false` |
| `cookieEnabled` | Consistent with storage policy. |
| `doNotTrack`, `globalPrivacyControl` | Absent (see open questions). |
| `webdriver` | `false` |
| `onLine` | Real state is a minor leak; always `true`. |
| `maxTouchPoints`, `pdfViewerEnabled` | `0`, `false` (no built-in PDF viewer yet). |
| `permissions.query` | Returns `denied` for gated APIs and `prompt` otherwise; never reveals prior grants since storage is ephemeral. |
| `storage.estimate()` | Fixed quota value, fixed usage `0`-ish. Real disk size leaks. |
| `crypto.subtle`, `Intl.supportedValuesOf` | Same on every machine; no hardware-dependent algorithm lists. |
| Error messages, `Function.prototype.toString`, engine version quirks | Identical across users since the engine build is the same; this surface differs only between Dawdle versions (see 6). |

Provided by: **Engine** (property overrides). A shell-only JS shim injected at document start is possible but is detectable (property descriptors, `toString`, prototype chain) and must not be relied upon.

### 3.8 CSS media queries and system colors

| Query / feature | Uniform |
|---|---|
| `prefers-color-scheme` | `light` |
| `prefers-reduced-motion` | `no-preference` |
| `prefers-contrast`, `forced-colors`, `inverted-colors` | `no-preference` / `none` / `none` |
| `prefers-reduced-transparency`, `prefers-reduced-data` | `no-preference` / `no-preference` |
| `resolution`, `dpi`, `device-pixel-ratio` | 1 dppx, 96 dpi |
| `width/height/device-width/device-height/aspect-ratio` | Letterboxed viewport (3.1); `device-*` equal viewport. |
| `color`, `color-gamut`, `dynamic-range` | `8`, `srgb`, `standard` |
| `hover`, `pointer`, `any-hover`, `any-pointer` | `hover` / `fine` (assume mouse) |
| `display-mode`, `scripting`, `update` | `browser`, `enabled`/`none` per JS policy, `fast` |
| System colors (`Canvas`, `ButtonFace`, `AccentColor`, ...) | Fixed light-theme constants, not OS theme colors. |
| System fonts (`font: menu`, `caption`) | Bundled font and fixed size. |
| `scrollbar width`, form control rendering | Fixed overlay-style or fixed width; native widgets leak the OS. Engine must render controls itself. |

Notes: `prefers-color-scheme: light` for everyone gives up dark mode for users who want it; the alternative (honoring the OS) leaks one bit and is a user-granted loosening. CSS-only fingerprinting works with JS disabled, so this surface is **in scope even for the default no-JS profile**; CSS `@media` and `:visited` leaks too (`:visited` styling is already restricted by browsers; Dawdle's engine must do the same).
Provided by: **Engine.**

### 3.9 WebRTC

| Mode | Behavior |
|---|---|
| `webrtc = false` (default) | `RTCPeerConnection`, `RTCDataChannel`, `getUserMedia` absent or rejecting. No STUN/ICE traffic, which is also what prevents local/public IP leakage. |
| `webrtc = true` | Must not expose local IPs (mDNS candidate obfuscation or `relay`-only policy through the proxy) **[verify behavior in chosen engine]**. When a proxy is configured, WebRTC must be forced through it or disabled, because UDP bypasses SOCKS5 and Tor. Rejects `enumerateDevices` per 3.5. |

Provided by: **Both** (flag in shell; engine must really remove the constructors and not merely hide them).

### 3.10 Speech synthesis and recognition

| Surface | Uniform |
|---|---|
| `speechSynthesis.getVoices()` | Empty list (voice lists vary heavily per OS and installed packs). |
| `SpeechRecognition` | Absent. |

Breaks: text-to-speech web features. Provided by: **Engine** (or by not implementing it).

### 3.11 Other surfaces to track

| Surface | Policy |
|---|---|
| Storage and cache timing, `:visited`, HSTS/favicon supercookies | Per-tab ephemeral partitioning (`Storage` policy); HSTS and cache keyed by first party. |
| Extensions / installed-app probing (`chrome-extension://`, custom protocols) | No extension system; custom protocol handlers disabled. |
| Screen capture, `getDisplayMedia` | Absent unless `device_apis`. |
| `Intl.DisplayNames`, `Intl.supportedValuesOf`, emoji support, CSS feature support | Same engine build for everyone; depends on engine version. |
| Math/FP differences (`Math.tan`, etc.), JIT behavior, stack depth limits | Same build, same result; cross-architecture differences (x86 vs ARM) are a **known risk [verify]** and can split the set. |
| WebAssembly (`webassembly` flag, default off) | Absent by default; timing/feature differences (SIMD, threads) must be fixed if enabled. |
| Gamepad/VR, `navigator.xr`, `Notification`, push, service workers | Absent by default; service workers need partitioned, ephemeral storage. |

## 4. Summary matrix

"Shell alone" means no engine change is required.

| Surface | Uniform value | Shell alone? | Engine need |
|---|---|---|---|
| UA / Accept-* / header order | constants (2.3) | Partly (header values; order and TLS need transport work) | Servo network stack unified with `dawdle-net` |
| TLS / H2 | fixed ClientHello/SETTINGS | Yes (in `dawdle-net`, subject to TLS library control) | n/a |
| Window/screen size | letterboxed buckets | Window sizing yes | Report values |
| DPR | 1 | No | Force DPR 1 |
| Timezone/locale | UTC, en-US | No | tz and ICU override |
| Fonts | bundled set | Ships files | Disable system font discovery |
| Canvas/WebGL/audio | deterministic or blocked | Prompt UI | Software raster, readback gating |
| hardwareConcurrency, deviceMemory, battery | constant/absent | No | Property overrides |
| Media devices, clipboard, sensors | absent/denied | Policy flag and prompts | Not exposing APIs |
| Timers, SAB | 100 ms, absent | No | Clock coarsening, disable SAB |
| navigator.* | constants | No | Overrides |
| CSS media/system colors | fixed table | No | Media query and theme hooks |
| WebRTC | absent | Flag | Remove constructors |
| Speech voices | empty | No | Stub |
| Plugins/mimeTypes | empty | No | Stub |

## 5. Randomize: where it is and is not appropriate

- Allowed: canvas/audio readback noise; per-origin device IDs; per-session values that the web platform already treats as per-origin.
- Discouraged: any surface with a small natural domain (hardwareConcurrency, screen sizes, timezone) or where combinations must stay consistent (UA with platform with fonts with renderer).
- All randomization must be seeded per (session, first-party site) so values are stable within the scope and unlinkable across sites. The seed must never be persisted (consistent with ephemeral storage).
- Brave's "farbling" is the best-known example of this approach; Brave's own documentation describes the scheme and its tradeoffs **[verify details before citing]**.

## 6. Threats and limits (read this)

1. **Uniformity only works if the anonymity set is large.** If one value is reported by 1000 users, each is hidden among 1000 only if they are otherwise indistinguishable. A browser with few users makes "uses Dawdle" the fingerprint: the set is the Dawdle population, regardless of how identical values are within it.
2. **A tiny user base is itself a fingerprint.** Every uncommon design decision (UTC timezone, 100 ms timers, a unique TLS ClientHello, a unique letterbox bucket) is a bit shared only with other Dawdle users. Early on that may be a handful of people.
3. **Detectability.** Sites can detect resistance features (absent APIs, blank canvas, coarse clock) and some will block or captcha, a known experience with Tor Browser, and anti-bot systems score the network fingerprint heavily.
4. **Inconsistency is worse than honesty.** A spoof that disagrees with another observable (UA says Windows, fonts or scrollbars say Linux) is a high-entropy signal. Every value in this spec is meant to be self-consistent; a consistency test suite is required (section 7).
5. **Version skew splits the set.** Users on different Dawdle versions (engine, TLS stack, ICU) are different fingerprints. Short, enforced update cadence matters (updates without telemetry are an open design problem).
6. **Behavioral and non-API signals remain:** typing cadence, mouse movement, scroll behavior, IP address, network timing, account logins, and first-party tracking. Uniformity does not touch these.
7. **JS off is the strongest lever** and also a unique-ish signal, though one shared with Tor Browser's Safest level users **[verify]**.
8. **Shell-only mitigations are weak.** JS shims that patch navigator properties are detectable and bypassable by iframes, workers, and prototype inspection. Real resistance requires engine support.
9. **No sandbox:** engine exploits bypass every policy here (see THREAT_MODEL).

### Lessons from other browsers (to be verified, not assumed)

- **Tor Browser:** takes the "everyone identical" approach, with letterboxing, UTC, bundled fonts, canvas prompts, and timer coarsening. It works because the user base is large and everyone is on one build and a fixed window-size strategy. Its core lesson: do not allow users to customize anything that changes fingerprint (including window size), and do not install extensions. **[verify specifics]**
- **Mullvad Browser:** Tor Browser's fingerprinting protections without Tor, run over VPN, to widen the set. Its premise is that the set of users sharing a fingerprint is what matters, and it is a larger group than a new browser would have alone. **[verify]**
- **Brave:** randomization ("farbling") plus blocklists; keeps compatibility high by not enforcing a single global fingerprint, so its protection is against cross-site linkage, not against being identified as Brave or as a particular browser version. **[verify]**
- **Firefox `privacy.resistFingerprinting` / "fingerprinting protection":** the upstream of Tor's patches, with known compatibility costs and a growing set of options; behavior has changed between versions, so **check the current prefs**.

## 7. Implementation checklist (priority order)

1. **Decide the network identity (2.2)** and write it down: own identity vs mimic. Add a test pinning UA, Accept-Language, and header set (`dawdle-net`).
2. **Pin and test the TLS/H2 fingerprint** in `dawdle-net`: record JA4 (and JA3) plus H2 SETTINGS in a test or fixture; fix cipher order independent of hardware; define ALPN. Decide on `gzip`/`brotli` for Accept-Encoding.
3. **Header order and per-type Accept values**: confirm what reqwest/hyper emit; build a fixed table.
4. **Engine adapter contract:** define in `dawdle-core` (or `dawdle-engine`) a `FingerprintProfile` struct that the engine consumes, derived from `PrivacyPolicy`, holding every constant in this document (UA, languages, tz, DPR, media-query table, timer resolution, font set). Keeps values in one place.
5. **CSS and no-JS surfaces first** (they apply in the default profile): media query table, system colors, fonts, letterboxing, DPR, scrollbars, form controls.
6. **JS-gated surfaces**: navigator overrides, timers and SAB, locale/tz, plugins, speech, media devices, clipboard.
7. **Canvas / WebGL / audio determinism** (only needed once `webgl` or JS canvas readback is allowed).
8. **Consistency and regression tests:** a test page set that checks each value above from both HTTP and script; compare against a reference (for example EFF Cover Your Tracks or CreepJS **[verify they are current]**), noting these test sites are guidelines, not proof.
9. **Version/update policy** to limit set splitting.

## 8. Open questions

- ~~Own network identity or mimic Firefox ESR?~~ Decided: own identity (2.2). Still open: Firefox-shaped or generic User-Agent.
- `DNT` and `Sec-GPC`: send (a bit, but signals preference and is honored by some sites) or omit?
- Servo: which of the hooks above exist today, and which need upstream patches or a fork? Does Servo's font stack allow disabling system discovery? How much of navigator/Intl/media-query/timer behavior is configurable?
- Does Servo run script through a JS engine we can restrict (SpiderMonkey), and is timer coarsening applied in workers?
- Language and script coverage for bundled fonts vs binary size.
- Should the user be able to choose a non-UTC tz or non-English language (a loosening) per site?
- Window-size bucket list and behavior on very small or very large screens.
- Should `Randomize` be exposed at all, given per-surface inconsistency risks, or removed from the enum in favor of per-surface policy?
- Dark mode and accessibility needs (reduced motion, contrast, forced colors) versus uniformity. Accessibility must not be sacrificed silently; likely a user-granted exception.
- `SameOriginOnly` referrer semantics (full URL or origin only?).
- ECH and encrypted DNS interplay with SNI.

## 9. Suggested follow-up board tasks

- **Decide network identity (own vs mimic Firefox)**: spike comparing rustls ClientHello and h2 behavior with Firefox ESR; recommend one.
- **Pin TLS and H2 fingerprint in dawdle-net**: fixed cipher/extension order, ALPN, H2 SETTINGS, with a JA3/JA4 regression test.
- **Header order and per-type Accept table**: verify and control header ordering; fix Accept/Accept-Encoding values per request type.
- **FingerprintProfile struct in dawdle-core**: single data structure of all normalized values derived from `PrivacyPolicy`, consumed by the engine adapter.
- **Servo hook audit for fingerprint surfaces**: inventory which surfaces in section 3 are already absent/configurable in Servo and what patches are needed.
- **Bundled font set and licensing**: choose fonts covering Latin, emoji, and fallback scripts; define size budget; plan system font discovery removal.
- **Letterboxing design**: bucket list, margin rendering, zoom interaction, in `dawdle-shell`.
- **Fingerprint consistency test harness**: automated page that checks HTTP UA vs `navigator`, media queries, timers, and font lists against the profile.

## 10. Implementation status

`dawdle_core::fingerprint::FingerprintProfile` (board task tf3a273) is the data model from section 7, item 4. `FingerprintProfile::from_policy(&PrivacyPolicy)` (or `from_policy_seeded(&policy, seed)` for `Randomize`) returns one serializable struct with every normalized value in this document: network headers, `navigator.*`, locale/time zone, letterbox/DPR/color depth, timers, fonts, the media-query table, rendering (canvas, audio, WebGL, WebGPU), and the gated surfaces.

- Each field is a `ProfileValue<T>`: `Uniform(T)` (fixed constant), `Native` (`Fingerprint::Off`, engine passes the real value), `Absent` (surface must not exist), or `Randomized(T)` (derived from `seed`, only where section 5 allows it: canvas/audio readback noise and per-origin device IDs).
- The `webrtc`, `webgl`, `webgpu`, `webassembly`, and `device_apis` switches yield `Absent` when false in every mode. WebGPU is `Absent` unless mode is `Off`, since no uniform adapter is designed.
- Constants (`USER_AGENT`, `ACCEPT_LANGUAGE`, ...) are `pub const` in the module. `dawdle-net` builds every request header from `FingerprintProfile::from_policy` (board task t7edb1a).
- Values marked `[verify]` in code are unmeasured proposals. The Accept values for non-navigation requests, WebGL strings, storage quota, and 12-hour clock are proposals not given in this document.
- A golden JSON snapshot (`crates/dawdle-core/tests/golden/default_profile.json`) fails on any change; regenerate with `DAWDLE_UPDATE_GOLDEN=1 cargo test -p dawdle-core`.

The engine adapter should consume this struct as its only source of fingerprint values.

**Consistency harness (te3bae9):** `tests/fingerprint/harness.html` compares what a page observes against `dawdle --print-profile`. Its CSS part (media queries, letterbox-stepped viewport) works with JavaScript off. Its script part checks navigator, Intl/time zone, screen and DPR, timer resolution, absent APIs, and system-font visibility (by measuring text with common non-bundled fonts). HTTP headers and the TLS/H2 fingerprint are checked by `dawdle-net`'s tests. It makes no network requests. Engine-dependent rows can only pass once an engine with the hooks exists; until then, running it in other browsers shows what each surface leaks.

Bundled fonts: see [FONTS.md](FONTS.md).
