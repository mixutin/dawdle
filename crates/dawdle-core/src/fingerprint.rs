//! Normalized fingerprint values derived from a `PrivacyPolicy`.
//!
//! This is the data contract in `docs/FINGERPRINTING.md` (section 7, item 4).
//! The engine adapter consumes a `FingerprintProfile`; nothing here enforces
//! anything. Values marked `[verify]` in the spec are unmeasured proposals.

use crate::{Fingerprint, JavaScript, PrivacyPolicy};
use serde::{Deserialize, Serialize};

pub const USER_AGENT: &str = "Mozilla/5.0 (Windows NT 10.0; rv:128.0) Gecko/20100101 Firefox/128.0";
pub const ACCEPT_LANGUAGE: &str = "en-US,en;q=0.5";
pub const ACCEPT_ENCODING: &str = "gzip, deflate, br";
pub const ACCEPT_NAVIGATION: &str =
    "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8";
pub const ACCEPT_IMAGE: &str = "image/avif,image/webp,*/*"; // [verify]
pub const ACCEPT_SCRIPT: &str = "*/*"; // [verify]
pub const ACCEPT_STYLE: &str = "text/css,*/*;q=0.1"; // [verify]
pub const ACCEPT_FETCH: &str = "*/*"; // [verify]
pub const NAVIGATOR_LANGUAGE: &str = "en-US";
pub const NAVIGATOR_LANGUAGES: [&str; 2] = ["en-US", "en"];
pub const TIME_ZONE: &str = "UTC";
pub const PLATFORM: &str = "Win32";
pub const OSCPU: &str = "Windows NT 10.0";
pub const HARDWARE_CONCURRENCY: u32 = 4;
pub const TIMER_RESOLUTION_MS: u32 = 100;
pub const FRAME_RATE_HZ: u32 = 60;
pub const LETTERBOX_STEP_WIDTH_PX: u32 = 200; // [verify]
pub const LETTERBOX_STEP_HEIGHT_PX: u32 = 100; // [verify]
pub const COLOR_DEPTH: u32 = 24;
pub const DEVICE_PIXEL_RATIO: f64 = 1.0;
pub const AUDIO_SAMPLE_RATE_HZ: u32 = 44100; // spec allows 44100 or 48000
pub const WEBGL_VENDOR: &str = "Mozilla"; // [verify]
pub const WEBGL_RENDERER: &str = "Mozilla"; // [verify]

/// Where a profile value comes from and whether it exists at all.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "source", content = "value")]
pub enum ProfileValue<T> {
    /// Fixed constant, identical for every user.
    Uniform(T),
    /// Engine/OS value passes through (`Fingerprint::Off`).
    Native,
    /// The surface must not exist (API removed, header not sent).
    Absent,
    /// Derived from the profile seed; stable per (session, site).
    Randomized(T),
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FingerprintProfile {
    pub mode: Fingerprint,
    /// Present only for `Randomize`. Must never be persisted.
    pub seed: Option<u64>,
    pub network: NetworkProfile,
    pub navigator: NavigatorProfile,
    pub locale: LocaleProfile,
    pub screen: ScreenProfile,
    pub timers: TimerProfile,
    pub fonts: FontsProfile,
    pub media_queries: ProfileValue<MediaQueries>,
    pub rendering: RenderingProfile,
    pub surfaces: SurfaceProfile,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NetworkProfile {
    pub user_agent: ProfileValue<String>,
    pub accept_language: ProfileValue<String>,
    pub accept_encoding: ProfileValue<String>,
    pub accept: ProfileValue<AcceptTable>,
    pub upgrade_insecure_requests: ProfileValue<bool>,
    /// `Sec-Fetch-Dest/Mode/Site/User`, with values fixed by the request type
    /// and initiator (Fetch Metadata), as every current browser sends them.
    pub sec_fetch: ProfileValue<bool>,
    pub dnt: ProfileValue<()>,
    pub sec_gpc: ProfileValue<()>,
    pub sec_ch_ua: ProfileValue<()>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AcceptTable {
    pub navigation: String,
    pub image: String,
    pub script: String,
    pub style: String,
    pub fetch: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NavigatorProfile {
    pub language: ProfileValue<String>,
    pub languages: ProfileValue<Vec<String>>,
    pub platform: ProfileValue<String>,
    pub oscpu: ProfileValue<String>,
    pub hardware_concurrency: ProfileValue<u32>,
    pub device_memory: ProfileValue<()>,
    pub user_agent_data: ProfileValue<()>,
    pub plugins: ProfileValue<Vec<String>>,
    pub mime_types: ProfileValue<Vec<String>>,
    pub java_enabled: ProfileValue<bool>,
    pub webdriver: ProfileValue<bool>,
    pub on_line: ProfileValue<bool>,
    pub max_touch_points: ProfileValue<u32>,
    pub pdf_viewer_enabled: ProfileValue<bool>,
    pub battery: ProfileValue<()>,
    pub connection: ProfileValue<()>,
    pub keyboard: ProfileValue<()>,
    pub storage_estimate: ProfileValue<StorageEstimate>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StorageEstimate {
    pub quota_bytes: u64,
    pub usage_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LocaleProfile {
    pub time_zone: ProfileValue<String>,
    pub intl_locale: ProfileValue<String>,
    pub hour12: ProfileValue<bool>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScreenProfile {
    pub letterbox: ProfileValue<LetterboxRule>,
    pub screen_size: ProfileValue<ScreenSize>,
    pub screen_position: ProfileValue<Point>,
    pub device_pixel_ratio: ProfileValue<DevicePixelRatio>,
    pub color_depth: ProfileValue<u32>,
    pub pixel_depth: ProfileValue<u32>,
}

/// Window content size is rounded down to multiples of these steps.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct LetterboxRule {
    pub step_width_px: u32,
    pub step_height_px: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScreenSize {
    /// `screen.*` and `avail*` equal the letterboxed inner window, never the monitor.
    LetterboxedWindow,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Point {
    pub x: i32,
    pub y: i32,
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct DevicePixelRatio(pub f64);

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TimerProfile {
    pub resolution_ms: ProfileValue<u32>,
    pub frame_rate_hz: ProfileValue<u32>,
    pub shared_array_buffer: ProfileValue<()>,
    pub performance_memory: ProfileValue<()>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FontsProfile {
    pub policy: ProfileValue<FontPolicy>,
    pub query_local_fonts: ProfileValue<()>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FontPolicy {
    pub bundled_only: bool,
    pub system_font_discovery: bool,
    pub generic_families: Vec<String>,
    /// Candidate set from the spec; final list and licenses are undecided.
    pub candidate_bundled_fonts: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MediaQueries {
    pub color_scheme: ColorScheme,
    pub reduced_motion: Preference,
    pub contrast: Preference,
    pub forced_colors: ActiveNone,
    pub inverted_colors: ActiveNone,
    pub reduced_transparency: Preference,
    pub reduced_data: Preference,
    pub resolution_dppx: f64,
    pub dpi: u32,
    /// Width/height/device-width/device-height/aspect-ratio follow the letterboxed viewport.
    pub viewport_from_letterbox: bool,
    pub color_bits: u32,
    pub color_gamut: ColorGamut,
    pub dynamic_range: DynamicRange,
    pub hover: Hover,
    pub any_hover: Hover,
    pub pointer: Pointer,
    pub any_pointer: Pointer,
    pub display_mode: DisplayMode,
    pub scripting: Scripting,
    pub update: Update,
    pub system_colors: SystemColors,
    pub system_fonts: SystemFonts,
    pub form_controls: FormControls,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ColorScheme {
    Light,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Preference {
    NoPreference,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActiveNone {
    None,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ColorGamut {
    Srgb,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DynamicRange {
    Standard,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Hover {
    Hover,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Pointer {
    Fine,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DisplayMode {
    Browser,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Scripting {
    Enabled,
    None,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Update {
    Fast,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SystemColors {
    FixedLightTheme,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SystemFonts {
    Bundled,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FormControls {
    EngineRendered,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RenderingProfile {
    pub canvas_readback: ProfileValue<Readback>,
    pub audio: ProfileValue<AudioProfile>,
    pub webgl: ProfileValue<WebGlProfile>,
    pub webgpu: ProfileValue<()>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Readback {
    /// Deterministic software output; extraction blank unless the user allows it.
    BlankUnlessUserAllows,
    /// Seeded low-order noise per (session, site), readback only.
    SeededNoise,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AudioProfile {
    pub sample_rate_hz: u32,
    pub deterministic_software_path: bool,
    pub readback: AudioReadback,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AudioReadback {
    Exact,
    SeededNoise,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebGlProfile {
    pub software_renderer: bool,
    pub vendor: String,
    pub renderer: String,
    pub debug_renderer_info: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SurfaceProfile {
    pub webrtc: ProfileValue<WebRtcPolicy>,
    pub webassembly: ProfileValue<WebAssemblyFeatures>,
    pub device_apis: ProfileValue<DeviceApiPolicy>,
    pub media_devices: ProfileValue<MediaDevices>,
    pub speech_voices: ProfileValue<Vec<String>>,
    pub speech_recognition: ProfileValue<()>,
    pub clipboard: ProfileValue<ClipboardPolicy>,
    pub permissions_query: ProfileValue<PermissionsQuery>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WebRtcPolicy {
    /// No local IP exposure; forced through the proxy if one is configured.
    HideLocalIps,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebAssemblyFeatures {
    pub simd: bool,
    pub threads: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeviceApiPolicy {
    /// Geolocation, sensors, gamepad, USB/Bluetooth/HID/Serial, MIDI, display capture, all behind prompts.
    PromptGated,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MediaDevices {
    LabelsWithheldPerOriginIds,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClipboardPolicy {
    /// `read`/`readText` denied; `writeText` only on user gesture.
    WriteOnUserGestureOnly,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PermissionsQuery {
    /// `denied` for gated APIs, `prompt` otherwise; never reveals prior grants.
    DeniedForGatedElsePrompt,
}

impl FingerprintProfile {
    /// Profile with seed 0. Use `from_policy_seeded` for a real `Randomize` session.
    pub fn from_policy(policy: &PrivacyPolicy) -> Self {
        Self::from_policy_seeded(policy, 0)
    }

    /// `seed` only affects `Fingerprint::Randomize`; other modes ignore it.
    pub fn from_policy_seeded(policy: &PrivacyPolicy, seed: u64) -> Self {
        let m = policy.fingerprint;
        let s = |x: &str| x.to_string();
        let strs = |xs: &[&str]| xs.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        let canvas = match m {
            Fingerprint::Randomize => ProfileValue::Randomized(Readback::SeededNoise),
            _ => uniform(m, Readback::BlankUnlessUserAllows),
        };
        let audio_readback = |v| AudioProfile {
            sample_rate_hz: AUDIO_SAMPLE_RATE_HZ,
            deterministic_software_path: true,
            readback: v,
        };
        let audio = match m {
            Fingerprint::Randomize => {
                ProfileValue::Randomized(audio_readback(AudioReadback::SeededNoise))
            }
            _ => uniform(m, audio_readback(AudioReadback::Exact)),
        };

        FingerprintProfile {
            mode: m,
            seed: (m == Fingerprint::Randomize).then_some(seed),
            network: NetworkProfile {
                user_agent: uniform(m, s(USER_AGENT)),
                accept_language: uniform(m, s(ACCEPT_LANGUAGE)),
                accept_encoding: uniform(m, s(ACCEPT_ENCODING)),
                accept: uniform(
                    m,
                    AcceptTable {
                        navigation: s(ACCEPT_NAVIGATION),
                        image: s(ACCEPT_IMAGE),
                        script: s(ACCEPT_SCRIPT),
                        style: s(ACCEPT_STYLE),
                        fetch: s(ACCEPT_FETCH),
                    },
                ),
                upgrade_insecure_requests: uniform(m, true),
                sec_fetch: uniform(m, true),
                dnt: ProfileValue::Absent,
                sec_gpc: ProfileValue::Absent,
                sec_ch_ua: ProfileValue::Absent,
            },
            navigator: NavigatorProfile {
                language: uniform(m, s(NAVIGATOR_LANGUAGE)),
                languages: uniform(m, strs(&NAVIGATOR_LANGUAGES)),
                platform: uniform(m, s(PLATFORM)),
                oscpu: uniform(m, s(OSCPU)),
                hardware_concurrency: uniform(m, HARDWARE_CONCURRENCY),
                device_memory: absent(m),
                user_agent_data: absent(m),
                plugins: uniform(m, vec![]),
                mime_types: uniform(m, vec![]),
                java_enabled: uniform(m, false),
                webdriver: uniform(m, false),
                on_line: uniform(m, true),
                max_touch_points: uniform(m, 0),
                pdf_viewer_enabled: uniform(m, false),
                battery: ProfileValue::Absent,
                connection: absent(m),
                keyboard: absent(m),
                storage_estimate: uniform(
                    m,
                    StorageEstimate {
                        quota_bytes: 1 << 30, // [verify]
                        usage_bytes: 0,
                    },
                ),
            },
            locale: LocaleProfile {
                time_zone: uniform(m, s(TIME_ZONE)),
                intl_locale: uniform(m, s(NAVIGATOR_LANGUAGE)),
                hour12: uniform(m, true), // [verify]
            },
            screen: ScreenProfile {
                letterbox: uniform(
                    m,
                    LetterboxRule {
                        step_width_px: LETTERBOX_STEP_WIDTH_PX,
                        step_height_px: LETTERBOX_STEP_HEIGHT_PX,
                    },
                ),
                screen_size: uniform(m, ScreenSize::LetterboxedWindow),
                screen_position: uniform(m, Point { x: 0, y: 0 }),
                device_pixel_ratio: uniform(m, DevicePixelRatio(DEVICE_PIXEL_RATIO)),
                color_depth: uniform(m, COLOR_DEPTH),
                pixel_depth: uniform(m, COLOR_DEPTH),
            },
            timers: TimerProfile {
                resolution_ms: uniform(m, TIMER_RESOLUTION_MS),
                frame_rate_hz: uniform(m, FRAME_RATE_HZ),
                shared_array_buffer: absent(m),
                performance_memory: absent(m),
            },
            fonts: FontsProfile {
                policy: uniform(
                    m,
                    FontPolicy {
                        bundled_only: true,
                        system_font_discovery: false,
                        generic_families: strs(&[
                            "serif",
                            "sans-serif",
                            "monospace",
                            "system-ui",
                            "cursive",
                            "fantasy",
                        ]),
                        candidate_bundled_fonts: strs(&[
                            "Noto Sans",
                            "Noto Serif",
                            "Noto Sans Mono",
                            "Noto Color Emoji",
                        ]),
                    },
                ),
                query_local_fonts: absent(m),
            },
            media_queries: uniform(
                m,
                MediaQueries {
                    color_scheme: ColorScheme::Light,
                    reduced_motion: Preference::NoPreference,
                    contrast: Preference::NoPreference,
                    forced_colors: ActiveNone::None,
                    inverted_colors: ActiveNone::None,
                    reduced_transparency: Preference::NoPreference,
                    reduced_data: Preference::NoPreference,
                    resolution_dppx: DEVICE_PIXEL_RATIO,
                    dpi: 96,
                    viewport_from_letterbox: true,
                    color_bits: 8,
                    color_gamut: ColorGamut::Srgb,
                    dynamic_range: DynamicRange::Standard,
                    hover: Hover::Hover,
                    any_hover: Hover::Hover,
                    pointer: Pointer::Fine,
                    any_pointer: Pointer::Fine,
                    display_mode: DisplayMode::Browser,
                    scripting: match policy.javascript {
                        JavaScript::Off => Scripting::None,
                        _ => Scripting::Enabled,
                    },
                    update: Update::Fast,
                    system_colors: SystemColors::FixedLightTheme,
                    system_fonts: SystemFonts::Bundled,
                    form_controls: FormControls::EngineRendered,
                },
            ),
            rendering: RenderingProfile {
                canvas_readback: canvas,
                audio,
                webgl: gate(
                    policy.webgl,
                    uniform(
                        m,
                        WebGlProfile {
                            software_renderer: true,
                            vendor: s(WEBGL_VENDOR),
                            renderer: s(WEBGL_RENDERER),
                            debug_renderer_info: false,
                        },
                    ),
                ),
                // No uniform adapter description exists; only Off exposes it.
                webgpu: match (policy.webgpu, m) {
                    (true, Fingerprint::Off) => ProfileValue::Native,
                    _ => ProfileValue::Absent,
                },
            },
            surfaces: SurfaceProfile {
                webrtc: gate(policy.webrtc, uniform(m, WebRtcPolicy::HideLocalIps)),
                webassembly: gate(
                    policy.webassembly,
                    uniform(
                        m,
                        WebAssemblyFeatures {
                            simd: false,
                            threads: false,
                        },
                    ),
                ),
                device_apis: gate(policy.device_apis, uniform(m, DeviceApiPolicy::PromptGated)),
                media_devices: gate(
                    policy.device_apis,
                    randomized(m, MediaDevices::LabelsWithheldPerOriginIds),
                ),
                speech_voices: uniform(m, vec![]),
                speech_recognition: absent(m),
                clipboard: uniform(m, ClipboardPolicy::WriteOnUserGestureOnly),
                permissions_query: uniform(m, PermissionsQuery::DeniedForGatedElsePrompt),
            },
        }
    }
}

fn uniform<T>(mode: Fingerprint, v: T) -> ProfileValue<T> {
    match mode {
        Fingerprint::Off => ProfileValue::Native,
        _ => ProfileValue::Uniform(v),
    }
}

/// Surfaces the spec defines Randomize for; elsewhere Randomize acts as Uniform.
fn randomized<T>(mode: Fingerprint, v: T) -> ProfileValue<T> {
    match mode {
        Fingerprint::Off => ProfileValue::Native,
        Fingerprint::Uniform => ProfileValue::Uniform(v),
        Fingerprint::Randomize => ProfileValue::Randomized(v),
    }
}

/// A disabled policy switch removes the surface regardless of mode.
fn gate<T>(enabled: bool, v: ProfileValue<T>) -> ProfileValue<T> {
    if enabled {
        v
    } else {
        ProfileValue::Absent
    }
}

/// Surface the spec makes absent under Uniform; native under Off.
fn absent<T>(mode: Fingerprint) -> ProfileValue<T> {
    match mode {
        Fingerprint::Off => ProfileValue::Native,
        _ => ProfileValue::Absent,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn with(f: Fingerprint) -> PrivacyPolicy {
        PrivacyPolicy {
            fingerprint: f,
            ..Default::default()
        }
    }

    fn all_on(f: Fingerprint) -> PrivacyPolicy {
        PrivacyPolicy {
            fingerprint: f,
            webrtc: true,
            webgl: true,
            webgpu: true,
            webassembly: true,
            device_apis: true,
            ..Default::default()
        }
    }

    #[test]
    fn pinned_constants() {
        assert_eq!(
            USER_AGENT,
            "Mozilla/5.0 (Windows NT 10.0; rv:128.0) Gecko/20100101 Firefox/128.0"
        );
        assert_eq!(ACCEPT_LANGUAGE, "en-US,en;q=0.5");
        assert_eq!(ACCEPT_ENCODING, "gzip, deflate, br");
        let p = FingerprintProfile::from_policy(&PrivacyPolicy::default());
        assert_eq!(
            p.network.user_agent,
            ProfileValue::Uniform(USER_AGENT.into())
        );
        assert_eq!(
            p.network.accept_language,
            ProfileValue::Uniform(ACCEPT_LANGUAGE.into())
        );
    }

    #[test]
    fn uniform_ignores_seed() {
        for policy in [PrivacyPolicy::default(), all_on(Fingerprint::Uniform)] {
            assert_eq!(
                FingerprintProfile::from_policy_seeded(&policy, 1),
                FingerprintProfile::from_policy_seeded(&policy, 2)
            );
        }
        assert_eq!(
            FingerprintProfile::from_policy(&with(Fingerprint::Uniform)).seed,
            None
        );
    }

    #[test]
    fn off_is_native() {
        let p = FingerprintProfile::from_policy(&all_on(Fingerprint::Off));
        assert_eq!(p.network.user_agent, ProfileValue::Native);
        assert_eq!(p.navigator.hardware_concurrency, ProfileValue::Native);
        assert_eq!(p.locale.time_zone, ProfileValue::Native);
        assert_eq!(p.screen.device_pixel_ratio, ProfileValue::Native);
        assert_eq!(p.timers.resolution_ms, ProfileValue::Native);
        assert_eq!(p.fonts.policy, ProfileValue::Native);
        assert_eq!(p.media_queries, ProfileValue::Native);
        assert_eq!(p.rendering.webgl, ProfileValue::Native);
        assert_eq!(p.rendering.webgpu, ProfileValue::Native);
        assert_eq!(p.surfaces.webrtc, ProfileValue::Native);
        assert_eq!(p.navigator.battery, ProfileValue::Absent);
        assert_eq!(p.seed, None);
    }

    #[test]
    fn randomize_only_varies_allowed_surfaces() {
        let pol = all_on(Fingerprint::Randomize);
        let a = FingerprintProfile::from_policy_seeded(&pol, 7);
        assert_eq!(a, FingerprintProfile::from_policy_seeded(&pol, 7));
        assert_eq!(a.seed, Some(7));
        let uni = FingerprintProfile::from_policy(&all_on(Fingerprint::Uniform));
        let mut expected = uni.clone();
        expected.mode = Fingerprint::Randomize;
        expected.seed = Some(7);
        expected.rendering.canvas_readback = ProfileValue::Randomized(Readback::SeededNoise);
        expected.rendering.audio = ProfileValue::Randomized(AudioProfile {
            sample_rate_hz: AUDIO_SAMPLE_RATE_HZ,
            deterministic_software_path: true,
            readback: AudioReadback::SeededNoise,
        });
        expected.surfaces.media_devices =
            ProfileValue::Randomized(MediaDevices::LabelsWithheldPerOriginIds);
        assert_eq!(a, expected);
        // Small-domain surfaces stay uniform.
        assert!(matches!(
            a.navigator.hardware_concurrency,
            ProfileValue::Uniform(4)
        ));
    }

    #[test]
    fn disabled_switches_are_absent_in_every_mode() {
        for m in [
            Fingerprint::Uniform,
            Fingerprint::Randomize,
            Fingerprint::Off,
        ] {
            let p = FingerprintProfile::from_policy(&with(m));
            assert_eq!(p.surfaces.webrtc, ProfileValue::Absent);
            assert_eq!(p.rendering.webgl, ProfileValue::Absent);
            assert_eq!(p.rendering.webgpu, ProfileValue::Absent);
            assert_eq!(p.surfaces.webassembly, ProfileValue::Absent);
            assert_eq!(p.surfaces.device_apis, ProfileValue::Absent);
            assert_eq!(p.surfaces.media_devices, ProfileValue::Absent);
        }
        let on = FingerprintProfile::from_policy(&all_on(Fingerprint::Uniform));
        assert!(matches!(on.surfaces.webrtc, ProfileValue::Uniform(_)));
        assert!(matches!(on.rendering.webgl, ProfileValue::Uniform(_)));
        assert_eq!(on.rendering.webgpu, ProfileValue::Absent);
    }

    #[test]
    fn scripting_follows_javascript_policy() {
        let mut pol = PrivacyPolicy::default();
        let get = |p: &PrivacyPolicy| match FingerprintProfile::from_policy(p).media_queries {
            ProfileValue::Uniform(q) => q.scripting,
            other => panic!("{other:?}"),
        };
        assert_eq!(get(&pol), Scripting::None);
        pol.javascript = JavaScript::On;
        assert_eq!(get(&pol), Scripting::Enabled);
    }

    #[test]
    fn json_roundtrip() {
        for m in [
            Fingerprint::Uniform,
            Fingerprint::Randomize,
            Fingerprint::Off,
        ] {
            let p = FingerprintProfile::from_policy_seeded(&all_on(m), u64::MAX);
            let s = serde_json::to_string(&p).unwrap();
            assert_eq!(serde_json::from_str::<FingerprintProfile>(&s).unwrap(), p);
        }
    }

    #[test]
    fn golden_default_profile() {
        let p = FingerprintProfile::from_policy(&PrivacyPolicy::default());
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/golden/default_profile.json"
        );
        let actual = serde_json::to_string_pretty(&p).unwrap() + "\n";
        if std::env::var_os("DAWDLE_UPDATE_GOLDEN").is_some() {
            std::fs::write(path, &actual).unwrap();
        }
        let golden = std::fs::read_to_string(path).unwrap();
        assert_eq!(
            actual, golden,
            "default FingerprintProfile changed; if intended rerun with DAWDLE_UPDATE_GOLDEN=1"
        );
    }
}
