//! Letterboxing: map the real window content area to a stepped viewport so
//! page-visible sizes fall into a few shared buckets (docs/FINGERPRINTING.md
//! section 3.1, board task tb2f7f3). Pure geometry; the shell draws margins.
//!
//! Design:
//! * The CSS viewport (what `innerWidth/innerHeight`, `screen.*` and media
//!   queries report) is rounded **down** to multiples of the profile's steps
//!   (200 x 100 CSS px), clamped to `[MIN, MAX]`. Above `MAX` the margin grows
//!   instead of adding buckets.
//! * Zoom is applied before rounding: the CSS viewport is rounded in CSS
//!   pixels and then scaled back to device pixels. So zoom never yields a
//!   non-bucket `innerWidth`, and `devicePixelRatio` stays 1 (zoom is not
//!   coupled to DPR). Zoom remains observable only as "which bucket".
//! * The leftover area is margin: centered horizontally, at the bottom
//!   vertically, so page content does not jump down when the window is
//!   resized.
//! * New windows should open at [`DEFAULT_WINDOW`] so that most users share
//!   one bucket.

use crate::fingerprint::{LETTERBOX_STEP_HEIGHT_PX, LETTERBOX_STEP_WIDTH_PX};
use serde::{Deserialize, Serialize};

/// Smallest viewport we report; windows smaller than this get a scaled-down
/// view rather than a smaller bucket (a tiny viewport is very rare, so it
/// would be a strong signal).
pub const MIN_VIEWPORT: Size = Size { w: 400, h: 300 };
/// Largest viewport we report. Larger windows get wider margins.
pub const MAX_VIEWPORT: Size = Size { w: 2000, h: 1200 };
/// Suggested content size of a new window (device px at zoom 100%).
pub const DEFAULT_WINDOW: Size = Size { w: 1400, h: 900 };
/// Zoom levels the shell may offer, in percent. A fixed list keeps the
/// zoom-derived buckets few.
pub const ZOOM_LEVELS: [u32; 9] = [50, 67, 80, 90, 100, 110, 133, 150, 200];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Size {
    pub w: u32,
    pub h: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct Layout {
    /// The viewport the page sees, in CSS px.
    pub css_viewport: Size,
    /// Where the page is drawn inside the window content area, in device px.
    pub x: u32,
    pub y: u32,
    pub device: Size,
    /// Device-px scale from CSS px to device px (zoom / 100). 1.0 at 100%.
    pub scale: f64,
}

fn round_down(v: u32, step: u32, min: u32, max: u32) -> u32 {
    ((v / step) * step).clamp(min, max)
}

/// Snap a requested zoom to the nearest allowed level.
pub fn snap_zoom(percent: u32) -> u32 {
    *ZOOM_LEVELS
        .iter()
        .min_by_key(|z| z.abs_diff(percent))
        .expect("non-empty")
}

/// Compute the letterboxed layout for a window content area of `window`
/// device px at `zoom_percent` (snapped to [`ZOOM_LEVELS`]).
pub fn layout(window: Size, zoom_percent: u32) -> Layout {
    let zoom = snap_zoom(zoom_percent);
    let scale = f64::from(zoom) / 100.0;
    // Window size in CSS px at this zoom.
    let css_w = (f64::from(window.w) / scale).floor() as u32;
    let css_h = (f64::from(window.h) / scale).floor() as u32;
    let css = Size {
        w: round_down(
            css_w,
            LETTERBOX_STEP_WIDTH_PX,
            MIN_VIEWPORT.w,
            MAX_VIEWPORT.w,
        ),
        h: round_down(
            css_h,
            LETTERBOX_STEP_HEIGHT_PX,
            MIN_VIEWPORT.h,
            MAX_VIEWPORT.h,
        ),
    };
    // If the window is smaller than MIN at this zoom, shrink the drawing scale
    // so the MIN viewport still fits; the page sees MIN either way.
    let fit = (f64::from(window.w) / f64::from(css.w))
        .min(f64::from(window.h) / f64::from(css.h))
        .min(scale);
    let device = Size {
        w: (f64::from(css.w) * fit).floor() as u32,
        h: (f64::from(css.h) * fit).floor() as u32,
    };
    Layout {
        css_viewport: css,
        x: (window.w - device.w) / 2,
        y: 0,
        device,
        scale: fit,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sz(w: u32, h: u32) -> Size {
        Size { w, h }
    }

    #[test]
    fn rounds_down_to_steps_and_centers() {
        let l = layout(sz(1366, 657), 100);
        assert_eq!(l.css_viewport, sz(1200, 600));
        assert_eq!(l.device, sz(1200, 600));
        assert_eq!((l.x, l.y), (83, 0));
        assert_eq!(l.scale, 1.0);
    }

    #[test]
    fn default_window_is_an_exact_bucket() {
        let l = layout(DEFAULT_WINDOW, 100);
        assert_eq!(l.css_viewport, sz(1400, 900));
        assert_eq!((l.x, l.y), (0, 0));
    }

    #[test]
    fn clamped_at_both_ends() {
        assert_eq!(layout(sz(3840, 2160), 100).css_viewport, MAX_VIEWPORT);
        let tiny = layout(sz(320, 240), 100);
        assert_eq!(tiny.css_viewport, MIN_VIEWPORT);
        assert!(tiny.device.w <= 320 && tiny.device.h <= 240);
        assert!(tiny.scale < 1.0);
    }

    #[test]
    fn zoom_keeps_viewport_in_buckets() {
        for z in ZOOM_LEVELS {
            let l = layout(sz(1500, 950), z);
            assert_eq!(l.css_viewport.w % LETTERBOX_STEP_WIDTH_PX, 0, "zoom {z}");
            assert_eq!(l.css_viewport.h % LETTERBOX_STEP_HEIGHT_PX, 0, "zoom {z}");
        }
        assert_eq!(layout(sz(1500, 950), 200).css_viewport, sz(600, 400));
        assert_eq!(layout(sz(1500, 950), 200).device, sz(1200, 800));
    }

    #[test]
    fn zoom_snaps_to_allowed_levels() {
        assert_eq!(snap_zoom(100), 100);
        assert_eq!(snap_zoom(125), 133);
        assert_eq!(snap_zoom(1), 50);
        assert_eq!(snap_zoom(1000), 200);
    }

    #[test]
    fn page_always_fits_the_window() {
        for w in (100..4000).step_by(37) {
            for h in (100..2500).step_by(53) {
                for z in [50, 100, 133, 200] {
                    let l = layout(sz(w, h), z);
                    assert!(
                        l.x + l.device.w <= w && l.y + l.device.h <= h,
                        "{w}x{h}@{z}"
                    );
                    assert!(l.css_viewport.w >= MIN_VIEWPORT.w);
                    assert!(l.css_viewport.h <= MAX_VIEWPORT.h);
                }
            }
        }
    }
}
