// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Bogdan Shapovalov and the Fury authors

//! The machine's primary monitor, as a page in a window on it would see it.
//!
//! For a headless start. A desktop profile reports the monitor it runs on
//! (shared-rs overrides.rs, MONITOR_KEYS), and in a window Chrome reads that
//! itself. Headless Chrome has no monitor: it makes up an 800x600 one unless
//! `--screen-info` names another, and the agent names this one.
//!
//! Not the persona's screen, which was tried first. Measured on the build box,
//! 07.12.2026 (a 1024x768 monitor): headless with the persona's 1920x1080 got
//! "Browser Tampering" from demo.fingerprint.com 5 times out of 5, with and
//! without a taskbar in the work area; headless with 1024x768 got it 0 times
//! out of 2, as did the same profile in a window. That checker learns the real
//! monitor some way no page API we probed gives away, so the screen has to be
//! the real one, here as in a window.
//!
//! Sizes are CSS pixels: what `screen.width` reads, the physical size divided
//! by the scale.

/// One monitor: size, scale and the work area's margins (the strips the
/// taskbar, the dock or the menu bar keep), all in CSS pixels.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Monitor {
    pub width: u32,
    pub height: u32,
    pub device_pixel_ratio: f64,
    pub work_left: u32,
    pub work_top: u32,
    pub work_right: u32,
    pub work_bottom: u32,
}

/// The primary monitor, or `None` where it cannot be read (no display at all,
/// or a platform this does not cover). The caller falls back to something
/// else; a wrong size is worse than none.
pub fn primary() -> Option<Monitor> {
    imp::primary()
}

#[cfg(windows)]
mod imp {
    use super::Monitor;
    use windows_sys::Win32::Foundation::RECT;
    use windows_sys::Win32::Graphics::Gdi::{EnumDisplaySettingsW, DEVMODEW, ENUM_CURRENT_SETTINGS};
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        GetSystemMetrics, SystemParametersInfoW, SM_CXSCREEN, SM_CYSCREEN, SPI_GETWORKAREA,
    };

    // The agent declares no DPI awareness, so Windows hands it the scaled
    // (logical) sizes: the CSS pixels Chrome reports. The display mode is
    // never scaled, so the two together give the scale.
    pub fn primary() -> Option<Monitor> {
        // SAFETY: plain value-returning calls; the out-structs are sized and
        // owned here, and dmSize tells the API which DEVMODE it was given.
        unsafe {
            let width = GetSystemMetrics(SM_CXSCREEN);
            let height = GetSystemMetrics(SM_CYSCREEN);
            if width <= 0 || height <= 0 {
                return None;
            }
            let mut mode: DEVMODEW = std::mem::zeroed();
            mode.dmSize = std::mem::size_of::<DEVMODEW>() as u16;
            let scale = if EnumDisplaySettingsW(std::ptr::null(), ENUM_CURRENT_SETTINGS, &mut mode) != 0
                && mode.dmPelsWidth > 0
            {
                // Windows scales in steps of 25%; round off the division.
                ((mode.dmPelsWidth as f64 / width as f64) * 4.0).round() / 4.0
            } else {
                1.0
            };
            let mut work: RECT = std::mem::zeroed();
            let have_work =
                SystemParametersInfoW(SPI_GETWORKAREA, 0, (&mut work as *mut RECT).cast(), 0) != 0;
            let (w, h) = (width as u32, height as u32);
            let clamp = |v: i32, max: u32| (v.max(0) as u32).min(max);
            Some(Monitor {
                width: w,
                height: h,
                device_pixel_ratio: scale.max(1.0),
                work_left: if have_work { clamp(work.left, w) } else { 0 },
                work_top: if have_work { clamp(work.top, h) } else { 0 },
                work_right: if have_work { w.saturating_sub(clamp(work.right, w)) } else { 0 },
                work_bottom: if have_work { h.saturating_sub(clamp(work.bottom, h)) } else { 0 },
            })
        }
    }
}

#[cfg(target_os = "macos")]
mod imp {
    use super::Monitor;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct CGPoint {
        x: f64,
        y: f64,
    }
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct CGSize {
        width: f64,
        height: f64,
    }
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct CGRect {
        origin: CGPoint,
        size: CGSize,
    }

    #[link(name = "CoreGraphics", kind = "framework")]
    extern "C" {
        fn CGMainDisplayID() -> u32;
        fn CGDisplayBounds(display: u32) -> CGRect;
        fn CGDisplayPixelsWide(display: u32) -> usize;
    }

    // Points are CSS pixels. The work area is not read: that takes AppKit
    // (NSScreen.visibleFrame). The menu bar's 33 is what overrides.rs uses
    // for a Mac persona that names none; a Mac has not been measured here.
    pub fn primary() -> Option<Monitor> {
        // SAFETY: CoreGraphics calls with no pointers; the main display always
        // exists while a session is logged in, and 0-sized bounds are refused.
        unsafe {
            let id = CGMainDisplayID();
            let b = CGDisplayBounds(id);
            if b.size.width < 1.0 || b.size.height < 1.0 {
                return None;
            }
            let px = CGDisplayPixelsWide(id) as f64;
            let scale = if px > 0.0 { (px / b.size.width * 4.0).round() / 4.0 } else { 1.0 };
            let height = b.size.height as u32;
            Some(Monitor {
                width: b.size.width as u32,
                height,
                device_pixel_ratio: scale.max(1.0),
                work_left: 0,
                work_top: 33.min(height),
                work_right: 0,
                work_bottom: 0,
            })
        }
    }
}

#[cfg(target_os = "linux")]
mod imp {
    use super::Monitor;
    use x11rb::connection::Connection;
    use x11rb::protocol::{randr::ConnectionExt as _, xproto::{AtomEnum, ConnectionExt as _}};

    /// From the X server (Xwayland on a Wayland desktop). A server with no
    /// display at all has no monitor, and that is `None`.
    pub fn primary() -> Option<Monitor> {
        let (conn, screen) = x11rb::connect(None).ok()?;
        let screen = conn.setup().roots.get(screen)?;
        let monitors = conn
            .randr_get_monitors(screen.root, true)
            .ok()
            .and_then(|c| c.reply().ok())
            .map(|r| r.monitors)
            .unwrap_or_default();
        let (x, y, w, h) = monitors.iter().find(|m| m.primary).or(monitors.first()).map_or(
            (0, 0, u32::from(screen.width_in_pixels), u32::from(screen.height_in_pixels)),
            |m| (i64::from(m.x), i64::from(m.y), u32::from(m.width), u32::from(m.height)),
        );
        if w == 0 || h == 0 {
            return None;
        }
        // What the window manager leaves free, over the whole desktop. Bare
        // Xvfb runs none and has no such property: nothing is reserved, and a
        // window there sees the same.
        let work = conn
            .intern_atom(true, b"_NET_WORKAREA")
            .ok()
            .and_then(|c| c.reply().ok())
            .and_then(|a| conn.get_property(false, screen.root, a.atom, AtomEnum::CARDINAL, 0, 4).ok())
            .and_then(|c| c.reply().ok())
            .and_then(|p| p.value32().map(|v| v.map(i64::from).collect::<Vec<_>>()))
            .filter(|v| v.len() == 4 && v[2] > 0 && v[3] > 0)
            .unwrap_or_else(|| vec![x, y, i64::from(w), i64::from(h)]);
        let cut = |v: i64, max: u32| v.clamp(0, i64::from(max)) as u32;
        // The scale stays 1: X has no per-monitor scale to ask for.
        Some(Monitor {
            width: w,
            height: h,
            device_pixel_ratio: 1.0,
            work_left: cut(work[0] - x, w),
            work_top: cut(work[1] - y, h),
            work_right: cut(x + i64::from(w) - (work[0] + work[2]), w),
            work_bottom: cut(y + i64::from(h) - (work[1] + work[3]), h),
        })
    }
}

#[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
mod imp {
    pub fn primary() -> Option<super::Monitor> {
        None
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_monitor_that_is_read_is_a_plausible_one() {
        // A CI runner may have no display; then None is the right answer.
        if let Some(m) = super::primary() {
            assert!(m.width >= 640 && m.height >= 480, "{m:?}");
            assert!(m.device_pixel_ratio >= 1.0 && m.device_pixel_ratio <= 4.0, "{m:?}");
            assert!(m.work_top + m.work_bottom < m.height && m.work_left + m.work_right < m.width, "{m:?}");
        }
    }
}
