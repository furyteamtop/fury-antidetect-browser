// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Bogdan Shapovalov and the Fury authors

//! How far an export or import has got, for the bar in the window.
//!
//! Asked for by a tester, 22.12.2026: minutes of "working on it" say nothing
//! about whether it is nearly done. The call that does the work answers once,
//! at the end, so the window asks a second method (`projects.progress`) while
//! it waits.

use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::Mutex;

/// One transfer at a time: what it has to do and what is done, in bytes (a
/// profile's cookie conversion counts as `COOKIES` of them).
#[derive(Default)]
pub struct Progress {
    busy: Mutex<bool>,
    done: AtomicU64,
    total: AtomicU64,
}

/// What converting one jar costs, in bytes of packing. A browser starts and
/// quits for each: measured 21.12.2026 on Windows, 41 profiles of 12 MB took
/// 51 s, nearly all of it this.
pub const COOKIES: u64 = 60 * 1024 * 1024;

/// The transfer that is running. The bar goes when this does, however the
/// transfer ends.
pub struct Running<'a>(&'a Progress);

impl Progress {
    /// Take the bar, or refuse because another transfer has it.
    pub fn begin(&self) -> anyhow::Result<Running<'_>> {
        let mut busy = self.busy.lock().unwrap();
        if *busy {
            anyhow::bail!("an export or import is already running; wait for it to finish");
        }
        *busy = true;
        self.done.store(0, Relaxed);
        self.total.store(0, Relaxed);
        Ok(Running(self))
    }

    pub fn expect(&self, units: u64) {
        self.total.fetch_add(units, Relaxed);
    }

    pub fn did(&self, units: u64) {
        self.done.fetch_add(units, Relaxed);
    }

    pub fn active(&self) -> bool {
        *self.busy.lock().unwrap()
    }

    /// `None` when nothing runs. Stops at 99 until the work has answered:
    /// sealing and writing the file come after the last byte is counted.
    pub fn percent(&self) -> Option<u64> {
        if !self.active() {
            return None;
        }
        let total = self.total.load(Relaxed);
        if total == 0 {
            return Some(0);
        }
        Some((self.done.load(Relaxed).saturating_mul(100) / total).min(99))
    }
}

impl Drop for Running<'_> {
    fn drop(&mut self) {
        *self.0.busy.lock().unwrap() = false;
        crate::transfer::forget_key();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_bar_counts_up_and_goes_when_the_work_does() {
        let p = Progress::default();
        assert_eq!(p.percent(), None);
        let run = p.begin().unwrap();
        assert_eq!(p.percent(), Some(0));
        p.expect(200);
        p.did(50);
        assert_eq!(p.percent(), Some(25));
        // Files can grow between being counted and being read.
        p.did(500);
        assert_eq!(p.percent(), Some(99));
        assert!(p.begin().is_err(), "two transfers at once");
        drop(run);
        assert_eq!(p.percent(), None);
        assert!(p.begin().is_ok());
    }
}
