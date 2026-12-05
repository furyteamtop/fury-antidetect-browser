// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Bogdan Shapovalov and the Fury authors

//! The WebGPU architecture name Chrome reports for a PCI device.
//!
//! Chrome does not take `GPUAdapterInfo.architecture` from the driver. Dawn
//! looks the PCI vendor and device id up in its own table (gpu_info.json,
//! generated into GPUInfo.cpp) and returns the matching family's name in
//! "js enum case": "Lovelace" -> "lovelace", "Gen 12 LP" -> "gen-12lp".
//! A name outside that table is one no Chrome ever sends, and checkers know it:
//! "ada" for an RTX 4060 put fingerprint-scan.com's Network score at +48 over
//! real Chrome (05.12.2026, the Windows box; "lovelace" or no architecture: 0).
//!
//! dawn_gpu_info.json is Dawn's file as of the Chromium milestone the core
//! is on (third_party/dawn/src/dawn/gpu_info.json; BSD-3-Clause, Copyright
//! The Dawn & Tint Authors). Refresh it on every rebase: a test compares it with
//! core/src when that tree is checked out.

use std::sync::OnceLock;

const GPU_INFO: &str = include_str!("dawn_gpu_info.json");

struct Family {
    mask: u32,
    ids: Vec<u32>,
    name: String,
}

struct Vendor {
    id: u32,
    families: Vec<Family>,
}

fn hex(s: &str) -> Option<u32> {
    u32::from_str_radix(s.trim_start_matches("0x").trim_start_matches("0X"), 16).ok()
}

/// Dawn's generator, `Name.js_enum_case`: lower case, a hyphen between chunks
/// unless the previous one ended in a digit.
fn js_enum_case(name: &str) -> String {
    let mut out = String::new();
    for chunk in name.split(' ') {
        if !out.is_empty() && !out.ends_with(|c: char| c.is_ascii_digit()) {
            out.push('-');
        }
        out.push_str(&chunk.to_lowercase());
    }
    out
}

fn table() -> &'static [Vendor] {
    static TABLE: OnceLock<Vec<Vendor>> = OnceLock::new();
    TABLE.get_or_init(|| {
        let json: serde_json::Value =
            serde_json::from_str(GPU_INFO).expect("dawn_gpu_info.json is Dawn's JSON");
        let mut vendors = Vec::new();
        for (name, v) in json["vendors"].as_object().into_iter().flatten() {
            if name.starts_with('_') {
                continue;
            }
            let Some(id) = v["id"].as_str().and_then(hex) else { continue };
            let mut families = Vec::new();
            for d in v["devices"].as_array().into_iter().flatten() {
                let Some(mask) = d["mask"].as_str().and_then(hex) else { continue };
                for (arch, ids) in d["architecture"].as_object().into_iter().flatten() {
                    if arch.starts_with('_') {
                        continue;
                    }
                    families.push(Family {
                        mask,
                        ids: ids.as_array().into_iter().flatten().filter_map(|i| i.as_str().and_then(hex)).collect(),
                        name: js_enum_case(arch),
                    });
                }
            }
            vendors.push(Vendor { id, families });
        }
        vendors
    })
}

/// What Chrome reports as the architecture for this PCI vendor and device, or
/// None where Dawn's table has no entry (Chrome then reports an empty string).
pub fn architecture(vendor_id: u32, device_id: u32) -> Option<&'static str> {
    let vendor = table().iter().find(|v| v.id == vendor_id)?;
    vendor
        .families
        .iter()
        .find(|f| f.ids.contains(&(device_id & f.mask)))
        .map(|f| f.name.as_str())
}

/// The PCI vendor and device of a Windows ANGLE renderer string,
/// "ANGLE (NVIDIA, NVIDIA GeForce RTX 4060 (0x00002882) Direct3D11 ...)".
/// None for one without a device id (macOS, Android).
pub fn pci_ids(renderer: &str) -> Option<(u32, u32)> {
    let inner = renderer.strip_prefix("ANGLE (")?;
    let vendor_id = match inner.split(',').next()?.trim() {
        "NVIDIA" => 0x10DE,
        "AMD" => 0x1002,
        "Intel" => 0x8086,
        _ => return None,
    };
    let start = renderer.find("(0x")? + 1;
    let end = start + renderer[start..].find(')')?;
    Some((vendor_id, hex(&renderer[start..end])?))
}

/// The architecture Chrome on this persona's GPU reports, where the renderer
/// names a device Dawn knows.
pub fn architecture_for_renderer(renderer: &str) -> Option<&'static str> {
    let (vendor, device) = pci_ids(renderer)?;
    architecture(vendor, device)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_dawns() {
        assert_eq!(js_enum_case("Lovelace"), "lovelace");
        assert_eq!(js_enum_case("Gen 12 LP"), "gen-12lp");
        assert_eq!(js_enum_case("Xe 2 LPG"), "xe-2lpg");
        assert_eq!(js_enum_case("RDNA 2"), "rdna-2");
        assert_eq!(js_enum_case("GCN 4"), "gcn-4");
    }

    #[test]
    fn known_devices() {
        let r = |s: &str| architecture_for_renderer(s);
        assert_eq!(
            r("ANGLE (NVIDIA, NVIDIA GeForce RTX 4060 (0x00002882) Direct3D11 vs_5_0 ps_5_0, D3D11)"),
            Some("lovelace")
        );
        assert_eq!(
            r("ANGLE (Intel, Intel(R) UHD Graphics 630 (0x00003E92) Direct3D11 vs_5_0 ps_5_0, D3D11)"),
            Some("gen-9")
        );
        assert_eq!(
            r("ANGLE (Intel, Intel(R) Iris(R) Xe Graphics (0x00009A49) Direct3D11 vs_5_0 ps_5_0, D3D11)"),
            Some("gen-12lp")
        );
        assert_eq!(r("ANGLE (AMD, AMD Radeon RX 6600 (0x000073FF) Direct3D11 vs_5_0 ps_5_0, D3D11)"), Some("rdna-2"));
        assert_eq!(r("ANGLE (Apple, ANGLE Metal Renderer: Apple M4, Unspecified Version)"), None);
    }

    /// The copy here is the core's: a rebase that moves Dawn's table moves this.
    #[test]
    fn copy_matches_the_core_tree() {
        let core = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../core/src/third_party/dawn/src/dawn/gpu_info.json");
        let Ok(theirs) = std::fs::read_to_string(&core) else {
            return; // no Chromium checkout here
        };
        assert!(
            theirs == GPU_INFO,
            "shared-rs/src/dawn_gpu_info.json differs from {}; copy it over",
            core.display()
        );
    }
}
