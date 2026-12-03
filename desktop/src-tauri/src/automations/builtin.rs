// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Bogdan Shapovalov, devrahmanbd and the Fury authors

pub(super) const ID: &str = "interactive-warmup";
pub(super) const FILES: &[(&str, &str)] = &[
    (
        "README.md",
        include_str!("../../../../automations/interactive-warmup/README.md"),
    ),
    (
        "automation.json",
        include_str!("../../../../automations/interactive-warmup/automation.json"),
    ),
    (
        "cdp.py",
        include_str!("../../../../automations/interactive-warmup/cdp.py"),
    ),
    (
        "fury.py",
        include_str!("../../../../automations/interactive-warmup/fury.py"),
    ),
    (
        "human.py",
        include_str!("../../../../automations/interactive-warmup/human.py"),
    ),
    (
        "warm_up.py",
        include_str!("../../../../automations/interactive-warmup/warm_up.py"),
    ),
];

#[cfg(test)]
mod tests {
    use super::super::{automations_list, export_zip, import_zip};

    #[tokio::test]
    async fn exported_builtin_imports_as_user_code() {
        let bytes = export_zip(super::ID, std::io::Cursor::new(Vec::new()))
            .await
            .unwrap();
        let root = tempfile::tempdir().unwrap();
        let copy = import_zip(bytes, "warmup-copy", root.path()).unwrap();
        assert!(!copy.is_builtin);
        for &(name, content) in super::FILES {
            assert_eq!(
                std::fs::read_to_string(root.path().join(&copy.id).join(name)).unwrap(),
                content
            );
        }
    }

    #[tokio::test]
    async fn test_automations_list_contains_interactive_warmup() {
        let list = automations_list().await.expect("automations_list failed");
        assert!(!list.is_empty(), "automations list should not be empty");
        let warmup = list.iter().find(|a| a.id == "interactive-warmup");
        assert!(
            warmup.is_some(),
            "interactive-warmup must be present in automations_list"
        );
        let w = warmup.unwrap();
        assert_eq!(w.name, "Interactive Warmup");
        assert!(w.is_builtin);
    }
}
