// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Scoras Tecnologia Digital LTDA

//! The algorithm catalog against the CycloneDX cryptography registry
//! (`cryptography-defs.json`, specification 1.7): every entry either names
//! registry families that exist, with a matching primitive, or says why it has
//! none.
//!
//! The registry is not in this repository: `scripts/fetch-schemas.sh`
//! downloads it (checksum pinned) into `target/official-schemas`, or into
//! `SCORAS_PQC_SCHEMAS_DIR`. Without it the test is skipped with a notice,
//! unless `SCORAS_PQC_REQUIRE_SCHEMAS` is set, as in CI.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use scoras_pqc::algorithms::catalog;
use scoras_pqc::output::cbom;
use serde_json::Value;

fn registry() -> Option<Value> {
    let dir = std::env::var_os("SCORAS_PQC_SCHEMAS_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| Path::new(env!("CARGO_MANIFEST_DIR")).join("target/official-schemas"));
    let path = dir.join("cyclonedx-1.7/cryptography-defs.json");
    match std::fs::read_to_string(&path) {
        Ok(text) => Some(serde_json::from_str(&text).unwrap()),
        Err(_) => {
            assert!(
                std::env::var_os("SCORAS_PQC_REQUIRE_SCHEMAS").is_none(),
                "{} is missing: run scripts/fetch-schemas.sh",
                path.display()
            );
            eprintln!(
                "skipped: {} not found (run scripts/fetch-schemas.sh)",
                path.display()
            );
            None
        }
    }
}

#[test]
fn catalog_entries_match_the_registry_or_say_why_not() {
    let Some(defs) = registry() else { return };
    // family -> primitives of its variants
    let mut families: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for f in defs["algorithms"].as_array().unwrap() {
        let prims = f["variant"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|v| v["primitive"].as_str())
            .collect();
        families.insert(f["family"].as_str().unwrap(), prims);
    }
    for a in &catalog().algorithms {
        let who = format!("{} ({})", a.name, a.primitive.as_str());
        if a.registry.is_empty() {
            assert!(
                a.unregistered.is_some(),
                "{who}: no registry family and no `unregistered` reason"
            );
            continue;
        }
        let prim = cbom::primitive(&a.name, a.primitive);
        for family in &a.registry {
            let prims = families.get(family.as_str()).unwrap_or_else(|| {
                panic!("{who}: `{family}` is not a family in cryptography-defs.json")
            });
            if let Some(p) = prim {
                assert!(
                    prims.contains(&p),
                    "{who}: registry family `{family}` has no `{p}` variant"
                );
            }
        }
    }
}
