// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Scoras Tecnologia Digital LTDA

//! The CBOM of an `ssh` run: one protocol component per reachable endpoint,
//! referencing the algorithm components of what the server offers. Names the
//! catalog does not know, or that have no CycloneDX primitive, are not
//! components; they stay in the JSON report.

use std::collections::BTreeMap;

use serde_json::{Map, Value, json};

use super::{
    AlgorithmSpec, algorithm_component, document, primitive, property, serial_from, slug,
    unique_refs,
};
use crate::model::{ClassicalStatus, Primitive, QuantumStatus};
use crate::output::SshReport;
use crate::ssh::{Observation, Offered};

type Key = (&'static str, String, Option<String>);

struct Algo {
    primitive: Primitive,
    name: String,
    parameter: Option<String>,
    quantum: Option<QuantumStatus>,
    classical: Option<ClassicalStatus>,
    occurrences: Vec<Value>,
}

/// The lists of a server's offer: the primitive of their algorithms and
/// how the list is called in the evidence.
fn lists(o: &Observation) -> [(Primitive, &'static str, &[Offered]); 3] {
    [
        (Primitive::KeyEstablishment, "key exchange", &o.kex),
        (Primitive::Signature, "host key", &o.host_key),
        (Primitive::Cipher, "cipher", &o.encryption),
    ]
}

fn key_of(p: Primitive, item: &Offered) -> Option<Key> {
    let name = item.algorithm.as_ref()?;
    primitive(name, p)?;
    Some((p.as_str(), name.clone(), item.parameter.clone()))
}

fn algorithm_components(r: &SshReport<'_>) -> (Vec<Key>, Vec<Value>) {
    let mut algos: BTreeMap<Key, Algo> = BTreeMap::new();
    for o in r.observations.iter().filter(|o| o.reachable()) {
        for (p, list, items) in lists(o) {
            for item in items {
                let Some(key) = key_of(p, item) else { continue };
                let a = algos.entry(key).or_insert_with(|| Algo {
                    primitive: p,
                    name: item.algorithm.clone().unwrap_or_default(),
                    parameter: item.parameter.clone(),
                    quantum: item.quantum_status,
                    classical: item.classical_status,
                    occurrences: Vec::new(),
                });
                a.occurrences.push(json!({
                    "location": format!("{}:{}", o.host, o.port),
                    "additionalContext": format!("offered as {} ({list})", item.name),
                }));
            }
        }
    }
    let keys: Vec<Key> = algos.keys().cloned().collect();
    let mut out: Vec<Value> = algos
        .values()
        .map(|a| {
            let mut props = Vec::new();
            if let Some(q) = a.quantum {
                props.push(property("quantum-status", q.as_str()));
            }
            if let Some(c) = a.classical {
                props.push(property("classical-status", c.as_str()));
            }
            if let Some(rep) = crate::algorithms::lookup(&a.name, a.primitive)
                .and_then(|x| x.algorithm.replacement.as_ref())
            {
                props.push(property("replacement", rep.en.as_str()));
            }
            if let Some(p) = &a.parameter {
                props.push(property("parameter", p.as_str()));
            }
            props.push(property("endpoints", a.occurrences.len().to_string()));
            algorithm_component(
                &AlgorithmSpec {
                    name: &a.name,
                    primitive: a.primitive,
                    parameter: a.parameter.as_deref(),
                    quantum: a.quantum,
                    classical: a.classical,
                    props,
                    occurrences: a.occurrences.clone(),
                },
                r.cbom_spec,
            )
        })
        .collect();
    unique_refs(&mut out);
    (keys, out)
}

fn protocol_component(r: &SshReport<'_>, o: &Observation, refs: &BTreeMap<&Key, String>) -> Value {
    let endpoint = format!("{}:{}", o.host, o.port);
    let mut used: Vec<String> = Vec::new();
    for (p, _, items) in lists(o) {
        for item in items {
            if let Some(key) = key_of(p, item)
                && let Some(rf) = refs.get(&key)
                && !used.contains(rf)
            {
                used.push(rf.clone());
            }
        }
    }
    let mut pp = Map::new();
    pp.insert("type".into(), json!("ssh"));
    pp.insert("version".into(), json!(o.protocol_version));
    if !used.is_empty() {
        pp.insert("cryptoRefArray".into(), json!(used));
    }
    let rules: Vec<&str> = r
        .findings
        .iter()
        .filter(|f| f.host.as_deref() == Some(o.host.as_str()) && f.port == Some(o.port))
        .map(|f| f.rule.as_str())
        .collect();
    let mut props = vec![
        property("endpoint", endpoint.as_str()),
        property("hybrid-kex-offered", o.hybrid.to_string()),
        property("preferred-kex", o.preferred_kex.as_str()),
    ];
    if !o.software.is_empty() {
        props.push(property("software", o.software.as_str()));
    }
    props.push(property("rules", rules.join(", ")));
    json!({
        "type": "cryptographic-asset",
        "bom-ref": format!("crypto/protocol/ssh/{}", slug(&endpoint)),
        "name": format!("SSH {}", o.protocol_version),
        "cryptoProperties": { "assetType": "protocol", "protocolProperties": pp },
        "evidence": { "occurrences": [{
            "location": endpoint,
            "additionalContext": format!("server key exchange list read at {}", o.measured_at),
        }] },
        "properties": props,
    })
}

/// The CBOM of an `ssh` run.
pub fn ssh(r: &SshReport<'_>) -> String {
    let (keys, mut out) = algorithm_components(r);
    let refs: BTreeMap<&Key, String> = keys
        .iter()
        .zip(&out)
        .map(|(k, c)| (k, c["bom-ref"].as_str().unwrap_or_default().to_string()))
        .collect();
    let protocols: Vec<Value> = r
        .observations
        .iter()
        .filter(|o| o.reachable())
        .map(|o| protocol_component(r, o, &refs))
        .collect();
    out.extend(protocols);
    unique_refs(&mut out);
    let root = r
        .observations
        .iter()
        .map(|o| format!("{}:{}", o.host, o.port))
        .collect::<Vec<_>>()
        .join(",");
    document(
        r.cbom_spec,
        &serial_from(&r.generated_at, &root, r.findings),
        &r.generated_at,
        out,
    )
}
