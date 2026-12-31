// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Scoras Tecnologia Digital LTDA

//! Policy profiles: evaluate findings against the transition dates of a named
//! framework.
//!
//! The data lives in `catalog/policy.toml`, compiled into the binary and
//! validated on first use (and by the tests). A rule lists catalog algorithms
//! and the two dates from which they are deprecated and disallowed under a
//! profile, with the official source of each. The evaluator is plain date
//! arithmetic: it adds no dependency and never claims certification or
//! compliance, only what the source says about the algorithm on a date.

use std::collections::BTreeMap;
use std::sync::LazyLock;

use clap::ValueEnum;
use serde::{Deserialize, Serialize};

use crate::algorithms::{self, Localized};
use crate::i18n::{Lang, fill, messages};
use crate::model::{CryptoAsset, Finding, Usage};

/// The policy file as shipped.
pub const SOURCE: &str = include_str!("../catalog/policy.toml");

/// Version of the file format.
pub const SCHEMA: u32 = 1;

/// A framework a report can be evaluated against (`--policy`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum Profile {
    /// NIST IR 8547, transition to post-quantum cryptography standards.
    #[value(name = "nist-ir-8547")]
    NistIr8547,
    /// NSA CNSA 2.0.
    #[value(name = "cnsa-2.0")]
    Cnsa20,
}

impl Profile {
    pub const ALL: [Profile; 2] = [Profile::NistIr8547, Profile::Cnsa20];

    /// The id used on the command line, in the policy file and in reports.
    pub fn as_str(self) -> &'static str {
        match self {
            Profile::NistIr8547 => "nist-ir-8547",
            Profile::Cnsa20 => "cnsa-2.0",
        }
    }
}

/// What a profile says about an algorithm on a date.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PolicyStatus {
    Allowed,
    Deprecated,
    Disallowed,
}

impl PolicyStatus {
    pub const ALL: [PolicyStatus; 3] = [Self::Allowed, Self::Deprecated, Self::Disallowed];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Allowed => "allowed",
            Self::Deprecated => "deprecated",
            Self::Disallowed => "disallowed",
        }
    }
}

/// A finding's result under one profile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyResult {
    pub profile: String,
    pub status: PolicyStatus,
    /// The date that decides the status: when an allowed algorithm becomes
    /// deprecated, or when a deprecated or disallowed one became so.
    pub date: String,
    /// Short name of the document that sets the date.
    pub source: String,
}

/// What one profile made of a whole report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ProfileSummary {
    pub profile: String,
    pub title: String,
    /// The day the report was evaluated on.
    pub as_of: String,
    /// Findings the profile has a rule for.
    pub evaluated: usize,
    pub allowed: usize,
    pub deprecated: usize,
    pub disallowed: usize,
    /// Findings the profile has no rule for.
    pub not_evaluated: usize,
    /// Documents the profile rests on, with the day each was consulted.
    pub sources: Vec<SummarySource>,
    /// What the profile does and does not cover, in English.
    pub note: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SummarySource {
    pub name: String,
    pub title: String,
    pub url: String,
    pub consulted: String,
}

/// The whole policy file.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    pub schema: u32,
    pub sources: BTreeMap<String, Source>,
    pub profiles: BTreeMap<String, ProfileDef>,
    #[serde(rename = "rule", default)]
    pub rules: Vec<Rule>,
}

/// An official document the policy cites.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Source {
    /// Short name, as printed in reports.
    pub name: String,
    pub title: String,
    pub url: String,
    /// Day the document was read, `YYYY-MM-DD`.
    pub consulted: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProfileDef {
    pub title: String,
    /// Ids in [`Policy::sources`].
    pub sources: Vec<String>,
    pub note: Localized,
}

/// Dates for a set of algorithms under one profile.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    pub profile: String,
    /// Canonical names in the algorithm catalog.
    pub algorithms: Vec<String>,
    /// Parameters the rule holds for (`ML-KEM-768`); empty means every one,
    /// and a finding that names none.
    #[serde(default)]
    pub parameters: Vec<String>,
    /// First day the algorithms are deprecated.
    pub deprecated_from: String,
    /// First day the algorithms are disallowed.
    pub disallowed_from: String,
    /// Id in [`Policy::sources`].
    pub source: String,
    pub note: Localized,
}

static POLICY: LazyLock<Policy> =
    LazyLock::new(|| load(SOURCE).unwrap_or_else(|e| panic!("built-in policy is invalid: {e}")));

/// The built-in policy.
pub fn policy() -> &'static Policy {
    &POLICY
}

fn is_date(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 10
        && b[4] == b'-'
        && b[7] == b'-'
        && b.iter()
            .enumerate()
            .all(|(i, c)| i == 4 || i == 7 || c.is_ascii_digit())
        && (1..=12).contains(&s[5..7].parse::<u8>().unwrap_or(0))
        && (1..=31).contains(&s[8..10].parse::<u8>().unwrap_or(0))
}

/// Whether `s` is a `YYYY-MM-DD` date (as accepted by `--policy-date`).
pub fn valid_date(s: &str) -> bool {
    is_date(s)
}

/// Parse and validate a policy file.
pub fn load(text: &str) -> Result<Policy, String> {
    let p: Policy = toml::from_str(text).map_err(|e| e.to_string())?;
    if p.schema != SCHEMA {
        return Err(format!("schema {} is not {SCHEMA}", p.schema));
    }
    for (id, s) in &p.sources {
        if !s.url.starts_with("https://")
            || s.name.is_empty()
            || s.title.is_empty()
            || !is_date(&s.consulted)
        {
            return Err(format!(
                "source {id}: needs a name, a title, an https url and a YYYY-MM-DD date"
            ));
        }
    }
    for (id, d) in &p.profiles {
        if Profile::ALL.iter().all(|x| x.as_str() != id) {
            return Err(format!("profile {id}: not a known profile"));
        }
        if d.sources.is_empty() {
            return Err(format!("profile {id}: cites no source"));
        }
        if let Some(s) = d.sources.iter().find(|s| !p.sources.contains_key(*s)) {
            return Err(format!("profile {id}: unknown source {s}"));
        }
    }
    let catalog = algorithms::catalog();
    for r in &p.rules {
        let who = format!("rule for {}", r.profile);
        if !p.profiles.contains_key(&r.profile) {
            return Err(format!("{who}: unknown profile"));
        }
        if !p.sources.contains_key(&r.source) {
            return Err(format!("{who}: unknown source {}", r.source));
        }
        if !is_date(&r.deprecated_from) || !is_date(&r.disallowed_from) {
            return Err(format!("{who}: dates must be YYYY-MM-DD"));
        }
        if r.deprecated_from > r.disallowed_from {
            return Err(format!("{who}: dates out of order"));
        }
        if r.algorithms.is_empty() {
            return Err(format!("{who}: no algorithms"));
        }
        for a in &r.algorithms {
            let mut entries = catalog.algorithms.iter().filter(|c| &c.name == a);
            let Some(first) = entries.next() else {
                return Err(format!("{who}: {a} is not in the algorithm catalog"));
            };
            let has = |c: &algorithms::Algorithm| {
                c.variants
                    .iter()
                    .any(|v| r.parameters.contains(&v.parameter))
            };
            if !r.parameters.is_empty() && !has(first) && !entries.any(has) {
                return Err(format!("{who}: no parameter of {a}"));
            }
        }
        for x in &r.parameters {
            let known = catalog.algorithms.iter().any(|c| {
                r.algorithms.contains(&c.name) && c.variants.iter().any(|v| &v.parameter == x)
            });
            if !known {
                return Err(format!("{who}: {x} is not a parameter of its algorithms"));
            }
        }
    }
    // One algorithm, one rule per profile, whatever the parameters.
    let mut seen = std::collections::HashSet::new();
    for r in &p.rules {
        for a in &r.algorithms {
            if !seen.insert((&r.profile, a)) {
                return Err(format!("{a} has two rules under {}", r.profile));
            }
        }
    }
    Ok(p)
}

/// The result of `finding` under `profile` on `today` (`YYYY-MM-DD`), or
/// `None` when the profile has no rule for what the finding names: another
/// algorithm, a parameter set the rule leaves out, or no parameter set where
/// the rule needs one. A hash with a non-security use is not evaluated: the
/// frameworks are about protecting information.
pub fn evaluate(finding: &Finding, profile: Profile, today: &str) -> Option<PolicyResult> {
    if finding.usage == Some(Usage::NonSecurity) {
        return None;
    }
    let asset = finding.asset.as_ref()?;
    let name = asset.algorithm.as_deref()?;
    let holds = |r: &Rule| {
        r.profile == profile.as_str()
            && r.algorithms.iter().any(|a| a == name)
            && (r.parameters.is_empty()
                || asset
                    .parameter
                    .as_ref()
                    .is_some_and(|x| r.parameters.contains(x)))
    };
    let p = policy();
    let rule = p.rules.iter().find(|r| holds(r))?;
    let (status, date) = if today >= rule.disallowed_from.as_str() {
        (PolicyStatus::Disallowed, &rule.disallowed_from)
    } else if today >= rule.deprecated_from.as_str() {
        (PolicyStatus::Deprecated, &rule.deprecated_from)
    } else {
        (PolicyStatus::Allowed, &rule.deprecated_from)
    };
    Some(PolicyResult {
        profile: profile.as_str().to_string(),
        status,
        date: date.clone(),
        source: p.sources[&rule.source].name.clone(),
    })
}

/// Evaluate every finding under each profile, storing the results on the
/// findings, and summarise per profile. Profiles are taken once each, in the
/// order given.
pub fn apply(findings: &mut [Finding], profiles: &[Profile], today: &str) -> Vec<ProfileSummary> {
    let p = policy();
    let mut chosen: Vec<Profile> = Vec::new();
    for x in profiles {
        if !chosen.contains(x) {
            chosen.push(*x);
        }
    }
    chosen
        .into_iter()
        .map(|profile| {
            let def = &p.profiles[profile.as_str()];
            let mut by = PolicyStatus::ALL.map(|s| (s, 0usize));
            for f in findings.iter_mut() {
                if let Some(r) = evaluate(f, profile, today) {
                    if let Some(slot) = by.iter_mut().find(|(s, _)| *s == r.status) {
                        slot.1 += 1;
                    }
                    f.policy.push(r);
                }
            }
            let n = |s| by.iter().find(|(x, _)| *x == s).map_or(0, |(_, n)| *n);
            let evaluated: usize = by.iter().map(|(_, n)| n).sum();
            ProfileSummary {
                profile: profile.as_str().to_string(),
                title: def.title.clone(),
                as_of: today.to_string(),
                evaluated,
                allowed: n(PolicyStatus::Allowed),
                deprecated: n(PolicyStatus::Deprecated),
                disallowed: n(PolicyStatus::Disallowed),
                not_evaluated: findings.len() - evaluated,
                sources: def
                    .sources
                    .iter()
                    .map(|id| {
                        let s = &p.sources[id];
                        SummarySource {
                            name: s.name.clone(),
                            title: s.title.clone(),
                            url: s.url.clone(),
                            consulted: s.consulted.clone(),
                        }
                    })
                    .collect(),
                note: def.note.en.clone(),
            }
        })
        .collect()
}

/// How a statement under `profile` names an asset: the parameter set when the
/// rule is about it (`ML-KEM-768`), the algorithm when every size has the same
/// dates (`RSA`, not `RSA-2048`).
pub fn subject<'a>(asset: &'a CryptoAsset, profile: &str) -> Option<&'a str> {
    let name = asset.algorithm.as_deref()?;
    let parameter = asset.parameter.as_deref().filter(|x| {
        policy().rules.iter().any(|r| {
            r.profile == profile
                && r.algorithms.iter().any(|a| a == name)
                && r.parameters.iter().any(|p| p == x)
        })
    });
    Some(parameter.unwrap_or(name))
}

/// One sentence about `algorithm` under the profile of `r`. It says what the
/// source sets for the date and never that anything is certified or
/// compliant.
pub fn statement(algorithm: &str, r: &PolicyResult, today: &str, lang: Lang) -> String {
    let m = messages(lang);
    let template = match r.status {
        PolicyStatus::Allowed => m.policy_allowed_statement,
        PolicyStatus::Deprecated | PolicyStatus::Disallowed => m.policy_not_met_statement,
    };
    fill(
        template,
        &[
            ("algorithm", &algorithm),
            ("profile", &r.profile),
            ("date", &r.date),
            ("today", &today),
            ("source", &r.source),
        ],
    )
}

/// Today's date as `--policy-date` takes it.
pub fn today() -> String {
    crate::clock::today()
}
