// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Scoras Tecnologia Digital LTDA

//! User-facing language selection. English is the default and primary
//! language; Portuguese (Brazil) is available with `--lang pt` or a `pt_*`
//! locale.

/// Output language.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, clap::ValueEnum)]
pub enum Lang {
    /// English (default).
    #[default]
    En,
    /// Português (Brasil).
    Pt,
}

impl Lang {
    /// Resolve the language: an explicit choice wins; otherwise the first
    /// non-empty of `LC_ALL`, `LC_MESSAGES`, `LANG`; otherwise English.
    pub fn resolve(explicit: Option<Lang>) -> Lang {
        if let Some(l) = explicit {
            return l;
        }
        ["LC_ALL", "LC_MESSAGES", "LANG"]
            .iter()
            .filter_map(|k| std::env::var(k).ok())
            .find(|v| !v.is_empty())
            .map(|v| Lang::from_locale(&v))
            .unwrap_or_default()
    }

    /// Map a POSIX locale string (`pt_BR.UTF-8`, `en_US`, `C`) to a language.
    pub fn from_locale(locale: &str) -> Lang {
        if locale.to_ascii_lowercase().starts_with("pt") {
            Lang::Pt
        } else {
            Lang::En
        }
    }

    /// ISO 639-1 code.
    pub fn code(self) -> &'static str {
        match self {
            Lang::En => "en",
            Lang::Pt => "pt",
        }
    }
}

/// Every user-facing report and console string, in one language. A field
/// missing from either table is a compile error, so translations never drift.
#[derive(Debug)]
pub struct Messages {
    // Shared
    pub generated: &'static str,
    pub version: &'static str,
    pub duration: &'static str,
    pub severity: &'static str,
    pub category: &'static str,
    pub rule: &'static str,
    pub location: &'static str,
    pub evidence: &'static str,
    pub findings: &'static str,
    pub summary: &'static str,
    pub sev_high: &'static str,
    pub sev_medium: &'static str,
    pub sev_low: &'static str,
    pub sev_info: &'static str,
    pub disclaimer: &'static str,
    pub severity_note: &'static str,
    pub confidence: &'static str,
    /// High, medium, low.
    pub confidence_levels: [&'static str; 3],
    pub family: &'static str,
    pub quantum_status: &'static str,
    /// Vulnerable, weakened, safe, hybrid, unknown.
    pub quantum_levels: [&'static str; 5],
    pub classical_status: &'static str,
    /// Acceptable, deprecated, broken, unknown.
    pub classical_levels: [&'static str; 4],
    pub replacement: &'static str,
    pub deadline: &'static str,
    /// `{deprecated}`, `{disallowed}`, `{source}`.
    pub deadline_text: &'static str,
    pub context: &'static str,
    /// Production, test, vendor, generated, docs, example.
    pub context_levels: [&'static str; 6],
    pub outside_heading: &'static str,
    /// `{n}`.
    pub outside_note: &'static str,
    pub inventory_heading: &'static str,
    pub inventory_note: &'static str,
    pub algorithm: &'static str,
    pub primitive: &'static str,
    pub parameters: &'static str,
    /// Files (scan) or endpoints (tls) where an algorithm appears.
    pub locations: &'static str,
    pub categories_heading: &'static str,
    pub findings_heading: &'static str,
    /// `{n}`: findings not listed; `{files}`: where they are.
    pub truncated: &'static str,
    pub rules_heading: &'static str,
    pub remediation: &'static str,
    pub references: &'static str,
    pub nist_heading: &'static str,
    pub nist_points: [&'static str; 4],
    /// `{version}`, `{vendor}`, `{url}`.
    pub footer: &'static str,
    // Scan report
    pub scan_title: &'static str,
    pub target: &'static str,
    pub files_scanned: &'static str,
    pub files_skipped: &'static str,
    pub files_ignored: &'static str,
    pub findings_ignored: &'static str,
    pub gitignore: &'static str,
    /// Applied, no Git repository, turned off.
    pub gitignore_states: [&'static str; 3],
    pub config: &'static str,
    pub none: &'static str,
    pub findings_suppressed_in_code: &'static str,
    pub baseline: &'static str,
    /// `{file}`, `{known}`, `{missing}`.
    pub baseline_value: &'static str,
    pub suppressions_heading: &'static str,
    pub suppressions_note: &'static str,
    pub rules: &'static str,
    pub reason: &'static str,
    pub until: &'static str,
    pub status: &'static str,
    /// Active, expired, rejected.
    pub suppression_states: [&'static str; 3],
    pub no_findings: &'static str,
    // TLS report
    pub tls_title: &'static str,
    pub endpoints: &'static str,
    pub reachable: &'static str,
    pub hybrid: &'static str,
    pub rounds: &'static str,
    pub groups_offered: &'static str,
    pub tls_method: &'static str,
    pub readiness_heading: &'static str,
    pub share: &'static str,
    pub pq_certificates: &'static str,
    pub endpoint: &'static str,
    pub key_exchange: &'static str,
    pub tls_version: &'static str,
    pub cert_key: &'static str,
    pub cert_signature: &'static str,
    pub expires_days: &'static str,
    pub error: &'static str,
    pub yes: &'static str,
    pub no: &'static str,
    /// `{h}` of `{n}` rounds.
    pub partial: &'static str,
    pub unreachable: &'static str,
    pub cert_note: &'static str,
    pub svg_title: &'static str,
    pub svg_subtitle: &'static str,
    /// `{h}` hybrid of `{r}` reachable.
    pub svg_bar: &'static str,
    pub svg_none: &'static str,
    // Console
    /// `{scanned}`, `{skipped}`, `{ignored}`, `{findings}`, `{suppressed}`, `{secs}`.
    pub console_scan: &'static str,
    /// `{n}`, `{high}`, `{medium}`, `{low}`, `{info}`.
    pub console_findings: &'static str,
    /// `{inside}`, `{outside}`.
    pub console_production: &'static str,
    /// `{n}`, `{vulnerable}`, `{weakened}`, `{hybrid}`, `{safe}`, `{other}`.
    pub console_assets: &'static str,
    pub console_top: &'static str,
    /// `{endpoints}`, `{reachable}`, `{hybrid}`, `{secs}`.
    pub console_tls: &'static str,
    pub console_written: &'static str,
    /// `{n}`.
    pub console_more: &'static str,
    /// `{n}`, `{level}`.
    pub console_fail: &'static str,
    /// `{n}`, `{level}`.
    pub console_not_gated: &'static str,
    /// `{n}` endpoints.
    pub console_tls_all_failed: &'static str,
    /// `{n}` endpoints, `{r}` rounds.
    pub console_tls_start: &'static str,
    // The `ssh` command
    pub ssh_title: &'static str,
    pub ssh_method: &'static str,
    pub ssh_software: &'static str,
    pub ssh_preferred: &'static str,
    pub ssh_host_keys: &'static str,
    pub ssh_ciphers: &'static str,
    /// `{endpoints}`, `{reachable}`, `{hybrid}`, `{secs}`.
    pub console_ssh: &'static str,
    /// `{n}` endpoints.
    pub console_ssh_all_failed: &'static str,
    /// `{n}` endpoints.
    pub console_ssh_start: &'static str,
    // Policy profiles (`--policy`)
    pub policy_heading: &'static str,
    pub policy_note: &'static str,
    pub policy_profile: &'static str,
    pub policy_as_of: &'static str,
    pub policy_evaluated: &'static str,
    pub policy_allowed: &'static str,
    pub policy_deprecated: &'static str,
    pub policy_disallowed: &'static str,
    pub policy_not_evaluated: &'static str,
    pub policy_sources: &'static str,
    pub policy_not_met_statement: &'static str,
    pub policy_allowed_statement: &'static str,
    // The `cert` command
    pub certcmd_title: &'static str,
    pub certcmd_certificate: &'static str,
    pub certcmd_request: &'static str,
    pub certcmd_public_key: &'static str,
    pub certcmd_private_key: &'static str,
    pub certcmd_encrypted_private_key: &'static str,
    pub certcmd_subject: &'static str,
    pub certcmd_issuer: &'static str,
    pub certcmd_serial: &'static str,
    pub certcmd_key: &'static str,
    pub certcmd_signature: &'static str,
    pub certcmd_kid: &'static str,
    pub certcmd_validity: &'static str,
    /// `{from}`, `{to}`.
    pub certcmd_range: &'static str,
    /// `{days}`.
    pub certcmd_expires_in: &'static str,
    /// `{days}`.
    pub certcmd_expired: &'static str,
    pub certcmd_not_yet_valid: &'static str,
    pub certcmd_deadline: &'static str,
    /// `{year}`, `{source}`.
    pub certcmd_past_deprecated: &'static str,
    /// `{year}`, `{source}`.
    pub certcmd_past_disallowed: &'static str,
    pub certcmd_unclassified: &'static str,
    pub certcmd_nothing: &'static str,
    /// `{files}`, `{items}`, `{findings}`, `{secs}`.
    pub console_cert: &'static str,
    pub report_title: &'static str,
    pub report_inputs: &'static str,
    pub report_file: &'static str,
    pub report_kind: &'static str,
    pub report_skipped: &'static str,
    pub report_reason: &'static str,
    pub report_note: &'static str,
    /// `{root}`, `{files}`.
    pub report_same_root: &'static str,
    /// `{file}`, `{n}`.
    pub report_superseded: &'static str,
    /// `{inputs}`, `{skipped}`, `{findings}`, `{endpoints}`.
    pub console_report: &'static str,
    pub disclaimer_short: &'static str,
}

impl Messages {
    /// Localized confidence label.
    pub fn context_label(&self, c: crate::model::Context) -> &'static str {
        let i = crate::model::Context::ALL
            .iter()
            .position(|x| *x == c)
            .unwrap_or(0);
        self.context_levels[i]
    }

    pub fn confidence_label(&self, c: crate::model::Confidence) -> &'static str {
        use crate::model::Confidence::*;
        let [h, m, l] = self.confidence_levels;
        match c {
            High => h,
            Medium => m,
            Low => l,
        }
    }

    /// Localized quantum status label.
    pub fn quantum_label(&self, q: crate::model::QuantumStatus) -> &'static str {
        use crate::model::QuantumStatus::*;
        let [v, w, s, h, u] = self.quantum_levels;
        match q {
            Vulnerable => v,
            Weakened => w,
            Safe => s,
            Hybrid => h,
            Unknown => u,
        }
    }

    /// Localized classical status label.
    pub fn classical_label(&self, c: crate::model::ClassicalStatus) -> &'static str {
        use crate::model::ClassicalStatus::*;
        let [a, d, b, u] = self.classical_levels;
        match c {
            Acceptable => a,
            Deprecated => d,
            Broken => b,
            Unknown => u,
        }
    }

    /// Localized severity label.
    pub fn severity_label(&self, s: crate::model::Severity) -> &'static str {
        use crate::model::Severity::*;
        match s {
            High => self.sev_high,
            Medium => self.sev_medium,
            Low => self.sev_low,
            Info => self.sev_info,
        }
    }
}

/// Messages for a language.
pub fn messages(lang: Lang) -> &'static Messages {
    match lang {
        Lang::En => &EN,
        Lang::Pt => &PT,
    }
}

/// Replace `{key}` placeholders in a template.
pub fn fill(template: &str, args: &[(&str, &dyn std::fmt::Display)]) -> String {
    let mut out = template.to_string();
    for (k, v) in args {
        out = out.replace(&format!("{{{k}}}"), &v.to_string());
    }
    out
}

static EN: Messages = Messages {
    generated: "Generated",
    version: "Version",
    duration: "Duration",
    severity: "Severity",
    category: "Category",
    rule: "Rule",
    location: "Location",
    evidence: "Evidence",
    findings: "Findings",
    summary: "Summary",
    sev_high: "High",
    sev_medium: "Medium",
    sev_low: "Low",
    sev_info: "Info",
    disclaimer: "Detection is pattern-based and reports false positives: confirm every item before acting on it. This report is not a certification or an audit.",
    severity_note: "Severity is migration priority, not exploitability. Within each level, key establishment exposed to harvest-now-decrypt-later is listed first. Confidence reflects how a finding was detected (high: measured handshake; medium: specific pattern; low: heuristic) and never changes the severity that --fail-on uses.",
    confidence: "Confidence",
    confidence_levels: ["High", "Medium", "Low"],
    family: "Family",
    quantum_status: "Quantum status",
    quantum_levels: ["vulnerable", "weakened", "safe", "hybrid", "unknown"],
    classical_status: "Classical status",
    classical_levels: ["acceptable", "deprecated", "broken", "unknown"],
    replacement: "Replace with",
    deadline: "Deadline",
    deadline_text: "deprecated after {deprecated}, disallowed after {disallowed} ({source})",
    context: "Context",
    context_levels: [
        "production",
        "test",
        "vendored",
        "generated",
        "documentation",
        "example",
    ],
    inventory_heading: "Cryptographic inventory",
    inventory_note: "Every algorithm the findings name, in all contexts, post-quantum and hybrid first. Post-quantum (safe) and hybrid algorithms are assets, reported at info severity, not problems. A hybrid is listed under its own name, never as its classical component.",
    algorithm: "Algorithm",
    primitive: "Primitive",
    parameters: "Parameters",
    locations: "Files",
    outside_heading: "Findings outside production code",
    outside_note: "{n} finding(s) sit in test, vendored, generated, documentation or example code. They are listed in their own section and do not count for --fail-on unless --fail-on-all-contexts is given.",
    categories_heading: "What each category means",
    findings_heading: "Findings, highest priority first",
    truncated: "{n} more findings are not listed here; see {files}.",
    rules_heading: "What to do, per rule",
    remediation: "Remediation",
    references: "References",
    nist_heading: "NIST timeline at a glance",
    nist_points: [
        "FIPS 203 (ML-KEM), FIPS 204 (ML-DSA) and FIPS 205 (SLH-DSA) are final standards since August 2024. ML-KEM-768 is the recommended default for key establishment.",
        "NIST IR 8547 (final): RSA, ECDSA, EdDSA, finite-field and elliptic-curve Diffie-Hellman at 112-bit security or more are deprecated after 2030 and disallowed after 2035.",
        "Hybrid key exchange (for example X25519MLKEM768 in TLS 1.3) is the transition path: it stays secure if either component holds (SP 800-227, SP 800-56C).",
        "Key establishment comes first, because traffic recorded today can be decrypted once a quantum computer exists. Signatures follow.",
    ],
    footer: "Generated by Scoras PQC {version}, an open-source tool by {vendor}. {url}",
    scan_title: "Scoras PQC scan report",
    target: "Target",
    files_scanned: "Files scanned",
    files_skipped: "Files skipped (binary, too large or unreadable)",
    files_ignored: "Files excluded by the ignore file",
    findings_ignored: "Findings suppressed by the ignore file",
    gitignore: ".gitignore",
    gitignore_states: [
        "applied (Git repository)",
        "no Git repository, does not apply",
        "not applied (--no-gitignore)",
    ],
    config: "Configuration file",
    none: "none",
    findings_suppressed_in_code: "Findings suppressed in code",
    baseline: "Baseline",
    baseline_value: "{file}: {known} known finding(s) left out; {missing} entry(ies) no longer reported",
    suppressions_heading: "Suppressed in code",
    suppressions_note: "Inline `scoras-pqc: ignore[...]` comments. Each needs a reason; an expired or rejected comment suppresses nothing, and its findings are listed above. Suppressed findings do not count for --fail-on.",
    rules: "Rules",
    reason: "Reason",
    until: "Until",
    status: "Status",
    suppression_states: ["active", "expired", "rejected"],
    no_findings: "No findings with the current patterns. This is not proof of absence.",
    tls_title: "Scoras PQC TLS report",
    endpoints: "Endpoints",
    reachable: "Reachable",
    hybrid: "Hybrid post-quantum",
    rounds: "Rounds per endpoint",
    groups_offered: "Groups offered, in order",
    tls_method: "An endpoint counts as hybrid only when every successful round negotiated a hybrid post-quantum group. The probe performs the TLS handshake only and sends no application data; session resumption is disabled, so each round is a full handshake.",
    readiness_heading: "Readiness by category",
    share: "Share",
    pq_certificates: "PQ certificates",
    endpoint: "Endpoint",
    key_exchange: "Key exchange",
    tls_version: "TLS",
    cert_key: "Certificate key",
    cert_signature: "Signature",
    expires_days: "Expires in (days)",
    error: "Error",
    yes: "yes",
    no: "no",
    partial: "partial ({h} of {n})",
    unreachable: "unreachable",
    cert_note: "Post-quantum certificate signatures are not yet broadly available in the public Web PKI, so classic certificates are expected today. Key exchange comes first; plan the certificate migration (FIPS 204, FIPS 205) next.",
    svg_title: "Hybrid post-quantum key exchange by category",
    svg_subtitle: "Endpoints that negotiated a hybrid group in every successful round, among those reached",
    svg_bar: "{h} of {r}",
    svg_none: "no endpoint reached",
    console_findings: "{n} finding(s): high {high}, medium {medium}, low {low}, info {info}",
    console_production: "{inside} in production code; {outside} outside it (test, vendored, generated, documentation, example), not gated by default",
    console_assets: "{n} algorithm(s): {vulnerable} quantum-vulnerable, {weakened} weakened, {hybrid} hybrid, {safe} post-quantum, {other} other",
    console_top: "Top priorities (production code)",
    console_scan: "{scanned} files scanned, {skipped} skipped, {ignored} excluded by the ignore file; {findings} findings ({suppressed} suppressed) in {secs}s",
    console_tls: "{endpoints} endpoints, {reachable} reachable, {hybrid} hybrid post-quantum, in {secs}s",
    console_written: "Reports written:",
    console_more: "... {n} more in the report",
    console_fail: "{n} finding(s) at or above {level} (--fail-on): exiting with status 1",
    console_not_gated: "{n} more finding(s) at or above {level} sit outside production code and are not gated (--fail-on-all-contexts counts them)",
    console_tls_all_failed: "none of the {n} endpoint(s) could be reached: exiting with status 2",
    console_tls_start: "endpoints: {n} · rounds: {r}",
    ssh_title: "Scoras PQC SSH report",
    ssh_method: "The probe reads the server's identification string and the name-lists of its key exchange initialisation (SSH_MSG_KEXINIT, RFC 4253 section 7.1), then closes the connection. It starts no key exchange and authenticates nothing; the only data it sends is its own identification string. An endpoint counts as hybrid when its key exchange list holds a hybrid post-quantum method. That is what the server offers: whether a session uses it depends on the client.",
    ssh_software: "Software",
    ssh_preferred: "First key exchange offered",
    ssh_host_keys: "Host key algorithms",
    ssh_ciphers: "Ciphers",
    console_ssh: "{endpoints} endpoints, {reachable} reachable, {hybrid} offering a hybrid post-quantum key exchange, in {secs}s",
    console_ssh_all_failed: "none of the {n} endpoint(s) could be reached: exiting with status 2",
    console_ssh_start: "endpoints: {n}",
    policy_heading: "Policy profiles",
    policy_note: "Each profile is evaluated from the transition dates its official sources publish, as of the date shown. A result says what the source sets for an algorithm; it is not a statement of conformance, certification or audit.",
    policy_profile: "Profile",
    policy_as_of: "As of",
    policy_evaluated: "Evaluated",
    policy_allowed: "Allowed",
    policy_deprecated: "Deprecated",
    policy_disallowed: "Disallowed",
    policy_not_evaluated: "Not evaluated",
    policy_sources: "Sources",
    policy_not_met_statement: "{algorithm} does not meet profile {profile} as of {date} according to {source}",
    policy_allowed_statement: "{algorithm} is not restricted under profile {profile} as of {today}; it is deprecated from {date} according to {source}. This is not a statement of conformance",
    certcmd_title: "Scoras PQC certificate and key report",
    certcmd_certificate: "X.509 certificate",
    certcmd_request: "certificate request (PKCS #10)",
    certcmd_public_key: "public key",
    certcmd_private_key: "private key",
    certcmd_encrypted_private_key: "encrypted private key",
    certcmd_subject: "subject",
    certcmd_issuer: "issuer",
    certcmd_serial: "serial",
    certcmd_key: "key",
    certcmd_signature: "signature",
    certcmd_kid: "key ID",
    certcmd_validity: "validity",
    certcmd_range: "{from} to {to}",
    certcmd_expires_in: "expires in {days} days",
    certcmd_expired: "expired {days} days ago",
    certcmd_not_yet_valid: "not valid yet",
    certcmd_deadline: "deadline",
    certcmd_past_deprecated: "valid after {year}, when {source} deprecates the algorithm",
    certcmd_past_disallowed: "valid after {year}, when {source} disallows the algorithm",
    certcmd_unclassified: "algorithm not classified",
    certcmd_nothing: "no key or certificate found",
    console_cert: "{files} file(s) read, {items} key(s) and certificate(s), {findings} finding(s) in {secs}s",
    report_title: "Scoras PQC consolidated report",
    report_inputs: "Inputs",
    report_file: "File",
    report_kind: "Kind",
    report_skipped: "Skipped",
    report_reason: "Reason",
    report_note: "Merged from the JSON files that earlier runs of `scan`, `tls` and `cert` wrote. Nothing was scanned or probed for this report; each finding is as its run reported it, and the generation time is the latest of the inputs.",
    report_same_root: "{files} have the same root, `{root}`. All of them count, because the root does not say whether they are different targets. If they are runs of one target, its findings are counted once per run: keep only the latest file.",
    report_superseded: "{n} endpoint(s) of {file} are not in this report: a later input measured them again.",
    console_report: "{inputs} input file(s), {skipped} skipped, {findings} finding(s), {endpoints} endpoint(s)",
    disclaimer_short: "Pattern-based detection with false positives; not a certification or audit.",
};

static PT: Messages = Messages {
    generated: "Gerado em",
    version: "Versão",
    duration: "Duração",
    severity: "Severidade",
    category: "Categoria",
    rule: "Regra",
    location: "Local",
    evidence: "Evidência",
    findings: "Achados",
    summary: "Resumo",
    sev_high: "Alta",
    sev_medium: "Média",
    sev_low: "Baixa",
    sev_info: "Info",
    disclaimer: "A detecção é por padrões de texto e tem falsos positivos: confirme cada item antes de agir. Este relatório não é certificação nem auditoria.",
    severity_note: "Severidade indica prioridade de migração, não explorabilidade. Em cada nível, o estabelecimento de chaves exposto a coletar-agora-decifrar-depois aparece primeiro. A confiança indica como o achado foi detectado (alta: handshake medido; média: padrão específico; baixa: heurística) e nunca muda a severidade usada pelo --fail-on.",
    confidence: "Confiança",
    confidence_levels: ["Alta", "Média", "Baixa"],
    family: "Família",
    quantum_status: "Situação quântica",
    quantum_levels: [
        "vulnerável",
        "enfraquecido",
        "seguro",
        "híbrido",
        "desconhecido",
    ],
    classical_status: "Situação clássica",
    classical_levels: ["aceitável", "obsoleto", "quebrado", "desconhecido"],
    replacement: "Substituir por",
    deadline: "Prazo",
    deadline_text: "deprecated após {deprecated}, proibido após {disallowed} ({source})",
    context: "Contexto",
    context_levels: [
        "produção",
        "teste",
        "terceiros",
        "gerado",
        "documentação",
        "exemplo",
    ],
    inventory_heading: "Inventário criptográfico",
    inventory_note: "Todos os algoritmos citados pelos achados, em todos os contextos, pós-quânticos e híbridos primeiro. Algoritmos pós-quânticos (seguros) e híbridos são ativos, com severidade info, não problemas. Um híbrido aparece com o próprio nome, nunca como o seu componente clássico.",
    algorithm: "Algoritmo",
    primitive: "Primitiva",
    parameters: "Parâmetros",
    locations: "Arquivos",
    outside_heading: "Achados fora do código de produção",
    outside_note: "{n} achado(s) estão em código de teste, de terceiros, gerado, de documentação ou de exemplo. Eles aparecem numa seção própria e não contam para o --fail-on, a não ser com --fail-on-all-contexts.",
    categories_heading: "O que cada categoria significa",
    findings_heading: "Achados, maior prioridade primeiro",
    truncated: "Outros {n} achados não estão listados aqui; veja {files}.",
    rules_heading: "O que fazer, por regra",
    remediation: "Correção",
    references: "Referências",
    nist_heading: "Calendário do NIST em resumo",
    nist_points: [
        "FIPS 203 (ML-KEM), FIPS 204 (ML-DSA) e FIPS 205 (SLH-DSA) são padrões finais desde agosto de 2024. ML-KEM-768 é o padrão recomendado para estabelecimento de chaves.",
        "NIST IR 8547 (final): RSA, ECDSA, EdDSA e Diffie-Hellman de corpo finito e de curvas elípticas com 112 bits de segurança ou mais ficam obsoletos depois de 2030 e proibidos depois de 2035.",
        "A troca de chaves híbrida (por exemplo X25519MLKEM768 no TLS 1.3) é o caminho de transição: continua segura se qualquer um dos componentes resistir (SP 800-227, SP 800-56C).",
        "O estabelecimento de chaves vem primeiro, porque o tráfego gravado hoje pode ser decifrado quando existir um computador quântico. As assinaturas vêm depois.",
    ],
    footer: "Gerado pelo Scoras PQC {version}, ferramenta de código aberto da {vendor}. {url}",
    scan_title: "Relatório de varredura do Scoras PQC",
    target: "Alvo",
    files_scanned: "Arquivos lidos",
    files_skipped: "Arquivos pulados (binários, grandes demais ou ilegíveis)",
    files_ignored: "Arquivos excluídos pelo arquivo de ignore",
    findings_ignored: "Achados suprimidos pelo arquivo de ignore",
    gitignore: ".gitignore",
    gitignore_states: [
        "aplicado (repositório Git)",
        "sem repositório Git, não se aplica",
        "não aplicado (--no-gitignore)",
    ],
    config: "Arquivo de configuração",
    none: "nenhum",
    findings_suppressed_in_code: "Achados suprimidos no código",
    baseline: "Linha de base",
    baseline_value: "{file}: {known} achado(s) conhecido(s) deixado(s) de fora; {missing} entrada(s) que não aparece(m) mais",
    suppressions_heading: "Suprimidos no código",
    suppressions_note: "Comentários `scoras-pqc: ignore[...]` no código. Cada um exige um motivo; um comentário vencido ou recusado não suprime nada, e os seus achados aparecem acima. Achados suprimidos não contam para o --fail-on.",
    rules: "Regras",
    reason: "Motivo",
    until: "Até",
    status: "Situação",
    suppression_states: ["ativa", "vencida", "recusada"],
    no_findings: "Nenhum achado com os padrões atuais. Isso não prova ausência.",
    tls_title: "Relatório TLS do Scoras PQC",
    endpoints: "Endpoints",
    reachable: "Alcançados",
    hybrid: "Híbrido pós-quântico",
    rounds: "Rodadas por endpoint",
    groups_offered: "Grupos oferecidos, em ordem",
    tls_method: "Um endpoint conta como híbrido só quando todas as rodadas com sucesso negociaram um grupo híbrido pós-quântico. A sonda faz apenas o handshake TLS e não envia dados de aplicação; a retomada de sessão fica desligada, então cada rodada é um handshake completo.",
    readiness_heading: "Prontidão por categoria",
    share: "Fração",
    pq_certificates: "Certificados PQ",
    endpoint: "Endpoint",
    key_exchange: "Troca de chaves",
    tls_version: "TLS",
    cert_key: "Chave do certificado",
    cert_signature: "Assinatura",
    expires_days: "Vence em (dias)",
    error: "Erro",
    yes: "sim",
    no: "não",
    partial: "parcial ({h} de {n})",
    unreachable: "inacessível",
    cert_note: "Assinaturas pós-quânticas em certificados ainda não estão amplamente disponíveis na Web PKI pública, então certificados clássicos são o esperado hoje. A troca de chaves vem primeiro; planeje a migração dos certificados (FIPS 204, FIPS 205) em seguida.",
    svg_title: "Troca de chaves híbrida pós-quântica por categoria",
    svg_subtitle: "Endpoints que negociaram um grupo híbrido em todas as rodadas com sucesso, entre os alcançados",
    svg_bar: "{h} de {r}",
    svg_none: "nenhum endpoint alcançado",
    console_findings: "{n} achado(s): alta {high}, média {medium}, baixa {low}, info {info}",
    console_production: "{inside} em código de produção; {outside} fora dele (teste, terceiros, gerado, documentação, exemplo), fora do gate por padrão",
    console_assets: "{n} algoritmo(s): {vulnerable} vulneráveis ao quântico, {weakened} enfraquecidos, {hybrid} híbridos, {safe} pós-quânticos, {other} outros",
    console_top: "Prioridades (código de produção)",
    console_scan: "{scanned} arquivos lidos, {skipped} pulados, {ignored} excluídos pelo arquivo de ignore; {findings} achados ({suppressed} suprimidos) em {secs}s",
    console_tls: "{endpoints} endpoints, {reachable} alcançados, {hybrid} com híbrido pós-quântico, em {secs}s",
    console_written: "Relatórios gravados:",
    console_more: "... mais {n} no relatório",
    console_fail: "{n} achado(s) no nível {level} ou acima (--fail-on): saindo com status 1",
    console_not_gated: "mais {n} achado(s) no nível {level} ou acima estão fora do código de produção e não contam para o gate (--fail-on-all-contexts os conta)",
    console_tls_all_failed: "nenhum dos {n} endpoint(s) pôde ser alcançado: saindo com status 2",
    console_tls_start: "endpoints: {n} · rodadas: {r}",
    ssh_title: "Relatório SSH do Scoras PQC",
    ssh_method: "A sonda lê a string de identificação do servidor e as listas de nomes da inicialização da troca de chaves (SSH_MSG_KEXINIT, RFC 4253 seção 7.1) e fecha a conexão. Não inicia troca de chaves nem autentica; o único dado que envia é a própria string de identificação. Um endpoint conta como híbrido quando a lista de troca de chaves tem um método híbrido pós-quântico. Isso é o que o servidor oferece: se uma sessão o usa depende do cliente.",
    ssh_software: "Software",
    ssh_preferred: "Primeira troca de chaves oferecida",
    ssh_host_keys: "Algoritmos de chave de host",
    ssh_ciphers: "Cifras",
    console_ssh: "{endpoints} endpoints, {reachable} alcançados, {hybrid} oferecendo troca de chaves híbrida pós-quântica, em {secs}s",
    console_ssh_all_failed: "nenhum dos {n} endpoint(s) pôde ser alcançado: saindo com status 2",
    console_ssh_start: "endpoints: {n}",
    policy_heading: "Perfis de política",
    policy_note: "Cada perfil é avaliado pelas datas de transição que as suas fontes oficiais publicam, na data indicada. Um resultado diz o que a fonte fixa para um algoritmo; não é declaração de conformidade, certificação nem auditoria.",
    policy_profile: "Perfil",
    policy_as_of: "Em",
    policy_evaluated: "Avaliados",
    policy_allowed: "Permitidos",
    policy_deprecated: "Depreciados",
    policy_disallowed: "Proibidos",
    policy_not_evaluated: "Não avaliados",
    policy_sources: "Fontes",
    policy_not_met_statement: "{algorithm} não atende ao perfil {profile} em {date}, segundo {source}",
    policy_allowed_statement: "{algorithm} não tem restrição no perfil {profile} em {today}; é depreciado a partir de {date}, segundo {source}. Isto não é declaração de conformidade",
    certcmd_title: "Relatório de certificados e chaves do Scoras PQC",
    certcmd_certificate: "certificado X.509",
    certcmd_request: "pedido de certificado (PKCS #10)",
    certcmd_public_key: "chave pública",
    certcmd_private_key: "chave privada",
    certcmd_encrypted_private_key: "chave privada cifrada",
    certcmd_subject: "titular",
    certcmd_issuer: "emissor",
    certcmd_serial: "série",
    certcmd_key: "chave",
    certcmd_signature: "assinatura",
    certcmd_kid: "ID da chave",
    certcmd_validity: "validade",
    certcmd_range: "{from} a {to}",
    certcmd_expires_in: "vence em {days} dias",
    certcmd_expired: "venceu há {days} dias",
    certcmd_not_yet_valid: "ainda não vale",
    certcmd_deadline: "prazo",
    certcmd_past_deprecated: "vale depois de {year}, quando a {source} descontinua o algoritmo",
    certcmd_past_disallowed: "vale depois de {year}, quando a {source} proíbe o algoritmo",
    certcmd_unclassified: "algoritmo não classificado",
    certcmd_nothing: "nenhuma chave ou certificado encontrado",
    console_cert: "{files} arquivo(s) lido(s), {items} chave(s) e certificado(s), {findings} achado(s) em {secs}s",
    report_title: "Relatório consolidado do Scoras PQC",
    report_inputs: "Entradas",
    report_file: "Arquivo",
    report_kind: "Tipo",
    report_skipped: "Ignorados",
    report_reason: "Motivo",
    report_note: "Reunido a partir dos arquivos JSON que execuções anteriores de `scan`, `tls` e `cert` gravaram. Nada foi varrido nem sondado para este relatório; cada achado está como a sua execução o relatou, e a data de geração é a mais recente das entradas.",
    report_same_root: "{files} têm a mesma raiz, `{root}`. Todos contam, porque a raiz não diz se são alvos diferentes. Se forem execuções sobre o mesmo alvo, os achados dele são contados uma vez por execução: deixe só o arquivo mais recente.",
    report_superseded: "{n} endpoint(s) de {file} não estão neste relatório: uma entrada posterior os mediu de novo.",
    console_report: "{inputs} arquivo(s) de entrada, {skipped} ignorado(s), {findings} achado(s), {endpoints} endpoint(s)",
    disclaimer_short: "Detecção por padrões, com falsos positivos; não é certificação nem auditoria.",
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn locale_mapping() {
        assert_eq!(Lang::from_locale("pt_BR.UTF-8"), Lang::Pt);
        assert_eq!(Lang::from_locale("PT"), Lang::Pt);
        assert_eq!(Lang::from_locale("en_US.UTF-8"), Lang::En);
        assert_eq!(Lang::from_locale("C"), Lang::En);
        assert_eq!(Lang::from_locale("C.UTF-8"), Lang::En);
    }

    #[test]
    fn cert_messages_have_the_same_placeholders() {
        fn names(t: &str) -> Vec<&str> {
            let mut v: Vec<&str> = t
                .split('{')
                .skip(1)
                .filter_map(|p| p.split_once('}').map(|(n, _)| n))
                .collect();
            v.sort_unstable();
            v
        }
        for (en, pt) in [
            (EN.certcmd_range, PT.certcmd_range),
            (EN.certcmd_expires_in, PT.certcmd_expires_in),
            (EN.certcmd_expired, PT.certcmd_expired),
            (EN.certcmd_past_deprecated, PT.certcmd_past_deprecated),
            (EN.certcmd_past_disallowed, PT.certcmd_past_disallowed),
            (EN.console_cert, PT.console_cert),
            (EN.console_report, PT.console_report),
            (EN.report_same_root, PT.report_same_root),
            (EN.report_superseded, PT.report_superseded),
        ] {
            assert_eq!(names(en), names(pt), "{en}");
        }
    }

    #[test]
    fn fill_placeholders() {
        assert_eq!(fill("{h} of {r}", &[("h", &3), ("r", &5)]), "3 of 5");
        assert_eq!(messages(Lang::Pt).yes, "sim");
    }

    #[test]
    fn explicit_wins() {
        assert_eq!(Lang::resolve(Some(Lang::Pt)), Lang::Pt);
        assert_eq!(Lang::resolve(Some(Lang::En)), Lang::En);
    }
}
