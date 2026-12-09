// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Scoras Tecnologia Digital LTDA

//! Rule catalog: the single source of truth for every rule's category,
//! severity, CWE, standards references, title and remediation (English and
//! Portuguese). Detection logic lives in `scan` and `tls`; this module only
//! describes what a finding means and how to act on it.

use crate::i18n::Lang;
use crate::model::{
    Category, ClassicalStatus, Confidence, CryptoAsset, Deadline, Detection, Finding, Primitive,
    QuantumStatus, Severity,
};

/// A short text in every supported language.
#[derive(Debug, Clone, Copy)]
pub struct Text {
    pub en: &'static str,
    pub pt: &'static str,
}

impl Text {
    pub fn get(&self, lang: Lang) -> &'static str {
        match lang {
            Lang::En => self.en,
            Lang::Pt => self.pt,
        }
    }
}

/// A standards document a rule relies on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Reference {
    pub name: &'static str,
    pub url: &'static str,
}

/// NIST and related references used by the catalog. Every URL was checked
/// against csrc.nist.gov when the catalog was last revised (December 2026).
pub mod refs {
    use super::Reference;

    pub const FIPS_203: Reference = Reference {
        name: "NIST FIPS 203 (ML-KEM)",
        url: "https://csrc.nist.gov/pubs/fips/203/final",
    };
    pub const FIPS_204: Reference = Reference {
        name: "NIST FIPS 204 (ML-DSA)",
        url: "https://csrc.nist.gov/pubs/fips/204/final",
    };
    pub const FIPS_205: Reference = Reference {
        name: "NIST FIPS 205 (SLH-DSA)",
        url: "https://csrc.nist.gov/pubs/fips/205/final",
    };
    pub const IR_8547: Reference = Reference {
        name: "NIST IR 8547 (transition to PQC standards)",
        url: "https://csrc.nist.gov/pubs/ir/8547/final",
    };
    pub const SP_800_227: Reference = Reference {
        name: "NIST SP 800-227 (KEM recommendations)",
        url: "https://csrc.nist.gov/pubs/sp/800/227/final",
    };
    pub const SP_800_56C: Reference = Reference {
        name: "NIST SP 800-56C Rev. 2 (key derivation, hybrid combiners)",
        url: "https://csrc.nist.gov/pubs/sp/800/56/c/r2/final",
    };
    pub const SP_800_208: Reference = Reference {
        name: "NIST SP 800-208 (LMS/XMSS)",
        url: "https://csrc.nist.gov/pubs/sp/800/208/final",
    };
    pub const SP_800_131A: Reference = Reference {
        name: "NIST SP 800-131A Rev. 2 (algorithm transitions)",
        url: "https://csrc.nist.gov/pubs/sp/800/131/a/r2/final",
    };
    pub const SP_800_131A_R3: Reference = Reference {
        name: "NIST SP 800-131A Rev. 3, initial public draft",
        url: "https://csrc.nist.gov/pubs/sp/800/131/a/r3/ipd",
    };
    pub const SP_800_57: Reference = Reference {
        name: "NIST SP 800-57 Part 1 Rev. 5 (key management)",
        url: "https://csrc.nist.gov/pubs/sp/800/57/pt1/r5/final",
    };
    pub const SP_800_90A: Reference = Reference {
        name: "NIST SP 800-90A Rev. 1 (DRBGs)",
        url: "https://csrc.nist.gov/pubs/sp/800/90/a/r1/final",
    };
    pub const SP_800_38A: Reference = Reference {
        name: "NIST SP 800-38A (block cipher modes)",
        url: "https://csrc.nist.gov/pubs/sp/800/38/a/final",
    };
    pub const SP_800_38D: Reference = Reference {
        name: "NIST SP 800-38D (GCM)",
        url: "https://csrc.nist.gov/pubs/sp/800/38/d/final",
    };
    pub const SP_800_52: Reference = Reference {
        name: "NIST SP 800-52 Rev. 2 (TLS)",
        url: "https://csrc.nist.gov/pubs/sp/800/52/r2/final",
    };
    pub const RFC_4253: Reference = Reference {
        name: "RFC 4253 (SSH transport layer protocol)",
        url: "https://www.rfc-editor.org/rfc/rfc4253.html",
    };
    pub const RFC_9941: Reference = Reference {
        name: "RFC 9941 (SSH key exchange sntrup761x25519-sha512)",
        url: "https://www.rfc-editor.org/rfc/rfc9941.html",
    };
    pub const RFC_10042: Reference = Reference {
        name: "RFC 10042 (SSH hybrid key exchange with ML-KEM)",
        url: "https://www.rfc-editor.org/rfc/rfc10042.html",
    };
    pub const SP_800_232: Reference = Reference {
        name: "NIST SP 800-232 (Ascon)",
        url: "https://csrc.nist.gov/pubs/sp/800/232/final",
    };
}

/// A transition date set by a standard, as stored in the catalog.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RuleDeadline {
    pub deprecated_after: u16,
    pub disallowed_after: u16,
    pub source: &'static str,
}

/// NIST IR 8547 (final, October 2026), Tables 2 and 4: RSA, ECDSA, EdDSA and
/// finite-field and elliptic-curve Diffie-Hellman at 112-bit security or more
/// are deprecated after 2030 and disallowed after 2035.
pub const IR_8547_DATES: RuleDeadline = RuleDeadline {
    deprecated_after: 2030,
    disallowed_after: 2035,
    source: "NIST IR 8547",
};

/// Everything a report needs to explain one rule.
#[derive(Debug)]
pub struct RuleMeta {
    pub id: &'static str,
    pub category: Category,
    pub severity: Severity,
    pub cwe: Option<&'static str>,
    pub title: Text,
    pub remediation: Text,
    pub references: &'static [Reference],
    /// Rule family, `domain.topic`; domains are `pqc`, `secret`, `hygiene`
    /// and `transport`.
    pub family: &'static str,
    /// Confidence of the detection method (see `Confidence`).
    pub confidence: Confidence,
    pub detection: Detection,
    /// What the finding is about; `None` when the rule is not about one asset.
    pub primitive: Option<Primitive>,
    /// The algorithm, when the rule is about a single one.
    pub algorithm: Option<&'static str>,
    /// Quantum standing shared by everything the rule matches; `None` when it
    /// does not apply or varies within the rule.
    pub quantum: Option<QuantumStatus>,
    /// Classical standing shared by everything the rule matches; `None` when
    /// it depends on parameters the pattern cannot see (key size, curve).
    pub classical: Option<ClassicalStatus>,
    /// Short recommended replacement, for cryptographic assets.
    pub replacement: Option<Text>,
    pub deadline: Option<RuleDeadline>,
}

impl RuleMeta {
    /// True for rules about key establishment, the first target of
    /// "harvest now, decrypt later". Used to order findings.
    pub fn is_key_establishment(&self) -> bool {
        self.family == "pqc.key-establishment"
    }

    /// A finding of this rule with no location yet, classified from the
    /// catalog. Detectors add the location and anything they learn (context,
    /// algorithm).
    pub fn finding(&self, evidence: String) -> Finding {
        let mut f = Finding::new(self.id, self.category, self.severity, evidence);
        f.family = self.family.to_string();
        f.confidence = self.confidence;
        f.detection = self.detection;
        f.asset = self.primitive.map(|primitive| CryptoAsset {
            primitive,
            algorithm: self.algorithm.map(str::to_string),
            parameter: None,
        });
        f.quantum_status = self.quantum;
        f.classical_status = self.classical;
        f.replacement = self.replacement.map(|t| t.en.to_string());
        f.deadline = self.deadline.map(|d| Deadline {
            deprecated_after: d.deprecated_after,
            disallowed_after: d.disallowed_after,
            source: d.source.to_string(),
        });
        f
    }
}

use refs::*;

/// Every rule, scan and TLS.
pub static RULES: &[RuleMeta] = &[
    // ---------------------------------------------------------------- quantum
    RuleMeta {
        id: "rsa",
        category: Category::QuantumVulnerable,
        severity: Severity::High,
        cwe: Some("CWE-327"),
        title: Text {
            en: "RSA key generation, encryption or key transport",
            pt: "RSA: geração de chave, cifragem ou transporte de chave",
        },
        remediation: Text {
            en: "RSA is broken by Shor's algorithm. NIST IR 8547 deprecates RSA after 2030 and disallows it after 2035. For key establishment, move to ML-KEM-768 (FIPS 203), first as a hybrid with X25519 where the protocol supports it; for signatures, plan ML-DSA (FIPS 204) or SLH-DSA (FIPS 205). Start with data that must stay confidential beyond 2030 (harvest now, decrypt later).",
            pt: "O RSA é quebrado pelo algoritmo de Shor. O NIST IR 8547 o torna deprecated após 2030 e proibido após 2035. Para estabelecimento de chaves, migre para ML-KEM-768 (FIPS 203), primeiro em modo híbrido com X25519 onde o protocolo permitir; para assinaturas, planeje ML-DSA (FIPS 204) ou SLH-DSA (FIPS 205). Comece pelos dados que precisam ficar sigilosos além de 2030 (coletar agora, decifrar depois).",
        },
        references: &[IR_8547, FIPS_203, FIPS_204, SP_800_227],
        family: "pqc.key-establishment",
        confidence: Confidence::Medium,
        detection: Detection::Pattern,
        primitive: Some(Primitive::KeyEstablishment),
        algorithm: Some("RSA"),
        quantum: Some(QuantumStatus::Vulnerable),
        classical: None,
        replacement: Some(Text {
            en: "ML-KEM-768 (FIPS 203) for key establishment; ML-DSA-65 (FIPS 204) for signatures",
            pt: "ML-KEM-768 (FIPS 203) para estabelecimento de chaves; ML-DSA-65 (FIPS 204) para assinaturas",
        }),
        deadline: Some(IR_8547_DATES),
    },
    RuleMeta {
        id: "ecdh-dh",
        category: Category::QuantumVulnerable,
        severity: Severity::High,
        cwe: Some("CWE-327"),
        title: Text {
            en: "Classic key agreement (ECDH, X25519, X448, DH)",
            pt: "Acordo de chaves clássico (ECDH, X25519, X448, DH)",
        },
        remediation: Text {
            en: "Elliptic-curve and finite-field Diffie-Hellman are broken by Shor's algorithm, and traffic recorded today can be decrypted later. NIST IR 8547 deprecates them after 2030 and disallows them after 2035. Adopt the hybrid X25519MLKEM768 (ML-KEM-768 from FIPS 203 combined with X25519) in TLS 1.3, and mlkem768x25519-sha256 in SSH; move to pure ML-KEM where policy requires it. Hybrid combiners are covered by SP 800-227 and SP 800-56C.",
            pt: "O Diffie-Hellman de curvas elípticas e de corpo finito é quebrado pelo algoritmo de Shor, e o tráfego gravado hoje pode ser decifrado depois. O NIST IR 8547 os torna deprecated após 2030 e proibidos após 2035. Adote o híbrido X25519MLKEM768 (ML-KEM-768 do FIPS 203 combinado com X25519) no TLS 1.3 e mlkem768x25519-sha256 no SSH; passe para ML-KEM puro onde a política exigir. Combinadores híbridos estão no SP 800-227 e no SP 800-56C.",
        },
        references: &[IR_8547, FIPS_203, SP_800_227, SP_800_56C],
        family: "pqc.key-establishment",
        confidence: Confidence::Medium,
        detection: Detection::Pattern,
        primitive: Some(Primitive::KeyEstablishment),
        algorithm: None,
        quantum: Some(QuantumStatus::Vulnerable),
        classical: None,
        replacement: Some(Text {
            en: "X25519MLKEM768 (hybrid) now; ML-KEM-768 (FIPS 203) where policy requires pure post-quantum",
            pt: "X25519MLKEM768 (híbrido) agora; ML-KEM-768 (FIPS 203) onde a política exigir pós-quântico puro",
        }),
        deadline: Some(IR_8547_DATES),
    },
    RuleMeta {
        id: "ecdsa-eddsa-dsa",
        category: Category::QuantumVulnerable,
        severity: Severity::Medium,
        cwe: Some("CWE-327"),
        title: Text {
            en: "Classic digital signature (ECDSA, EdDSA, DSA, RSA signatures, ECC curves)",
            pt: "Assinatura digital clássica (ECDSA, EdDSA, DSA, assinaturas RSA, curvas ECC)",
        },
        remediation: Text {
            en: "Quantum-vulnerable signatures can be forged once a cryptographically relevant quantum computer exists. Past signatures are not exposed retroactively, so this ranks below key establishment. NIST IR 8547 deprecates ECDSA, EdDSA and RSA signatures after 2030 and disallows them after 2035; DSA signature generation is already disallowed. Plan ML-DSA (FIPS 204) as the general-purpose replacement, SLH-DSA (FIPS 205) for conservative long-lived roots, and LMS/XMSS (SP 800-208) for firmware signing.",
            pt: "Assinaturas vulneráveis ao quântico podem ser forjadas quando existir um computador quântico criptograficamente relevante. Assinaturas passadas não ficam expostas retroativamente, por isso a prioridade é menor que a do estabelecimento de chaves. O NIST IR 8547 torna ECDSA, EdDSA e assinaturas RSA deprecated após 2030 e proibidos após 2035; a geração de assinaturas DSA já é proibida. Planeje ML-DSA (FIPS 204) como substituto geral, SLH-DSA (FIPS 205) para raízes de longa duração e LMS/XMSS (SP 800-208) para assinatura de firmware.",
        },
        references: &[IR_8547, FIPS_204, FIPS_205, SP_800_208],
        family: "pqc.signature",
        confidence: Confidence::Medium,
        detection: Detection::Pattern,
        primitive: Some(Primitive::Signature),
        algorithm: None,
        quantum: Some(QuantumStatus::Vulnerable),
        classical: None,
        replacement: Some(Text {
            en: "ML-DSA-65 (FIPS 204); SLH-DSA (FIPS 205) for long-lived roots",
            pt: "ML-DSA-65 (FIPS 204); SLH-DSA (FIPS 205) para raízes de longa duração",
        }),
        deadline: Some(IR_8547_DATES),
    },
    RuleMeta {
        id: "classical-certificate",
        category: Category::QuantumVulnerable,
        severity: Severity::Medium,
        cwe: Some("CWE-327"),
        title: Text {
            en: "Certificate or certificate request with a quantum-vulnerable key or signature",
            pt: "Certificado ou pedido de certificado com chave ou assinatura vulnerável ao quântico",
        },
        remediation: Text {
            en: "The certificate's key or the signature on it uses RSA, elliptic curves or DSA, which a cryptographically relevant quantum computer breaks: certificates could then be forged. NIST IR 8547 deprecates these algorithms after 2030 and disallows them after 2035, so a certificate valid beyond those dates has to be replaced before it expires; the finding gives its expiry date. Find where the certificate is used, keep validity periods short, and plan reissue with ML-DSA (FIPS 204) as the clients and the certificate authority add support.",
            pt: "A chave do certificado ou a assinatura sobre ele usa RSA, curvas elípticas ou DSA, que um computador quântico criptograficamente relevante quebra: certificados poderiam então ser forjados. O NIST IR 8547 torna esses algoritmos deprecated após 2030 e proibidos após 2035, então um certificado válido além dessas datas precisa ser trocado antes de expirar; o achado informa a data de expiração. Descubra onde o certificado é usado, mantenha prazos de validade curtos e planeje a reemissão com ML-DSA (FIPS 204) conforme os clientes e a autoridade certificadora ganharem suporte.",
        },
        references: &[IR_8547, FIPS_204, FIPS_205],
        family: "pqc.certificate",
        confidence: Confidence::High,
        detection: Detection::Parsed,
        primitive: Some(Primitive::Signature),
        algorithm: None,
        quantum: Some(QuantumStatus::Vulnerable),
        classical: None,
        replacement: Some(Text {
            en: "ML-DSA-65 certificate (FIPS 204); SLH-DSA (FIPS 205) for long-lived roots",
            pt: "Certificado ML-DSA-65 (FIPS 204); SLH-DSA (FIPS 205) para raízes de longa duração",
        }),
        deadline: Some(IR_8547_DATES),
    },
    RuleMeta {
        id: "classical-public-key",
        category: Category::QuantumVulnerable,
        severity: Severity::Medium,
        cwe: Some("CWE-327"),
        title: Text {
            en: "Quantum-vulnerable public key in a file",
            pt: "Chave pública vulnerável ao quântico em arquivo",
        },
        remediation: Text {
            en: "The file holds an RSA, elliptic-curve, DSA or Diffie-Hellman public key (PEM, DER, JSON Web Key or OpenSSH). A cryptographically relevant quantum computer could derive the private key from it, then forge signatures or, for a key used in key establishment, decrypt recorded traffic. NIST IR 8547 deprecates these algorithms after 2030 and disallows them after 2035. Find what the key protects and plan its replacement: ML-DSA (FIPS 204) for signatures, ML-KEM (FIPS 203) for key establishment.",
            pt: "O arquivo contém uma chave pública RSA, de curva elíptica, DSA ou Diffie-Hellman (PEM, DER, JSON Web Key ou OpenSSH). Um computador quântico criptograficamente relevante poderia derivar dela a chave privada e então forjar assinaturas ou, se a chave serve ao estabelecimento de chaves, decifrar tráfego gravado. O NIST IR 8547 torna esses algoritmos deprecated após 2030 e proibidos após 2035. Descubra o que a chave protege e planeje a troca: ML-DSA (FIPS 204) para assinaturas, ML-KEM (FIPS 203) para estabelecimento de chaves.",
        },
        references: &[IR_8547, FIPS_203, FIPS_204],
        family: "pqc.public-key",
        confidence: Confidence::High,
        detection: Detection::Parsed,
        primitive: Some(Primitive::Signature),
        algorithm: None,
        quantum: Some(QuantumStatus::Vulnerable),
        classical: None,
        replacement: Some(Text {
            en: "ML-DSA-65 (FIPS 204) for signatures; ML-KEM-768 (FIPS 203) for key establishment",
            pt: "ML-DSA-65 (FIPS 204) para assinaturas; ML-KEM-768 (FIPS 203) para estabelecimento de chaves",
        }),
        deadline: Some(IR_8547_DATES),
    },
    // ---------------------------------------------------------------- secrets
    RuleMeta {
        id: "private-key-block",
        category: Category::Secret,
        severity: Severity::High,
        cwe: Some("CWE-321"),
        title: Text {
            en: "Private key in source, configuration or a key file",
            pt: "Chave privada no código, na configuração ou em arquivo de chave",
        },
        remediation: Text {
            en: "Remove the key from the repository and rotate it: it remains in the version history and must be treated as compromised. Load keys at runtime from a secrets manager, KMS or HSM (NIST SP 800-57 Part 1).",
            pt: "Remova a chave do repositório e faça a rotação: ela continua no histórico de versões e deve ser tratada como comprometida. Carregue chaves em tempo de execução a partir de um cofre de segredos, KMS ou HSM (NIST SP 800-57 Parte 1).",
        },
        references: &[SP_800_57],
        family: "secret.private-key",
        confidence: Confidence::Medium,
        detection: Detection::Pattern,
        primitive: Some(Primitive::PrivateKey),
        algorithm: None,
        quantum: None,
        classical: None,
        replacement: None,
        deadline: None,
    },
    RuleMeta {
        id: "aws-access-key-id",
        category: Category::Secret,
        severity: Severity::High,
        cwe: Some("CWE-798"),
        title: Text {
            en: "AWS access key ID",
            pt: "ID de chave de acesso da AWS",
        },
        remediation: Text {
            en: "Deactivate and rotate the key in IAM, then remove it from the code and its history. Prefer short-lived credentials (IAM roles, OIDC federation) over static keys.",
            pt: "Desative e faça a rotação da chave no IAM e depois remova-a do código e do histórico. Prefira credenciais de curta duração (papéis IAM, federação OIDC) a chaves estáticas.",
        },
        references: &[SP_800_57],
        family: "secret.credential",
        confidence: Confidence::Medium,
        detection: Detection::Pattern,
        primitive: Some(Primitive::Credential),
        algorithm: None,
        quantum: None,
        classical: None,
        replacement: None,
        deadline: None,
    },
    RuleMeta {
        id: "secret-in-config",
        category: Category::Secret,
        severity: Severity::High,
        cwe: Some("CWE-798"),
        title: Text {
            en: "Credential in a configuration file (including MCP server configs)",
            pt: "Credencial em arquivo de configuração (inclusive de servidores MCP)",
        },
        remediation: Text {
            en: "Reference the value from an environment variable or a secrets manager instead of writing it in the file, and rotate the exposed credential.",
            pt: "Referencie o valor a partir de uma variável de ambiente ou de um cofre de segredos em vez de escrevê-lo no arquivo, e faça a rotação da credencial exposta.",
        },
        references: &[SP_800_57],
        family: "secret.credential",
        confidence: Confidence::Medium,
        detection: Detection::Pattern,
        primitive: Some(Primitive::Credential),
        algorithm: None,
        quantum: None,
        classical: None,
        replacement: None,
        deadline: None,
    },
    RuleMeta {
        id: "hardcoded-secret",
        category: Category::Secret,
        severity: Severity::High,
        cwe: Some("CWE-798"),
        title: Text {
            en: "Hard-coded password, token or API key",
            pt: "Senha, token ou chave de API fixos no código",
        },
        remediation: Text {
            en: "Move the value out of the source (environment variable, secrets manager), rotate it, and purge it from the history if the repository was ever shared.",
            pt: "Tire o valor do código (variável de ambiente, cofre de segredos), faça a rotação e remova-o do histórico se o repositório já foi compartilhado.",
        },
        references: &[SP_800_57],
        family: "secret.credential",
        confidence: Confidence::Medium,
        detection: Detection::Pattern,
        primitive: Some(Primitive::Credential),
        algorithm: None,
        quantum: None,
        classical: None,
        replacement: None,
        deadline: None,
    },
    RuleMeta {
        id: "hardcoded-key-or-nonce",
        category: Category::HardcodedKey,
        severity: Severity::High,
        cwe: Some("CWE-321"),
        title: Text {
            en: "Hard-coded key, IV, nonce, salt or seed (hex string)",
            pt: "Chave, IV, nonce, salt ou seed fixos no código (hexadecimal)",
        },
        remediation: Text {
            en: "Generate keys with an approved random bit generator (SP 800-90A) and keep them in a KMS or HSM. Never reuse a fixed nonce or IV: with AES-GCM or ChaCha20-Poly1305 a repeated nonce breaks both confidentiality and integrity.",
            pt: "Gere chaves com um gerador aleatório aprovado (SP 800-90A) e guarde-as em KMS ou HSM. Nunca reutilize nonce ou IV fixos: com AES-GCM ou ChaCha20-Poly1305 um nonce repetido quebra a confidencialidade e a integridade.",
        },
        references: &[SP_800_57, SP_800_90A, SP_800_38D],
        family: "secret.key-material",
        confidence: Confidence::Low,
        detection: Detection::Pattern,
        primitive: Some(Primitive::KeyMaterial),
        algorithm: None,
        quantum: None,
        classical: None,
        replacement: None,
        deadline: None,
    },
    RuleMeta {
        id: "hardcoded-key-bytes",
        category: Category::HardcodedKey,
        severity: Severity::High,
        cwe: Some("CWE-321"),
        title: Text {
            en: "Hard-coded key material (byte array)",
            pt: "Material de chave fixo no código (vetor de bytes)",
        },
        remediation: Text {
            en: "Generate keys with an approved random bit generator (SP 800-90A) and keep them in a KMS or HSM. A constant byte array (for example 0xAA repeated) used as a key or nonce gives no security at all.",
            pt: "Gere chaves com um gerador aleatório aprovado (SP 800-90A) e guarde-as em KMS ou HSM. Um vetor de bytes constante (por exemplo 0xAA repetido) usado como chave ou nonce não oferece segurança alguma.",
        },
        references: &[SP_800_57, SP_800_90A],
        family: "secret.key-material",
        confidence: Confidence::Low,
        detection: Detection::Pattern,
        primitive: Some(Primitive::KeyMaterial),
        algorithm: None,
        quantum: None,
        classical: None,
        replacement: None,
        deadline: None,
    },
    // ---------------------------------------------------------------- weak algorithms
    RuleMeta {
        id: "weak-cipher",
        category: Category::WeakAlgorithm,
        severity: Severity::High,
        cwe: Some("CWE-327"),
        title: Text {
            en: "Broken or legacy cipher (RC4, DES, 3DES, Blowfish, RC2)",
            pt: "Cifra quebrada ou legada (RC4, DES, 3DES, Blowfish, RC2)",
        },
        remediation: Text {
            en: "Replace with AES-256-GCM or ChaCha20-Poly1305 (Ascon-AEAD128 from SP 800-232 on constrained devices). TDEA (3DES) encryption has been disallowed by NIST since 2024; DES, RC4, RC2 and Blowfish are not approved. AES-256 also keeps a comfortable margin against Grover's algorithm.",
            pt: "Substitua por AES-256-GCM ou ChaCha20-Poly1305 (Ascon-AEAD128, do SP 800-232, em dispositivos restritos). A cifragem com TDEA (3DES) é proibida pelo NIST desde 2024; DES, RC4, RC2 e Blowfish não são aprovados. O AES-256 também mantém margem confortável contra o algoritmo de Grover.",
        },
        references: &[SP_800_131A, SP_800_38D, SP_800_232],
        family: "hygiene.cipher",
        confidence: Confidence::Medium,
        detection: Detection::Pattern,
        primitive: Some(Primitive::Cipher),
        algorithm: None,
        quantum: Some(QuantumStatus::Weakened),
        classical: Some(ClassicalStatus::Broken),
        replacement: Some(Text {
            en: "AES-256-GCM or ChaCha20-Poly1305",
            pt: "AES-256-GCM ou ChaCha20-Poly1305",
        }),
        deadline: None,
    },
    RuleMeta {
        id: "ecb-mode",
        category: Category::WeakAlgorithm,
        severity: Severity::High,
        cwe: Some("CWE-327"),
        title: Text {
            en: "ECB mode of operation",
            pt: "Modo de operação ECB",
        },
        remediation: Text {
            en: "ECB leaks plaintext patterns. Use an AEAD mode such as AES-GCM (SP 800-38D) or ChaCha20-Poly1305. SP 800-131A Rev. 3 (draft) proposes disallowing ECB for data encryption.",
            pt: "O ECB vaza padrões do texto claro. Use um modo AEAD como AES-GCM (SP 800-38D) ou ChaCha20-Poly1305. O SP 800-131A Rev. 3 (rascunho) propõe proibir o ECB para cifragem de dados.",
        },
        references: &[SP_800_38A, SP_800_38D, SP_800_131A_R3],
        family: "hygiene.mode",
        confidence: Confidence::Medium,
        detection: Detection::Pattern,
        primitive: Some(Primitive::CipherMode),
        algorithm: Some("ECB"),
        quantum: None,
        classical: Some(ClassicalStatus::Broken),
        replacement: Some(Text {
            en: "An AEAD: AES-256-GCM or ChaCha20-Poly1305",
            pt: "Um AEAD: AES-256-GCM ou ChaCha20-Poly1305",
        }),
        deadline: None,
    },
    RuleMeta {
        id: "weak-hash",
        category: Category::WeakAlgorithm,
        severity: Severity::Medium,
        cwe: Some("CWE-328"),
        title: Text {
            en: "Weak hash function (MD5, MD4, SHA-1)",
            pt: "Função de hash fraca (MD5, MD4, SHA-1)",
        },
        remediation: Text {
            en: "Use SHA-256/384/512 or SHA-3 for security purposes, and a password KDF (PBKDF2, scrypt, Argon2) for passwords. SHA-1 is already disallowed for digital signature generation; SP 800-131A Rev. 3 (draft) proposes ending every SHA-1 use after 2030. A line that shows a non-security use (checksum, ETag, cache key, usedforsecurity=False) is reported at info severity with usage non-security; HMAC, Git object ids and digest values written down are not reported.",
            pt: "Use SHA-256/384/512 ou SHA-3 para fins de segurança e um KDF de senhas (PBKDF2, scrypt, Argon2) para senhas. O SHA-1 já é proibido para geração de assinaturas digitais; o SP 800-131A Rev. 3 (rascunho) propõe encerrar todo uso de SHA-1 após 2030. Uma linha que mostra uso sem fim de segurança (checksum, ETag, chave de cache, usedforsecurity=False) aparece com severidade info e usage non-security; HMAC, ids de objeto do Git e valores de digest anotados não são reportados.",
        },
        references: &[SP_800_131A, SP_800_131A_R3],
        family: "hygiene.hash",
        confidence: Confidence::Medium,
        detection: Detection::Pattern,
        primitive: Some(Primitive::Hash),
        algorithm: None,
        quantum: Some(QuantumStatus::Weakened),
        classical: Some(ClassicalStatus::Broken),
        replacement: Some(Text {
            en: "SHA-256 or stronger (SHA-2, SHA-3); a password KDF for passwords",
            pt: "SHA-256 ou mais forte (SHA-2, SHA-3); um KDF de senha para senhas",
        }),
        deadline: None,
    },
    // ---------------------------------------------------------------- tls config
    RuleMeta {
        id: "tls-verification-disabled",
        category: Category::TlsConfig,
        severity: Severity::High,
        cwe: Some("CWE-295"),
        title: Text {
            en: "TLS certificate verification disabled",
            pt: "Verificação de certificado TLS desligada",
        },
        remediation: Text {
            en: "Re-enable certificate and hostname verification. For internal endpoints, trust a private CA explicitly instead of turning checks off. Without verification a man-in-the-middle is trivial, and any key exchange, classic or post-quantum, becomes meaningless.",
            pt: "Reative a verificação de certificado e de nome do host. Para endpoints internos, confie explicitamente numa CA privada em vez de desligar as verificações. Sem verificação, um ataque man-in-the-middle é trivial e qualquer troca de chaves, clássica ou pós-quântica, perde o sentido.",
        },
        references: &[SP_800_52],
        family: "transport.verification",
        confidence: Confidence::Medium,
        detection: Detection::Pattern,
        primitive: Some(Primitive::Protocol),
        algorithm: None,
        quantum: None,
        classical: None,
        replacement: None,
        deadline: None,
    },
    RuleMeta {
        id: "curl-insecure",
        category: Category::TlsConfig,
        severity: Severity::Medium,
        cwe: Some("CWE-295"),
        title: Text {
            en: "curl without certificate verification (-k / --insecure)",
            pt: "curl sem verificação de certificado (-k / --insecure)",
        },
        remediation: Text {
            en: "Remove -k/--insecure and pass --cacert with the right CA bundle for internal hosts.",
            pt: "Remova -k/--insecure e use --cacert com o pacote de CAs correto para hosts internos.",
        },
        references: &[SP_800_52],
        family: "transport.verification",
        confidence: Confidence::Medium,
        detection: Detection::Pattern,
        primitive: Some(Primitive::Protocol),
        algorithm: None,
        quantum: None,
        classical: None,
        replacement: None,
        deadline: None,
    },
    RuleMeta {
        id: "tls-legacy-version",
        category: Category::TlsConfig,
        severity: Severity::Medium,
        cwe: Some("CWE-326"),
        title: Text {
            en: "Legacy protocol version (SSL 2/3, TLS 1.0/1.1)",
            pt: "Versão de protocolo legada (SSL 2/3, TLS 1.0/1.1)",
        },
        remediation: Text {
            en: "Disable SSL 3.0, TLS 1.0 and TLS 1.1. Require TLS 1.2 at minimum and prefer TLS 1.3: the hybrid post-quantum key exchange X25519MLKEM768 exists only in TLS 1.3. US federal agencies must support TLS 1.3 by January 2, 2030 (OMB M-26-15, cited in NIST IR 8547).",
            pt: "Desative SSL 3.0, TLS 1.0 e TLS 1.1. Exija no mínimo TLS 1.2 e prefira TLS 1.3: a troca de chaves híbrida pós-quântica X25519MLKEM768 só existe no TLS 1.3. Órgãos federais dos EUA devem suportar TLS 1.3 até 2 de janeiro de 2030 (OMB M-26-15, citado no NIST IR 8547).",
        },
        references: &[SP_800_52, IR_8547],
        family: "transport.version",
        confidence: Confidence::Medium,
        detection: Detection::Pattern,
        primitive: Some(Primitive::Protocol),
        algorithm: None,
        quantum: None,
        classical: Some(ClassicalStatus::Deprecated),
        replacement: Some(Text {
            en: "TLS 1.3 (TLS 1.2 at minimum)",
            pt: "TLS 1.3 (no mínimo TLS 1.2)",
        }),
        deadline: None,
    },
    RuleMeta {
        id: "pqc-blocked-by-config",
        category: Category::TlsConfig,
        severity: Severity::Medium,
        cwe: Some("CWE-327"),
        title: Text {
            en: "Key-exchange list pinned to classic groups only",
            pt: "Lista de troca de chaves fixada só em grupos clássicos",
        },
        remediation: Text {
            en: "This setting pins TLS groups or SSH key-exchange algorithms to classic ones, which prevents a hybrid post-quantum handshake even when both sides support it. Put X25519MLKEM768 first for TLS (supported by OpenSSL 3.5+, BoringSSL, rustls and Go 1.24+) or mlkem768x25519-sha256 for SSH (OpenSSH 9.9+), and keep classic groups only as a fallback.",
            pt: "Esta configuração fixa os grupos TLS ou os algoritmos de troca de chaves do SSH em opções clássicas, o que impede um handshake híbrido pós-quântico mesmo quando os dois lados o suportam. Coloque X25519MLKEM768 em primeiro lugar no TLS (suportado por OpenSSL 3.5+, BoringSSL, rustls e Go 1.24+) ou mlkem768x25519-sha256 no SSH (OpenSSH 9.9+), mantendo os grupos clássicos só como alternativa.",
        },
        references: &[IR_8547, FIPS_203, SP_800_227],
        family: "pqc.key-establishment",
        confidence: Confidence::Medium,
        detection: Detection::Pattern,
        primitive: Some(Primitive::KeyEstablishment),
        algorithm: None,
        quantum: Some(QuantumStatus::Vulnerable),
        classical: None,
        replacement: Some(Text {
            en: "X25519MLKEM768 in TLS 1.3 (mlkem768x25519-sha256 in SSH)",
            pt: "X25519MLKEM768 no TLS 1.3 (mlkem768x25519-sha256 no SSH)",
        }),
        deadline: Some(IR_8547_DATES),
    },
    // ---------------------------------------------------------------- randomness
    RuleMeta {
        id: "weak-randomness",
        category: Category::WeakRandomness,
        severity: Severity::Medium,
        cwe: Some("CWE-338"),
        title: Text {
            en: "Non-cryptographic random generator near key material",
            pt: "Gerador aleatório não criptográfico perto de material de chave",
        },
        remediation: Text {
            en: "Use a cryptographically secure generator: secrets or os.urandom (Python), crypto.getRandomValues or crypto.randomBytes (JavaScript), crypto/rand (Go), SecureRandom (Java), OsRng or getrandom (Rust). NIST SP 800-90A specifies approved DRBGs.",
            pt: "Use um gerador criptograficamente seguro: secrets ou os.urandom (Python), crypto.getRandomValues ou crypto.randomBytes (JavaScript), crypto/rand (Go), SecureRandom (Java), OsRng ou getrandom (Rust). O NIST SP 800-90A especifica os DRBGs aprovados.",
        },
        references: &[SP_800_90A],
        family: "hygiene.random",
        confidence: Confidence::Low,
        detection: Detection::Pattern,
        primitive: Some(Primitive::Random),
        algorithm: None,
        quantum: None,
        classical: Some(ClassicalStatus::Broken),
        replacement: Some(Text {
            en: "The operating system CSPRNG (SP 800-90A DRBG)",
            pt: "O CSPRNG do sistema operacional (DRBG do SP 800-90A)",
        }),
        deadline: None,
    },
    // ---------------------------------------------------------------- whole-file
    RuleMeta {
        id: "fake-pqc",
        category: Category::FakePqc,
        severity: Severity::Medium,
        cwe: None,
        title: Text {
            en: "Post-quantum algorithm named but never used",
            pt: "Algoritmo pós-quântico citado, mas nunca usado",
        },
        remediation: Text {
            en: "The file names ML-KEM, ML-DSA, SLH-DSA, FN-DSA, HQC or their predecessors but contains no encapsulation, key generation, signing or hybrid-group call. Confirm that the post-quantum path actually runs (official test vectors, interop with an independent implementation) or correct the claim.",
            pt: "O arquivo cita ML-KEM, ML-DSA, SLH-DSA, FN-DSA, HQC ou seus antecessores, mas não tem chamada de encapsulamento, geração de chave, assinatura ou grupo híbrido. Confirme que o caminho pós-quântico realmente executa (vetores de teste oficiais, interoperabilidade com uma implementação independente) ou corrija a alegação.",
        },
        references: &[FIPS_203, FIPS_204, FIPS_205],
        family: "pqc.claim",
        confidence: Confidence::Low,
        detection: Detection::Pattern,
        primitive: None,
        algorithm: None,
        quantum: None,
        classical: None,
        replacement: None,
        deadline: None,
    },
    RuleMeta {
        id: "cbc-ctr-without-mac",
        category: Category::UnauthenticatedCipher,
        severity: Severity::Medium,
        cwe: Some("CWE-353"),
        title: Text {
            en: "CBC/CTR encryption with no visible authentication",
            pt: "Cifragem CBC/CTR sem autenticação visível",
        },
        remediation: Text {
            en: "Unauthenticated encryption allows tampering and, with CBC, padding-oracle attacks. Prefer an AEAD (AES-GCM, ChaCha20-Poly1305). If CBC or CTR must stay, apply encrypt-then-MAC with HMAC-SHA-256 and verify before decrypting. The MAC may live in another file, so confirm before acting.",
            pt: "Cifragem sem autenticação permite adulteração e, com CBC, ataques de padding oracle. Prefira um AEAD (AES-GCM, ChaCha20-Poly1305). Se CBC ou CTR precisarem ficar, aplique encrypt-then-MAC com HMAC-SHA-256 e verifique antes de decifrar. O MAC pode estar em outro arquivo, então confirme antes de agir.",
        },
        references: &[SP_800_38D, SP_800_38A],
        family: "hygiene.mode",
        confidence: Confidence::Low,
        detection: Detection::Pattern,
        primitive: Some(Primitive::CipherMode),
        algorithm: None,
        quantum: None,
        classical: None,
        replacement: Some(Text {
            en: "An AEAD: AES-256-GCM or ChaCha20-Poly1305",
            pt: "Um AEAD: AES-256-GCM ou ChaCha20-Poly1305",
        }),
        deadline: None,
    },
    // ---------------------------------------------------------------- signals
    RuleMeta {
        id: "pqc-adoption",
        category: Category::PqcSignal,
        severity: Severity::Info,
        cwe: None,
        title: Text {
            en: "Post-quantum or hybrid algorithm in use",
            pt: "Algoritmo pós-quântico ou híbrido em uso",
        },
        remediation: Text {
            en: "Informational. Check the parameter choice: NIST recommends ML-KEM-768 as the default ML-KEM parameter set (NIST IR 8547).",
            pt: "Informativo. Confira a escolha de parâmetros: o NIST recomenda o ML-KEM-768 como conjunto padrão do ML-KEM (NIST IR 8547).",
        },
        references: &[FIPS_203, FIPS_204, IR_8547],
        family: "pqc.adoption",
        confidence: Confidence::Medium,
        detection: Detection::Pattern,
        primitive: None,
        algorithm: None,
        quantum: None,
        classical: None,
        replacement: None,
        deadline: None,
    },
    // ---------------------------------------------------------------- tls probe
    RuleMeta {
        id: "tls-no-hybrid-kex",
        category: Category::QuantumVulnerable,
        severity: Severity::High,
        cwe: Some("CWE-327"),
        title: Text {
            en: "Endpoint negotiated a classic key exchange",
            pt: "Endpoint negociou troca de chaves clássica",
        },
        remediation: Text {
            en: "The client offered X25519MLKEM768 first and the server chose a classic group, so recorded traffic is exposed to harvest-now-decrypt-later. Enable X25519MLKEM768 on the server or on its TLS terminator (CDN, load balancer, reverse proxy) and keep a classic group as fallback for older clients. This is a readiness gap, not an exploitable vulnerability today.",
            pt: "O cliente ofereceu X25519MLKEM768 primeiro e o servidor escolheu um grupo clássico, então o tráfego gravado fica exposto a coletar agora, decifrar depois. Habilite X25519MLKEM768 no servidor ou no terminador TLS (CDN, balanceador, proxy reverso) e mantenha um grupo clássico como alternativa para clientes antigos. É uma lacuna de prontidão, não uma vulnerabilidade explorável hoje.",
        },
        references: &[IR_8547, FIPS_203, SP_800_52],
        family: "pqc.key-establishment",
        confidence: Confidence::High,
        detection: Detection::Network,
        primitive: Some(Primitive::KeyEstablishment),
        algorithm: None,
        quantum: Some(QuantumStatus::Vulnerable),
        classical: None,
        replacement: Some(Text {
            en: "X25519MLKEM768 in TLS 1.3 (mlkem768x25519-sha256 in SSH)",
            pt: "X25519MLKEM768 no TLS 1.3 (mlkem768x25519-sha256 no SSH)",
        }),
        deadline: Some(IR_8547_DATES),
    },
    RuleMeta {
        id: "tls-hybrid-kex",
        category: Category::PqcSignal,
        severity: Severity::Info,
        cwe: None,
        title: Text {
            en: "Endpoint negotiated the hybrid post-quantum key exchange",
            pt: "Endpoint negociou a troca de chaves híbrida pós-quântica",
        },
        remediation: Text {
            en: "Informational: every successful round negotiated X25519MLKEM768. The certificate signature is still classic; post-quantum certificates (ML-DSA) are not yet deployed in the public Web PKI.",
            pt: "Informativo: todas as rodadas com sucesso negociaram X25519MLKEM768. A assinatura do certificado ainda é clássica; certificados pós-quânticos (ML-DSA) ainda não estão implantados na Web PKI pública.",
        },
        references: &[FIPS_203, IR_8547],
        family: "pqc.adoption",
        confidence: Confidence::High,
        detection: Detection::Network,
        primitive: Some(Primitive::KeyEstablishment),
        algorithm: None,
        quantum: Some(QuantumStatus::Hybrid),
        classical: Some(ClassicalStatus::Acceptable),
        replacement: None,
        deadline: None,
    },
    RuleMeta {
        id: "tls-certificate-expiring",
        category: Category::TlsEndpoint,
        severity: Severity::Medium,
        cwe: None,
        title: Text {
            en: "Certificate expires within 30 days",
            pt: "Certificado vence em até 30 dias",
        },
        remediation: Text {
            en: "Renew the certificate and automate renewal (for example with ACME) to avoid an outage.",
            pt: "Renove o certificado e automatize a renovação (por exemplo com ACME) para evitar indisponibilidade.",
        },
        references: &[SP_800_52],
        family: "transport.certificate",
        confidence: Confidence::High,
        detection: Detection::Network,
        primitive: Some(Primitive::Certificate),
        algorithm: None,
        quantum: None,
        classical: None,
        replacement: None,
        deadline: None,
    },
    RuleMeta {
        id: "tls-unreachable",
        category: Category::TlsEndpoint,
        severity: Severity::Info,
        cwe: None,
        title: Text {
            en: "Endpoint unreachable or handshake failed",
            pt: "Endpoint inacessível ou handshake falhou",
        },
        remediation: Text {
            en: "Check the host name, port, firewall and certificate chain. The recorded error has the detail; a browser would fail the same way. For endpoints signed by an internal CA, pass its certificate with --ca.",
            pt: "Confira o nome do host, a porta, o firewall e a cadeia de certificados. O erro registrado tem o detalhe; um navegador falharia da mesma forma. Para endpoints assinados por uma CA interna, passe o certificado dela com --ca.",
        },
        references: &[],
        family: "transport.reachability",
        confidence: Confidence::High,
        detection: Detection::Network,
        primitive: None,
        algorithm: None,
        quantum: None,
        classical: None,
        replacement: None,
        deadline: None,
    },
    // ---------------------------------------------------------------- ssh probe
    RuleMeta {
        id: "ssh-no-hybrid-kex",
        category: Category::QuantumVulnerable,
        severity: Severity::High,
        cwe: Some("CWE-327"),
        title: Text {
            en: "SSH server offers no hybrid post-quantum key exchange",
            pt: "Servidor SSH não oferece troca de chaves híbrida pós-quântica",
        },
        remediation: Text {
            en: "The server's key exchange list holds only classic methods (curve25519-sha256, ecdh-sha2-*, diffie-hellman-*), so SSH sessions recorded today are exposed to harvest-now-decrypt-later. Enable a hybrid method and list it first: mlkem768x25519-sha256 (RFC 10042; ML-KEM-768 from FIPS 203 with X25519) or sntrup761x25519-sha512 (RFC 9941; also announced as sntrup761x25519-sha512@openssh.com by earlier implementations). In OpenSSH, upgrade to a release that offers one and keep a classic method after it as fallback for older clients. The probe reads what the server offers, not what a given client negotiates. This is a readiness gap, not an exploitable vulnerability today.",
            pt: "A lista de troca de chaves do servidor tem só métodos clássicos (curve25519-sha256, ecdh-sha2-*, diffie-hellman-*), então sessões SSH gravadas hoje ficam expostas a coletar agora, decifrar depois. Habilite um método híbrido e coloque-o primeiro: mlkem768x25519-sha256 (RFC 10042; ML-KEM-768 do FIPS 203 com X25519) ou sntrup761x25519-sha512 (RFC 9941; implementações anteriores o anunciam também como sntrup761x25519-sha512@openssh.com). No OpenSSH, atualize para uma versão que ofereça um deles e mantenha um método clássico depois dele como alternativa para clientes antigos. A sonda lê o que o servidor oferece, não o que um cliente específico negocia. É uma lacuna de prontidão, não uma vulnerabilidade explorável hoje.",
        },
        references: &[RFC_10042, RFC_9941, RFC_4253, IR_8547, FIPS_203],
        family: "pqc.key-establishment",
        confidence: Confidence::High,
        detection: Detection::Network,
        primitive: Some(Primitive::KeyEstablishment),
        algorithm: None,
        quantum: Some(QuantumStatus::Vulnerable),
        classical: None,
        replacement: Some(Text {
            en: "mlkem768x25519-sha256 (RFC 10042) or sntrup761x25519-sha512 (RFC 9941) in SSH",
            pt: "mlkem768x25519-sha256 (RFC 10042) ou sntrup761x25519-sha512 (RFC 9941) no SSH",
        }),
        deadline: Some(IR_8547_DATES),
    },
    RuleMeta {
        id: "ssh-hybrid-kex",
        category: Category::PqcSignal,
        severity: Severity::Info,
        cwe: None,
        title: Text {
            en: "SSH server offers a hybrid post-quantum key exchange",
            pt: "Servidor SSH oferece troca de chaves híbrida pós-quântica",
        },
        remediation: Text {
            en: "Informational: the server's key exchange list holds a hybrid method (mlkem768x25519-sha256 or sntrup761x25519-sha512). Whether a session uses it depends on the client, which must offer the same method; check that the hybrid method is listed before the classic ones. Host keys are still classic signatures; there is no standard post-quantum SSH host key algorithm yet.",
            pt: "Informativo: a lista de troca de chaves do servidor tem um método híbrido (mlkem768x25519-sha256 ou sntrup761x25519-sha512). Se uma sessão o usa depende do cliente, que precisa oferecer o mesmo método; confira se o método híbrido vem antes dos clássicos. As chaves de host ainda são assinaturas clássicas; ainda não há algoritmo de chave de host SSH pós-quântico padronizado.",
        },
        references: &[RFC_10042, RFC_9941, FIPS_203, IR_8547],
        family: "pqc.adoption",
        confidence: Confidence::High,
        detection: Detection::Network,
        primitive: Some(Primitive::KeyEstablishment),
        algorithm: None,
        quantum: Some(QuantumStatus::Hybrid),
        classical: Some(ClassicalStatus::Acceptable),
        replacement: None,
        deadline: None,
    },
    RuleMeta {
        id: "ssh-unreachable",
        category: Category::TlsEndpoint,
        severity: Severity::Info,
        cwe: None,
        title: Text {
            en: "SSH endpoint unreachable or no key exchange list received",
            pt: "Endpoint SSH inacessível ou lista de troca de chaves não recebida",
        },
        remediation: Text {
            en: "Check the host name, port and firewall, and that the port speaks SSH. The recorded error has the detail: no identification string, an unsupported protocol version, a timeout or a malformed first packet.",
            pt: "Confira o nome do host, a porta e o firewall, e se a porta fala SSH. O erro registrado tem o detalhe: sem string de identificação, versão de protocolo não suportada, tempo esgotado ou primeiro pacote malformado.",
        },
        references: &[RFC_4253],
        family: "transport.reachability",
        confidence: Confidence::High,
        detection: Detection::Network,
        primitive: None,
        algorithm: None,
        quantum: None,
        classical: None,
        replacement: None,
        deadline: None,
    },
];

/// Look up a rule by id.
pub fn rule(id: &str) -> Option<&'static RuleMeta> {
    RULES.iter().find(|r| r.id == id)
}

/// Look up a rule that must exist (rule ids are compile-time constants).
pub fn expect(id: &str) -> &'static RuleMeta {
    rule(id).unwrap_or_else(|| panic!("rule `{id}` missing from the catalog"))
}

/// Display name and one-line description of a category.
pub fn category_text(c: Category) -> (Text, Text) {
    match c {
        Category::QuantumVulnerable => (
            Text {
                en: "Quantum-vulnerable cryptography",
                pt: "Criptografia vulnerável ao quântico",
            },
            Text {
                en: "RSA, elliptic-curve and Diffie-Hellman cryptography that a cryptographically relevant quantum computer breaks. Key establishment comes first (harvest now, decrypt later); signatures follow.",
                pt: "Criptografia RSA, de curvas elípticas e Diffie-Hellman que um computador quântico criptograficamente relevante quebra. O estabelecimento de chaves vem primeiro (coletar agora, decifrar depois); as assinaturas vêm depois.",
            },
        ),
        Category::Secret => (
            Text {
                en: "Secrets",
                pt: "Segredos",
            },
            Text {
                en: "Passwords, tokens, API keys and private keys written in code or configuration. Values are always redacted in reports.",
                pt: "Senhas, tokens, chaves de API e chaves privadas escritos no código ou na configuração. Os valores são sempre ocultados nos relatórios.",
            },
        ),
        Category::HardcodedKey => (
            Text {
                en: "Hard-coded keys and nonces",
                pt: "Chaves e nonces fixos",
            },
            Text {
                en: "Fixed keys, IVs, nonces, salts or seeds embedded in code.",
                pt: "Chaves, IVs, nonces, salts ou seeds fixos embutidos no código.",
            },
        ),
        Category::SecretInTest => (
            Text {
                en: "Secrets in test files",
                pt: "Segredos em arquivos de teste",
            },
            Text {
                en: "Secrets or fixed keys in test paths. Usually fixtures, still worth confirming.",
                pt: "Segredos ou chaves fixas em caminhos de teste. Normalmente são fixtures, mas vale confirmar.",
            },
        ),
        Category::WeakAlgorithm => (
            Text {
                en: "Weak or legacy algorithms",
                pt: "Algoritmos fracos ou legados",
            },
            Text {
                en: "RC4, DES, 3DES, Blowfish, ECB mode, MD5 and SHA-1 in security contexts.",
                pt: "RC4, DES, 3DES, Blowfish, modo ECB, MD5 e SHA-1 em contexto de segurança.",
            },
        ),
        Category::UnauthenticatedCipher => (
            Text {
                en: "Unauthenticated encryption",
                pt: "Cifragem sem autenticação",
            },
            Text {
                en: "CBC or CTR with no MAC or AEAD visible in the same file.",
                pt: "CBC ou CTR sem MAC ou AEAD visível no mesmo arquivo.",
            },
        ),
        Category::FakePqc => (
            Text {
                en: "Unverified post-quantum claims",
                pt: "Alegações pós-quânticas não verificadas",
            },
            Text {
                en: "A file names a post-quantum algorithm but never calls one.",
                pt: "Um arquivo cita um algoritmo pós-quântico, mas nunca o chama.",
            },
        ),
        Category::TlsConfig => (
            Text {
                en: "TLS and SSH configuration",
                pt: "Configuração de TLS e SSH",
            },
            Text {
                en: "Disabled certificate verification, legacy protocol versions and group lists that block a post-quantum handshake.",
                pt: "Verificação de certificado desligada, versões de protocolo legadas e listas de grupos que bloqueiam um handshake pós-quântico.",
            },
        ),
        Category::WeakRandomness => (
            Text {
                en: "Weak randomness",
                pt: "Aleatoriedade fraca",
            },
            Text {
                en: "Non-cryptographic random generators near keys, tokens or passwords.",
                pt: "Geradores aleatórios não criptográficos perto de chaves, tokens ou senhas.",
            },
        ),
        Category::PqcSignal => (
            Text {
                en: "Post-quantum signals",
                pt: "Sinais pós-quânticos",
            },
            Text {
                en: "Evidence that standardized post-quantum or hybrid cryptography is already in use.",
                pt: "Evidência de que criptografia pós-quântica ou híbrida padronizada já está em uso.",
            },
        ),
        Category::TlsEndpoint => (
            Text {
                en: "TLS endpoint operations",
                pt: "Operação de endpoints TLS",
            },
            Text {
                en: "Certificate expiry and reachability of probed endpoints.",
                pt: "Validade de certificados e acessibilidade dos endpoints testados.",
            },
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn ids_are_unique_and_kebab_case() {
        let mut seen = HashSet::new();
        for r in RULES {
            assert!(seen.insert(r.id), "duplicate rule id {}", r.id);
            assert!(
                r.id.chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-'),
                "rule id {} is not kebab-case",
                r.id
            );
        }
    }

    #[test]
    fn every_rule_is_documented_in_both_languages() {
        for r in RULES {
            for t in [r.title, r.remediation] {
                assert!(!t.en.is_empty() && !t.pt.is_empty(), "{} lacks text", r.id);
            }
            if let Some(cwe) = r.cwe {
                assert!(cwe.starts_with("CWE-"), "{} has malformed CWE", r.id);
            }
        }
    }

    #[test]
    fn families_are_domain_dot_topic() {
        for r in RULES {
            let (domain, topic) = r.family.split_once('.').unwrap_or(("", ""));
            assert!(
                ["pqc", "secret", "hygiene", "transport"].contains(&domain),
                "{}: unknown family domain in {}",
                r.id,
                r.family
            );
            assert!(
                !topic.is_empty() && topic.chars().all(|c| c.is_ascii_lowercase() || c == '-'),
                "{}: malformed family {}",
                r.id,
                r.family
            );
        }
    }

    #[test]
    fn key_establishment_rules_are_unchanged() {
        let ids: Vec<&str> = RULES
            .iter()
            .filter(|r| r.is_key_establishment())
            .map(|r| r.id)
            .collect();
        assert_eq!(
            ids,
            [
                "rsa",
                "ecdh-dh",
                "pqc-blocked-by-config",
                "tls-no-hybrid-kex",
                "ssh-no-hybrid-kex"
            ]
        );
    }

    #[test]
    fn confidence_follows_the_detection_method() {
        for r in RULES {
            match r.detection {
                // A measured handshake is the only high-confidence rule.
                Detection::Network => {
                    assert!(
                        r.id.starts_with("tls-") || r.id.starts_with("ssh-"),
                        "{}",
                        r.id
                    );
                    assert_eq!(r.confidence, Confidence::High, "{}", r.id);
                }
                // Text patterns are medium (specific) or low (heuristic).
                Detection::Pattern => {
                    assert_ne!(r.confidence, Confidence::High, "{}", r.id);
                }
                // A syntax-tree finding reuses a pattern rule and raises its
                // confidence per finding; no rule is defined as `ast`.
                Detection::Ast => panic!("{}: no catalog rule is `ast`", r.id),
                // A parsed key or certificate is read, not guessed.
                Detection::Parsed => {
                    assert_eq!(r.confidence, Confidence::High, "{}", r.id);
                }
            }
        }
    }

    #[test]
    fn classification_is_consistent() {
        for r in RULES {
            if r.deadline.is_some() {
                assert_eq!(r.quantum, Some(QuantumStatus::Vulnerable), "{}", r.id);
            }
            if r.quantum == Some(QuantumStatus::Vulnerable) {
                assert!(
                    r.deadline.is_some(),
                    "{}: vulnerable without deadline",
                    r.id
                );
                assert!(
                    r.replacement.is_some(),
                    "{}: vulnerable without replacement",
                    r.id
                );
            }
            if r.algorithm.is_some() || r.quantum.is_some() || r.classical.is_some() {
                assert!(r.primitive.is_some(), "{}: status without an asset", r.id);
            }
            if let Some(t) = r.replacement {
                assert!(!t.en.is_empty() && !t.pt.is_empty(), "{}", r.id);
            }
        }
    }

    #[test]
    fn finding_carries_the_catalog_classification() {
        let f = expect("ecdh-dh").finding("x".into());
        assert_eq!(f.family, "pqc.key-establishment");
        assert_eq!(f.confidence, Confidence::Medium);
        assert_eq!(f.detection, Detection::Pattern);
        assert_eq!(
            f.asset.as_ref().map(|a| a.primitive),
            Some(Primitive::KeyEstablishment)
        );
        assert_eq!(f.quantum_status, Some(QuantumStatus::Vulnerable));
        let d = f.deadline.expect("IR 8547 dates");
        assert_eq!((d.deprecated_after, d.disallowed_after), (2030, 2035));
        assert!(f.replacement.unwrap().contains("X25519MLKEM768"));
        assert!(
            expect("hardcoded-secret")
                .finding("x".into())
                .deadline
                .is_none()
        );
    }

    #[test]
    fn references_point_to_nist_csrc_or_the_rfc_editor() {
        for r in RULES {
            for reference in r.references {
                assert!(
                    reference.url.starts_with("https://csrc.nist.gov/")
                        || reference.url.starts_with("https://www.rfc-editor.org/rfc/"),
                    "{}: {}",
                    r.id,
                    reference.url
                );
            }
        }
    }
}
