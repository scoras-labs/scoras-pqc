// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Scoras Tecnologia Digital LTDA

//! Whole-file rules: conditions that only make sense over a full file, such
//! as "names a post-quantum algorithm but never calls one". They run on code
//! files only (not configuration, not documentation).

use std::sync::LazyLock;

use regex::Regex;

static MENTIONS_PQC: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(?:\bml[-_]?kem(?:[-_]?\d{3,4})?\b|\bkyber\d*\b|\bml[-_]?dsa(?:[-_]?\d{2})?\b|\bdilithium\d*\b|\bfalcon[-_]?(?:512|1024)\b|\bfn[-_]?dsa\b|\bsphincs\+?|\bslh[-_]?dsa\b|\bhqc[-_]?(?:128|192|256)\b)")
        .expect("valid pattern")
});

static USES_PQC: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"(?i)(?:encapsulat|decapsulat|encaps|decaps|keygen|key_gen|generate_?key|keypair|key_pair",
        r"|(?:sign|verify)\w*\s*\(|\bkem\.|\boqs\b|liboqs",
        r"|X25519MLKEM768|SecP256r1MLKEM768|SecP384r1MLKEM1024|mlkem768x25519|kx_group|named_?groups",
        r"|CurvePreferences|ssl_ecdh_curve|\bGroups\b)",
    ))
    .expect("valid pattern")
});

static CBC_CTR: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(?:MODE_CBC|MODE_CTR|modes?\.CBC|modes?\.CTR|aes-?\d+-(?:cbc|ctr)\b|AES/C(?:BC|TR)/|\bAesCbc|\bCbcPadding|\bcbc::(?:Encryptor|Decryptor)|\bctr::Ctr\d+|createCipheriv\(\s*['\x22]aes-\d+-(?:cbc|ctr))")
        .expect("valid pattern")
});

static AUTHENTICATES: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(?:hmac|\bgcm\b|_gcm|gcm_|poly1305|\baead\b|chacha20poly1305|encrypt_?then_?mac|finalize_with_tag|verify_?mac|\bcmac\b|\bsiv\b|\btag\b)")
        .expect("valid pattern")
});

/// One whole-file finding: rule id and a short description.
pub type FileFinding = (&'static str, &'static str);

/// Evaluate the whole-file rules over a code file's content.
pub fn evaluate(content: &str) -> Vec<FileFinding> {
    let mut out = Vec::new();
    if MENTIONS_PQC.is_match(content) && !USES_PQC.is_match(content) {
        out.push((
            "fake-pqc",
            "names a post-quantum algorithm but has no encapsulation, key generation, signing or hybrid-group call",
        ));
    }
    if CBC_CTR.is_match(content) && !AUTHENTICATES.is_match(content) {
        out.push((
            "cbc-ctr-without-mac",
            "uses CBC or CTR and no MAC or AEAD appears in this file (confirm authentication)",
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ids(content: &str) -> Vec<&'static str> {
        evaluate(content).into_iter().map(|(id, _)| id).collect()
    }

    #[test]
    fn fake_pqc_positive() {
        let src = "# Quantum-safe channel using ML-KEM\nkey = os.urandom(32)\ncipher = AES.new(key, AES.MODE_GCM)\n";
        assert_eq!(ids(src), vec!["fake-pqc"]);
    }

    #[test]
    fn fake_pqc_negative_real_use() {
        let src = "import oqs\nwith oqs.KeyEncapsulation('ML-KEM-768') as kem:\n    pk = kem.generate_keypair()\n    ct, ss = kem.encap_secret(pk)\n";
        assert!(ids(src).is_empty());
    }

    #[test]
    fn fake_pqc_negative_hybrid_group() {
        let src = "// prefer ML-KEM in TLS\nlet groups = vec![kx_group::X25519MLKEM768];\n";
        assert!(ids(src).is_empty());
    }

    #[test]
    fn fake_pqc_negative_c_style_calls() {
        let src = "#include \"ml_dsa.h\"\nint ok = MLDSA65_sign(sig, &siglen, msg, len, sk);\n";
        assert!(ids(src).is_empty());
    }

    #[test]
    fn fake_pqc_names_with_parameters() {
        // Falcon and HQC count with a parameter set; the bare word "falcon"
        // is also a web framework.
        assert_eq!(ids("# signed with Falcon-512\nx = 1\n"), vec!["fake-pqc"]);
        assert_eq!(ids("# HQC-128 ready\nx = 1\n"), vec!["fake-pqc"]);
        assert!(ids("import falcon\napp = falcon.App()\n").is_empty());
    }

    #[test]
    fn cbc_without_mac_positive() {
        let src = "cipher = AES.new(key, AES.MODE_CBC, iv)\nct = cipher.encrypt(pad(data))\n";
        assert_eq!(ids(src), vec!["cbc-ctr-without-mac"]);
    }

    #[test]
    fn cbc_with_hmac_negative() {
        let src = "cipher = AES.new(k1, AES.MODE_CBC, iv)\nct = cipher.encrypt(pad(data))\nmac = hmac.new(k2, iv + ct, hashlib.sha256).digest()\n";
        assert!(ids(src).is_empty());
    }

    #[test]
    fn gcm_negative() {
        assert!(ids("cipher = AES.new(key, AES.MODE_GCM)\n").is_empty());
    }
}
