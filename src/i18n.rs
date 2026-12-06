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
    fn explicit_wins() {
        assert_eq!(Lang::resolve(Some(Lang::Pt)), Lang::Pt);
        assert_eq!(Lang::resolve(Some(Lang::En)), Lang::En);
    }
}
