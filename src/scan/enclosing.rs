// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Scoras Tecnologia Digital LTDA

//! The function a line is in, without a syntax tree.
//!
//! When a line with a weak hash says nothing about what the hash is for,
//! the name of the function around it can ([`usage::classify_in`]): a hash
//! computed in `fileChecksum()` or `cache_tag()` is a checksum. A syntax
//! tree gives that name in Python, JavaScript, TypeScript and Go, for the
//! calls it resolves. This module gives it everywhere else, and for the
//! lines the tree does not resolve, from the layout of the code: the
//! nearest line above that is indented less and reads as the header of a
//! function. In an INI file, the section plays the part of the function.
//!
//! The name only ever makes a use a non-security one, and only when the
//! line itself has no word about security. When the layout does not say
//! which function the line is in, there is no name and nothing changes.

use std::sync::LazyLock;

use regex::Regex;

use super::usage;
use crate::model::{Detection, Finding, Severity, Usage};

/// How far above a line its function is looked for.
const MAX_LINES: usize = 400;

/// Words that come before a call and never before the name of a function
/// being defined.
const NOT_A_DEFINITION: &[&str] = &[
    "return", "new", "throw", "else", "case", "goto", "delete", "yield", "await", "typedef",
    "using", "import", "package", "assert", "do", "in", "of", "and", "or", "not",
];

/// Names that are followed by `(` and are not functions.
const KEYWORDS: &[&str] = &[
    "if",
    "for",
    "while",
    "switch",
    "catch",
    "return",
    "sizeof",
    "synchronized",
    "foreach",
    "lock",
    "using",
    "when",
    "match",
    "function",
    "defined",
    "elif",
    "until",
    "with",
];

/// How a family of languages writes the header of a function. The name is
/// the first group that matched.
struct Headers(&'static LazyLock<Regex>);

macro_rules! header {
    ($name:ident, $pattern:expr) => {
        static $name: LazyLock<Regex> =
            LazyLock::new(|| Regex::new($pattern).expect("valid pattern"));
    };
}

header!(
    RUST,
    r#"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:(?:const|async|unsafe|default)\s+|extern\s+(?:"[^"]*"\s+)?)*fn\s+(\w+)"#
);
header!(PYTHON, r"^\s*(?:async\s+)?def\s+(\w+)");
header!(GO, r"^\s*func\s+(?:\([^)]*\)\s*)?(\w+)\s*[(\[]");
header!(
    JAVASCRIPT,
    concat!(
        r"^\s*(?:export\s+)?(?:default\s+)?(?:async\s+)?function\s*\*?\s*(\w+)\s*[(<]",
        r"|^\s*(?:export\s+)?(?:const|let|var)\s+(\w+)\s*(?::[^=]+)?=\s*(?:async\s*)?(?:function\b|\([^)]*\)\s*(?::[^=]+)?=>|\w+\s*=>)",
        r"|^\s*(?:(?:public|private|protected|static|async|override|readonly|get|set)\s+)*(\w+)\s*\([^)]*\)\s*(?::[^{]+)?\{\s*$",
    )
);
header!(
    KOTLIN,
    r"^\s*(?:[\w@()]+\s+)*fun\s+(?:<[^>]*>\s*)?(?:[\w.<>?]+\.)?(\w+)\s*\("
);
header!(SWIFT, r"^\s*(?:[\w@()]+\s+)*func\s+(\w+)");
header!(SCALA, r"^\s*(?:[\w\[\]]+\s+)*def\s+(\w+)");
header!(PHP, r"^\s*(?:[\w]+\s+)*function\s+&?(\w+)\s*\(");
header!(RUBY, r"^\s*def\s+(?:self\.)?(\w+)");
header!(PERL, r"^\s*sub\s+(\w+)");
header!(SHELL, r"^\s*(?:function\s+(\w+)|(\w+)\s*\(\s*\))");
header!(
    LUA,
    r"^\s*(?:local\s+)?function\s+(?:[\w.]+[.:])?(\w+)\s*\("
);
// A type or a modifier, then the name and its parameters, with no `;`
// after them: `static int cache_tag(const char *path) {`,
// `public byte[] fileChecksum(`, `std::string Store::name(int n) const {`.
header!(
    TYPED,
    r"^\s*(?:[\w<>\[\],.*&:~?@]+\s+)+[*&]*(?:\w+::)*~?(\w+)\s*\([^;]*$"
);
header!(SECTION, r"^\s*\[\s*([^\]]+?)\s*\]\s*$");

/// The headers of the language of a file, from its name, and whether the
/// file has sections instead of functions.
fn headers(rel: &str) -> Option<(Headers, bool)> {
    let (_, ext) = rel.rsplit_once('.')?;
    let functions = |h| Some((Headers(h), false));
    match ext.to_ascii_lowercase().as_str() {
        "rs" => functions(&RUST),
        "py" | "pyi" => functions(&PYTHON),
        "go" => functions(&GO),
        "js" | "mjs" | "cjs" | "jsx" | "ts" | "mts" | "cts" | "tsx" => functions(&JAVASCRIPT),
        "kt" | "kts" => functions(&KOTLIN),
        "swift" => functions(&SWIFT),
        "scala" => functions(&SCALA),
        "php" => functions(&PHP),
        "rb" => functions(&RUBY),
        "pl" | "pm" => functions(&PERL),
        "sh" | "bash" | "zsh" | "ksh" => functions(&SHELL),
        "lua" => functions(&LUA),
        "c" | "h" | "cc" | "cpp" | "cxx" | "hpp" | "hh" | "m" | "mm" | "java" | "cs" | "dart"
        | "groovy" => functions(&TYPED),
        "ini" | "cfg" | "conf" | "cnf" => Some((Headers(&SECTION), true)),
        _ => None,
    }
}

/// The width of the indentation of a line, a tab counting as one level of
/// eight columns.
fn indent(line: &str) -> usize {
    line.chars()
        .take_while(|c| c.is_whitespace())
        .map(|c| if c == '\t' { 8 } else { 1 })
        .sum()
}

impl Headers {
    /// The name of the function whose header `line` is.
    fn name<'a>(&self, line: &'a str) -> Option<&'a str> {
        let c = self.0.captures(line)?;
        let name = c.iter().skip(1).flatten().next()?;
        let before = &line[..name.start()];
        let call = before
            .split(|ch: char| !ch.is_alphanumeric() && ch != '_')
            .any(|w| NOT_A_DEFINITION.contains(&w));
        (!call && !KEYWORDS.contains(&name.as_str())).then_some(name.as_str())
    }
}

/// The name of the function that line `n` (1-based) is in: the nearest
/// line above it that is indented less and is the header of a function.
/// The lines between that are indented less (an `if`, a `for`, the
/// parameters of the header) are steps on the way out; a line in the first
/// column that is not a header ends the search.
fn function<'a>(lines: &[&'a str], n: usize, headers: &Headers) -> Option<&'a str> {
    header(lines, n, headers).map(|(_, name)| name)
}

/// The header of the function that line `n` (1-based) is in: its line
/// (1-based) and the name it gives.
fn header<'a>(lines: &[&'a str], n: usize, headers: &Headers) -> Option<(usize, &'a str)> {
    let mut level = indent(lines.get(n.checked_sub(1)?)?);
    for (i, line) in lines[..n - 1].iter().enumerate().rev().take(MAX_LINES) {
        let text = line.trim();
        // A brace alone on its line belongs to the header above it.
        if text.is_empty() || text == "{" {
            continue;
        }
        let width = indent(line);
        if width >= level {
            continue;
        }
        level = width;
        if let Some(name) = headers.name(line) {
            return Some((i + 1, name));
        }
        if level == 0 {
            return None;
        }
    }
    None
}

/// A function of a file, from the layout of the code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Function<'a> {
    /// Its name.
    pub name: &'a str,
    /// The line of its header (1-based).
    pub first: usize,
    /// The last line of its body (1-based).
    pub last: usize,
}

/// The function that line `n` (1-based) of the file is in, with the lines
/// it spans: from its header to the line before the next one that is not
/// indented more than the header.
pub(crate) fn function_around<'a>(rel: &str, lines: &[&'a str], n: usize) -> Option<Function<'a>> {
    let (headers, sections) = headers(rel)?;
    if sections {
        return None;
    }
    let (first, name) = header(lines, n, &headers)?;
    let level = indent(lines[first - 1]);
    let mut last = first;
    for (i, line) in lines.iter().enumerate().skip(first) {
        let text = line.trim();
        if text.is_empty() || (text == "{" && i == first) {
            continue;
        }
        if indent(line) <= level {
            break;
        }
        last = i + 1;
    }
    Some(Function { name, first, last })
}

// A function whose body is an expression on the line of its header, with a
// `;` after it: `public static string Code() => Draw().ToString();`.
header!(
    EXPRESSION,
    r"^\s*(?:[\w<>\[\],.?@]+\s+)+(\w+)\s*(?:<[^>]*>)?\s*\([^()]*\)\s*=>"
);

/// The name of the function that line `n` (1-based) is in, or that it is
/// the whole of: `fun inviteCode(): String = ...`,
/// `def resetCode(): String = ...`, `string Code() => ...;`.
pub(crate) fn function_at<'a>(rel: &str, lines: &[&'a str], n: usize) -> Option<&'a str> {
    let (headers, sections) = headers(rel)?;
    if sections {
        return None;
    }
    let line = lines.get(n.checked_sub(1)?)?;
    headers
        .name(line)
        .or_else(|| Headers(&EXPRESSION).name(line))
        .or_else(|| function(lines, n, &headers))
}

/// The name of the function that line `n` (1-based) of the file is in,
/// when the language of the file has functions and the layout says which.
pub(crate) fn function_of<'a>(rel: &str, lines: &[&'a str], n: usize) -> Option<&'a str> {
    let (headers, sections) = headers(rel)?;
    if sections {
        return None;
    }
    function(lines, n, &headers)
}

/// Every function or method header in `content`, as `(1-based line, name)`.
pub(crate) fn defined_functions<'a>(rel: &str, content: &'a str) -> Vec<(usize, &'a str)> {
    let Some((headers, sections)) = headers(rel) else {
        return Vec::new();
    };
    if sections {
        return Vec::new();
    }
    content
        .lines()
        .enumerate()
        .filter_map(|(i, line)| {
            headers
                .name(line)
                .or_else(|| Headers(&EXPRESSION).name(line))
                .map(|name| (i + 1, name))
        })
        .collect()
}

/// The section that line `n` (1-based) of an INI file is in.
fn section<'a>(lines: &[&'a str], n: usize, headers: &Headers) -> Option<&'a str> {
    lines[..n.checked_sub(1)?]
        .iter()
        .rev()
        .take(MAX_LINES)
        .find_map(|line| headers.0.captures(line))
        .and_then(|c| c.get(1))
        .map(|m| m.as_str())
}

/// Classify again the pattern findings of a file whose line did not say
/// what a weak hash is for, with the name of the function or section they
/// are in.
pub(crate) fn classify(rel: &str, text: &str, findings: &mut [Finding]) {
    let open = |f: &Finding| {
        f.usage == Some(Usage::Unknown) && f.detection == Detection::Pattern && f.line.is_some()
    };
    if !findings.iter().any(open) {
        return;
    }
    let Some((headers, sections)) = headers(rel) else {
        return;
    };
    let lines: Vec<&str> = text.lines().collect();
    for f in findings.iter_mut().filter(|f| open(f)) {
        let Some(n) = f.line else { continue };
        let Some(line) = lines.get(n - 1) else {
            continue;
        };
        let name = if sections {
            section(&lines, n, &headers)
        } else {
            function(&lines, n, &headers)
        };
        if usage::classify_in(line, name) == Usage::NonSecurity {
            f.usage = Some(Usage::NonSecurity);
            f.severity = Severity::Info;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn name_of(rel: &str, text: &str, n: usize) -> Option<String> {
        let (headers, sections) = headers(rel)?;
        let lines: Vec<&str> = text.lines().collect();
        if sections {
            section(&lines, n, &headers)
        } else {
            function(&lines, n, &headers)
        }
        .map(str::to_string)
    }

    #[test]
    fn c_and_java_functions() {
        let c =
            "void cache_tag(const char *path, unsigned char *out) {\n    MD5(path, n, out);\n}\n";
        assert_eq!(name_of("a.c", c, 2).as_deref(), Some("cache_tag"));
        // The brace on its own line, and a block inside the function.
        let c = "static int\nfile_sum(const char *p)\n{\n    if (p) {\n        MD5(p, n, out);\n    }\n}\n";
        assert_eq!(name_of("a.c", c, 5), None);
        let c = "static int file_sum(const char *p)\n{\n    if (p) {\n        MD5(p, n, out);\n    }\n}\n";
        assert_eq!(name_of("a.c", c, 4).as_deref(), Some("file_sum"));
        let java = "class H {\n    public static byte[] fileChecksum(byte[] content)\n            throws NoSuchAlgorithmException {\n        return MessageDigest.getInstance(\"SHA-1\").digest(content);\n    }\n}\n";
        assert_eq!(name_of("H.java", java, 4).as_deref(), Some("fileChecksum"));
        let cpp = "std::string Store::object_tag(int n) const {\n    return md5(n);\n}\n";
        assert_eq!(name_of("a.cc", cpp, 2).as_deref(), Some("object_tag"));
    }

    #[test]
    fn a_call_is_not_a_header() {
        // The statement above, split over lines, is a call.
        let java = "class H {\n    void run() {\n        return helper(\n            MessageDigest.getInstance(\"MD5\"));\n    }\n}\n";
        assert_eq!(name_of("H.java", java, 4).as_deref(), Some("run"));
        let java = "class H {\n    void run() {\n        if (ready) {\n            md5(x);\n        }\n    }\n}\n";
        assert_eq!(name_of("H.java", java, 4).as_deref(), Some("run"));
        // A field of a class is in no function.
        let java = "class H {\n    static final String ALGORITHM = \"MD5\";\n}\n";
        assert_eq!(name_of("H.java", java, 2), None);
        // Nor is a line in the first column.
        assert_eq!(name_of("a.c", "int f(void) {\n}\nint md5 = 1;\n", 3), None);
    }

    #[test]
    fn other_languages() {
        let rust = "impl Store {\n    pub(crate) async fn etag_of(&self, body: &[u8]) -> String {\n        hex::encode(Md5::digest(body))\n    }\n}\n";
        assert_eq!(name_of("a.rs", rust, 3).as_deref(), Some("etag_of"));
        let sh = "checksum() {\n  md5sum \"$1\"\n}\n";
        assert_eq!(name_of("a.sh", sh, 2).as_deref(), Some("checksum"));
        let py = "class A:\n    def cache_key(self, url):\n        h = hashlib.md5()\n        h.update(url)\n";
        assert_eq!(name_of("a.py", py, 4).as_deref(), Some("cache_key"));
        let js =
            "const etagOf = (body) => {\n  const h = createHash('md5');\n  h.update(body);\n};\n";
        assert_eq!(name_of("a.js", js, 3).as_deref(), Some("etagOf"));
        let go = "func (s *Store) Checksum(b []byte) string {\n\th := md5.New()\n\th.Write(b)\n}\n";
        assert_eq!(name_of("a.go", go, 3).as_deref(), Some("Checksum"));
        let rb =
            "class A\n  def self.file_checksum(path)\n    Digest::MD5.file(path)\n  end\nend\n";
        assert_eq!(name_of("a.rb", rb, 3).as_deref(), Some("file_checksum"));
        let php = "class A {\n    public static function cacheKey($url) {\n        return md5($url);\n    }\n}\n";
        assert_eq!(name_of("a.php", php, 3).as_deref(), Some("cacheKey"));
        let kt = "class A {\n    fun fileChecksum(b: ByteArray): ByteArray {\n        return md.digest(b)\n    }\n}\n";
        assert_eq!(name_of("a.kt", kt, 3).as_deref(), Some("fileChecksum"));
    }

    #[test]
    fn a_function_on_one_line() {
        let at = |rel: &str, text: &str, n: usize| {
            let lines: Vec<&str> = text.lines().collect();
            function_at(rel, &lines, n).map(str::to_string)
        };
        let kt = "fun inviteCode(): String = (1..8).map { draw() }.joinToString(\"\")\n";
        assert_eq!(at("a.kt", kt, 1).as_deref(), Some("inviteCode"));
        let scala = "object Desk {\n  def resetCode(): String = draw().toString\n}\n";
        assert_eq!(at("a.scala", scala, 2).as_deref(), Some("resetCode"));
        let cs = "class Tokens\n{\n    public static string ResetCode() => Draw().ToString();\n}\n";
        assert_eq!(at("Tokens.cs", cs, 3).as_deref(), Some("ResetCode"));
        let dart = "Duration retryDelay(int attempt) => Duration(milliseconds: draw());\n";
        assert_eq!(at("a.dart", dart, 1).as_deref(), Some("retryDelay"));
        // A line of a body is in the function above it.
        let java =
            "class K {\n    static String newResetCode() {\n        return draw();\n    }\n}\n";
        assert_eq!(at("K.java", java, 3).as_deref(), Some("newResetCode"));
        // A function kept in a variable is not a function with a name.
        let field = "class K\n{\n    Func<int> draw = () => 4;\n}\n";
        assert_eq!(at("K.cs", field, 3), None);
    }

    #[test]
    fn sections_of_an_ini_file() {
        let ini = "[app]\nname = x\n\n[ checksums ]\n; note\nalgorithm = md5\n";
        assert_eq!(name_of("a.ini", ini, 6).as_deref(), Some("checksums"));
        assert_eq!(name_of("a.ini", ini, 2).as_deref(), Some("app"));
        assert_eq!(name_of("a.ini", "algorithm = md5\n", 1), None);
    }

    #[test]
    fn the_lines_of_a_function() {
        let py = "import os\n\ndef first(a):\n    x = 1\n\n    return x\n\ndef second(b):\n    return b\n";
        let lines: Vec<&str> = py.lines().collect();
        let f = function_around("a.py", &lines, 6).unwrap();
        assert_eq!((f.name, f.first, f.last), ("first", 3, 6));
        let f = function_around("a.py", &lines, 9).unwrap();
        assert_eq!((f.name, f.first, f.last), ("second", 8, 9));
        assert_eq!(function_around("a.py", &lines, 1), None);
        // A brace on the line after the header, and one that closes the body.
        let c = "static int seal(void)\n{\n    int n = 1;\n    return n;\n}\n\nint other(void) {\n    return 2;\n}\n";
        let lines: Vec<&str> = c.lines().collect();
        let f = function_around("a.c", &lines, 3).unwrap();
        assert_eq!((f.name, f.first, f.last), ("seal", 1, 4));
        let f = function_around("a.c", &lines, 8).unwrap();
        assert_eq!((f.name, f.first, f.last), ("other", 7, 8));
    }

    #[test]
    fn defined_functions_lists_headers() {
        assert_eq!(
            defined_functions("a.py", "def encapsulate(x):\n    return x\n"),
            vec![(1, "encapsulate")]
        );
        assert_eq!(
            defined_functions(
                "a.go",
                "func KyberEncapsulate(k []byte) error {\n\treturn nil\n}\n"
            ),
            vec![(1, "KyberEncapsulate")]
        );
        assert_eq!(
            defined_functions(
                "a.rs",
                "pub fn ml_kem_encapsulate(x: &[u8]) -> Vec<u8> {\n    vec![]\n}\n"
            ),
            vec![(1, "ml_kem_encapsulate")]
        );
        assert_eq!(
            defined_functions(
                "a.ts",
                "export async function encapsulate(peer: CryptoKey) {\n}\n"
            ),
            vec![(1, "encapsulate")]
        );
        assert_eq!(
            defined_functions(
                "a.c",
                "int mlkem768_encaps(int x,\n                    int y)\n{\n    return x + y;\n}\nint ok = MLDSA65_sign(sig);\n",
            ),
            vec![(1, "mlkem768_encaps")]
        );
        assert_eq!(
            defined_functions(
                "a.kt",
                "fun dilithiumKeyPair(): KeyPair {\n    return k\n}\n"
            ),
            vec![(1, "dilithiumKeyPair")]
        );
        assert_eq!(
            defined_functions(
                "A.cs",
                "public static byte[] MlKemWrap(RSA r) => Array.Empty<byte>();\n"
            ),
            vec![(1, "MlKemWrap")]
        );
        assert_eq!(
            defined_functions("a.rb", "  def self.sign_manifest(key, data)\n  end\n"),
            vec![(1, "sign_manifest")]
        );
        assert_eq!(
            defined_functions("A.php", "    public function encapsulate($k) {\n    }\n"),
            vec![(1, "encapsulate")]
        );
        assert_eq!(
            defined_functions(
                "A.swift",
                "func kyberEncapsulate(peer: Key) throws -> Secret {\n}\n"
            ),
            vec![(1, "kyberEncapsulate")]
        );
    }
}
