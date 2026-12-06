// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Scoras Tecnologia Digital LTDA

//! `readiness.svg`: share of reachable endpoints with hybrid post-quantum key
//! exchange, per category, in Scoras Digital colors. Self-contained (no
//! external fonts or scripts), so it renders anywhere, including GitHub.

use super::TlsReport;
use crate::i18n::{Lang, fill, messages};
use crate::{TOOL_NAME, VENDOR};

const BRAND: &str = "#4500A5";
const TRACK: &str = "#EEE8F7";
const INK: &str = "#1A1033";
const MUTED: &str = "#5B5670";

/// Escape text for XML content and attributes.
pub fn xml_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c if (c as u32) < 0x20 && c != '\t' && c != '\n' => {}
            c => out.push(c),
        }
    }
    out
}

fn truncate(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let mut t: String = s.chars().take(max - 1).collect();
        t.push('…');
        t
    }
}

/// Render the readiness chart.
pub fn readiness(r: &TlsReport<'_>, lang: Lang) -> String {
    let m = messages(lang);
    let rows = &r.categories;
    let (w, bar_x, bar_w, row_h, top) = (760, 210, 400, 34, 96);
    let h = top + rows.len().max(1) * row_h + 56;
    let mut s = format!(
        "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 {w} {h}\" width=\"{w}\" height=\"{h}\" \
font-family=\"system-ui, -apple-system, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif\" role=\"img\" \
aria-labelledby=\"t d\">\n\
<title id=\"t\">{title}</title>\n<desc id=\"d\">{sub}</desc>\n\
<rect width=\"100%\" height=\"100%\" rx=\"12\" fill=\"#FFFFFF\"/>\n\
<rect x=\"0\" y=\"0\" width=\"{w}\" height=\"6\" rx=\"3\" fill=\"{BRAND}\"/>\n\
<text x=\"24\" y=\"42\" font-size=\"18\" font-weight=\"700\" fill=\"{INK}\">{title}</text>\n\
<text x=\"24\" y=\"64\" font-size=\"12\" fill=\"{MUTED}\">{sub}</text>\n",
        title = xml_escape(m.svg_title),
        sub = xml_escape(m.svg_subtitle),
    );
    if rows.is_empty() {
        s.push_str(&format!(
            "<text x=\"24\" y=\"{}\" font-size=\"13\" fill=\"{MUTED}\">{}</text>\n",
            top + 20,
            xml_escape(m.svg_none)
        ));
    }
    for (i, row) in rows.iter().enumerate() {
        let y = top + i * row_h;
        let share = if row.reachable == 0 {
            0.0
        } else {
            row.hybrid as f64 / row.reachable as f64
        };
        let filled = (share * bar_w as f64).round() as usize;
        let label = if row.reachable == 0 {
            m.svg_none.to_string()
        } else {
            format!(
                "{} ({:.0}%)",
                fill(m.svg_bar, &[("h", &row.hybrid), ("r", &row.reachable)]),
                share * 100.0
            )
        };
        s.push_str(&format!(
            "<text x=\"24\" y=\"{ty}\" font-size=\"13\" fill=\"{INK}\">{cat}</text>\n\
<rect x=\"{bar_x}\" y=\"{y}\" width=\"{bar_w}\" height=\"20\" rx=\"4\" fill=\"{TRACK}\"/>\n\
<rect x=\"{bar_x}\" y=\"{y}\" width=\"{filled}\" height=\"20\" rx=\"4\" fill=\"{BRAND}\"/>\n\
<text x=\"{lx}\" y=\"{ty}\" font-size=\"12\" fill=\"{color}\">{label}</text>\n",
            ty = y + 15,
            cat = xml_escape(&truncate(&row.category, 26)),
            // With nothing reached the bar is empty: write inside it.
            lx = if row.reachable == 0 {
                bar_x + 10
            } else {
                bar_x + bar_w + 12
            },
            color = if row.reachable == 0 { MUTED } else { INK },
            label = xml_escape(&label),
        ));
    }
    s.push_str(&format!(
        "<text x=\"{x}\" y=\"{y}\" font-size=\"11\" fill=\"{MUTED}\" text-anchor=\"end\">{brand}</text>\n</svg>\n",
        x = w - 24,
        y = h - 18,
        brand = xml_escape(&format!("{TOOL_NAME} · {VENDOR} · {}", r.generated_at)),
    ));
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapes() {
        assert_eq!(xml_escape("a<b>&\"c'\u{1}"), "a&lt;b&gt;&amp;&quot;c&apos;");
        assert_eq!(truncate("abcdef", 4), "abc…");
    }
}
