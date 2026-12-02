// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 René Onier

//! Translations (ADR 0019, section 4): English is the source language, French the catalogue
//! `po/fr.po`. Messages keep the `{name}` fields of the Python catalogue, filled by [`fill`].
//! Keywords for xgettext: `tr`, `tr_ctx:1c,2`, `tr_n:1,2`; xgettext reads string literals only
//! (`every_call_has_a_literal`).
//!
//! The catalogue itself belongs to the platform: the application registers its translator
//! once, at startup ([`set_translator`]): the gettext of the C library for GTK. Without one,
//! as in the tests, the messages stay in English.

use std::sync::OnceLock;

/// What reads the catalogue of the application, with the three calls of gettext.
pub trait Translator: Send + Sync {
    /// The translation of `msgid`; `msgid` itself without one.
    fn gettext(&self, msgid: &str) -> String;

    /// The translation of `msgid` in a context that tells it from the same English text
    /// elsewhere.
    fn pgettext(&self, context: &str, msgid: &str) -> String;

    /// The form of the message for `n` things, by the plural rule of the language.
    fn ngettext(&self, singular: &str, plural: &str, n: u64) -> String;
}

static TRANSLATOR: OnceLock<Box<dyn Translator>> = OnceLock::new();

/// Registers the translator of the application, once, before any text is shown. False if one
/// was already registered: the first one stays.
pub fn set_translator(translator: Box<dyn Translator>) -> bool {
    TRANSLATOR.set(translator).is_ok()
}

pub fn tr(msgid: &str) -> String {
    match TRANSLATOR.get() {
        Some(translator) => translator.gettext(msgid),
        None => msgid.to_owned(),
    }
}

/// A message marked elsewhere by `N_` (a table), translated when shown.
pub fn tr_marked(msgid: &str) -> String {
    tr(msgid)
}

pub fn tr_ctx(context: &str, msgid: &str) -> String {
    match TRANSLATOR.get() {
        Some(translator) => translator.pgettext(context, msgid),
        None => msgid.to_owned(),
    }
}

pub fn tr_n(singular: &str, plural: &str, n: u64) -> String {
    match TRANSLATOR.get() {
        Some(translator) => translator.ngettext(singular, plural, n),
        // The plural rule of English, the source language.
        None if n == 1 => singular.to_owned(),
        None => plural.to_owned(),
    }
}

/// Replaces each `{name}` of `template` by its value, as `str.format` with keywords; a field
/// without value stays as is.
pub fn fill(template: &str, fields: &[(&str, &str)]) -> String {
    let mut out = String::with_capacity(template.len());
    let mut rest = template;
    while let Some(start) = rest.find('{') {
        let (before, after) = rest.split_at(start);
        out.push_str(before);
        let replaced = after.find('}').and_then(|end| {
            let name = after.get(1..end)?;
            let value = fields.iter().find(|(key, _)| *key == name)?.1;
            Some((value, end + 1))
        });
        match replaced {
            Some((value, consumed)) => {
                out.push_str(value);
                rest = after.get(consumed..).unwrap_or("");
            }
            None => {
                out.push('{');
                rest = after.get(1..).unwrap_or("");
            }
        }
    }
    out.push_str(rest);
    out
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::{fill, tr, tr_ctx, tr_marked, tr_n};

    /// The positions of the calls of `tr`, `tr_ctx` and `tr_n` in `text` whose first argument
    /// is not a string literal (definitions excepted).
    fn calls_without_literal(text: &str) -> Vec<usize> {
        let mut found = Vec::new();
        for name in ["tr(", "tr_ctx(", "tr_n("] {
            for (at, _) in text.match_indices(name) {
                let before = text.get(..at).and_then(|b| b.chars().next_back());
                if before.is_some_and(|c| c.is_alphanumeric() || c == '_') {
                    continue;
                }
                let line_start = text
                    .get(..at)
                    .and_then(|b| b.rfind('\n'))
                    .map_or(0, |i| i + 1);
                if text
                    .get(line_start..at)
                    .is_some_and(|l| l.trim_end().ends_with("fn"))
                {
                    continue;
                }
                let rest = text.get(at + name.len()..).unwrap_or("");
                if !rest.trim_start().starts_with('"') {
                    found.push(text.get(..at).map_or(0, |b| b.matches('\n').count() + 1));
                }
            }
        }
        found
    }

    fn sources(dir: &Path, out: &mut Vec<std::path::PathBuf>) {
        for entry in std::fs::read_dir(dir).expect("src").flatten() {
            let path = entry.path();
            if path.is_dir() {
                sources(&path, out);
            } else if path.extension().is_some_and(|e| e == "rs") {
                out.push(path);
            }
        }
    }

    /// xgettext only extracts literal messages: a call with anything else would never be
    /// translated. The modules of this crate and those of the application (`annuaire-app`,
    /// next to it in the workspace) are read; the two `i18n.rs`, which define or re-export the
    /// functions and test the scan, are left out.
    #[test]
    fn every_call_has_a_literal() {
        let here = Path::new(env!("CARGO_MANIFEST_DIR"));
        let mut faults = Vec::new();
        for crate_sources in [here.join("src"), here.join("../annuaire-app/src")] {
            let mut files = Vec::new();
            sources(&crate_sources, &mut files);
            // An empty list would hide a crate that moved.
            assert!(files.len() > 20, "sources of {}", crate_sources.display());
            for file in files.iter().filter(|f| !f.ends_with("i18n.rs")) {
                let text = std::fs::read_to_string(file).expect("source");
                for line in calls_without_literal(&text) {
                    faults.push(format!("{}:{line}", file.display()));
                }
            }
        }
        assert!(faults.is_empty(), "tr() without a literal: {faults:?}");
        assert_eq!(calls_without_literal("x = tr(name);"), [1]);
        assert!(
            calls_without_literal("pub fn tr(msgid: &str)\nlet y = attr(x) + tr(\"a\");")
                .is_empty()
        );
    }

    #[test]
    fn fields() {
        assert_eq!(fill("{a} and {b}", &[("a", "1"), ("b", "2")]), "1 and 2");
        assert_eq!(fill("{a}{a}", &[("a", "x")]), "xx");
        assert_eq!(fill("{unknown} {", &[("a", "x")]), "{unknown} {");
        assert_eq!(
            fill("valid until {fin}.", &[("fin", "é")]),
            "valid until é."
        );
    }

    /// No translator is registered in the tests: the source language, with its plural.
    #[test]
    fn english_without_a_translator() {
        assert_eq!(tr("Cancel"), "Cancel");
        assert_eq!(tr_marked("Aruba"), "Aruba");
        assert_eq!(tr_ctx("menu", "Open"), "Open");
        assert_eq!(tr_n("{n} object", "{n} objects", 1), "{n} object");
        assert_eq!(tr_n("{n} object", "{n} objects", 0), "{n} objects");
        assert_eq!(tr_n("{n} object", "{n} objects", 2), "{n} objects");
    }
}
