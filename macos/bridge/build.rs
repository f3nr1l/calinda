// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 René Onier

//! Embeds the French catalogue `po/fr.po` in the bridge, without `msgfmt`: the file is read
//! here and becomes two sorted tables of string literals (`src/catalog.rs` looks them up).
//! An entry without translation or marked `fuzzy` is left out, as `msgfmt` does; an obsolete
//! one (`#~`) is a comment.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::PathBuf;

/// The plural rule that `src/catalog.rs` implements for French. A catalogue that declares
/// another one stops the build rather than giving wrong plurals.
const FRENCH_PLURALS: &str = "nplurals=2; plural=(n > 1);";

#[derive(Default)]
struct Entry {
    context: Option<String>,
    id: String,
    plural: Option<String>,
    /// `msgstr`, or `msgstr[0]`, `msgstr[1]`…
    texts: Vec<String>,
    fuzzy: bool,
}

#[derive(Clone, Copy, PartialEq)]
enum Field {
    None,
    Context,
    Id,
    Plural,
    Text,
}

/// The content of a quoted string of a PO file, escapes resolved.
fn unquote(quoted: &str, line: usize) -> String {
    let inner = quoted
        .strip_prefix('"')
        .and_then(|q| q.strip_suffix('"'))
        .unwrap_or_else(|| panic!("fr.po:{line}: string expected"));
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some('n') => out.push('\n'),
            Some('t') => out.push('\t'),
            Some('r') => out.push('\r'),
            Some('"') => out.push('"'),
            Some('\\') => out.push('\\'),
            other => panic!("fr.po:{line}: unknown escape {other:?}"),
        }
    }
    out
}

fn parse(text: &str) -> Vec<Entry> {
    let mut entries = Vec::new();
    let mut current = Entry::default();
    let mut field = Field::None;
    let mut started = false;
    let mut flush = |current: &mut Entry, started: &mut bool| {
        if *started {
            entries.push(std::mem::take(current));
        } else {
            // Flags read before the entry they belong to.
            let fuzzy = current.fuzzy;
            *current = Entry {
                fuzzy,
                ..Entry::default()
            };
        }
        *started = false;
    };
    for (number, raw) in text.lines().enumerate() {
        let line_number = number + 1;
        let line = raw.trim();
        if line.is_empty() {
            flush(&mut current, &mut started);
            current.fuzzy = false;
            field = Field::None;
            continue;
        }
        if let Some(flags) = line.strip_prefix("#,") {
            if flags.split(',').any(|f| f.trim() == "fuzzy") {
                current.fuzzy = true;
            }
            continue;
        }
        if line.starts_with('#') {
            continue;
        }
        let (keyword, rest) = if line.starts_with('"') {
            ("", line)
        } else {
            line.split_once(' ')
                .unwrap_or_else(|| panic!("fr.po:{line_number}: keyword without a string"))
        };
        let value = unquote(rest.trim(), line_number);
        match keyword {
            "" => match field {
                Field::Context => current.context.get_or_insert_default().push_str(&value),
                Field::Id => current.id.push_str(&value),
                Field::Plural => current.plural.get_or_insert_default().push_str(&value),
                Field::Text => current
                    .texts
                    .last_mut()
                    .unwrap_or_else(|| panic!("fr.po:{line_number}: continuation of nothing"))
                    .push_str(&value),
                Field::None => panic!("fr.po:{line_number}: string outside of an entry"),
            },
            "msgctxt" => {
                started = true;
                current.context = Some(value);
                field = Field::Context;
            }
            "msgid" => {
                started = true;
                current.id = value;
                field = Field::Id;
            }
            "msgid_plural" => {
                current.plural = Some(value);
                field = Field::Plural;
            }
            keyword if keyword == "msgstr" || keyword.starts_with("msgstr[") => {
                current.texts.push(value);
                field = Field::Text;
            }
            other => panic!("fr.po:{line_number}: unknown keyword {other}"),
        }
    }
    flush(&mut current, &mut started);
    entries
}

/// Key of an entry in the tables: the context and the message, joined as in a `.mo` file.
fn key(context: Option<&str>, id: &str) -> String {
    match context {
        Some(context) => format!("{context}\u{4}{id}"),
        None => id.to_owned(),
    }
}

fn main() {
    let manifest = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").expect("manifest dir"));
    let po = manifest.join("../../po/fr.po");
    println!("cargo:rerun-if-changed={}", po.display());
    println!("cargo:rerun-if-changed=build.rs");
    let text = std::fs::read_to_string(&po)
        .unwrap_or_else(|e| panic!("cannot read {}: {e}", po.display()));
    let entries = parse(&text);

    let header = entries
        .iter()
        .find(|e| e.id.is_empty() && e.context.is_none())
        .and_then(|e| e.texts.first())
        .expect("fr.po: no header");
    let plurals = header
        .lines()
        .find_map(|l| l.strip_prefix("Plural-Forms:"))
        .map(str::trim)
        .expect("fr.po: no Plural-Forms");
    assert_eq!(
        plurals, FRENCH_PLURALS,
        "fr.po declares a plural rule that src/catalog.rs does not implement"
    );

    let mut singular: BTreeMap<String, String> = BTreeMap::new();
    let mut plural: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for entry in &entries {
        if entry.id.is_empty() || entry.fuzzy || entry.texts.iter().any(String::is_empty) {
            continue;
        }
        let Some(first) = entry.texts.first() else {
            continue;
        };
        let k = key(entry.context.as_deref(), &entry.id);
        // `gettext` of the singular of a plural entry gives its first form.
        singular.insert(k.clone(), first.clone());
        if entry.plural.is_some() {
            assert_eq!(entry.texts.len(), 2, "fr.po: two plural forms for {k:?}");
            plural.insert(k, entry.texts.clone());
        }
    }
    assert!(singular.len() > 1000, "fr.po: catalogue almost empty");

    // BTreeMap iterates in the byte order of the keys, the order `binary_search_by` needs.
    let mut out = String::new();
    writeln!(out, "pub static SINGULAR: &[(&str, &str)] = &[").unwrap();
    for (k, v) in &singular {
        writeln!(out, "    ({k:?}, {v:?}),").unwrap();
    }
    writeln!(out, "];").unwrap();
    writeln!(out, "pub static PLURAL: &[(&str, [&str; 2])] = &[").unwrap();
    for (k, forms) in &plural {
        writeln!(out, "    ({k:?}, {forms:?}),").unwrap();
    }
    writeln!(out, "];").unwrap();
    let target = PathBuf::from(std::env::var("OUT_DIR").expect("out dir")).join("catalog_fr.rs");
    std::fs::write(&target, out).expect("write the catalogue");
}
