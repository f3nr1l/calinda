// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 René Onier

//! The translator of the macOS application: the French catalogue embedded by `build.rs`
//! (one source, `po/fr.po`), chosen from the preferred languages of the user. Any other
//! language leaves the source language, English, as `annuaire-views` does without translator.

use annuaire_views::i18n::Translator;

mod fr {
    include!(concat!(env!("OUT_DIR"), "/catalog_fr.rs"));
}

/// Separator of the context and of the message in a key, as in a `.mo` file.
const CONTEXT_SEPARATOR: char = '\u{4}';

/// The catalogue of `po/fr.po`.
#[derive(Debug, Clone, Copy)]
pub struct French;

impl French {
    fn singular(key: &str) -> Option<&'static str> {
        let at = fr::SINGULAR.binary_search_by(|(k, _)| (*k).cmp(key)).ok()?;
        fr::SINGULAR.get(at).map(|(_, text)| *text)
    }

    fn plural(key: &str) -> Option<&'static [&'static str; 2]> {
        let at = fr::PLURAL.binary_search_by(|(k, _)| (*k).cmp(key)).ok()?;
        fr::PLURAL.get(at).map(|(_, forms)| forms)
    }

    /// True if the catalogue translates `msgid` (without context).
    pub fn knows(msgid: &str) -> bool {
        Self::singular(msgid).is_some()
    }
}

impl Translator for French {
    fn gettext(&self, msgid: &str) -> String {
        Self::singular(msgid).unwrap_or(msgid).to_owned()
    }

    fn pgettext(&self, context: &str, msgid: &str) -> String {
        let key = format!("{context}{CONTEXT_SEPARATOR}{msgid}");
        Self::singular(&key).unwrap_or(msgid).to_owned()
    }

    fn ngettext(&self, singular: &str, plural: &str, n: u64) -> String {
        match Self::plural(singular) {
            // `Plural-Forms: nplurals=2; plural=(n > 1);`, checked by `build.rs`.
            Some([one, many]) => if n > 1 { many } else { one }.to_string(),
            // The plural rule of English, the source language.
            None if n == 1 => singular.to_owned(),
            None => plural.to_owned(),
        }
    }
}

/// The language of the interface for the preferences of the user, most wanted first
/// (`fr-CA`, `en-US`…): the first one the application speaks.
pub fn choose(preferred: &[String]) -> &'static str {
    for language in preferred {
        let primary = language
            .split(['-', '_'])
            .next()
            .unwrap_or_default()
            .to_ascii_lowercase();
        match primary.as_str() {
            "fr" => return "fr",
            "en" => return "en",
            _ => {}
        }
    }
    "en"
}

#[cfg(test)]
mod tests {
    use super::*;

    fn languages(list: &[&str]) -> Vec<String> {
        list.iter().map(|l| (*l).to_owned()).collect()
    }

    #[test]
    fn language_of_the_preferences() {
        assert_eq!(choose(&languages(&["fr-CA", "en-US"])), "fr");
        assert_eq!(choose(&languages(&["en-GB", "fr-FR"])), "en");
        assert_eq!(choose(&languages(&["de-DE", "fr_FR"])), "fr");
        assert_eq!(choose(&languages(&["ja-JP"])), "en");
        assert_eq!(choose(&[]), "en");
    }

    #[test]
    fn messages() {
        assert_eq!(French.gettext("Cancel"), "Annuler");
        assert_eq!(French.gettext("Domains"), "Domaines");
        assert_eq!(
            French.gettext("Organizational unit"),
            "Unité d'organisation"
        );
        // A message with fields keeps them.
        assert_eq!(
            French.gettext("{principal}, valid until {fin}"),
            "{principal}, valable jusqu'au {fin}"
        );
        // A message on several lines of the catalogue.
        assert_eq!(
            French.gettext("{chemin}\nSHA-256: {empreinte}"),
            "{chemin}\nSHA-256 : {empreinte}"
        );
        // Without translation: the message itself.
        assert_eq!(
            French.gettext("not in the catalogue"),
            "not in the catalogue"
        );
        assert!(French::knows("Cancel") && !French::knows("not in the catalogue"));
    }

    #[test]
    fn contexts() {
        // The same English text, three French ones.
        assert_eq!(French.gettext("Enabled"), "Activé");
        assert_eq!(French.pgettext("state", "Enabled"), "Actif");
        assert_eq!(French.pgettext("feminine", "Enabled"), "Activée");
        assert_eq!(French.pgettext("no such context", "Enabled"), "Enabled");
    }

    #[test]
    fn french_plurals() {
        let form = |n| French.ngettext("{n} object", "{n} objects", n);
        // In French, zero is singular.
        assert_eq!(form(0), "{n} objet");
        assert_eq!(form(1), "{n} objet");
        assert_eq!(form(2), "{n} objets");
        assert_eq!(form(20_012), "{n} objets");
        // The singular of a plural entry, asked alone.
        assert_eq!(French.gettext("{n} object"), "{n} objet");
        // Not in the catalogue: the rule of English.
        assert_eq!(French.ngettext("{n} cat", "{n} cats", 0), "{n} cats");
        assert_eq!(French.ngettext("{n} cat", "{n} cats", 1), "{n} cat");
    }

    #[test]
    fn tables_are_sorted() {
        assert!(
            fr::SINGULAR
                .windows(2)
                .all(|w| matches!(w, [a, b] if a.0 < b.0))
        );
        assert!(
            fr::PLURAL
                .windows(2)
                .all(|w| matches!(w, [a, b] if a.0 < b.0))
        );
        assert!(fr::SINGULAR.len() > 3000);
    }
}
