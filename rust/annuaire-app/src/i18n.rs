// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 René Onier

//! Translations (ADR 0019, section 4): English is the source language, French the catalogue
//! `po/fr.po` of the domain `calinda`. The functions that translate (`tr`, `tr_ctx`, `tr_n`,
//! and `fill` for their fields) are those of `annuaire-views`, shared with the modules of the
//! views; this module gives them the gettext of the C library, as GtkBuilder reads the
//! catalogues.

use annuaire_views::i18n::{Translator, set_translator};
// `tr_ctx`: every text with a context left this crate for the views; kept for the next one.
#[allow(unused_imports)]
pub use annuaire_views::i18n::{fill, tr, tr_ctx, tr_n};
use gettextrs::{bind_textdomain_codeset, bindtextdomain, textdomain};

use crate::config;

/// The gettext of the C library, on the domain bound by [`init`].
#[derive(Debug)]
struct Gettext;

impl Translator for Gettext {
    fn gettext(&self, msgid: &str) -> String {
        gettextrs::gettext(msgid)
    }

    fn pgettext(&self, context: &str, msgid: &str) -> String {
        gettextrs::pgettext(context, msgid)
    }

    fn ngettext(&self, singular: &str, plural: &str, n: u64) -> String {
        gettextrs::ngettext(singular, plural, u32::try_from(n).unwrap_or(u32::MAX))
    }
}

/// Binds the domain for Rust and for GtkBuilder (Blueprint), before any window, and gives
/// gettext to the shared functions. The locale itself is set by GTK at its initialisation
/// (`setlocale` is unsafe in gettext-rs, and the crate forbids unsafe code), before any text
/// is translated.
pub fn init() {
    // Without catalogue or locale, the interface stays in English: not an error.
    let _ = bindtextdomain(config::GETTEXT_DOMAIN, config::locale_dir());
    let _ = bind_textdomain_codeset(config::GETTEXT_DOMAIN, "UTF-8");
    let _ = textdomain(config::GETTEXT_DOMAIN);
    set_translator(Box::new(Gettext));
}
