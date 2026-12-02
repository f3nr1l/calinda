// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 René Onier

//! The texts of the Swift interface that no other source of the catalogue declares. xgettext
//! does not read Swift: a new text of `macos/app` is written here once more, by `tr`, so that
//! it enters `po/calinda.pot` (this file is listed in `po/POTFILES.in`) and gets its French
//! translation in `po/fr.po`. The test `swift_texts_are_in_the_catalogue` asks for it.

use annuaire_views::i18n::tr;

/// Never called: the calls are for xgettext.
#[allow(dead_code)]
pub(crate) fn declared() -> Vec<String> {
    vec![
        // The menu of the actions on the accounts (`AccountActions.swift`).
        tr("Actions"),
        // « File > New Window » (`AccountActions.swift`), on Shift+Cmd+N.
        tr("New Window"),
    ]
}
