// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 René Onier

//! « Find BitLocker Recovery Password » (J9.5, ADR 0025), as the tool of ADUC: the first eight
//! characters of the password ID that the recovery screen shows, looked for in the whole domain,
//! on the DC (never the local copy). Each result names its computer; the password is shown only
//! on demand, copied with the clipboard emptied after 30 s.

use std::sync::Arc;

use adw::prelude::*;
use annuaire_core::cache::Source;
use annuaire_views::recovery_views::{self as rv, Found};
use gtk::{gio, glib};

use crate::sheet::recovery_group;

/// The dialog, built in code (one entry, one list of groups).
pub fn dialog(source: Arc<dyn Source>) -> adw::Dialog {
    let texts = rv::texts();
    let dialog = adw::Dialog::builder()
        .title(texts.title)
        .content_width(560)
        .content_height(520)
        .build();
    let toasts = adw::ToastOverlay::new();
    let page = adw::PreferencesPage::new();
    let ask = adw::PreferencesGroup::builder()
        .description(texts.description)
        .build();
    let entry = adw::EntryRow::builder()
        .title(texts.entry)
        .input_hints(gtk::InputHints::NO_SPELLCHECK | gtk::InputHints::UPPERCASE_CHARS)
        .show_apply_button(true)
        .build();
    ask.add(&entry);
    page.add(&ask);
    let results: std::rc::Rc<std::cell::RefCell<Vec<adw::PreferencesGroup>>> =
        std::rc::Rc::default();
    let header = adw::HeaderBar::new();
    let view = adw::ToolbarView::new();
    view.add_top_bar(&header);
    toasts.set_child(Some(&page));
    view.set_content(Some(&toasts));
    dialog.set_child(Some(&view));
    let (weak_page, weak_toasts) = (page.downgrade(), toasts.downgrade());
    entry.connect_apply(move |entry| {
        let (Some(page), Some(toasts)) = (weak_page.upgrade(), weak_toasts.upgrade()) else {
            return;
        };
        for group in results.borrow_mut().drain(..) {
            page.remove(&group);
        }
        let prefix = match rv::prefix(&entry.text()) {
            Ok(prefix) => prefix,
            Err(text) => {
                entry.add_css_class("error");
                toasts.add_toast(adw::Toast::new(&text));
                return;
            }
        };
        entry.remove_css_class("error");
        let (source, results, page, toasts) = (
            source.clone(),
            results.clone(),
            page.clone(),
            toasts.clone(),
        );
        glib::spawn_future_local(async move {
            let found = gio::spawn_blocking(move || rv::search(source.as_ref(), &prefix)).await;
            let Ok(found) = found else { return };
            let said = |text: &str| adw::PreferencesGroup::builder().description(text).build();
            let groups: Vec<adw::PreferencesGroup> = match found {
                Found::Error(message) => vec![said(&glib::markup_escape_text(&message))],
                Found::None(text) => vec![said(&text)],
                Found::Passwords { heading, passwords } => {
                    let mut groups = vec![said(&heading)];
                    groups.extend(passwords.iter().map(|r| recovery_group(r, &toasts, true)));
                    groups
                }
            };
            for group in groups {
                page.add(&group);
                results.borrow_mut().push(group);
            }
        });
    });
    dialog
}
