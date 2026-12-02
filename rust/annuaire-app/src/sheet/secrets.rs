// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 René Onier

//! Secrets of a computer in its sheet (ADR 0025): the « LAPS » tab (J9.4) and the « BitLocker »
//! tab (J9.5, recovery passwords under the computer). Read on the DC at
//! the first showing of the tab (`Source::reader`, never the local copy), kept while the sheet is
//! open and forgotten when it is read again or closed. A password is shown only on demand and
//! copied with the clipboard emptied after 30 s if it still holds it; never in a log, a journal
//! or a toast. « Expire now » is a changeset of the common path (preview, journal, inverse).

use adw::prelude::*;
use adw::subclass::prelude::*;
use annuaire_core::laps::{Reading, Schema, Secret};
use annuaire_views::sheet_secrets::{self as ss, SecretGroup, SecretLine};
use gtk::{gdk, gio, glib};

use super::Sheet;
use crate::writes::{self, Options};

pub use annuaire_views::sheet_secrets::CLIPBOARD_SECONDS;

/// The groups the secret tabs show; what they read is in the model (`sheet_secrets::Secrets`).
#[derive(Debug, Default)]
pub struct SecretWidgets {
    pub groups: Vec<adw::PreferencesGroup>,
    pub recovery_groups: Vec<adw::PreferencesGroup>,
}

/// Copies `secret` to the clipboard of `widget`, and empties the clipboard after
/// [`CLIPBOARD_SECONDS`] if it still holds it.
pub fn copy_secret(widget: &impl IsA<gtk::Widget>, secret: &Secret) {
    let clipboard = widget.as_ref().clipboard();
    clipboard.set_text(secret.reveal());
    let copied = secret.clone();
    glib::timeout_add_seconds_local_once(CLIPBOARD_SECONDS, move || {
        let display = gdk::Display::default();
        let Some(clipboard) = display.map(|d| d.clipboard()) else {
            return;
        };
        let check = clipboard.clone();
        clipboard.read_text_async(gio::Cancellable::NONE, move |text| {
            let held = text.ok().flatten();
            if ss::clipboard_still_holds(held.as_deref(), &copied) {
                check.set_content(None::<&gdk::ContentProvider>).ok();
            }
        });
    });
}

/// A row that shows a secret only on demand (« Show »), with « Copy ».
pub fn secret_row(title: &str, secret: &Secret, toasts: &adw::ToastOverlay) -> adw::ActionRow {
    let row = adw::ActionRow::builder()
        .title(title)
        .subtitle(ss::HIDDEN)
        .build();
    row.add_css_class("property");
    let show = gtk::ToggleButton::builder()
        .icon_name("view-reveal-symbolic")
        .tooltip_text(ss::show_label(false))
        .valign(gtk::Align::Center)
        .build();
    show.add_css_class("flat");
    let copy = gtk::Button::builder()
        .icon_name("edit-copy-symbolic")
        .tooltip_text(ss::copy_label())
        .valign(gtk::Align::Center)
        .build();
    copy.add_css_class("flat");
    let (shown, weak) = (secret.clone(), row.downgrade());
    show.connect_toggled(move |button| {
        if let Some(row) = weak.upgrade() {
            if button.is_active() {
                row.set_subtitle(&glib::markup_escape_text(shown.reveal()));
                row.add_css_class("monospace");
            } else {
                row.set_subtitle(ss::HIDDEN);
                row.remove_css_class("monospace");
            }
            button.set_tooltip_text(Some(&ss::show_label(button.is_active())));
        }
    });
    let (copied, toasts) = (secret.clone(), toasts.clone());
    copy.connect_clicked(move |button| {
        copy_secret(button, &copied);
        toasts.add_toast(adw::Toast::new(&ss::copied_text()));
    });
    row.add_suffix(&show);
    row.add_suffix(&copy);
    row
}

fn value_row(title: &str, value: &str) -> adw::ActionRow {
    let row = adw::ActionRow::builder()
        .title(title)
        .subtitle(glib::markup_escape_text(value).as_str())
        .subtitle_selectable(true)
        .build();
    row.add_css_class("property");
    row
}

/// The widgets of a group of a secret tab.
fn build_group(group: &SecretGroup, toasts: &adw::ToastOverlay) -> adw::PreferencesGroup {
    let built = adw::PreferencesGroup::new();
    if let Some(title) = &group.title {
        built.set_title(&glib::markup_escape_text(title));
    }
    if let Some(description) = &group.description {
        built.set_description(Some(&glib::markup_escape_text(description)));
    }
    for line in &group.lines {
        match line {
            SecretLine::Value { title, value } => built.add(&value_row(title, value)),
            SecretLine::Secret { title, secret } => built.add(&secret_row(title, secret, toasts)),
        }
    }
    built
}

impl Sheet {
    /// Forgets the secrets read and the groups that show them.
    pub(super) fn secrets_forget(&self) {
        let imp = self.imp();
        let groups = std::mem::take(&mut imp.secret_widgets.borrow_mut().groups);
        for group in groups {
            imp.laps_content.remove(&group);
        }
        let recovery = std::mem::take(&mut imp.secret_widgets.borrow_mut().recovery_groups);
        for group in recovery {
            imp.bitlocker_content.remove(&group);
        }
        imp.model.borrow_mut().secrets.forget();
    }

    fn recovery_group(&self, group: adw::PreferencesGroup) {
        let imp = self.imp();
        imp.bitlocker_content.add(&group);
        imp.secret_widgets.borrow_mut().recovery_groups.push(group);
    }

    /// Reads the recovery passwords under the computer, once per generation of the sheet.
    pub(super) fn bitlocker_load(&self) {
        let imp = self.imp();
        let generation = imp.model.borrow().generation();
        if !imp.model.borrow_mut().secrets.bitlocker_due(generation) {
            return;
        }
        let (source, dn, weak) = (self.source(), self.dn(), self.downgrade());
        glib::spawn_future_local(async move {
            let read = gio::spawn_blocking(move || ss::read_bitlocker(source.as_ref(), &dn)).await;
            let Some(sheet) = weak.upgrade() else { return };
            if !sheet.imp().model.borrow().is_current(generation) {
                return;
            }
            let Ok(read) = read else { return };
            let domain = sheet.source().profile().domain.clone();
            let toasts = sheet.imp().toasts.clone();
            for group in ss::bitlocker_groups(read, &domain) {
                sheet.recovery_group(build_group(&group, &toasts));
            }
        });
    }

    fn secrets_group(&self, group: adw::PreferencesGroup) {
        let imp = self.imp();
        imp.laps_content.add(&group);
        imp.secret_widgets.borrow_mut().groups.push(group);
    }

    fn laps_clear(&self) {
        let imp = self.imp();
        let groups = std::mem::take(&mut imp.secret_widgets.borrow_mut().groups);
        for group in groups {
            imp.laps_content.remove(&group);
        }
    }

    /// Reads LAPS on the DC, once per generation of the sheet (`again`: after « Expire now »).
    pub(super) fn laps_load(&self, again: bool) {
        let imp = self.imp();
        let generation = imp.model.borrow().generation();
        if !imp.model.borrow_mut().secrets.laps_due(generation, again) {
            return;
        }
        self.laps_clear();
        let reading = adw::PreferencesGroup::new();
        reading.add(&adw::ActionRow::builder().title(ss::reading_text()).build());
        self.secrets_group(reading);
        let (source, dn, weak) = (self.source(), self.dn(), self.downgrade());
        glib::spawn_future_local(async move {
            let read = gio::spawn_blocking(move || ss::read_laps(source.as_ref(), &dn)).await;
            let Some(sheet) = weak.upgrade() else { return };
            if !sheet.imp().model.borrow().is_current(generation) {
                return;
            }
            let Ok(read) = read else { return };
            sheet.laps_show(read);
        });
    }

    fn laps_show(&self, read: Result<Option<Reading>, annuaire_core::connection::Failure>) {
        let imp = self.imp();
        self.laps_clear();
        let domain = self.source().profile().domain.clone();
        let groups = {
            let mut model = imp.model.borrow_mut();
            let read_only = model.read_only;
            model.secrets.laps_read(read, &domain, read_only)
        };
        for group in groups.unwrap_or_default() {
            let built = build_group(&group, &imp.toasts);
            if let Some(schema) = group.expire {
                let (label, tooltip) = ss::expire_button();
                let button = gtk::Button::builder()
                    .label(label)
                    .valign(gtk::Align::Center)
                    .tooltip_text(tooltip)
                    .build();
                let weak = self.downgrade();
                button.connect_clicked(move |_| {
                    if let Some(sheet) = weak.upgrade() {
                        sheet.laps_expire(schema);
                    }
                });
                built.set_header_suffix(Some(&button));
            }
            self.secrets_group(built);
        }
    }

    /// « Expire now »: the expiration date set to now, through the preview.
    fn laps_expire(&self, schema: Schema) {
        let Some(reading) = self.imp().model.borrow().secrets.reading.clone() else {
            return;
        };
        let changeset = match ss::expire_changeset(&reading, schema) {
            Ok(changeset) => changeset,
            Err(message) => {
                self.imp().toasts.add_toast(adw::Toast::new(&message));
                return;
            }
        };
        let weak = self.downgrade();
        writes::propose(
            self,
            changeset,
            Options {
                finished: Some(Box::new(move |report| {
                    if report.is_some()
                        && let Some(sheet) = weak.upgrade()
                    {
                        sheet.laps_load(true);
                    }
                })),
                ..Options::default()
            },
        );
    }
}

/// One recovery password: its identifier, its date, the password on demand (`computer`: name the
/// computer too, for the search of the window).
pub fn recovery_group(
    recovery: &annuaire_core::bitlocker::Recovery,
    toasts: &adw::ToastOverlay,
    computer: bool,
) -> adw::PreferencesGroup {
    build_group(&ss::recovery_group(recovery, computer), toasts)
}
