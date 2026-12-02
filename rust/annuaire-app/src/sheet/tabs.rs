// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 René Onier

//! Account tabs of the sheet (J9.3, ADR 0024): logon hours (grid in local time, the
//! directory keeps UTC), logon workstations (an entry of the « Account » tab, plain draft
//! input), the « Delegation » tab of ADUC (none, unconstrained, constrained with or without
//! protocol transition, services chosen among the SPNs of the directory), resource-based
//! constrained delegation, service principal names checked against the forest, and the
//! protection against accidental deletion.
//!
//! Every change goes into the draft of the sheet like the others: the delegation flags as
//! an input of `userAccountControl`, the lists and binary values as edits of the attribute
//! (`AttributeEdit`), the protection as `Draft::protect`. « Apply » makes one changeset of
//! them (`sheet_views::prepare_changeset`): no other way of writing.

use adw::prelude::*;
use adw::subclass::prelude::*;
use annuaire_codecs::logon_hours::LogonHours;
use annuaire_core::account_tabs::{self as at, Delegation};
use annuaire_core::model::Object;
use annuaire_core::source::name_from_dn;
use annuaire_views::sheet_model::Shown;
use annuaire_views::sheet_tabs::{
    self as st, HoursGrid, ProtectionRead, ProtectionView, Refusal, ServicePicker, SpnChecked,
    SpnStep, TabRow,
};
use gtk::{gio, glib};

use super::Sheet;
use crate::i18n::tr;
use crate::members::MembersDialog;

pub use annuaire_views::sheet_tabs::local_offset_seconds;

impl Sheet {
    /// Shows what a gesture of the tabs came to: the refusal in a toast, then the bar and
    /// the lists from the draft.
    fn tabs_done(&self, kept: Result<(), Refusal>) {
        if let Err(refusal) = kept {
            self.imp()
                .toasts
                .add_toast(adw::Toast::new(&refusal.message));
            if refusal.before_draft {
                return;
            }
        }
        self.update_bar();
        self.tabs_refresh();
    }

    fn tabs_show_protection(&self, view: &ProtectionView) {
        let switch = &self.imp().protection_switch;
        switch.set_active(view.active);
        switch.set_sensitive(view.sensitive);
        switch.set_subtitle(&view.subtitle);
    }

    /// Fills the account tabs from the object read (in `show`, while `filling`).
    pub(super) fn tabs_show(&self, shown: &Shown) {
        let imp = self.imp();
        imp.delegation_page
            .set_visible(shown.sections.delegation_tab);
        imp.restrictions_group
            .set_visible(shown.sections.restrictions);
        // The protection read before (« Discard ») is shown until it is read again.
        let read_only = imp.model.borrow().read_only;
        self.tabs_show_protection(&shown.protection);
        imp.logon_hours_button
            .set_label(&st::hours_button_label(read_only));
        for widget in [
            imp.delegation_none.upcast_ref::<gtk::Widget>(),
            imp.delegation_any.upcast_ref(),
            imp.delegation_services.upcast_ref(),
            imp.protocol_kerberos.upcast_ref(),
            imp.protocol_any.upcast_ref(),
        ] {
            widget.set_sensitive(!read_only);
        }
        imp.spn_add_group.set_visible(!read_only);
        if let Some(choice) = shown.delegation {
            self.tabs_show_delegation(choice);
        }
        self.tabs_refresh();
    }

    fn tabs_show_delegation(&self, choice: Delegation) {
        let imp = self.imp();
        match choice {
            Delegation::None => imp.delegation_none.set_active(true),
            Delegation::Unconstrained => imp.delegation_any.set_active(true),
            Delegation::Constrained { any_protocol } => {
                imp.delegation_services.set_active(true);
                if any_protocol {
                    imp.protocol_any.set_active(true);
                } else {
                    imp.protocol_kerberos.set_active(true);
                }
            }
        }
        if !matches!(choice, Delegation::Constrained { .. }) {
            imp.protocol_kerberos.set_active(true);
        }
    }

    /// What is read after the display: the protection (DACL of the object), the names of
    /// the accounts of the RBCD descriptor, whether the DC lets the account write it.
    pub(super) fn tabs_read(&self, generation: u64, object: &Object) {
        let (source, dn, weak) = (self.source(), self.dn(), self.downgrade());
        let rbcd = self.imp().model.borrow().tabs.rbcd.clone();
        let account = object.account().is_some();
        self.tabs_busy(true);
        glib::spawn_future_local(async move {
            let read = gio::spawn_blocking(move || {
                st::read_after_display(source.as_ref(), &dn, &rbcd, account)
            })
            .await;
            let Some(sheet) = weak.upgrade() else { return };
            sheet.tabs_busy(false);
            let imp = sheet.imp();
            if !imp.model.borrow().is_current(generation) {
                return;
            }
            let Ok(read) = read else {
                return;
            };
            let domain = sheet.source().profile().domain.clone();
            let protection = {
                let mut model = imp.model.borrow_mut();
                let model = &mut *model;
                model
                    .tabs
                    .apply_read(&model.draft, read, &domain, model.read_only)
            };
            imp.filling.set(true);
            match protection {
                ProtectionRead::Known(view) => {
                    imp.protection_switch.set_active(view.active);
                    imp.protection_switch.set_subtitle(&view.subtitle);
                    imp.protection_switch.set_sensitive(view.sensitive);
                }
                ProtectionRead::Unknown(why) => imp.protection_switch.set_subtitle(&why),
            }
            imp.filling.set(false);
            sheet.tabs_refresh();
        });
    }

    /// The lists and summaries of the tabs, from the draft (or the values read).
    fn tabs_refresh(&self) {
        let imp = self.imp();
        let constrained = imp.delegation_services.is_active();
        let view = {
            let model = imp.model.borrow();
            model.tabs.view(
                &model.draft,
                model.read_only,
                constrained,
                local_offset_seconds(),
            )
        };
        imp.logon_hours_row.set_subtitle(&view.hours_summary);
        imp.add_services_button
            .set_visible(view.add_services_visible);
        fill_list(
            &imp.services_list,
            &view.services,
            view.removable.then(|| self.remover(at::DELEGATE_TO)),
        );
        fill_list(
            &imp.spn_list,
            &view.spns,
            view.removable.then(|| self.remover(at::SPN)),
        );
        imp.add_rbcd_button.set_visible(view.rbcd_editable);
        imp.rbcd_group
            .set_description(view.rbcd_description.as_deref());
        fill_list(
            &imp.rbcd_list,
            &view.rbcd,
            view.rbcd_editable.then(|| self.rbcd_remover()),
        );
    }

    fn remover(&self, attribute: &'static str) -> Box<dyn Fn(String)> {
        let weak = self.downgrade();
        Box::new(move |value: String| {
            let Some(sheet) = weak.upgrade() else { return };
            let kept = {
                let mut model = sheet.imp().model.borrow_mut();
                let model = &mut *model;
                model.tabs.remove_value(&mut model.draft, attribute, &value)
            };
            sheet.tabs_done(kept);
        })
    }

    fn rbcd_remover(&self) -> Box<dyn Fn(String)> {
        let weak = self.downgrade();
        Box::new(move |sid: String| {
            let Some(sheet) = weak.upgrade() else { return };
            let kept = {
                let mut model = sheet.imp().model.borrow_mut();
                let model = &mut *model;
                model.tabs.remove_rbcd(&mut model.draft, &sid)
            };
            if let Some(kept) = kept {
                sheet.tabs_done(kept);
            }
        })
    }

    /// `protection_changed`.
    pub(super) fn protection_changed(&self) {
        let imp = self.imp();
        if imp.filling.get() {
            return;
        }
        let wanted = imp.protection_switch.is_active();
        let kept = {
            let mut model = imp.model.borrow_mut();
            let model = &mut *model;
            model.tabs.set_protection(&mut model.draft, wanted)
        };
        if !kept {
            return;
        }
        imp.last_row.set(Some(imp.protection_switch.upcast_ref()));
        self.update_bar();
    }

    /// The choice of the « Delegation » tab: the flags of `userAccountControl` as an input,
    /// the list of services emptied when it no longer applies (as ADUC).
    pub(super) fn delegation_changed(&self) {
        let imp = self.imp();
        if imp.filling.get() || imp.model.borrow().record.is_none() {
            return;
        }
        let choice = if imp.delegation_any.is_active() {
            Delegation::Unconstrained
        } else if imp.delegation_services.is_active() {
            Delegation::Constrained {
                any_protocol: imp.protocol_any.is_active(),
            }
        } else {
            Delegation::None
        };
        imp.last_row.set(Some(imp.delegation_none.upcast_ref()));
        let kept = {
            let mut model = imp.model.borrow_mut();
            let model = &mut *model;
            model.tabs.choose_delegation(&mut model.draft, choice)
        };
        self.tabs_done(kept);
    }

    /// « Edit… » of the logon hours: the grid in local time.
    pub(super) fn edit_logon_hours(&self) -> adw::Dialog {
        let (hours, read_only) = {
            let model = self.imp().model.borrow();
            (model.tabs.hours(&model.draft), model.read_only)
        };
        let weak = self.downgrade();
        let dialog = logon_hours_dialog(
            hours,
            local_offset_seconds(),
            read_only,
            Box::new(move |hours| {
                if let Some(sheet) = weak.upgrade() {
                    sheet.tabs_set_hours(&hours);
                }
            }),
        );
        dialog.present(Some(self));
        dialog
    }

    fn tabs_set_hours(&self, hours: &LogonHours) {
        let imp = self.imp();
        imp.last_row.set(Some(imp.logon_hours_row.upcast_ref()));
        let kept = {
            let mut model = imp.model.borrow_mut();
            let model = &mut *model;
            model.tabs.set_hours(&mut model.draft, hours)
        };
        self.tabs_done(kept);
    }

    /// « Add Services… »: SPNs of the accounts of the directory.
    pub(super) fn add_services(&self) -> adw::Dialog {
        let weak = self.downgrade();
        let dialog = services_dialog(
            self.source().reader(&self.dn()),
            Box::new(move |chosen: Vec<String>| {
                if let Some(sheet) = weak.upgrade() {
                    sheet.tabs_add_services(&chosen);
                }
            }),
        );
        dialog.present(Some(self));
        dialog
    }

    fn tabs_add_services(&self, chosen: &[String]) {
        let kept = {
            let mut model = self.imp().model.borrow_mut();
            let model = &mut *model;
            model.tabs.add_services(&mut model.draft, chosen)
        };
        self.tabs_done(kept);
    }

    /// « Add Accounts… » of the RBCD: an account chosen, its SID read.
    pub(super) fn add_rbcd(&self) -> MembersDialog {
        let weak = self.downgrade();
        let dialog = MembersDialog::new(
            self.source(),
            Box::new(move |view| {
                if let Some(sheet) = weak.upgrade() {
                    sheet.tabs_add_rbcd(&view.dn, &view.title);
                }
            }),
        );
        dialog.present(Some(self));
        dialog
    }

    fn tabs_add_rbcd(&self, dn: &str, name: &str) {
        let (source, asked, weak, name) = (
            self.source(),
            dn.to_owned(),
            self.downgrade(),
            name.to_owned(),
        );
        self.tabs_busy(true);
        glib::spawn_future_local(async move {
            let read = gio::spawn_blocking(move || st::read_sid(source.as_ref(), &asked)).await;
            let Some(sheet) = weak.upgrade() else { return };
            sheet.tabs_busy(false);
            let Some(sid) = read.ok().flatten() else {
                sheet
                    .imp()
                    .toasts
                    .add_toast(adw::Toast::new(&st::no_sid_message(&name)));
                return;
            };
            let kept = {
                let mut model = sheet.imp().model.borrow_mut();
                let model = &mut *model;
                model.tabs.add_rbcd(&mut model.draft, sid, &name)
            };
            sheet.tabs_done(kept);
        });
    }

    /// The SPN typed: its form, then its uniqueness in the forest (global catalog).
    pub(super) fn add_spn(&self) {
        let imp = self.imp();
        let entry = imp.spn_entry.clone();
        let step = {
            let model = imp.model.borrow();
            model.tabs.spn_step(&model.draft, &entry.text())
        };
        let text = match step {
            SpnStep::Nothing => return,
            SpnStep::Malformed(problem) => {
                mark(&entry, Some(&problem));
                return;
            }
            SpnStep::Present => {
                entry.set_text("");
                mark(&entry, None);
                return;
            }
            SpnStep::Check(text) => text,
        };
        entry.set_sensitive(false);
        let (source, dn, weak) = (self.source(), self.dn(), self.downgrade());
        let asked = text.clone();
        self.tabs_busy(true);
        glib::spawn_future_local(async move {
            let owners =
                gio::spawn_blocking(move || st::find_spn_owners(source.as_ref(), &dn, &asked))
                    .await;
            let Some(sheet) = weak.upgrade() else { return };
            sheet.tabs_busy(false);
            let imp = sheet.imp();
            imp.spn_entry.set_sensitive(true);
            match st::spn_checked(owners.ok(), &text) {
                SpnChecked::Refused(problem) => {
                    mark(&imp.spn_entry, Some(&problem));
                    return;
                }
                SpnChecked::Add { warning } => {
                    if let Some(warning) = warning {
                        imp.toasts.add_toast(adw::Toast::new(&warning));
                    }
                }
            }
            mark(&imp.spn_entry, None);
            imp.spn_entry.set_text("");
            let kept = {
                let mut model = imp.model.borrow_mut();
                let model = &mut *model;
                model.tabs.add_spn(&mut model.draft, &text)
            };
            sheet.tabs_done(kept);
        });
    }

    fn tabs_busy(&self, started: bool) {
        self.imp().model.borrow_mut().tabs.busy(started);
    }

    /// A reading of the tabs is in flight (trials: the inputs and « Apply » wait).
    pub fn trial_busy(&self) -> bool {
        self.imp().model.borrow().tabs.pending > 0
    }

    /// Inputs of a trial for the tabs (`trial_input`); false if `name` is not one of them.
    pub(super) fn tabs_trial(&self, name: &str, value: &str) -> bool {
        let imp = self.imp();
        match name {
            "heures" => {
                if let Some(hours) = st::local_hours(value, local_offset_seconds()) {
                    self.tabs_set_hours(&hours);
                }
            }
            "delegation" => match value {
                "toute" => imp.delegation_any.set_active(true),
                "services" => {
                    imp.delegation_services.set_active(true);
                    imp.protocol_kerberos.set_active(true);
                }
                "services-tout" => {
                    imp.delegation_services.set_active(true);
                    imp.protocol_any.set_active(true);
                }
                _ => imp.delegation_none.set_active(true),
            },
            "service+" => self.tabs_add_services(&[value.to_owned()]),
            "service-" => self.remover(at::DELEGATE_TO)(value.to_owned()),
            "spn+" => {
                imp.spn_entry.set_text(value);
                self.add_spn();
            }
            "spn-" => self.remover(at::SPN)(value.to_owned()),
            "rbcd+" => self.tabs_add_rbcd(value, &name_from_dn(value)),
            "rbcd-" => self.rbcd_remover()(value.to_owned()),
            "protection" => imp.protection_switch.set_active(value == "1"),
            "grille" => {
                let _ = self.edit_logon_hours();
            }
            "services" => {
                let _ = self.add_services();
            }
            _ => return false,
        }
        true
    }
}

/// Marks an entry as refused (`problem`), or clears the mark.
fn mark(entry: &adw::EntryRow, problem: Option<&str>) {
    match problem {
        Some(problem) => {
            entry.add_css_class("error");
            entry.set_tooltip_text(Some(problem));
        }
        None => {
            entry.remove_css_class("error");
            entry.set_tooltip_text(None);
        }
    }
}

/// Rows in a boxed list; `remove`: a button per row, given the key of the row.
fn fill_list(list: &gtk::ListBox, rows: &[TabRow], remove: Option<Box<dyn Fn(String)>>) {
    list.remove_all();
    if rows.is_empty() {
        let row = adw::ActionRow::builder().title(tr("None")).build();
        row.add_css_class("dim-label");
        list.append(&row);
        return;
    }
    let remove = remove.map(std::rc::Rc::new);
    for TabRow {
        title,
        subtitle,
        key,
    } in rows
    {
        let row = adw::ActionRow::builder()
            .title(glib::markup_escape_text(title).as_str())
            .subtitle(glib::markup_escape_text(subtitle).as_str())
            .subtitle_selectable(true)
            .build();
        if let Some(remove) = &remove {
            let button = gtk::Button::from_icon_name("list-remove-symbolic");
            button.set_valign(gtk::Align::Center);
            button.add_css_class("flat");
            let label = st::remove_label(title);
            button.set_tooltip_text(Some(&label));
            button.update_property(&[gtk::accessible::Property::Label(&label)]);
            let (remove, key) = (remove.clone(), key.clone());
            button.connect_clicked(move |_| remove(key.clone()));
            row.add_suffix(&button);
        }
        list.append(&row);
    }
}

/// The grid of the logon hours, in local time, Monday first; `done` gets the hours chosen.
pub fn logon_hours_dialog(
    hours: LogonHours,
    offset_seconds: i64,
    read_only: bool,
    done: Box<dyn Fn(LogonHours)>,
) -> adw::Dialog {
    let model = std::rc::Rc::new(std::cell::RefCell::new(HoursGrid::new(
        hours,
        offset_seconds,
    )));
    let dialog = adw::Dialog::builder()
        .title(tr("Logon Hours"))
        .content_width(1080)
        .build();
    let header = adw::HeaderBar::builder()
        .show_start_title_buttons(false)
        .show_end_title_buttons(read_only)
        .build();
    let body = gtk::Box::new(gtk::Orientation::Vertical, 12);
    body.set_margin_top(12);
    body.set_margin_bottom(18);
    body.set_margin_start(18);
    body.set_margin_end(18);
    let explanation = gtk::Label::new(Some(&model.borrow().explanation()));
    explanation.set_wrap(true);
    explanation.set_xalign(0.0);
    explanation.add_css_class("dim-label");
    body.append(&explanation);
    let grid = gtk::Grid::builder()
        .row_spacing(2)
        .column_spacing(2)
        .halign(gtk::Align::Center)
        .build();
    let cells: std::rc::Rc<Vec<(usize, usize, gtk::ToggleButton)>> = std::rc::Rc::new(
        st::DAYS
            .iter()
            .enumerate()
            .flat_map(|(row, &day)| (0..24).map(move |hour| (row, day, hour)))
            .map(|(row, day, hour)| {
                let cell = gtk::ToggleButton::builder()
                    .active(model.borrow().allowed(day, hour))
                    .width_request(28)
                    .height_request(28)
                    .sensitive(!read_only)
                    .build();
                // Allowed hours in the accent colour, as the blue of ADUC.
                let paint = |cell: &gtk::ToggleButton| {
                    if cell.is_active() {
                        cell.add_css_class("suggested-action");
                    } else {
                        cell.remove_css_class("suggested-action");
                    }
                };
                paint(&cell);
                let grid_model = model.clone();
                cell.connect_toggled(move |cell| {
                    grid_model.borrow_mut().set(day, hour, cell.is_active());
                    paint(cell);
                });
                let label = st::cell_label(day, hour);
                cell.set_tooltip_text(Some(&label));
                cell.update_property(&[gtk::accessible::Property::Label(&label)]);
                grid.attach(
                    &cell,
                    i32::try_from(hour).unwrap_or(0) + 1,
                    i32::try_from(row).unwrap_or(0) + 1,
                    1,
                    1,
                );
                (day, hour, cell)
            })
            .collect(),
    );
    // Hours as plain labels: a button per column would make the grid too wide.
    for hour in 0..24usize {
        let label = gtk::Label::new(Some(&hour.to_string()));
        label.add_css_class("caption");
        label.add_css_class("dim-label");
        label.set_width_chars(2);
        grid.attach(&label, i32::try_from(hour).unwrap_or(0) + 1, 0, 1, 1);
    }
    for (row, &day) in st::DAYS.iter().enumerate() {
        let button = gtk::Button::with_label(&st::day_name(day));
        button.add_css_class("flat");
        button.set_halign(gtk::Align::End);
        let label = st::whole_day_label(day);
        button.set_tooltip_text(Some(&label));
        button.update_property(&[gtk::accessible::Property::Label(&label)]);
        button.set_sensitive(!read_only);
        let (cells, model) = (cells.clone(), model.clone());
        button.connect_clicked(move |_| {
            let on = model.borrow_mut().toggle_day(day);
            for (_, _, c) in cells.iter().filter(|(d, _, _)| *d == day) {
                c.set_active(on);
            }
        });
        grid.attach(&button, 0, i32::try_from(row).unwrap_or(0) + 1, 1, 1);
    }
    let scrolled = gtk::ScrolledWindow::builder()
        .child(&grid)
        .vscrollbar_policy(gtk::PolicyType::Never)
        .propagate_natural_width(true)
        .build();
    body.append(&scrolled);
    let actions = gtk::Box::new(gtk::Orientation::Horizontal, 6);
    actions.set_halign(gtk::Align::Center);
    for (text, on) in [(tr("Allow All"), true), (tr("Deny All"), false)] {
        let button = gtk::Button::with_label(&text);
        button.add_css_class("pill");
        button.set_sensitive(!read_only);
        let (cells, model) = (cells.clone(), model.clone());
        button.connect_clicked(move |_| {
            model.borrow_mut().set_all(on);
            for (_, _, c) in cells.iter() {
                c.set_active(on);
            }
        });
        actions.append(&button);
    }
    body.append(&actions);
    if !read_only {
        let cancel = gtk::Button::with_label(&tr("Cancel"));
        let weak = dialog.downgrade();
        cancel.connect_clicked(move |_| {
            if let Some(d) = weak.upgrade() {
                d.close();
            }
        });
        header.pack_start(&cancel);
        let ok = gtk::Button::with_label(&tr("OK"));
        ok.add_css_class("suggested-action");
        let (weak, model) = (dialog.downgrade(), model.clone());
        ok.connect_clicked(move |_| {
            let chosen = model.borrow().chosen();
            done(chosen);
            if let Some(d) = weak.upgrade() {
                d.close();
            }
        });
        header.pack_end(&ok);
    }
    let view = adw::ToolbarView::new();
    view.add_top_bar(&header);
    view.set_content(Some(&body));
    dialog.set_child(Some(&view));
    dialog
}

/// « Add Services »: the accounts whose name starts with the text typed, each SPN a row to
/// tick; `done` gets the SPNs ticked.
pub fn services_dialog(
    reader: std::sync::Arc<annuaire_core::Connection>,
    done: Box<dyn Fn(Vec<String>)>,
) -> adw::Dialog {
    let dialog = adw::Dialog::builder()
        .title(tr("Add Services"))
        .content_width(560)
        .content_height(560)
        .build();
    let header = adw::HeaderBar::builder()
        .show_start_title_buttons(false)
        .show_end_title_buttons(false)
        .build();
    let cancel = gtk::Button::with_label(&tr("Cancel"));
    let add = gtk::Button::with_label(&tr("Add"));
    add.add_css_class("suggested-action");
    add.set_sensitive(false);
    header.pack_start(&cancel);
    header.pack_end(&add);
    let body = gtk::Box::new(gtk::Orientation::Vertical, 12);
    body.set_margin_top(12);
    body.set_margin_bottom(12);
    body.set_margin_start(12);
    body.set_margin_end(12);
    let search = gtk::SearchEntry::builder()
        .placeholder_text(tr("Name of a user or computer"))
        .build();
    search.update_property(&[gtk::accessible::Property::Label(&tr(
        "Name of a user or computer",
    ))]);
    let status = gtk::Label::new(Some(&ServicePicker::invitation()));
    status.set_wrap(true);
    status.set_xalign(0.0);
    status.add_css_class("dim-label");
    let list = gtk::ListBox::new();
    list.set_selection_mode(gtk::SelectionMode::None);
    list.add_css_class("boxed-list");
    list.update_property(&[gtk::accessible::Property::Label(&tr("Services found"))]);
    let scrolled = gtk::ScrolledWindow::builder()
        .child(&list)
        .vexpand(true)
        .hscrollbar_policy(gtk::PolicyType::Never)
        .build();
    body.append(&search);
    body.append(&status);
    body.append(&scrolled);
    let view = adw::ToolbarView::new();
    view.add_top_bar(&header);
    view.set_content(Some(&body));
    dialog.set_child(Some(&view));

    let picker: std::rc::Rc<std::cell::RefCell<ServicePicker>> = std::rc::Rc::default();
    {
        let (list, status, picker, add) =
            (list.clone(), status.clone(), picker.clone(), add.clone());
        search.connect_search_changed(move |entry| {
            let search = picker.borrow_mut().search(&entry.text());
            list.remove_all();
            add.set_sensitive(false);
            let Some((asked, text)) = search else {
                return;
            };
            status.set_label(&ServicePicker::searching());
            let domain = reader.profile().domain.clone();
            let (reader, list, status, picker, add) = (
                reader.clone(),
                list.clone(),
                status.clone(),
                picker.clone(),
                add.clone(),
            );
            glib::spawn_future_local(async move {
                let found = gio::spawn_blocking(move || ServicePicker::find(&reader, &text)).await;
                let Ok(found) = found else { return };
                let Some(found) = picker.borrow_mut().found(asked, found, &domain) else {
                    return;
                };
                status.set_label(&found.status);
                for (position, service) in found.rows.iter().enumerate() {
                    let check = gtk::CheckButton::new();
                    check.set_valign(gtk::Align::Center);
                    let row = adw::ActionRow::builder()
                        .title(glib::markup_escape_text(&service.spn).as_str())
                        .subtitle(glib::markup_escape_text(&service.account).as_str())
                        .activatable_widget(&check)
                        .build();
                    row.add_prefix(&check);
                    let (picker_for, add_for) = (picker.clone(), add.clone());
                    check.connect_toggled(move |check| {
                        let any = picker_for.borrow_mut().tick(position, check.is_active());
                        add_for.set_sensitive(any);
                    });
                    list.append(&row);
                }
            });
        });
    }
    let weak = dialog.downgrade();
    cancel.connect_clicked(move |_| {
        if let Some(d) = weak.upgrade() {
            d.close();
        }
    });
    let weak = dialog.downgrade();
    add.connect_clicked(move |_| {
        let chosen = picker.borrow().chosen();
        done(chosen);
        if let Some(d) = weak.upgrade() {
            d.close();
        }
    });
    dialog
}

#[cfg(test)]
mod tests {
    use annuaire_codecs::logon_hours::LogonHours;
    use annuaire_views::sheet_tabs::{
        DAYS, day_name, hours_summary, hours_value, local_hours, offset_text,
    };

    #[test]
    fn offsets_and_summaries() {
        assert_eq!(offset_text(-4 * 3600), "UTC−04:00");
        assert_eq!(offset_text(5 * 3600 + 1800), "UTC+05:30");
        assert_eq!(hours_summary(&[], 0), "Logon allowed at all hours");
        assert_eq!(
            hours_summary(&[LogonHours::none().encode()], 0),
            "Logon never allowed"
        );
        let mut some = LogonHours::none();
        some.0[0] = true;
        assert_eq!(
            hours_summary(&[some.encode()], -4 * 3600),
            "Logon allowed 1 hour a week (local time, UTC−04:00)"
        );
        assert_eq!(hours_summary(&[vec![0; 3]], 0), "Unreadable value");
        assert!(hours_value(&[], &LogonHours::default()).is_empty());
        assert_eq!(
            hours_value(&[some.encode()], &LogonHours::default()),
            vec![vec![0xFF; 21]]
        );
        assert_eq!(
            DAYS.iter().map(|&d| day_name(d)).next().as_deref(),
            Some("Monday")
        );
        // Monday to Friday, 08:00 to 18:00 in Martinique: 12:00 to 22:00 UTC.
        let office = local_hours("1-5:8-18", -4 * 3600).unwrap();
        assert_eq!(office.allowed(), 50);
        assert!(office.0[24 + 12] && office.0[24 + 21] && !office.0[24 + 22]);
        assert!(local_hours("7:0-24", 0).unwrap().0[..24].iter().all(|&a| a));
        assert!(local_hours("lundi", 0).is_none());
    }
}
