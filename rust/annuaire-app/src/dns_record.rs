// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 René Onier

//! Dialog of a DNS record (J3.4, `annuaire.ui.dns_enregistrement`): addition or
//! modification. Structure in `dialogue-enregistrement-dns.blp`.
//!
//! Only the fields of the type chosen are shown; the input is checked at each keystroke by
//! the core (`dns_write`), and « Continue » stays greyed while it is invalid. Continue reads
//! the name on the DC of the writes (`dns_write::build`): an inconsistency (CNAME not alone,
//! record already there or gone) shows here, otherwise the common preview opens
//! (`writes::propose`), with the new attempt in case of conflict on the SOA. The dialog
//! closes when the write succeeded.
//!
//! When adding an A or an AAAA, « Also create the reverse pointer » adds the PTR in the most
//! precise reverse zone that covers the address, if there is one (as the Windows DNS
//! console): one changeset, on two zones.

use adw::prelude::*;
use adw::subclass::prelude::*;
use annuaire_codecs::dns_record;
use annuaire_core::changes::Issue;
use annuaire_core::dns::Zone;
use annuaire_core::dns_write::{self, Request};
use gtk::{gio, glib};

use crate::dns_form::{self as df, Field, RecordForm, RecordInput};
use crate::dns_views as dv;
use crate::i18n::tr;
use crate::writes::{self, Options};

mod imp {
    use std::cell::{Cell, OnceCell};

    use adw::subclass::prelude::*;
    use gtk::glib;

    use crate::dns_form::RecordForm;
    use crate::scope::TemplateScope;

    #[derive(Default, gtk::CompositeTemplate)]
    #[template(resource = "/io/github/f3nr1l/Calinda/ui/dialogue-enregistrement-dns.ui")]
    pub struct RecordDialog {
        #[template_child]
        pub cancel_button: TemplateChild<gtk::Button>,
        #[template_child]
        pub confirm_button: TemplateChild<gtk::Button>,
        #[template_child]
        pub confirm_stack: TemplateChild<gtk::Stack>,
        #[template_child]
        pub message: TemplateChild<adw::Banner>,
        #[template_child]
        pub name_entry: TemplateChild<adw::EntryRow>,
        #[template_child]
        pub type_combo: TemplateChild<adw::ComboRow>,
        #[template_child]
        pub data_group: TemplateChild<adw::PreferencesGroup>,
        #[template_child]
        pub address_entry: TemplateChild<adw::EntryRow>,
        #[template_child]
        pub priority_entry: TemplateChild<adw::SpinRow>,
        #[template_child]
        pub weight_entry: TemplateChild<adw::SpinRow>,
        #[template_child]
        pub port_entry: TemplateChild<adw::SpinRow>,
        #[template_child]
        pub target_entry: TemplateChild<adw::EntryRow>,
        #[template_child]
        pub text_entry: TemplateChild<adw::EntryRow>,
        #[template_child]
        pub ttl_entry: TemplateChild<adw::SpinRow>,
        #[template_child]
        pub ptr_group: TemplateChild<adw::PreferencesGroup>,
        #[template_child]
        pub ptr_switch: TemplateChild<adw::SwitchRow>,
        #[template_child]
        pub state: TemplateChild<gtk::Label>,
        /// What the dialog is opened for (`dns_form::RecordForm`): the zone, the reverse
        /// zones, the value modified if any.
        pub form: OnceCell<RecordForm>,
        pub ready: Cell<bool>,
    }

    impl std::fmt::Debug for RecordDialog {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("RecordDialog").finish_non_exhaustive()
        }
    }

    #[glib::object_subclass]
    impl ObjectSubclass for RecordDialog {
        const NAME: &'static str = "AnnuaireDialogueEnregistrementDns";
        type Type = super::RecordDialog;
        type ParentType = adw::Dialog;

        fn class_init(klass: &mut Self::Class) {
            klass.bind_template();
            klass.set_template_scope(&TemplateScope::new::<super::RecordDialog>(&[
                ("cancel", |d, _| {
                    adw::prelude::AdwDialogExt::close(d);
                    None
                }),
                ("confirm", |d, _| {
                    d.validate();
                    None
                }),
                ("type_changed", |d, _| {
                    d.type_changed();
                    None
                }),
                ("changed", |d, _| {
                    d.changed();
                    None
                }),
            ]));
        }

        fn instance_init(obj: &glib::subclass::InitializingObject<Self>) {
            obj.init_template();
        }
    }

    impl ObjectImpl for RecordDialog {}
    impl WidgetImpl for RecordDialog {}
    impl AdwDialogImpl for RecordDialog {}
}

glib::wrapper! {
    /// Addition or modification of a DNS record (`AnnuaireDialogueEnregistrementDns`).
    pub struct RecordDialog(ObjectSubclass<imp::RecordDialog>)
        @extends adw::Dialog, gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget, gtk::ShortcutManager;
}

impl RecordDialog {
    /// Addition in `zone` (at the name `name` proposed), or modification of `value`, raw
    /// value shown of `name` (the one removed will be read again on the DC).
    pub fn new(zone: &Zone, zones: Vec<Zone>, name: &str, value: Option<Vec<u8>>) -> Self {
        let dialog: Self = glib::Object::new();
        let imp = dialog.imp();
        let form = RecordForm::new(zone, zones, value);
        imp.name_entry.set_text(RecordForm::name_text(name));
        dialog.fill_from(&form);
        let editing = form.editing();
        imp.data_group.set_description(Some(&form.zone_text()));
        let _ = imp.form.set(form);
        imp.ready.set(true);
        dialog.type_changed();
        // Focus on the first field to fill: the name when adding, the data when editing.
        let first: gtk::Widget = if editing {
            dialog.first_field()
        } else {
            imp.name_entry.clone().upcast()
        };
        dialog.set_focus(Some(&first));
        dialog
    }

    fn form(&self) -> &RecordForm {
        self.imp().form.get().expect("set by new")
    }

    fn rtype(&self) -> u16 {
        df::type_at(usize::try_from(self.imp().type_combo.selected()).unwrap_or(0))
    }

    fn first_field(&self) -> gtk::Widget {
        let imp = self.imp();
        match df::first_field(self.rtype()) {
            Field::Address => imp.address_entry.clone().upcast(),
            Field::Priority => imp.priority_entry.clone().upcast(),
            Field::Target => imp.target_entry.clone().upcast(),
            Field::Text => imp.text_entry.clone().upcast(),
            Field::Name | Field::Ttl => imp.ttl_entry.clone().upcast(),
        }
    }

    /// Modification: name and type fixed, fields filled from the value shown (`_remplir`).
    fn fill_from(&self, form: &RecordForm) {
        let imp = self.imp();
        let Some(prefill) = form.prefill() else {
            return;
        };
        self.set_title(&prefill.title);
        imp.name_entry.set_editable(false);
        imp.name_entry
            .set_tooltip_text(Some(&RecordForm::name_note()));
        if let Some(index) = prefill.rtype {
            imp.type_combo
                .set_selected(u32::try_from(index).unwrap_or(0));
        }
        imp.type_combo.set_sensitive(false);
        imp.ttl_entry.set_value(f64::from(prefill.ttl));
        if let Some(address) = &prefill.address {
            imp.address_entry.set_text(address);
        }
        for (row, value) in [
            (&imp.priority_entry, prefill.priority),
            (&imp.weight_entry, prefill.weight),
            (&imp.port_entry, prefill.port),
        ] {
            if let Some(value) = value {
                row.set_value(f64::from(value));
            }
        }
        if let Some(target) = &prefill.target {
            imp.target_entry.set_text(target);
        }
        if let Some(text) = &prefill.text {
            imp.text_entry.set_text(text);
        }
    }

    // --- Input ---------------------------------------------------------------------------

    /// `type_changed`.
    fn type_changed(&self) {
        let imp = self.imp();
        let rtype = self.rtype();
        let shown = df::fields(rtype);
        for (row, visible) in [
            (
                imp.address_entry.clone().upcast::<gtk::Widget>(),
                shown.address,
            ),
            (imp.priority_entry.clone().upcast(), shown.priority),
            (imp.weight_entry.clone().upcast(), shown.weight),
            (imp.port_entry.clone().upcast(), shown.port),
            (imp.target_entry.clone().upcast(), shown.target),
            (imp.text_entry.clone().upcast(), shown.text),
        ] {
            row.set_visible(visible);
        }
        if let Some(title) = df::target_title(rtype) {
            imp.target_entry.set_title(&title);
        }
        imp.address_entry.set_title(&df::address_title(rtype));
        imp.ptr_group.set_visible(self.form().ptr_offered(rtype));
        self.changed();
    }

    fn spin(row: &adw::SpinRow) -> i64 {
        row.value().round() as i64
    }

    /// What the fields hold.
    fn input(&self) -> RecordInput {
        let imp = self.imp();
        RecordInput {
            name: imp.name_entry.text().to_string(),
            rtype: self.rtype(),
            address: imp.address_entry.text().to_string(),
            priority: Self::spin(&imp.priority_entry),
            weight: Self::spin(&imp.weight_entry),
            port: Self::spin(&imp.port_entry),
            target: imp.target_entry.text().to_string(),
            text: imp.text_entry.text().to_string(),
            ttl: Self::spin(&imp.ttl_entry),
            ptr: imp.ptr_switch.is_active(),
        }
    }

    /// `changed`.
    fn changed(&self) {
        let imp = self.imp();
        if !imp.ready.get() {
            return;
        }
        imp.message.set_revealed(false);
        if let Some(hint) = self.form().ptr_hint(&self.input()) {
            imp.ptr_switch.set_sensitive(hint.available);
            if !hint.available {
                imp.ptr_switch.set_active(false);
            }
            imp.ptr_switch.set_subtitle(&hint.subtitle);
        }
        let check = self.form().check(&self.input());
        imp.state.set_label(&check.text);
        imp.confirm_button.set_sensitive(check.valid);
    }

    // --- Write ---------------------------------------------------------------------------

    /// `confirm`.
    fn validate(&self) {
        let imp = self.imp();
        let requests: Vec<Request> = match self.form().requests(&self.input()) {
            Ok(requests) => requests,
            Err(error) => {
                self.error(&dv::dns_error(&error));
                return;
            }
        };
        let Some(context) = writes::context(self) else {
            self.error(&tr("No domain is open."));
            return;
        };
        imp.confirm_stack.set_visible_child_name("attente");
        let weak = self.downgrade();
        glib::spawn_future_local(async move {
            let (connection, asked) = (context.connection.clone(), requests.clone());
            let built = gio::spawn_blocking(move || df::build(&connection, asked)).await;
            let Some(dialog) = weak.upgrade() else { return };
            dialog.imp().confirm_stack.set_visible_child_name("bouton");
            let changeset = match built {
                Ok(Ok(changeset)) => changeset,
                Ok(Err(dns_write::PrepareError::Dns(error))) => {
                    dialog.error(&dv::dns_error(&error));
                    return;
                }
                Ok(Err(error)) => {
                    let (message, detail) = df::prepare_message(&error, &context.profile.domain);
                    writes::show_error(&dialog, &tr("Cannot read"), &message, &detail);
                    return;
                }
                Err(_) => return,
            };
            let closing = dialog.downgrade();
            writes::propose(
                &dialog,
                changeset,
                Options {
                    retry: Some(df::retry(requests)),
                    finished: Some(Box::new(move |report| {
                        if report.is_some_and(|r| r.issue == Issue::Applied) {
                            if let Some(dialog) = closing.upgrade() {
                                dialog.close();
                            }
                        }
                    })),
                    ..Options::default()
                },
            );
        });
    }

    fn error(&self, text: &str) {
        let imp = self.imp();
        imp.message.set_title(text);
        imp.message.set_revealed(true);
    }

    /// Fills the fields as the user would (trials): name, type, data, TTL, PTR.
    pub fn trial_fill(&self, name: &str, rtype: &str, data: &str, ptr: bool) {
        let imp = self.imp();
        if !name.is_empty() {
            imp.name_entry.set_text(name);
        }
        if let Some(index) = df::type_index(rtype) {
            imp.type_combo
                .set_selected(u32::try_from(index).unwrap_or(0));
        }
        match self.rtype() {
            dns_record::A | dns_record::AAAA => imp.address_entry.set_text(data),
            dns_record::TXT => imp.text_entry.set_text(data),
            dns_record::CNAME | dns_record::PTR => imp.target_entry.set_text(data),
            _ => {
                let pieces: Vec<&str> = data.split_whitespace().collect();
                if let Some((target, numbers)) = pieces.split_last() {
                    let rows = [&imp.priority_entry, &imp.weight_entry, &imp.port_entry];
                    for (row, n) in rows.iter().zip(numbers) {
                        row.set_value(n.parse().unwrap_or(0.0));
                    }
                    imp.target_entry.set_text(target);
                }
            }
        }
        imp.ptr_switch.set_active(ptr);
        self.changed();
    }

    /// Clicks « Continue » once the input is valid (trials).
    pub fn trial_validate(&self) -> bool {
        if !self.imp().confirm_button.is_sensitive() {
            return false;
        }
        self.validate();
        true
    }

    /// The state line and the banner (trials).
    pub fn trial_state(&self) -> String {
        let imp = self.imp();
        format!(
            "{} | {}",
            imp.state.label(),
            if imp.message.is_revealed() {
                imp.message.title().to_string()
            } else {
                String::new()
            }
        )
    }
}
