// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 René Onier

//! Dialogs of the home screen (J2.2, `annuaire.ui.dialogues`): domain profile, Kerberos
//! ticket. Structure in `dialogue-profil.blp` and `dialogue-ticket.blp`. The discovery of the
//! DCs (DNS) and the ticket (KDC) are asked off the interface thread.

use adw::prelude::*;
use adw::subclass::prelude::*;
use annuaire_core::kerberos::{self, Ticket};
use annuaire_core::profile::{Mode, Profile};
use annuaire_core::storage;
use annuaire_views::profile_form::{self as pf, ProfileForm, capitalized, ticket_message};
use gtk::{gio, glib};

use crate::i18n::tr;
use crate::settings::ProfileStore;

fn show_error(banner: &adw::Banner, text: Option<&str>) {
    let text = text.unwrap_or("");
    banner.set_title(&capitalized(text));
    banner.set_revealed(!text.is_empty());
}

/// Replaces the proposed DCs after the automatic choice; keeps the chosen DC, even when the
/// DNS no longer announces it (`_proposer_dcs`).
fn propose_dcs(choice: &adw::ComboRow, list: &gtk::StringList, dcs: &[String]) {
    let selected = choice.selected();
    let chosen = list.string(selected).map(|s| s.to_string());
    let proposed = pf::proposed_dcs(selected as usize, chosen.as_deref(), dcs);
    let names: Vec<&str> = proposed.names.iter().map(String::as_str).collect();
    list.splice(1, list.n_items().saturating_sub(1), &names);
    if let Some(position) = proposed.selected {
        choice.set_selected(u32::try_from(position).unwrap_or(0));
    }
}

// --- Profile ---------------------------------------------------------------------------

type Saved = Box<dyn Fn(&Profile)>;

mod profile_imp {
    use std::cell::{OnceCell, RefCell};

    use adw::prelude::*;
    use adw::subclass::prelude::*;
    use annuaire_core::profile::Profile;
    use gtk::glib;

    use crate::scope::TemplateScope;
    use crate::settings::ProfileStore;

    #[derive(Default, gtk::CompositeTemplate)]
    #[template(resource = "/io/github/f3nr1l/Calinda/ui/dialogue-profil.ui")]
    pub struct ProfileDialog {
        #[template_child]
        pub confirm_button: TemplateChild<gtk::Button>,
        #[template_child]
        pub domain_entry: TemplateChild<adw::EntryRow>,
        #[template_child]
        pub discovery_row: TemplateChild<adw::ActionRow>,
        #[template_child]
        pub discovery_spinner: TemplateChild<gtk::Spinner>,
        #[template_child]
        pub dc_combo: TemplateChild<adw::ComboRow>,
        #[template_child]
        pub dc_list: TemplateChild<gtk::StringList>,
        #[template_child]
        pub write_dc_combo: TemplateChild<adw::ComboRow>,
        #[template_child]
        pub write_dc_list: TemplateChild<gtk::StringList>,
        #[template_child]
        pub mode_combo: TemplateChild<adw::ComboRow>,
        #[template_child]
        pub ca_row: TemplateChild<adw::ActionRow>,
        #[template_child]
        pub read_only_switch: TemplateChild<adw::SwitchRow>,
        #[template_child]
        pub cache_switch: TemplateChild<adw::SwitchRow>,
        #[template_child]
        pub smb2_switch: TemplateChild<adw::SwitchRow>,
        #[template_child]
        pub message: TemplateChild<adw::Banner>,
        pub store: OnceCell<ProfileStore>,
        pub origin: RefCell<Option<Profile>>,
        pub ca: RefCell<Option<String>>,
        pub searched: RefCell<String>,
        pub saved: RefCell<Option<super::Saved>>,
    }

    impl std::fmt::Debug for ProfileDialog {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("ProfileDialog")
                .field("origin", &self.origin)
                .finish_non_exhaustive()
        }
    }

    #[glib::object_subclass]
    impl ObjectSubclass for ProfileDialog {
        const NAME: &'static str = "AnnuaireDialogueProfil";
        type Type = super::ProfileDialog;
        type ParentType = adw::Dialog;

        fn class_init(klass: &mut Self::Class) {
            klass.bind_template();
            klass.set_template_scope(&TemplateScope::new::<super::ProfileDialog>(&[
                ("cancel", |d, _| {
                    d.close();
                    None
                }),
                ("mode_changed", |d, _| {
                    d.mode_changed();
                    None
                }),
                ("discover", |d, _| {
                    d.discover();
                    None
                }),
                ("choose_ca", |d, _| {
                    d.choose_ca();
                    None
                }),
                ("confirm", |d, _| {
                    d.validate();
                    None
                }),
            ]));
        }

        fn instance_init(obj: &glib::subclass::InitializingObject<Self>) {
            obj.init_template();
        }
    }

    impl ObjectImpl for ProfileDialog {}
    impl WidgetImpl for ProfileDialog {}
    impl AdwDialogImpl for ProfileDialog {}
}

glib::wrapper! {
    /// Adding or editing a domain profile.
    pub struct ProfileDialog(ObjectSubclass<profile_imp::ProfileDialog>)
        @extends adw::Dialog, gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget, gtk::ShortcutManager;
}

impl ProfileDialog {
    pub fn new(store: ProfileStore, profile: Option<&Profile>, saved: Saved) -> Self {
        let dialog: Self = glib::Object::new();
        let imp = dialog.imp();
        let _ = imp.store.set(store);
        *imp.saved.borrow_mut() = Some(saved);
        *imp.origin.borrow_mut() = profile.cloned();
        if let Some(profile) = profile {
            dialog.set_title(&tr("Edit the Profile"));
            imp.confirm_button.set_label(&tr("Save"));
            imp.domain_entry.set_text(&profile.domain);
            imp.domain_entry.set_editable(false); // key of the profile
            if let Some(dc) = &profile.preferred_dc {
                imp.dc_list.append(dc);
                imp.dc_combo.set_selected(1);
            }
            if let Some(dc) = &profile.write_dc {
                imp.write_dc_list.append(dc);
                imp.write_dc_combo.set_selected(1);
            }
            let mode = pf::MODES
                .iter()
                .position(|&m| m == profile.mode)
                .unwrap_or(0);
            imp.mode_combo
                .set_selected(u32::try_from(mode).unwrap_or(0));
            dialog.choose_ca_file(
                profile
                    .ca
                    .as_ref()
                    .map(|c| c.to_string_lossy().into_owned()),
            );
            imp.read_only_switch.set_active(profile.read_only);
            imp.cache_switch.set_active(profile.cache);
            imp.smb2_switch.set_active(profile.smb2_signing);
            dialog.discover();
        }
        dialog
    }

    fn selected_mode(&self) -> Mode {
        pf::mode_at(usize::try_from(self.imp().mode_combo.selected()).unwrap_or(0))
    }

    /// Looks the DCs of the domain up in the DNS (SRV), off the interface thread.
    fn discover(&self) {
        let imp = self.imp();
        let Some(domain) = pf::domain_typed(&imp.domain_entry.text()) else {
            return;
        };
        imp.searched.replace(domain.clone());
        imp.discovery_spinner.set_visible(true);
        imp.discovery_spinner.set_spinning(true);
        imp.discovery_row.set_subtitle(&pf::looking_up());
        let weak = self.downgrade();
        glib::spawn_future_local(async move {
            let asked = domain.clone();
            let found = gio::spawn_blocking(move || pf::find_dcs(&asked)).await;
            let Some(dialog) = weak.upgrade() else { return };
            let imp = dialog.imp();
            if *imp.searched.borrow() != domain {
                return; // a more recent search is running
            }
            imp.discovery_spinner.set_visible(false);
            imp.discovery_spinner.set_spinning(false);
            let Ok(found) = found else {
                imp.discovery_row.set_subtitle("");
                return;
            };
            let discovery = pf::discovery(found, &domain);
            imp.discovery_row.set_subtitle(&discovery.subtitle);
            if let Some(dcs) = &discovery.dcs {
                propose_dcs(&imp.dc_combo, &imp.dc_list, dcs);
                propose_dcs(&imp.write_dc_combo, &imp.write_dc_list, dcs);
            }
        });
    }

    /// Keeps the CA and shows its fingerprint, to compare with the one of the DC.
    fn choose_ca_file(&self, path: Option<String>) {
        let imp = self.imp();
        imp.ca.replace(path.clone());
        let Some(path) = path else { return };
        imp.ca_row.set_subtitle(&path);
        let weak = self.downgrade();
        glib::spawn_future_local(async move {
            let read = gio::File::for_path(&path).load_contents_future().await;
            let Some(dialog) = weak.upgrade() else { return };
            let subtitle = match &read {
                Ok((content, _etag)) => pf::ca_subtitle(&path, Ok(content)),
                Err(e) => pf::ca_subtitle(&path, Err(e.message().to_owned())),
            };
            dialog.imp().ca_row.set_subtitle(&subtitle);
        });
    }
}

// Template callbacks (`TemplateScope`).
impl ProfileDialog {
    fn mode_changed(&self) {
        self.imp().ca_row.set_visible(self.selected_mode().tls());
    }

    fn choose_ca(&self) {
        let files = gtk::FileDialog::builder()
            .title(pf::ca_chooser_title())
            .modal(true)
            .build();
        let root = self.root().and_downcast::<gtk::Window>();
        let weak = self.downgrade();
        files.open(root.as_ref(), gio::Cancellable::NONE, move |result| {
            // Cancelled: nothing to do.
            let Ok(file) = result else { return };
            if let (Some(dialog), Some(path)) = (weak.upgrade(), file.path()) {
                dialog.choose_ca_file(Some(path.to_string_lossy().into_owned()));
            }
        });
    }

    fn validate(&self) {
        let imp = self.imp();
        let Some(store) = imp.store.get() else { return };
        let chosen = |choice: &adw::ComboRow, list: &gtk::StringList| {
            let selected = choice.selected();
            (selected > 0)
                .then(|| list.string(selected))
                .flatten()
                .map(|s| s.to_string())
        };
        let form = ProfileForm {
            domain: imp.domain_entry.text().to_string(),
            preferred_dc: chosen(&imp.dc_combo, &imp.dc_list),
            mode: usize::try_from(imp.mode_combo.selected()).unwrap_or(0),
            ca: imp.ca.borrow().clone(),
            read_only: imp.read_only_switch.is_active(),
            write_dc: chosen(&imp.write_dc_combo, &imp.write_dc_list),
            cache: imp.cache_switch.is_active(),
            smb2_signing: imp.smb2_switch.is_active(),
        };
        let existing: Vec<String> = store.list().into_iter().map(|p| p.domain).collect();
        let profile = match form.profile(imp.origin.borrow().as_ref(), &existing) {
            Ok(profile) => profile,
            Err(problem) => {
                show_error(&imp.message, Some(&problem));
                return;
            }
        };
        store.save(&profile);
        if !profile.cache {
            // No more copy on this computer (JC.4).
            let _ = storage::erase(&storage::cache_path(&profile.domain, None));
        }
        self.close();
        if let Some(saved) = imp.saved.borrow().as_ref() {
            saved(&profile);
        }
    }
}

// --- Ticket ----------------------------------------------------------------------------

type Obtained = Box<dyn Fn(&Ticket)>;

mod ticket_imp {
    use std::cell::RefCell;

    use adw::subclass::prelude::*;
    use gtk::glib;

    use crate::scope::TemplateScope;

    #[derive(Default, gtk::CompositeTemplate)]
    #[template(resource = "/io/github/f3nr1l/Calinda/ui/dialogue-ticket.ui")]
    pub struct TicketDialog {
        #[template_child]
        pub get_button: TemplateChild<gtk::Button>,
        #[template_child]
        pub button_stack: TemplateChild<gtk::Stack>,
        #[template_child]
        pub group: TemplateChild<adw::PreferencesGroup>,
        #[template_child]
        pub account_entry: TemplateChild<adw::EntryRow>,
        #[template_child]
        pub password_entry: TemplateChild<adw::PasswordEntryRow>,
        #[template_child]
        pub message: TemplateChild<adw::Banner>,
        pub realm: RefCell<Option<String>>,
        pub obtained: RefCell<Option<super::Obtained>>,
    }

    impl std::fmt::Debug for TicketDialog {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("TicketDialog")
                .field("realm", &self.realm)
                .finish_non_exhaustive()
        }
    }

    #[glib::object_subclass]
    impl ObjectSubclass for TicketDialog {
        const NAME: &'static str = "AnnuaireDialogueTicket";
        type Type = super::TicketDialog;
        type ParentType = adw::Dialog;

        fn class_init(klass: &mut Self::Class) {
            klass.bind_template();
            klass.set_template_scope(&TemplateScope::new::<super::TicketDialog>(&[
                ("cancel", |d, _| {
                    d.cancel();
                    None
                }),
                ("get", |d, _| {
                    d.obtain();
                    None
                }),
            ]));
        }

        fn instance_init(obj: &glib::subclass::InitializingObject<Self>) {
            obj.init_template();
        }
    }

    impl ObjectImpl for TicketDialog {}
    impl WidgetImpl for TicketDialog {}
    impl AdwDialogImpl for TicketDialog {}
}

glib::wrapper! {
    /// A ticket obtained by password; the password is never kept: the typed text is copied
    /// once into a buffer and the field is emptied at once; the core overwrites the buffer as
    /// soon as GSSAPI has read it.
    pub struct TicketDialog(ObjectSubclass<ticket_imp::TicketDialog>)
        @extends adw::Dialog, gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget, gtk::ShortcutManager;
}

impl TicketDialog {
    pub fn new(realm: Option<String>, account: &str, obtained: Obtained) -> Self {
        let dialog: Self = glib::Object::new();
        let imp = dialog.imp();
        imp.account_entry.set_text(account);
        if let Some(realm) = &realm {
            imp.group.set_title(&pf::realm_title(realm));
        }
        *imp.realm.borrow_mut() = realm;
        *imp.obtained.borrow_mut() = Some(obtained);
        let focus: gtk::Widget = if account.is_empty() {
            imp.account_entry.get().upcast()
        } else {
            imp.password_entry.get().upcast()
        };
        dialog.set_focus(Some(&focus));
        dialog
    }

    fn busy(&self, active: bool) {
        let imp = self.imp();
        imp.button_stack
            .set_visible_child_name(if active { "attente" } else { "texte" });
        imp.get_button.set_sensitive(!active);
        imp.account_entry.set_sensitive(!active);
        imp.password_entry.set_sensitive(!active);
    }
}

// Template callbacks (`TemplateScope`).
impl TicketDialog {
    fn cancel(&self) {
        self.imp().password_entry.set_text("");
        self.close();
    }

    fn obtain(&self) {
        let imp = self.imp();
        let realm = imp.realm.borrow().clone();
        let mut password = imp.password_entry.text().as_bytes().to_vec();
        let request = pf::ticket_request(
            &imp.account_entry.text(),
            realm.as_deref(),
            !password.is_empty(),
        );
        let principal = match request {
            Ok(principal) => principal,
            Err(problem) => {
                // The password typed stays in its field while the account is corrected.
                show_error(&imp.message, Some(&problem));
                return;
            }
        };
        imp.password_entry.set_text("");
        show_error(&imp.message, None);
        self.busy(true);
        let weak = self.downgrade();
        glib::spawn_future_local(async move {
            let asked = principal.clone();
            let result =
                gio::spawn_blocking(move || kerberos::obtain_ticket(&asked, &mut password)).await;
            let Some(dialog) = weak.upgrade() else { return };
            dialog.busy(false);
            let imp = dialog.imp();
            match result {
                Ok(Ok(ticket)) => {
                    dialog.close();
                    if let Some(obtained) = imp.obtained.borrow().as_ref() {
                        obtained(&ticket);
                    }
                }
                Ok(Err(error)) => {
                    show_error(&imp.message, Some(&ticket_message(&error, &principal)));
                    let field: gtk::Widget = imp.password_entry.get().upcast();
                    dialog.set_focus(Some(&field));
                }
                Err(_) => show_error(&imp.message, Some(&pf::ticket_failed())),
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use annuaire_core::kerberos::{TicketError, TicketErrorKind};

    use super::*;

    #[test]
    fn banner_text() {
        assert_eq!(
            capitalized("invalid domain name: 'X'"),
            "Invalid domain name: 'X'"
        );
        assert_eq!(capitalized("é"), "É");
        assert_eq!(capitalized(""), "");
    }

    #[test]
    fn ticket_messages() {
        let error = |kind| TicketError {
            kind,
            detail: String::new(),
        };
        assert_eq!(
            ticket_message(&error(TicketErrorKind::PasswordRefused), "x@LAB.TEST"),
            "Password rejected for x@LAB.TEST."
        );
        assert_eq!(
            ticket_message(&error(TicketErrorKind::NoKdc), "x@LAB.TEST"),
            "No Kerberos server responds for the realm LAB.TEST."
        );
    }
}
