// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 René Onier

//! « Security » tab of a file or folder of a share (ADR 0023 § 5, J8.4), as the one of
//! Windows, and the dialog of one permission entry. Structures in `dialogue-securite-ntfs.blp`
//! and `dialogue-entree-ntfs.blp`; texts in `share_views`; inheritance in `annuaire_core::ntfs`.
//!
//! The element and its ancestors are read in one batch of compounds: the ancestors say where
//! an inherited entry comes from and give the entries of the parent when inheritance is turned
//! on again. SIDs are named by the directory, then those it does not know (accounts and groups
//! local to the server) by the server itself (`lsarpc`). What is read is the « before » of the
//! changeset, compared with the server before the write (ADR 0006).
//!
//! « Continue » writes the descriptor as `SetSecurityInfo` does (`ntfs::composed`: canonical
//! order, automatic inheritance asked). If what the children of a folder inherit changes, or
//! if « Replace » is on, the descendants are counted and a confirmation of its own says how
//! many elements will be examined and where their descriptors are saved, before the common
//! preview, which then holds a second operation: the propagation (`PropagateInheritance`).
//!
//! J8.7: the owner is changed (« Change »: myself, Administrators, an account or group of the
//! directory) and, for a folder, replaced below; the auditing entries (SACL) are read with the
//! rest when the account holds SeSecurityPrivilege, shown, edited and propagated as the
//! permissions, and said missing otherwise (the tab stays usable).

use std::cell::{Cell, OnceCell, RefCell};
use std::rc::Rc;
use std::sync::Arc;

use adw::prelude::*;
use adw::subclass::prelude::*;
use annuaire_codecs::Sid;
use annuaire_codecs::sd::Ace;
use annuaire_core::cache::Source;
use annuaire_core::changes::Report;
use annuaire_core::propagation;
use annuaire_core::source::Item;
use annuaire_core::sysvol::Protection;
use gtk::{gio, glib};

use crate::delegation::{MAX_RESULTS, candidate_row, object_sid};
use crate::errors;
use crate::feed::Feed;
use crate::folders::{ShareFiles, file_problem};
use crate::gpo_dialogs::count_text;
use crate::i18n::tr;
use crate::ntfs_editor::{self as ne, AceForm, AuditKind, Editor, EntryRow};
use crate::scope::TemplateScope;
use crate::security_views as sv;
use crate::sheet_views::{self as sheet, ElementView};
use crate::writes::{self, Options};

fn empty(list: &gtk::ListBox) {
    while let Some(child) = list.row_at_index(0) {
        list.remove(&child);
    }
}

// --- The « Security » tab -----------------------------------------------------------------------

mod imp {
    use super::*;

    #[derive(Default, gtk::CompositeTemplate)]
    #[template(resource = "/io/github/f3nr1l/Calinda/ui/dialogue-securite-ntfs.ui")]
    pub struct FileSecurityDialog {
        #[template_child]
        pub title: TemplateChild<adw::WindowTitle>,
        #[template_child]
        pub state: TemplateChild<gtk::Stack>,
        #[template_child]
        pub error: TemplateChild<adw::StatusPage>,
        #[template_child]
        pub owner_row: TemplateChild<adw::ActionRow>,
        #[template_child]
        pub owner_button: TemplateChild<gtk::Button>,
        #[template_child]
        pub owner_replace_switch: TemplateChild<adw::SwitchRow>,
        #[template_child]
        pub inheritance_row: TemplateChild<adw::ActionRow>,
        #[template_child]
        pub inheritance_button: TemplateChild<gtk::Button>,
        #[template_child]
        pub entries_list: TemplateChild<gtk::ListBox>,
        #[template_child]
        pub audit_group: TemplateChild<adw::PreferencesGroup>,
        #[template_child]
        pub audit_unavailable: TemplateChild<gtk::Label>,
        #[template_child]
        pub audit_inheritance_row: TemplateChild<adw::ActionRow>,
        #[template_child]
        pub audit_inheritance_button: TemplateChild<gtk::Button>,
        #[template_child]
        pub audit_list: TemplateChild<gtk::ListBox>,
        #[template_child]
        pub audit_none: TemplateChild<gtk::Label>,
        #[template_child]
        pub kind_row: TemplateChild<adw::ComboRow>,
        #[template_child]
        pub audit_replace_switch: TemplateChild<adw::SwitchRow>,
        #[template_child]
        pub nobody_label: TemplateChild<gtk::Label>,
        #[template_child]
        pub add_group: TemplateChild<adw::PreferencesGroup>,
        #[template_child]
        pub creator_button: TemplateChild<gtk::Button>,
        #[template_child]
        pub principal_entry: TemplateChild<gtk::SearchEntry>,
        #[template_child]
        pub candidates_list: TemplateChild<gtk::ListBox>,
        #[template_child]
        pub candidates_count: TemplateChild<gtk::Label>,
        #[template_child]
        pub children_group: TemplateChild<adw::PreferencesGroup>,
        #[template_child]
        pub replace_switch: TemplateChild<adw::SwitchRow>,
        #[template_child]
        pub problems_group: TemplateChild<adw::PreferencesGroup>,
        #[template_child]
        pub problems: TemplateChild<gtk::Label>,
        #[template_child]
        pub continue_button: TemplateChild<gtk::Button>,
        pub source: OnceCell<Arc<dyn Source>>,
        pub connection: RefCell<Option<Arc<annuaire_core::connection::Connection>>>,
        pub files: OnceCell<ShareFiles>,
        pub path: RefCell<String>,
        pub folder: Cell<bool>,
        pub read_only: Cell<bool>,
        /// The draft of the tab (`ntfs_editor`): what was read, the entries, their
        /// inheritance, the owner; `None` until the element is read.
        pub editor: RefCell<Option<Editor>>,
        pub search: RefCell<Option<Rc<Feed>>>,
        pub received: RefCell<Vec<(ElementView, Option<Sid>)>>,
        /// The confirmation of a propagation, while it is shown.
        pub confirmation: RefCell<Option<(adw::AlertDialog, usize)>>,
    }

    impl std::fmt::Debug for FileSecurityDialog {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("FileSecurityDialog").finish_non_exhaustive()
        }
    }

    #[glib::object_subclass]
    impl ObjectSubclass for FileSecurityDialog {
        const NAME: &'static str = "AnnuaireDialogueSecuriteNtfs";
        type Type = super::FileSecurityDialog;
        type ParentType = adw::Dialog;

        fn class_init(klass: &mut Self::Class) {
            klass.bind_template();
            klass.set_template_scope(&TemplateScope::new::<super::FileSecurityDialog>(&[
                ("inheritance", |d, _| {
                    d.inheritance();
                    None
                }),
                ("owner", |d, _| {
                    d.choose_owner();
                    None
                }),
                ("audit_inheritance", |d, _| {
                    d.audit_inheritance();
                    None
                }),
                ("search", |d, _| {
                    d.search();
                    None
                }),
                ("add_everyone", |d, _| {
                    d.add_well_known("S-1-1-0");
                    None
                }),
                ("add_authenticated", |d, _| {
                    d.add_well_known("S-1-5-11");
                    None
                }),
                ("add_users", |d, _| {
                    d.add_well_known("S-1-5-32-545");
                    None
                }),
                ("add_administrators", |d, _| {
                    d.add_well_known("S-1-5-32-544");
                    None
                }),
                ("add_creator", |d, _| {
                    d.add_well_known("S-1-3-0");
                    None
                }),
                ("changed", |d, _| {
                    d.changed();
                    None
                }),
                ("cancel", |d, _| {
                    d.close();
                    None
                }),
                ("next", |d, _| {
                    d.proceed();
                    None
                }),
            ]));
        }

        fn instance_init(obj: &glib::subclass::InitializingObject<Self>) {
            obj.init_template();
        }
    }

    impl ObjectImpl for FileSecurityDialog {}
    impl WidgetImpl for FileSecurityDialog {}

    impl AdwDialogImpl for FileSecurityDialog {
        fn closed(&self) {
            self.obj().stop();
            self.parent_closed();
        }
    }
}

glib::wrapper! {
    /// The « Security » tab of a file or folder of a share (`AnnuaireDialogueSecuriteNtfs`).
    pub struct FileSecurityDialog(ObjectSubclass<imp::FileSecurityDialog>)
        @extends adw::Dialog, gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget, gtk::ShortcutManager;
}

impl FileSecurityDialog {
    pub fn new(
        source: Arc<dyn Source>,
        connection: Option<Arc<annuaire_core::connection::Connection>>,
        files: ShareFiles,
        path: &str,
        folder: bool,
    ) -> Self {
        let dialog: Self = glib::Object::new();
        let imp = dialog.imp();
        *imp.connection.borrow_mut() = connection;
        imp.title.set_subtitle(&files.unc(path));
        imp.read_only.set(source.profile().read_only);
        *imp.path.borrow_mut() = path.to_owned();
        imp.folder.set(folder);
        let _ = imp.source.set(source);
        let _ = imp.files.set(files);
        imp.children_group.set_visible(folder);
        imp.creator_button.set_visible(folder);
        let read_only = imp.read_only.get();
        imp.add_group.set_visible(!read_only);
        imp.continue_button.set_visible(!read_only);
        imp.inheritance_button.set_visible(!read_only);
        imp.owner_button.set_visible(!read_only);
        imp.audit_inheritance_button.set_visible(!read_only);
        imp.children_group.set_sensitive(!read_only);
        let weak = dialog.downgrade();
        imp.candidates_list.connect_row_activated(move |_, row| {
            if let Some(dialog) = weak.upgrade() {
                dialog.chosen(row);
            }
        });
        imp.state.set_visible_child_name("chargement");
        dialog.load();
        dialog
    }

    fn source(&self) -> Arc<dyn Source> {
        self.imp().source.get().expect("set by new").clone()
    }

    fn files(&self) -> &ShareFiles {
        self.imp().files.get().expect("set by new")
    }

    fn path(&self) -> String {
        self.imp().path.borrow().clone()
    }

    /// `work` on the draft, once the element is read. The draft is borrowed for the time of
    /// `work`: no widget is touched from it.
    fn with_editor<T>(&self, work: impl FnOnce(&mut Editor) -> T) -> Option<T> {
        self.imp().editor.borrow_mut().as_mut().map(work)
    }

    /// The element and its ancestors in one batch, then the names of the SIDs.
    fn load(&self) {
        let path = self.path();
        let files = self.files().clone();
        let server = files.server.clone();
        let protection = Protection::of_profile(self.source().profile().smb2_signing);
        let connection = self.imp().connection.borrow().clone();
        let weak = self.downgrade();
        glib::spawn_future_local(async move {
            let target = path.clone();
            let read = files.run(move |s| ne::fetch(s, &target)).await;
            let Some(dialog) = weak.upgrade() else { return };
            let decoded = match read {
                Ok(fetched) => fetched.decode(&path),
                Err(error) => Err(ne::Unreadable::Server(error)),
            };
            let descriptors = match decoded {
                Ok(Some(descriptors)) => descriptors,
                Ok(None) => return,
                Err(error) => return dialog.failed(&error),
            };
            let sids = descriptors.sids();
            let named =
                gio::spawn_blocking(move || ne::name_all(connection, &server, sids, protection))
                    .await
                    .unwrap_or_default();
            dialog.loaded(descriptors.named(named));
        });
    }

    fn failed(&self, error: &ne::Unreadable) {
        let imp = self.imp();
        let (title, description) = error.page(&self.files().server);
        imp.error.set_title(&title);
        imp.error
            .set_description(Some(&glib::markup_escape_text(&description)));
        imp.state.set_visible_child_name("erreur");
    }

    fn loaded(&self, reading: ne::Reading) {
        let imp = self.imp();
        let files = self.files();
        let editor = Editor::new(
            &files.server,
            &files.share,
            &self.path(),
            imp.folder.get(),
            reading,
        );
        let audit = editor.has_audit();
        if let Some(notice) = editor.audit_notice() {
            imp.audit_unavailable.set_label(&notice);
        }
        imp.audit_unavailable.set_visible(!audit);
        imp.audit_inheritance_row.set_visible(audit);
        imp.audit_list.set_visible(audit);
        imp.kind_row.set_visible(audit);
        imp.audit_replace_switch
            .set_visible(audit && imp.folder.get());
        *imp.editor.borrow_mut() = Some(editor);
        imp.state.set_visible_child_name("contenu");
        self.show();
    }

    fn show_owner(&self) {
        if let Some(text) = self.with_editor(|e| e.owner_text()) {
            self.imp()
                .owner_row
                .set_subtitle(&glib::markup_escape_text(&text));
        }
    }

    /// « Change » next to the owner: myself, the Administrators group, or an account or group
    /// of the directory.
    fn choose_owner(&self) {
        let weak = self.downgrade();
        OwnerDialog::new(
            self.source(),
            self.imp().connection.borrow().clone(),
            Box::new(move |sid, name| {
                if let Some(dialog) = weak.upgrade() {
                    dialog.set_owner(sid, name);
                }
            }),
        )
        .present(Some(self));
    }

    fn set_owner(&self, sid: Sid, name: Option<String>) {
        self.with_editor(|e| e.set_owner(sid, name.as_deref()));
        self.show_owner();
        self.changed();
    }

    /// The auditing entries (J8.7): explicit ones with « Edit » and « Remove », then the
    /// inherited ones.
    fn show_audit(&self) {
        let imp = self.imp();
        empty(&imp.audit_list);
        let shown = self.with_editor(|e| {
            e.has_audit()
                .then(|| (e.audit_entries(), e.audit_inheritance()))
        });
        let Some(Some((rows, (inheritance, button)))) = shown else {
            return;
        };
        for entry in &rows {
            imp.audit_list.append(&self.row(entry, true));
        }
        let none = rows.is_empty();
        imp.audit_list.set_visible(!none);
        imp.audit_none.set_visible(none);
        imp.audit_inheritance_row.set_subtitle(&inheritance);
        imp.audit_inheritance_button.set_label(&button);
    }

    fn show(&self) {
        let imp = self.imp();
        self.show_audit();
        empty(&imp.entries_list);
        self.show_owner();
        let Some((rows, (inheritance, button))) =
            self.with_editor(|e| (e.entries(), e.inheritance()))
        else {
            return;
        };
        for entry in &rows {
            imp.entries_list.append(&self.row(entry, false));
        }
        imp.entries_list.set_visible(!rows.is_empty());
        imp.inheritance_row.set_subtitle(&inheritance);
        imp.inheritance_button.set_label(&button);
        self.changed();
    }

    /// The row of a permission or of an auditing entry; an explicit one has its « Edit » and
    /// « Remove », unless the profile is read-only.
    fn row(&self, entry: &EntryRow, audit: bool) -> adw::ActionRow {
        let row = adw::ActionRow::builder()
            .title(glib::markup_escape_text(&entry.who).as_str())
            .subtitle(glib::markup_escape_text(&entry.subtitle).as_str())
            .subtitle_lines(0)
            .build();
        let icon = gtk::Image::from_icon_name(if audit {
            "system-search-symbolic"
        } else if entry.deny {
            "action-unavailable-symbolic"
        } else {
            "object-select-symbolic"
        });
        icon.update_property(&[gtk::accessible::Property::Label(&entry.mark)]);
        row.add_prefix(&icon);
        let Some(index) = entry.explicit.filter(|_| !self.imp().read_only.get()) else {
            return row;
        };
        type Handler = fn(&FileSecurityDialog, usize);
        let (edit, remove): (Handler, Handler) = if audit {
            (Self::edit_audit, Self::remove_audit)
        } else {
            (Self::edit, Self::remove)
        };
        let actions: [(&str, String, Handler); 2] = [
            ("document-edit-symbolic", tr("Edit"), edit),
            ("list-remove-symbolic", tr("Remove"), remove),
        ];
        for (icon, text, handler) in actions {
            let button = gtk::Button::builder()
                .icon_name(icon)
                .valign(gtk::Align::Center)
                .tooltip_text(text.as_str())
                .build();
            button.add_css_class("flat");
            button.update_property(&[gtk::accessible::Property::Label(&ne::action_label(
                &text, &entry.who, audit,
            ))]);
            let weak = self.downgrade();
            button.connect_clicked(move |_| {
                if let Some(dialog) = weak.upgrade() {
                    handler(&dialog, index);
                }
            });
            row.add_suffix(&button);
        }
        row
    }

    /// The switches of the propagation, given to the draft.
    fn sync(&self) {
        let imp = self.imp();
        let (replace, owner, audit) = (
            imp.replace_switch.is_active(),
            imp.owner_replace_switch.is_active(),
            imp.audit_replace_switch.is_active(),
        );
        self.with_editor(|e| {
            e.set_replace(replace);
            e.set_replace_owner(owner);
            e.set_replace_audit(audit);
        });
    }

    fn changed(&self) {
        let imp = self.imp();
        self.sync();
        let Some(status) = self.with_editor(Editor::refresh) else {
            return;
        };
        imp.nobody_label.set_visible(status.nobody);
        imp.problems.set_label(&status.error);
        imp.problems_group.set_visible(status.problems_visible);
        imp.continue_button.set_sensitive(status.can_continue);
    }

    // --- Edits -------------------------------------------------------------------------------

    fn edit(&self, index: usize) {
        self.edit_entry(index, false);
    }

    fn edit_audit(&self, index: usize) {
        self.edit_entry(index, true);
    }

    fn edit_entry(&self, index: usize, audit: bool) {
        let found = self
            .with_editor(|e| {
                if audit {
                    e.audit_entry(index)
                } else {
                    e.entry(index)
                }
            })
            .flatten();
        let Some((name, ace)) = found else { return };
        let weak = self.downgrade();
        FileAceDialog::new(
            &name,
            ace,
            self.imp().folder.get(),
            audit,
            Box::new(move |new| {
                if let Some(dialog) = weak.upgrade() {
                    dialog.with_editor(|e| {
                        if audit {
                            e.replace_audit_entry(index, new);
                        } else {
                            e.replace_entry(index, new);
                        }
                    });
                    dialog.show();
                }
            }),
        )
        .present(Some(self));
    }

    fn remove_audit(&self, index: usize) {
        self.with_editor(|e| e.remove_audit_entry(index));
        self.show();
    }

    fn remove(&self, index: usize) {
        self.with_editor(|e| e.remove_entry(index));
        self.show();
    }

    /// The entry dialog of an entry offered for a principal added: what it answers joins the
    /// draft.
    fn offer(&self, name: &str, ace: Ace, audit: bool) {
        let weak = self.downgrade();
        FileAceDialog::new(
            name,
            ace,
            self.imp().folder.get(),
            audit,
            Box::new(move |new| {
                if let Some(dialog) = weak.upgrade() {
                    dialog.with_editor(|e| {
                        if audit {
                            e.add_audit(new);
                        } else {
                            e.add(new);
                        }
                    });
                    dialog.show();
                }
            }),
        )
        .present(Some(self));
    }

    /// An auditing entry for a principal added (J8.7): success, with the rights and the
    /// scope Windows offers for a permission.
    fn add_audit(&self, sid: Sid) {
        let offered = self
            .with_editor(|e| e.offered_audit(&sid).map(|a| (e.name_of(&sid), a)))
            .flatten();
        if let Some((name, ace)) = offered {
            self.offer(&name, ace, true);
        }
    }

    /// A principal added: its entry, as Windows offers it, in the entry dialog; an auditing
    /// entry if « Kind of entry » says so.
    fn add(&self, sid: Sid) {
        let audit = self.imp().kind_row.selected() == 1
            && self.with_editor(|e| e.has_audit()) == Some(true);
        if audit {
            self.add_audit(sid);
            return;
        }
        let offered = self
            .with_editor(|e| e.offered(&sid).map(|a| (e.name_of(&sid), a)))
            .flatten();
        if let Some((name, ace)) = offered {
            self.offer(&name, ace, false);
        }
    }

    fn add_well_known(&self, text: &str) {
        if let Ok(sid) = text.parse::<Sid>() {
            self.add(sid);
        }
    }

    /// Disables inheritance (Windows' two choices), or turns it on again.
    fn inheritance(&self) {
        self.toggle_inheritance(false);
    }

    /// Disables the inheritance of the auditing entries (convert or remove), or turns it on.
    fn audit_inheritance(&self) {
        self.toggle_inheritance(true);
    }

    fn toggle_inheritance(&self, audit: bool) {
        let protected = self.with_editor(|e| {
            if audit {
                e.audit_protected()
            } else {
                e.protected()
            }
        });
        match protected {
            None => return,
            Some(true) => {
                self.set_inheritance(audit, None);
                return;
            }
            Some(false) => {}
        }
        let alert = adw::AlertDialog::new(
            Some(&tr("Disable Inheritance")),
            Some(&if audit {
                tr("What should become of the auditing entries inherited from the parent folder?")
            } else {
                tr("What should become of the entries inherited from the parent folder?")
            }),
        );
        alert.add_response("annuler", &tr("Cancel"));
        alert.add_response("supprimer", &tr("Remove All Inherited Entries"));
        alert.add_response("convertir", &tr("Convert into Explicit Entries"));
        alert.set_response_appearance("supprimer", adw::ResponseAppearance::Destructive);
        alert.set_default_response(Some("convertir"));
        alert.set_close_response("annuler");
        let weak = self.downgrade();
        alert.connect_response(None, move |_, response| {
            if let Some(dialog) = weak.upgrade() {
                match response {
                    "convertir" => dialog.set_inheritance(audit, Some(true)),
                    "supprimer" => dialog.set_inheritance(audit, Some(false)),
                    _ => {}
                }
            }
        });
        alert.present(Some(self));
    }

    /// Inheritance of the permissions, or of the auditing entries, disabled (`convert`: the
    /// inherited entries become explicit, else they go) or turned on again (`None`).
    fn set_inheritance(&self, audit: bool, convert: Option<bool>) {
        self.with_editor(|e| match (audit, convert) {
            (false, Some(convert)) => e.disable_inheritance(convert),
            (false, None) => e.enable_inheritance(),
            (true, Some(convert)) => e.disable_audit_inheritance(convert),
            (true, None) => e.enable_audit_inheritance(),
        });
        self.show();
    }

    // --- Search of a principal ---------------------------------------------------------------

    fn stop(&self) {
        if let Some(feed) = self.imp().search.take() {
            feed.cancel();
        }
    }

    fn search(&self) {
        self.stop();
        let imp = self.imp();
        empty(&imp.candidates_list);
        imp.received.borrow_mut().clear();
        imp.candidates_list.set_visible(false);
        let Some(filter) = sv::delegates_filter(&imp.principal_entry.text()) else {
            imp.candidates_count.set_label("");
            return;
        };
        imp.candidates_count.set_label(&tr("Searching…"));
        let source = self.source();
        let domain = source.profile().domain.clone();
        let (deliver_to, finish_to) = (self.downgrade(), self.downgrade());
        let feed = Feed::start(
            |notifier| source.search_under(filter, None, notifier).flux,
            move |items: Vec<Item>| {
                let Some(dialog) = deliver_to.upgrade() else {
                    return;
                };
                let imp = dialog.imp();
                for item in &items {
                    let view = sheet::element_from_item(item);
                    if imp.received.borrow().len() < MAX_RESULTS {
                        imp.candidates_list
                            .append(&candidate_row(&view, &tr("Add")));
                    }
                    imp.received.borrow_mut().push((view, object_sid(item)));
                }
                imp.candidates_list
                    .set_visible(!imp.received.borrow().is_empty());
                let n = imp.received.borrow().len();
                imp.candidates_count.set_label(&count_text(n, false));
            },
            move |error| {
                let Some(dialog) = finish_to.upgrade() else {
                    return;
                };
                let imp = dialog.imp();
                imp.search.take();
                match error {
                    Some(error) => imp
                        .candidates_count
                        .set_label(&errors::search_problem(&error, &domain).message),
                    None => {
                        let n = imp.received.borrow().len();
                        imp.candidates_count.set_label(&count_text(n, true));
                    }
                }
            },
        );
        *imp.search.borrow_mut() = Some(feed);
    }

    fn chosen(&self, row: &gtk::ListBoxRow) {
        let imp = self.imp();
        let dn = row.widget_name().to_string();
        let found = imp
            .received
            .borrow()
            .iter()
            .find(|(v, _)| v.dn == dn)
            .cloned();
        let Some((view, sid)) = found else { return };
        imp.principal_entry.set_text("");
        let (title, target) = (view.title.clone(), view.dn.clone());
        let name = move |dialog: &Self, sid: Sid| {
            dialog.with_editor(|e| e.add_name(sid, &title, &target));
            dialog.add(sid);
        };
        if let Some(sid) = sid {
            name(self, sid);
            return;
        }
        // The local copy may not carry the SID: it is read on the DC.
        let (source, weak) = (self.source(), self.downgrade());
        let target = view.dn.clone();
        glib::spawn_future_local(async move {
            let read = gio::spawn_blocking(move || source.record(&target, &["objectSid"])).await;
            let Some(dialog) = weak.upgrade() else { return };
            match read {
                Ok(Ok(Some(record))) => {
                    if let Some(sid) = record
                        .values("objectSid")
                        .first()
                        .and_then(|v| Sid::decode(v).ok())
                    {
                        name(&dialog, sid);
                    }
                }
                Ok(Err(failure)) => {
                    let domain = dialog.source().profile().domain.clone();
                    let problem = errors::failure_problem(&failure, &domain);
                    writes::show_error(
                        &dialog,
                        &tr("Unreadable SID"),
                        &problem.message,
                        &problem.detail,
                    );
                }
                _ => {}
            }
        });
    }

    // --- Writing -----------------------------------------------------------------------------

    fn proceed(&self) {
        self.changed();
        if !self.imp().continue_button.is_sensitive() {
            return;
        }
        if self.with_editor(|e| e.propagates()) != Some(true) {
            self.propose(None);
            return;
        }
        // The descendants counted before the confirmation.
        let imp = self.imp();
        imp.continue_button.set_sensitive(false);
        imp.continue_button.set_label(&tr("Counting…"));
        let (files, weak, path) = (self.files().clone(), self.downgrade(), self.path());
        glib::spawn_future_local(async move {
            let counted = files.run(move |s| propagation::count(s, &path)).await;
            let Some(dialog) = weak.upgrade() else { return };
            let imp = dialog.imp();
            imp.continue_button.set_label(&tr("Continue…"));
            imp.continue_button.set_sensitive(true);
            match counted {
                Ok((folders, files)) => dialog.confirm(folders, files),
                Err(error) => {
                    let problem = file_problem(&error, &dialog.files().server);
                    writes::show_error(
                        &dialog,
                        &tr("The subfolders cannot be counted"),
                        &problem.message,
                        &problem.detail,
                    );
                }
            }
        });
    }

    /// The confirmation of a propagation, apart from the preview: how many elements, where
    /// their descriptors are saved, that it can be stopped and undone.
    fn confirm(&self, folders: usize, files: usize) {
        self.sync();
        let Some(confirmation) = self.with_editor(|e| e.confirmation(folders, files)) else {
            return;
        };
        let total = confirmation.total;
        let alert = adw::AlertDialog::new(Some(&confirmation.heading), Some(&confirmation.text));
        alert.add_response("annuler", &tr("Cancel"));
        alert.add_response("propager", &tr("Continue to the Preview"));
        alert.set_response_appearance("propager", adw::ResponseAppearance::Suggested);
        alert.set_default_response(Some("propager"));
        alert.set_close_response("annuler");
        let weak = self.downgrade();
        alert.connect_response(None, move |_, response| {
            if let Some(dialog) = weak.upgrade() {
                dialog.imp().confirmation.take();
                if response == "propager" {
                    dialog.propose(Some(total));
                }
            }
        });
        *self.imp().confirmation.borrow_mut() = Some((alert.clone(), total));
        alert.present(Some(self));
    }

    /// The changeset to the common preview: the descriptor if it changes, then the
    /// propagation of `count` elements if any.
    fn propose(&self, count: Option<usize>) {
        self.sync();
        let Some(changeset) = self.with_editor(|e| e.changeset(count)).flatten() else {
            return;
        };
        let weak = self.downgrade();
        writes::propose(
            self,
            changeset,
            Options {
                finished: Some(Box::new(move |report| {
                    if let Some(dialog) = weak.upgrade() {
                        dialog.written(report);
                    }
                })),
                ..Options::default()
            },
        );
    }

    fn written(&self, report: Option<&Report>) {
        if report.is_some() {
            self.close();
        }
    }

    // --- Trials ------------------------------------------------------------------------------

    /// Read and shown (trials).
    pub fn trial_ready(&self) -> bool {
        self.imp().state.visible_child_name().as_deref() != Some("chargement")
    }

    /// Owner, inheritance, then each entry: principal and what it says (trials).
    pub fn trial_rows(&self) -> Vec<String> {
        let imp = self.imp();
        let mut out = vec![
            format!(
                "propriétaire | {}",
                imp.owner_row.subtitle().unwrap_or_default()
            ),
            format!(
                "héritage | {}",
                imp.inheritance_row.subtitle().unwrap_or_default()
            ),
        ];
        if imp.state.visible_child_name().as_deref() == Some("erreur") {
            out.push(format!(
                "erreur | {} | {}",
                imp.error.title(),
                imp.error.description().unwrap_or_default()
            ));
        }
        let mut i = 0;
        while let Some(row) = imp.entries_list.row_at_index(i) {
            if let Some(r) = row.downcast_ref::<adw::ActionRow>() {
                out.push(format!(
                    "{} | {}",
                    r.title(),
                    r.subtitle().unwrap_or_default()
                ));
            }
            i += 1;
        }
        if self.with_editor(|e| e.has_audit()) == Some(true) {
            out.push(format!(
                "audit, héritage | {}",
                imp.audit_inheritance_row.subtitle().unwrap_or_default()
            ));
            let mut i = 0;
            while let Some(row) = imp.audit_list.row_at_index(i) {
                if let Some(r) = row.downcast_ref::<adw::ActionRow>() {
                    out.push(format!(
                        "audit : {} | {}",
                        r.title(),
                        r.subtitle().unwrap_or_default()
                    ));
                }
                i += 1;
            }
        } else {
            out.push(format!("audit | {}", imp.audit_unavailable.label()));
        }
        out
    }

    /// Adds an auditing entry without the dialog: `sid`, `reussite`, `echec` or `tout`,
    /// `mask`, scope by its index in `SCOPES` (trials).
    pub fn trial_add_audit(&self, sid: &str, kind: &str, mask: u32, scope: usize) {
        let Ok(sid) = sid.parse::<Sid>() else { return };
        let kind = match kind {
            "echec" => AuditKind::Failure,
            "tout" => AuditKind::All,
            _ => AuditKind::Success,
        };
        self.with_editor(|e| e.add_plain_audit(&sid, kind, mask, scope));
        self.show();
    }

    /// Removes the explicit auditing entries of `sid` (trials).
    pub fn trial_remove_audit(&self, sid: &str) {
        let Ok(sid) = sid.parse::<Sid>() else { return };
        self.with_editor(|e| e.remove_audit_sid(&sid));
        self.show();
    }

    /// `convertir`, `supprimer` or `activer`, for the auditing entries (trials).
    pub fn trial_audit_inheritance(&self, how: &str) {
        match how {
            "convertir" => self.set_inheritance(true, Some(true)),
            "supprimer" => self.set_inheritance(true, Some(false)),
            _ => {
                if self.with_editor(|e| e.audit_protected()) == Some(true) {
                    self.audit_inheritance();
                }
            }
        }
    }

    pub fn trial_audit_replace(&self, on: bool) {
        self.imp().audit_replace_switch.set_active(on);
    }

    /// Opens the dialog of an auditing entry for `sid` (trials, for the audit).
    pub fn trial_open_audit_entry(&self, sid: &str) {
        if let Ok(sid) = sid.parse::<Sid>() {
            self.add_audit(sid);
        }
    }

    /// Adds an explicit entry without the entry dialog: `sid`, allowed or denied, `mask`,
    /// scope by its index in `SCOPES` (trials).
    pub fn trial_add(&self, sid: &str, deny: bool, mask: u32, scope: usize) {
        let Ok(sid) = sid.parse::<Sid>() else { return };
        self.with_editor(|e| e.add_plain(&sid, deny, mask, scope));
        self.show();
    }

    /// Removes the explicit entries of `sid` (trials).
    pub fn trial_remove(&self, sid: &str) {
        let Ok(sid) = sid.parse::<Sid>() else { return };
        self.with_editor(|e| e.remove_sid(&sid));
        self.show();
    }

    /// `convertir`, `supprimer` (inheritance disabled) or `activer` (trials).
    pub fn trial_inheritance(&self, how: &str) {
        match how {
            "convertir" => self.set_inheritance(false, Some(true)),
            "supprimer" => self.set_inheritance(false, Some(false)),
            _ => self.set_inheritance(false, None),
        }
    }

    pub fn trial_replace(&self, on: bool) {
        self.imp().replace_switch.set_active(on);
    }

    /// The owner chosen without the dialog (`moi`: the account, else a SID), and « Replace
    /// owner on subcontainers and objects » (trials).
    pub fn trial_owner(&self, sid: &str, below: bool) {
        self.imp().owner_replace_switch.set_active(below);
        if sid == "moi" {
            let (connection, weak) = (self.imp().connection.borrow().clone(), self.downgrade());
            glib::spawn_future_local(async move {
                let found = gio::spawn_blocking(move || {
                    connection.and_then(|c| annuaire_core::security::own_sid(&c).ok().flatten())
                })
                .await
                .ok()
                .flatten();
                if let (Some(dialog), Some(sid)) = (weak.upgrade(), found) {
                    dialog.set_owner(sid, None);
                }
            });
        } else if let Ok(sid) = sid.parse::<Sid>() {
            self.set_owner(sid, None);
        }
    }

    /// Opens the dialog of the owner (trials, for the audit).
    pub fn trial_open_owner(&self) {
        self.choose_owner();
    }

    /// « Continue » (trials).
    pub fn trial_proceed(&self) {
        self.proceed();
    }

    /// The count of the confirmation shown, if any (trials).
    pub fn trial_confirmation(&self) -> Option<usize> {
        self.imp().confirmation.borrow().as_ref().map(|(_, n)| *n)
    }

    /// Opens the entry dialog of a principal added (trials, for the audit).
    pub fn trial_open_entry(&self, sid: &str) {
        self.add_well_known(sid);
    }

    /// Answers the confirmation of a propagation (trials).
    pub fn trial_confirm(&self, propagate: bool) {
        let Some((alert, total)) = self.imp().confirmation.take() else {
            return;
        };
        alert.close();
        if propagate {
            self.propose(Some(total));
        }
    }
}

// --- One permission entry -----------------------------------------------------------------------

/// What follows the entry dialog: the entry chosen.
type Chosen = Box<dyn FnOnce(Ace)>;

mod entry_imp {
    use super::*;

    #[derive(Default, gtk::CompositeTemplate)]
    #[template(resource = "/io/github/f3nr1l/Calinda/ui/dialogue-entree-ntfs.ui")]
    pub struct FileAceDialog {
        #[template_child]
        pub title: TemplateChild<adw::WindowTitle>,
        #[template_child]
        pub type_row: TemplateChild<adw::ComboRow>,
        #[template_child]
        pub scope_row: TemplateChild<adw::ComboRow>,
        #[template_child]
        pub level_row: TemplateChild<adw::ComboRow>,
        #[template_child]
        pub one_level_switch: TemplateChild<adw::SwitchRow>,
        #[template_child]
        pub rights_group: TemplateChild<adw::PreferencesGroup>,
        pub rights: RefCell<Vec<(u32, adw::SwitchRow)>>,
        /// The entry being chosen (`ntfs_editor::AceForm`).
        pub form: RefCell<Option<AceForm>>,
        pub updating: Cell<bool>,
        pub chosen: RefCell<Option<Chosen>>,
    }

    impl std::fmt::Debug for FileAceDialog {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("FileAceDialog").finish_non_exhaustive()
        }
    }

    #[glib::object_subclass]
    impl ObjectSubclass for FileAceDialog {
        const NAME: &'static str = "AnnuaireDialogueEntreeNtfs";
        type Type = super::FileAceDialog;
        type ParentType = adw::Dialog;

        fn class_init(klass: &mut Self::Class) {
            klass.bind_template();
            klass.set_template_scope(&TemplateScope::new::<super::FileAceDialog>(&[
                ("changed", |_, _| None),
                ("level_chosen", |d, _| {
                    d.level_chosen();
                    None
                }),
                ("cancel", |d, _| {
                    d.close();
                    None
                }),
                ("confirm", |d, _| {
                    d.confirm();
                    None
                }),
            ]));
        }

        fn instance_init(obj: &glib::subclass::InitializingObject<Self>) {
            obj.init_template();
        }
    }

    impl ObjectImpl for FileAceDialog {}
    impl WidgetImpl for FileAceDialog {}
    impl AdwDialogImpl for FileAceDialog {}
}

glib::wrapper! {
    /// One NTFS permission entry (`AnnuaireDialogueEntreeNtfs`).
    pub struct FileAceDialog(ObjectSubclass<entry_imp::FileAceDialog>)
        @extends adw::Dialog, gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget, gtk::ShortcutManager;
}

impl FileAceDialog {
    pub fn new(name: &str, ace: Ace, folder: bool, audit: bool, chosen: Chosen) -> Self {
        let dialog: Self = glib::Object::new();
        let imp = dialog.imp();
        imp.title.set_subtitle(&glib::markup_escape_text(name));
        let form = AceForm::new(ace, folder, audit);
        imp.updating.set(true);
        if let Some(title) = form.title() {
            dialog.set_title(&title);
            imp.title.set_title(&title);
        }
        // As the « Auditing Entry » of Windows: success, failure, or both.
        if let Some(kinds) = form.kinds() {
            let kinds: Vec<&str> = kinds.iter().map(String::as_str).collect();
            imp.type_row.set_model(Some(&gtk::StringList::new(&kinds)));
        }
        imp.type_row.set_selected(form.kind() as u32);
        let scopes = form.scopes();
        let scopes: Vec<&str> = scopes.iter().map(String::as_str).collect();
        imp.scope_row
            .set_model(Some(&gtk::StringList::new(&scopes)));
        imp.scope_row.set_selected(form.scope() as u32);
        imp.scope_row.set_visible(folder);
        imp.one_level_switch.set_visible(folder);
        imp.one_level_switch.set_active(form.one_level());
        let texts = form.levels();
        let texts: Vec<&str> = texts.iter().map(String::as_str).collect();
        imp.level_row.set_model(Some(&gtk::StringList::new(&texts)));
        for (bit, title, active) in form.rights() {
            let row = adw::SwitchRow::builder()
                .title(title)
                .active(active)
                .build();
            let weak = dialog.downgrade();
            row.connect_active_notify(move |_| {
                if let Some(dialog) = weak.upgrade() {
                    dialog.right_toggled();
                }
            });
            imp.rights_group.add(&row);
            imp.rights.borrow_mut().push((bit, row));
        }
        *imp.form.borrow_mut() = Some(form);
        *imp.chosen.borrow_mut() = Some(chosen);
        dialog.show_level();
        imp.updating.set(false);
        dialog
    }

    /// `work` on the form; it is borrowed for the time of `work`: no widget is touched from it.
    fn with_form<T>(&self, work: impl FnOnce(&mut AceForm) -> T) -> Option<T> {
        self.imp().form.borrow_mut().as_mut().map(work)
    }

    fn show_level(&self) {
        if let Some(index) = self.with_form(|f| f.level()) {
            self.imp().level_row.set_selected(index as u32);
        }
    }

    fn level_chosen(&self) {
        let imp = self.imp();
        if imp.updating.get() {
            return;
        }
        let selected = imp.level_row.selected() as usize;
        let Some(mask) = self.with_form(|f| f.choose_level(selected)).flatten() else {
            return;
        };
        imp.updating.set(true);
        for (bit, row) in imp.rights.borrow().iter() {
            row.set_active(mask & bit != 0);
        }
        imp.updating.set(false);
    }

    fn right_toggled(&self) {
        let imp = self.imp();
        if imp.updating.get() {
            return;
        }
        let bits = imp
            .rights
            .borrow()
            .iter()
            .filter(|(_, row)| row.is_active())
            .fold(0, |bits, (bit, _)| bits | bit);
        self.with_form(|f| f.set_rights(bits));
        imp.updating.set(true);
        self.show_level();
        imp.updating.set(false);
    }

    /// The entry chosen; the original kept as it is if nothing changed (a generic right
    /// read on Windows stays generic).
    fn entry(&self) -> Option<Ace> {
        let imp = self.imp();
        let (kind, scope, one_level) = (
            imp.type_row.selected() as usize,
            imp.scope_row.selected() as usize,
            imp.one_level_switch.is_active(),
        );
        self.with_form(|f| {
            f.set_kind(kind);
            f.set_scope(scope);
            f.set_one_level(one_level);
            f.entry()
        })
        .flatten()
    }

    fn confirm(&self) {
        let Some(ace) = self.entry() else { return };
        let chosen = self.imp().chosen.take();
        self.close();
        if let Some(chosen) = chosen {
            chosen(ace);
        }
    }
}

// --- The owner ------------------------------------------------------------------------------------

/// What follows the dialog of the owner: the SID chosen and, if known, its name.
type OwnerChosen = Box<dyn FnOnce(Sid, Option<String>)>;

mod owner_imp {
    use super::*;

    #[derive(Default, gtk::CompositeTemplate)]
    #[template(resource = "/io/github/f3nr1l/Calinda/ui/dialogue-proprietaire-ntfs.ui")]
    pub struct OwnerDialog {
        #[template_child]
        pub myself_row: TemplateChild<adw::ActionRow>,
        #[template_child]
        pub principal_entry: TemplateChild<gtk::SearchEntry>,
        #[template_child]
        pub candidates_list: TemplateChild<gtk::ListBox>,
        #[template_child]
        pub candidates_count: TemplateChild<gtk::Label>,
        pub source: OnceCell<Arc<dyn Source>>,
        pub myself: Cell<Option<Sid>>,
        pub search: RefCell<Option<Rc<Feed>>>,
        pub received: RefCell<Vec<(ElementView, Option<Sid>)>>,
        pub chosen: RefCell<Option<OwnerChosen>>,
    }

    impl std::fmt::Debug for OwnerDialog {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("OwnerDialog").finish_non_exhaustive()
        }
    }

    #[glib::object_subclass]
    impl ObjectSubclass for OwnerDialog {
        const NAME: &'static str = "AnnuaireDialogueProprietaireNtfs";
        type Type = super::OwnerDialog;
        type ParentType = adw::Dialog;

        fn class_init(klass: &mut Self::Class) {
            klass.bind_template();
            klass.set_template_scope(&TemplateScope::new::<super::OwnerDialog>(&[
                ("myself", |d, _| {
                    if let Some(sid) = d.imp().myself.get() {
                        d.choose(sid, None);
                    }
                    None
                }),
                ("administrators", |d, _| {
                    if let Ok(sid) = "S-1-5-32-544".parse::<Sid>() {
                        d.choose(sid, None);
                    }
                    None
                }),
                ("search", |d, _| {
                    d.search();
                    None
                }),
                ("cancel", |d, _| {
                    d.close();
                    None
                }),
            ]));
        }

        fn instance_init(obj: &glib::subclass::InitializingObject<Self>) {
            obj.init_template();
        }
    }

    impl ObjectImpl for OwnerDialog {}
    impl WidgetImpl for OwnerDialog {}

    impl AdwDialogImpl for OwnerDialog {
        fn closed(&self) {
            if let Some(feed) = self.search.take() {
                feed.cancel();
            }
            self.parent_closed();
        }
    }
}

glib::wrapper! {
    /// The owner of a file or folder (`AnnuaireDialogueProprietaireNtfs`).
    pub struct OwnerDialog(ObjectSubclass<owner_imp::OwnerDialog>)
        @extends adw::Dialog, gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget, gtk::ShortcutManager;
}

impl OwnerDialog {
    pub fn new(
        source: Arc<dyn Source>,
        connection: Option<Arc<annuaire_core::connection::Connection>>,
        chosen: OwnerChosen,
    ) -> Self {
        let dialog: Self = glib::Object::new();
        let imp = dialog.imp();
        let _ = imp.source.set(source);
        *imp.chosen.borrow_mut() = Some(chosen);
        imp.myself_row.set_sensitive(false);
        imp.myself_row.set_subtitle(&tr("Searching…"));
        let weak = dialog.downgrade();
        imp.candidates_list.connect_row_activated(move |_, row| {
            if let Some(dialog) = weak.upgrade() {
                dialog.picked(row);
            }
        });
        // The SID of the account bound: `whoami`, then its `objectSid`.
        let weak = dialog.downgrade();
        glib::spawn_future_local(async move {
            let found = gio::spawn_blocking(move || {
                connection.map(|c| annuaire_core::security::own_sid(&c))
            })
            .await;
            let Some(dialog) = weak.upgrade() else { return };
            let imp = dialog.imp();
            match found {
                Ok(Some(Ok(Some(sid)))) => {
                    imp.myself.set(Some(sid));
                    imp.myself_row.set_subtitle(&sid.to_string());
                    imp.myself_row.set_sensitive(true);
                }
                _ => imp
                    .myself_row
                    .set_subtitle(&tr("The account in use cannot be read in the directory.")),
            }
        });
        dialog
    }

    fn source(&self) -> Arc<dyn Source> {
        self.imp().source.get().expect("set by new").clone()
    }

    fn choose(&self, sid: Sid, name: Option<String>) {
        let chosen = self.imp().chosen.take();
        self.close();
        if let Some(chosen) = chosen {
            chosen(sid, name);
        }
    }

    fn search(&self) {
        let imp = self.imp();
        if let Some(feed) = imp.search.take() {
            feed.cancel();
        }
        empty(&imp.candidates_list);
        imp.received.borrow_mut().clear();
        imp.candidates_list.set_visible(false);
        let Some(filter) = sv::delegates_filter(&imp.principal_entry.text()) else {
            imp.candidates_count.set_label("");
            return;
        };
        imp.candidates_count.set_label(&tr("Searching…"));
        let source = self.source();
        let domain = source.profile().domain.clone();
        let (deliver_to, finish_to) = (self.downgrade(), self.downgrade());
        let feed = Feed::start(
            |notifier| source.search_under(filter, None, notifier).flux,
            move |items: Vec<Item>| {
                let Some(dialog) = deliver_to.upgrade() else {
                    return;
                };
                let imp = dialog.imp();
                for item in &items {
                    let view = sheet::element_from_item(item);
                    if imp.received.borrow().len() < MAX_RESULTS {
                        imp.candidates_list
                            .append(&candidate_row(&view, &tr("Choose")));
                    }
                    imp.received.borrow_mut().push((view, object_sid(item)));
                }
                imp.candidates_list
                    .set_visible(!imp.received.borrow().is_empty());
                let n = imp.received.borrow().len();
                imp.candidates_count.set_label(&count_text(n, false));
            },
            move |error| {
                let Some(dialog) = finish_to.upgrade() else {
                    return;
                };
                let imp = dialog.imp();
                imp.search.take();
                match error {
                    Some(error) => imp
                        .candidates_count
                        .set_label(&errors::search_problem(&error, &domain).message),
                    None => {
                        let n = imp.received.borrow().len();
                        imp.candidates_count.set_label(&count_text(n, true));
                    }
                }
            },
        );
        *imp.search.borrow_mut() = Some(feed);
    }

    fn picked(&self, row: &gtk::ListBoxRow) {
        let dn = row.widget_name().to_string();
        let found = self
            .imp()
            .received
            .borrow()
            .iter()
            .find(|(v, _)| v.dn == dn)
            .cloned();
        let Some((view, sid)) = found else { return };
        if let Some(sid) = sid {
            self.choose(sid, Some(view.title));
            return;
        }
        // The local copy may not carry the SID: it is read on the DC.
        let (source, weak, target) = (self.source(), self.downgrade(), view.dn.clone());
        glib::spawn_future_local(async move {
            let read = gio::spawn_blocking(move || source.record(&target, &["objectSid"])).await;
            let Some(dialog) = weak.upgrade() else { return };
            let sid = match read {
                Ok(Ok(Some(record))) => record
                    .values("objectSid")
                    .first()
                    .and_then(|v| Sid::decode(v).ok()),
                _ => None,
            };
            match sid {
                Some(sid) => dialog.choose(sid, Some(view.title)),
                None => writes::show_error(&dialog, &tr("Unreadable SID"), &view.title, ""),
            }
        });
    }
}
