// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 René Onier

//! « Group Policy » window (J5.2, `annuaire.ui.gpo`), and its writes (J5.3 to J5.6,
//! `annuaire.ui.actions_gpo`). The structure lives in `gpo.blp`.
//!
//! On the left, « Group Policy Objects » (every GPO) then the domain, its OUs and, under each
//! container, its linked GPOs in the order of the links (`gpo_views::tree`); on the right, the
//! detail of the chosen node: for a GPO, state, directory and SYSVOL versions (the deviation
//! said plainly), links, security filtering; for a container, its links and the inheritance
//! blocked. If the SYSVOL of the PDC shows some, « Inconsistencies » gathers the folders
//! without a GPO object (orphans, deletable through the preview) and the GPOs without a
//! folder.
//!
//! Read on the write connection of the main window (PDC emulator), never in the local copy
//! (ADR 0012): the directory first (the tree shows), the SYSVOL of the PDC at the same time,
//! then the SYSVOL of the other DCs, compared with the one of the PDC, whose banner says the
//! result. F5 reads everything again, Escape closes.
//!
//! Writes: create, link, unlink, move up and down, enable the link, enforce it, block the
//! inheritance, security filtering, align the ACL, back up, restore, delete, delete an orphan
//! folder, remove every orphan folder, and « remove » (Delete: unlinks a link, deletes a GPO
//! or an orphan folder). What is allowed follows the chosen node (`gpo_views::actions_state`).
//! Every write goes through the common preview (`writes::propose`): verification, journal,
//! undo; the window reads itself again and chooses the node touched again. Ctrl+Z undoes the
//! last change of the domain, as in the main window. « Edit… » opens the content editor of the
//! GPO (`gpo_editor`).

use std::cell::{Cell, OnceCell, RefCell};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Instant;

use adw::prelude::*;
use adw::subclass::prelude::*;
use annuaire_codecs::Sid;
use annuaire_core::cache::Source;
use annuaire_core::changes::Report;
use annuaire_core::gpo::{self as core_gpo, Gpo, Inventory};
use annuaire_core::gpo_backup::Backup;
use annuaire_core::sysvol::Protection;
use gtk::{gio, glib};

use crate::gpo_dialogs::{BackupDialog, FilteringDialog, LinkDialog, NameDialog, RestoreDialog};
use crate::gpo_views::{self as gv, GpoNode};
use crate::gpo_window_views::{self as wv, Detail, DirectoryOutcome, GpoWindowModel};
use crate::gpo_write_views::{self as ww, Gesture, LinkMove, WriteRequest};
use crate::i18n::tr;
use crate::writes::{self, Options};

// --- A node of the tree ------------------------------------------------------------------------

mod node {
    use std::cell::OnceCell;

    use gtk::glib;
    use gtk::glib::prelude::*;
    use gtk::glib::subclass::prelude::*;

    use crate::gpo_views::GpoNode;
    use crate::i18n::tr;

    #[derive(Debug, Default, glib::Properties)]
    #[properties(wrapper_type = super::GpoNodeObject)]
    pub struct GpoNodeObject {
        #[property(name = "titre", get = |n: &Self| n.view().title.replace('\n', " "), type = String)]
        #[property(name = "sous-titre", get = |n: &Self| n.view().subtitle.clone(), type = String)]
        #[property(name = "a-sous-titre", get = |n: &Self| !n.view().subtitle.is_empty(), type = bool)]
        #[property(name = "icone", get = |n: &Self| n.view().icon.to_owned(), type = String)]
        #[property(name = "alerte", get = |n: &Self| n.view().alert, type = bool)]
        #[property(name = "accessible", get = |n: &Self| n.accessible(), type = String)]
        pub view: OnceCell<GpoNode>,
    }

    impl GpoNodeObject {
        pub fn view(&self) -> &GpoNode {
            self.view.get().expect("node built by GpoNodeObject::new")
        }

        fn accessible(&self) -> String {
            let view = self.view();
            let mut text = view.accessible().replace('\n', " ");
            if view.alert {
                text.push_str(&tr(", alert"));
            }
            text
        }
    }

    #[glib::object_subclass]
    impl ObjectSubclass for GpoNodeObject {
        const NAME: &'static str = "AnnuaireNoeudGpo";
        type Type = super::GpoNodeObject;
    }

    #[glib::derived_properties]
    impl ObjectImpl for GpoNodeObject {}
}

glib::wrapper! {
    /// A node of the tree (`NoeudGpoObjet`).
    pub struct GpoNodeObject(ObjectSubclass<node::GpoNodeObject>);
}

impl GpoNodeObject {
    fn new(view: GpoNode) -> Self {
        let object: Self = glib::Object::new();
        let _ = object.imp().view.set(view);
        object
    }

    pub fn view(&self) -> &GpoNode {
        self.imp().view()
    }
}

fn store_of(nodes: &[GpoNode]) -> gio::ListStore {
    let store = gio::ListStore::new::<GpoNodeObject>();
    let objects: Vec<GpoNodeObject> = nodes.iter().cloned().map(GpoNodeObject::new).collect();
    store.extend_from_slice(&objects);
    store
}

/// A row of detail (`_rangee`).
fn row(title: &str, value: &str, alert: bool) -> adw::ActionRow {
    let row = adw::ActionRow::builder()
        .title(glib::markup_escape_text(title).as_str())
        .subtitle(glib::markup_escape_text(value).as_str())
        .subtitle_selectable(true)
        .subtitle_lines(0)
        .build();
    row.add_css_class("property");
    if alert {
        let image = gtk::Image::from_icon_name("dialog-warning-symbolic");
        image.add_css_class("warning");
        image.update_property(&[gtk::accessible::Property::Label(&tr("Alert"))]);
        row.add_prefix(&image);
    }
    row
}

fn empty(list: &gtk::ListBox) {
    while let Some(child) = list.row_at_index(0) {
        list.remove(&child);
    }
}

// Said in `gpo_write_views`; named from here by the other screens of the group policies.
#[allow(unused_imports)]
pub use crate::gpo_write_views::{backup_error_message, gpo_error_message};

// --- The window ---------------------------------------------------------------------------------

mod imp {
    use super::*;

    use crate::scope::TemplateScope;

    #[derive(Default, gtk::CompositeTemplate)]
    #[template(resource = "/io/github/f3nr1l/Calinda/ui/gpo.ui")]
    pub struct GpoWindow {
        #[template_child]
        pub split_view: TemplateChild<adw::NavigationSplitView>,
        #[template_child]
        pub domain_title: TemplateChild<adw::WindowTitle>,
        #[template_child]
        pub sysvol_banner: TemplateChild<adw::Banner>,
        #[template_child]
        pub tree_stack: TemplateChild<gtk::Stack>,
        #[template_child]
        pub tree: TemplateChild<gtk::ListView>,
        #[template_child]
        pub tree_selection: TemplateChild<gtk::SingleSelection>,
        #[template_child]
        pub tree_error: TemplateChild<adw::StatusPage>,
        #[template_child]
        pub detail_page: TemplateChild<adw::NavigationPage>,
        #[template_child]
        pub detail_title: TemplateChild<adw::WindowTitle>,
        #[template_child]
        pub detail_stack: TemplateChild<gtk::Stack>,
        #[template_child]
        pub alerts_group: TemplateChild<adw::PreferencesGroup>,
        #[template_child]
        pub alerts_list: TemplateChild<gtk::ListBox>,
        #[template_child]
        pub state_list: TemplateChild<gtk::ListBox>,
        #[template_child]
        pub versions_list: TemplateChild<gtk::ListBox>,
        #[template_child]
        pub links_list: TemplateChild<gtk::ListBox>,
        #[template_child]
        pub filtering_list: TemplateChild<gtk::ListBox>,
        #[template_child]
        pub details_list: TemplateChild<gtk::ListBox>,
        #[template_child]
        pub container_group: TemplateChild<adw::PreferencesGroup>,
        #[template_child]
        pub container_list: TemplateChild<gtk::ListBox>,
        #[template_child]
        pub toasts: TemplateChild<adw::ToastOverlay>,
        pub source: OnceCell<Arc<dyn Source>>,
        /// What is read, the tree and the node to choose again (`gpo_window_views`).
        pub model: RefCell<GpoWindowModel>,
        pub editor: RefCell<Option<crate::gpo_editor::GpoEditor>>,
        pub actions: RefCell<HashMap<&'static str, gio::SimpleAction>>,
        pub remove: Cell<&'static str>,
        /// Instants of the last reading asked and drawn (measures of the trials).
        pub asked_at: Cell<Option<Instant>>,
        pub drawn_at: Cell<Option<Instant>>,
    }

    impl std::fmt::Debug for GpoWindow {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("GpoWindow").finish_non_exhaustive()
        }
    }

    #[glib::object_subclass]
    impl ObjectSubclass for GpoWindow {
        const NAME: &'static str = "AnnuaireGpo";
        type Type = super::GpoWindow;
        type ParentType = adw::Window;

        fn class_init(klass: &mut Self::Class) {
            <super::GpoNodeObject as gtk::prelude::StaticTypeExt>::ensure_type();
            klass.bind_template();
            klass.set_template_scope(&TemplateScope::new::<super::GpoWindow>(&[
                ("selected", |w, _| {
                    w.show_chosen();
                    w.update_actions();
                    None
                }),
                ("sysvol_details", |w, _| {
                    w.sysvol_details();
                    None
                }),
            ]));
        }

        fn instance_init(obj: &glib::subclass::InitializingObject<Self>) {
            obj.init_template();
        }
    }

    impl ObjectImpl for GpoWindow {}
    impl WidgetImpl for GpoWindow {}

    impl WindowImpl for GpoWindow {
        fn close_request(&self) -> glib::Propagation {
            self.model.borrow_mut().close();
            self.parent_close_request()
        }
    }

    impl AdwWindowImpl for GpoWindow {}
}

glib::wrapper! {
    /// The « Group Policy » window of the open domain (`AnnuaireGpo`).
    pub struct GpoWindow(ObjectSubclass<imp::GpoWindow>)
        @extends adw::Window, gtk::Window, gtk::Widget,
        @implements gio::ActionGroup, gio::ActionMap, gtk::Accessible, gtk::Buildable,
            gtk::ConstraintTarget, gtk::Native, gtk::Root, gtk::ShortcutManager;
}

impl GpoWindow {
    pub fn new(source: Arc<dyn Source>, parent: &crate::window::Window) -> Self {
        let window: Self = glib::Object::builder()
            .property("transient-for", parent)
            .build();
        let imp = window.imp();
        imp.domain_title.set_subtitle(&source.profile().domain);
        let _ = imp.source.set(source);
        window.install_actions();
        crate::a11y::name_menus(&window);
        window.reload(None);
        window
    }

    /// The source this window was opened for (the main window compares it with its own).
    pub fn source(&self) -> &Arc<dyn Source> {
        self.imp().source.get().expect("set by new")
    }

    pub fn add_toast(&self, toast: adw::Toast) {
        self.imp().toasts.add_toast(toast);
    }

    fn domain(&self) -> String {
        self.source().profile().domain.clone()
    }

    fn context(&self) -> Option<Arc<writes::WriteContext>> {
        writes::context(self)
    }

    fn read_only(&self) -> bool {
        self.context().is_none_or(|c| c.profile.read_only)
    }

    /// Called by the common preview after a write (undo by the toast included)
    /// (`apres_ecriture`).
    pub fn after_write(&self, _report: &Report) {
        self.reload(None);
    }

    /// The inventory, once the SYSVOL of the PDC is read (`inventaire`).
    pub fn inventory(&self) -> Option<Inventory> {
        self.imp().model.borrow().inventory()
    }

    pub fn chosen_node(&self) -> Option<GpoNode> {
        let row = self
            .imp()
            .tree_selection
            .selected_item()
            .and_downcast::<gtk::TreeListRow>()?;
        Some(row.item().and_downcast::<GpoNodeObject>()?.view().clone())
    }

    fn chosen_gpo(&self) -> Option<Gpo> {
        self.chosen_node()?.gpo
    }

    // --- Actions --------------------------------------------------------------------------

    fn install_actions(&self) {
        let imp = self.imp();
        let group = gio::SimpleActionGroup::new();
        type Handler = fn(&GpoWindow);
        let plain: [(&'static str, Handler); 3] = [
            ("actualiser", |w| w.reload(None)),
            ("comparer", Self::compare),
            ("annuler-derniere", |w| crate::history::undo_last(w)),
        ];
        for (name, handler) in plain {
            let action = gio::SimpleAction::new(name, None);
            let weak = self.downgrade();
            action.connect_activate(move |_, _| {
                if let Some(window) = weak.upgrade().filter(|w| w.visible_dialog().is_none()) {
                    handler(&window);
                }
            });
            group.add_action(&action);
        }
        for name in gv::ACTIONS {
            let action = if gv::TOGGLES.contains(&name) {
                let action = gio::SimpleAction::new_stateful(name, None, &false.to_variant());
                let weak = self.downgrade();
                action.connect_change_state(move |action, value| {
                    let (Some(window), Some(value)) = (weak.upgrade(), value) else {
                        return;
                    };
                    window.toggle(action.name().as_str(), value.get::<bool>().unwrap_or(false));
                });
                action
            } else {
                let action = gio::SimpleAction::new(name, None);
                let weak = self.downgrade();
                action.connect_activate(move |action, _| {
                    if let Some(window) = weak.upgrade().filter(|w| w.visible_dialog().is_none()) {
                        window.activate(action.name().as_str());
                    }
                });
                action
            };
            group.add_action(&action);
            imp.actions.borrow_mut().insert(name, action);
        }
        self.insert_action_group("gpo", Some(&group));

        // Escape in the capture phase: a toast shown (« Undo ») would take it otherwise.
        let escape = gtk::ShortcutController::new();
        escape.set_propagation_phase(gtk::PropagationPhase::Capture);
        let weak = self.downgrade();
        escape.add_shortcut(gtk::Shortcut::new(
            gtk::ShortcutTrigger::parse_string("Escape"),
            Some(gtk::CallbackAction::new(move |_, _| {
                let Some(window) = weak.upgrade() else {
                    return glib::Propagation::Proceed;
                };
                if window.visible_dialog().is_some() {
                    return glib::Propagation::Proceed;
                }
                let split = &window.imp().split_view;
                if split.is_collapsed() && split.shows_content() {
                    split.set_show_content(false);
                    return glib::Propagation::Stop;
                }
                window.close();
                glib::Propagation::Stop
            })),
        ));
        self.add_controller(escape);
        let shortcuts = gtk::ShortcutController::new();
        let mut triggers: Vec<(&str, String)> = vec![
            ("F5", "gpo.actualiser".into()),
            ("<Control>z", "gpo.annuler-derniere".into()),
        ];
        triggers.extend(
            gv::SHORTCUTS
                .iter()
                .map(|(name, key)| (*key, format!("gpo.{name}"))),
        );
        for (trigger, action) in triggers {
            shortcuts.add_shortcut(gtk::Shortcut::new(
                gtk::ShortcutTrigger::parse_string(trigger),
                Some(gtk::NamedAction::new(&action)),
            ));
        }
        self.add_controller(shortcuts);
        self.update_actions();
    }

    /// Allowed actions and toggles from the chosen node (`actualiser`).
    fn update_actions(&self) {
        let imp = self.imp();
        let state = gv::actions_state(self.chosen_node().as_ref(), self.read_only());
        for (name, action) in imp.actions.borrow().iter() {
            action.set_enabled(state.allowed.contains(name));
        }
        let set = |name: &str, value: bool| {
            if let Some(action) = imp.actions.borrow().get(name) {
                action.set_state(&value.to_variant());
            }
        };
        set("lien-actif", state.link_enabled);
        set("lien-applique", state.link_enforced);
        set("bloquer-heritage", state.inheritance_blocked);
        imp.remove.set(state.remove);
    }

    fn activate(&self, name: &str) {
        let Some(gesture) = ww::gesture(name, self.imp().remove.get()) else {
            return;
        };
        match gesture {
            Gesture::Create => self.create(),
            Gesture::Link => self.link(),
            Gesture::Unlink => self.on_link(LinkMove::Unlink),
            Gesture::MoveUp => self.on_link(LinkMove::Up),
            Gesture::MoveDown => self.on_link(LinkMove::Down),
            Gesture::Filtering => self.filtering(),
            Gesture::Align => self.align(),
            Gesture::BackUp => self.back_up(),
            Gesture::Restore => self.restore(),
            Gesture::RemoveOrphans => self.remove_orphans(),
            Gesture::Delete => self.delete(),
            Gesture::DeleteOrphan => self.delete_orphan(),
            Gesture::Edit => self.edit(),
            Gesture::Security => self.security(),
        }
    }

    /// The content editor of the chosen GPO; the window reads itself again after each write
    /// (versions, extensions) (`_modifier`).
    fn edit(&self) {
        let Some(gpo) = self.chosen_gpo() else { return };
        if self.context().is_none() {
            return;
        }
        let key = format!("gpo:{}", gpo.guid);
        let weak = self.downgrade();
        let editor = crate::gpo_editor::GpoEditor::new(
            crate::gpo_editor::EditedGpo {
                dn: gpo.dn.clone(),
                guid: gpo.guid.clone(),
                name: gpo.name.clone(),
            },
            self,
            crate::gpo_editor::sections(),
            Some(Box::new(move || {
                if let Some(window) = weak.upgrade() {
                    window.reload(Some(key.clone()));
                }
            })),
        );
        *self.imp().editor.borrow_mut() = Some(editor.clone());
        editor.present();
    }

    /// Security settings of the GPO (J7.5): `GptTmpl.inf`, and on Samba the domain object; the
    /// window reads itself again after the write (`_securite`).
    fn security(&self) {
        let (Some(gpo), Some(connection)) = (self.chosen_gpo(), self.connection()) else {
            return;
        };
        let key = self.chosen_node().map(|n| n.key());
        let weak = self.downgrade();
        crate::gpo_security::SecurityDialog::new(
            Some(self.source().clone()),
            connection,
            (gpo.dn.clone(), gpo.name.clone()),
            self.read_only(),
            Some(Box::new(move |report| {
                if let (Some(window), Some(_)) = (weak.upgrade(), report) {
                    window.reload(key.clone());
                }
            })),
        )
        .present(Some(self));
    }

    /// The editor opened last (trials).
    pub fn editor(&self) -> Option<crate::gpo_editor::GpoEditor> {
        self.imp().editor.borrow().clone()
    }

    /// A changeset prepared apart, then the common preview; the window reads itself again
    /// and chooses the node the request names once the write is done (`_proposer`).
    fn propose(&self, connection: Arc<annuaire_core::Connection>, request: WriteRequest) {
        let (weak, domain) = (self.downgrade(), self.domain());
        let WriteRequest {
            failure_title: title,
            after: key,
            prepare,
        } = request;
        glib::spawn_future_local(async move {
            let prepared = gio::spawn_blocking(move || prepare(&connection)).await;
            let Some(window) = weak.upgrade() else { return };
            let changeset = match prepared {
                Ok(Ok(changeset)) => changeset,
                Ok(Err(error)) => {
                    let (message, detail) = gpo_error_message(&error, &domain);
                    writes::show_error(&window, &title, &message, &detail);
                    return;
                }
                Err(_) => return,
            };
            let weak = window.downgrade();
            writes::propose(
                &window,
                changeset,
                Options {
                    finished: Some(Box::new(move |report| {
                        if let (Some(window), Some(_)) = (weak.upgrade(), report) {
                            window.reload(key.clone());
                        }
                    })),
                    ..Options::default()
                },
            );
        });
    }

    fn connection(&self) -> Option<Arc<annuaire_core::Connection>> {
        match self.context() {
            Some(context) => Some(context.connection.clone()),
            None => {
                let (title, message) = ww::no_domain_error();
                writes::show_error(self, &title, &message, "");
                None
            }
        }
    }

    fn toggle(&self, name: &str, wanted: bool) {
        let (Some(node), Some(connection)) = (self.chosen_node(), self.connection()) else {
            return;
        };
        if let Some(request) = ww::toggle(&node, name, wanted) {
            self.propose(connection, request);
        }
    }

    fn create(&self) {
        let Some(connection) = self.connection() else {
            return;
        };
        let weak = self.downgrade();
        NameDialog::new(Box::new(move |name: String| {
            let Some(window) = weak.upgrade() else { return };
            window.propose(connection.clone(), ww::creation(name));
        }))
        .present(Some(self));
    }

    fn delete(&self) {
        let (Some(gpo), Some(connection)) = (self.chosen_gpo(), self.connection()) else {
            return;
        };
        self.propose(connection, ww::deletion(&gpo));
    }

    /// Folder of the SYSVOL without a GPO object: the core reads again that no GPO carries
    /// this GUID, then the preview shows each file and folder removed (`_supprimer_orphelin`).
    fn delete_orphan(&self) {
        let (Some(node), Some(connection)) = (self.chosen_node(), self.connection()) else {
            return;
        };
        if let Some(request) = ww::orphan_deletion(&node) {
            self.propose(connection, request);
        }
    }

    fn link(&self) {
        let (Some(node), Some(connection)) = (self.chosen_node(), self.connection()) else {
            return;
        };
        let Some(container) = node.container.clone() else {
            return;
        };
        let Some(candidates) = self
            .imp()
            .model
            .borrow()
            .directory()
            .map(|directory| ww::link_candidates(&container, directory))
        else {
            return;
        };
        if candidates.is_empty() {
            let (title, message) = ww::no_candidate_error();
            writes::show_error(self, &title, &message, "");
            return;
        }
        let weak = self.downgrade();
        let container_dn = container.dn.clone();
        LinkDialog::new(
            &container_dn,
            candidates,
            Box::new(move |gpo: Gpo, enforced: bool| {
                let Some(window) = weak.upgrade() else { return };
                window.propose(connection.clone(), ww::linking(&container, &gpo, enforced));
            }),
        )
        .present(Some(self));
    }

    fn on_link(&self, what: LinkMove) {
        let (Some(node), Some(connection)) = (self.chosen_node(), self.connection()) else {
            return;
        };
        if let Some(request) = ww::link_move(&node, what) {
            self.propose(connection, request);
        }
    }

    fn filtering(&self) {
        let (Some(gpo), Some(connection)) = (self.chosen_gpo(), self.connection()) else {
            return;
        };
        let Some(present) = self
            .imp()
            .model
            .borrow()
            .directory()
            .map(|directory| gv::filtering_principals(&gpo, &directory.names))
        else {
            return;
        };
        let key = self.chosen_node().map(|n| n.key());
        let weak = self.downgrade();
        let dn = gpo.dn.clone();
        FilteringDialog::new(
            self.source().clone(),
            &gpo.name,
            present,
            Box::new(move |add: Vec<Sid>, remove: Vec<Sid>| {
                let Some(window) = weak.upgrade() else { return };
                window.propose(
                    connection.clone(),
                    ww::filtering(&dn, key.clone(), add, remove),
                );
            }),
        )
        .present(Some(self));
    }

    /// ACL of the folder set back from the descriptor of the GPO (`sysvolreset` of a GPO)
    /// (`_aligner`).
    fn align(&self) {
        let (Some(gpo), Some(connection)) = (self.chosen_gpo(), self.connection()) else {
            return;
        };
        let key = self.chosen_node().map(|n| n.key());
        self.propose(connection, ww::alignment(&gpo, key));
    }

    /// `{GUID}` folders of the SYSVOL of the PDC without an object in the directory, removed
    /// through the preview (`_orphelins`).
    fn remove_orphans(&self) {
        let Some(connection) = self.connection() else {
            return;
        };
        let key = self.chosen_node().map(|n| n.key());
        self.propose(connection, ww::orphans_removal(key));
    }

    fn back_up(&self) {
        let (Some(gpo), Some(connection)) = (self.chosen_gpo(), self.connection()) else {
            return;
        };
        BackupDialog::new(&gpo.name, ww::backing_up(connection, &gpo.dn)).show(self);
    }

    fn restore(&self) {
        let Some(connection) = self.connection() else {
            return;
        };
        let weak = self.downgrade();
        RestoreDialog::new(Box::new(move |backup: Backup, copy: bool, name: String| {
            let Some(window) = weak.upgrade() else { return };
            window.propose(connection.clone(), ww::restoration(backup, copy, name));
        }))
        .present(Some(self));
    }

    // --- Reading --------------------------------------------------------------------------

    /// Reads the directory and the SYSVOL again; `key` (`GpoNode::key`): node to choose
    /// again, otherwise the chosen one (`recharger`).
    pub fn reload(&self, key: Option<String>) {
        let imp = self.imp();
        let Some(context) = self.context() else {
            imp.tree_error.set_title(&tr("No domain open"));
            imp.tree_stack.set_visible_child_name("erreur");
            return;
        };
        let chosen = self.chosen_node().map(|n| n.key());
        let generation = imp.model.borrow_mut().begin_reload(key, chosen);
        imp.asked_at.set(Some(Instant::now()));
        imp.drawn_at.set(None);
        if imp.tree_selection.model().is_none() {
            imp.tree_stack.set_visible_child_name("chargement");
        }
        self.show_banner();
        let domain = self.domain();
        let (connection, weak) = (context.connection.clone(), self.downgrade());
        glib::spawn_future_local(async move {
            let read = gio::spawn_blocking(move || core_gpo::read_directory(&connection)).await;
            let Some(window) = weak.upgrade() else { return };
            let imp = window.imp();
            // A reading that panicked says nothing, as an answer come too late.
            let Ok(read) = read else { return };
            let outcome = imp
                .model
                .borrow_mut()
                .directory_read(generation, read, &domain);
            match outcome {
                DirectoryOutcome::Stale => {}
                DirectoryOutcome::Failed(problem) => {
                    imp.tree_error.set_title(&problem.message);
                    imp.tree_error.set_description(Some(&problem.detail));
                    imp.tree_stack.set_visible_child_name("erreur");
                }
                DirectoryOutcome::Read { sysvol_ready } => {
                    window.build_tree();
                    if sysvol_ready {
                        window.sysvol_ready();
                    }
                }
            }
        });
        let (connection, weak) = (context.connection.clone(), self.downgrade());
        glib::spawn_future_local(async move {
            let read = gio::spawn_blocking(move || core_gpo::read_pdc_sysvol(&connection)).await;
            let Some(window) = weak.upgrade() else { return };
            let sysvol = read.ok().and_then(Result::ok);
            let ready = window
                .imp()
                .model
                .borrow_mut()
                .sysvol_read(generation, sysvol);
            if ready {
                window.sysvol_ready();
            }
        });
    }

    /// SYSVOL of the PDC read: alerts of the tree and of the detail, then the other DCs
    /// (`_sysvol_pret`).
    fn sysvol_ready(&self) {
        self.build_tree();
        self.compare();
    }

    /// `_comparer`.
    fn compare(&self) {
        let imp = self.imp();
        let Some(comparison) = imp.model.borrow_mut().begin_compare() else {
            return;
        };
        let protection = self.context().map_or(Protection::Encrypted, |c| {
            Protection::of_profile(c.connection.profile().smb2_signing)
        });
        self.show_banner();
        let weak = self.downgrade();
        glib::spawn_future_local(async move {
            let wv::Comparison {
                directory,
                pdc,
                generation,
            } = comparison;
            let read =
                gio::spawn_blocking(move || core_gpo::compare_dcs(&directory, &pdc, protection))
                    .await;
            let Some(window) = weak.upgrade() else { return };
            let Ok(others) = read else { return };
            let kept = window.imp().model.borrow_mut().compared(generation, others);
            if kept {
                window.build_tree();
            }
        });
    }

    fn show_banner(&self) {
        let imp = self.imp();
        let banner = imp.model.borrow().banner();
        imp.sysvol_banner.set_title(&banner.title);
        if !banner.unreadable {
            let details = tr("Details");
            imp.sysvol_banner
                .set_button_label(banner.button.then_some(details.as_str()));
        }
        imp.sysvol_banner.set_revealed(banner.revealed);
    }

    /// `sysvol_details`.
    fn sysvol_details(&self) {
        let state = self.imp().model.borrow().sysvols_state();
        let alert = adw::AlertDialog::new(Some(&tr("SYSVOL Comparison")), Some(&state.text));
        if !state.details.is_empty() {
            let view = gtk::Label::builder()
                .label(state.details.join("\n"))
                .xalign(0.0)
                .wrap(true)
                .selectable(true)
                .build();
            let scrolled = gtk::ScrolledWindow::builder()
                .child(&view)
                .min_content_height(200)
                .build();
            alert.set_extra_child(Some(&scrolled));
        }
        alert.add_response("fermer", &tr("Close"));
        alert.present(Some(self));
    }

    /// `_construire_arbre`.
    fn build_tree(&self) {
        let imp = self.imp();
        let chosen = self.chosen_node().map(|n| n.key());
        let Some(key) = imp.model.borrow_mut().build_tree(chosen) else {
            return;
        };
        let (roots, domain_rank) = {
            let model = imp.model.borrow();
            (model.roots().to_vec(), model.domain_rank())
        };
        let store = store_of(&roots);
        let model = gtk::TreeListModel::new(store, false, false, |item| {
            let node = item.downcast_ref::<GpoNodeObject>()?;
            if node.view().children.is_empty() {
                return None;
            }
            Some(store_of(&node.view().children).upcast())
        });
        imp.tree_selection.set_model(Some(&model));
        // Domain (last root) expanded at once: its links and OUs are seen at once.
        if let Some(row) = model.row(domain_rank) {
            row.set_expanded(true);
        }
        let first = imp.tree_stack.visible_child_name().as_deref() != Some("arbre");
        imp.tree_stack.set_visible_child_name("arbre");
        self.choose_again(&model, key.as_deref());
        if first {
            imp.tree.grab_focus(); // the keyboard walk starts from the tree
        }
        let weak = self.downgrade();
        glib::idle_add_local_once(move || {
            if let Some(window) = weak.upgrade() {
                window.focus_on_choice();
            }
        });
        self.show_banner();
        self.show_chosen();
        self.update_actions();
        if imp.drawn_at.get().is_none() {
            let weak = self.downgrade();
            glib::idle_add_local_once(move || {
                if let Some(window) = weak.upgrade()
                    && window.imp().drawn_at.get().is_none()
                {
                    window.imp().drawn_at.set(Some(Instant::now()));
                }
            });
        }
    }

    /// If the focus is in the tree, it joins the chosen row: a tree built again (SYSVOL read,
    /// « Inconsistencies » inserted before the domain) would leave it at its old position
    /// otherwise (`_focus_sur_choix`).
    fn focus_on_choice(&self) {
        let imp = self.imp();
        let position = imp.tree_selection.selected();
        let Some(focus) = gtk::prelude::GtkWindowExt::focus(self) else {
            return;
        };
        if position == gtk::INVALID_LIST_POSITION {
            return;
        }
        let tree: &gtk::Widget = imp.tree.upcast_ref();
        if &focus == tree || focus.is_ancestor(tree) {
            imp.tree
                .scroll_to(position, gtk::ListScrollFlags::FOCUS, None);
        }
    }

    /// Chooses the node of key `key` again, expanding its parents if needed
    /// (`_reselectionner`).
    fn choose_again(&self, model: &gtk::TreeListModel, key: Option<&str>) {
        let imp = self.imp();
        let (domain, keys) = {
            let window = imp.model.borrow();
            let keys: Vec<String> = key
                .map(|key| window.path_to(key).iter().map(|n| n.key()).collect())
                .unwrap_or_default();
            (window.domain_rank(), keys)
        };
        if keys.is_empty() {
            imp.tree_selection.set_selected(domain);
            return;
        }
        let mut position: u32 = 0;
        for (depth, wanted) in keys.iter().enumerate() {
            loop {
                if position >= model.n_items() {
                    return;
                }
                let found = model.row(position).is_some_and(|row| {
                    row.depth() as usize == depth
                        && row
                            .item()
                            .and_downcast::<GpoNodeObject>()
                            .is_some_and(|o| &o.view().key() == wanted)
                });
                if found {
                    break;
                }
                position += 1;
            }
            if depth + 1 < keys.len() {
                if let Some(row) = model.row(position) {
                    row.set_expanded(true);
                }
                position += 1;
            }
        }
        imp.tree_selection.set_selected(position);
    }

    // --- Detail ------------------------------------------------------------------------------

    /// The detail of the chosen node, as `gpo_window_views` describes it (`_montrer_choisi`).
    fn show_chosen(&self) {
        let imp = self.imp();
        let detail = imp.model.borrow().detail(self.chosen_node().as_ref());
        let fill_list = |list: &gtk::ListBox, lines: &[gv::Line]| {
            empty(list);
            for line in lines {
                list.append(&row(&line.title, &line.value, line.alert));
            }
        };
        match detail {
            Detail::Unchanged => {}
            Detail::Empty => {
                imp.detail_title.set_title("");
                imp.detail_stack.set_visible_child_name("vide");
            }
            Detail::Gpo(detail) => {
                imp.detail_title.set_title(&detail.title);
                imp.detail_title.set_subtitle(&detail.subtitle);
                imp.detail_page.set_title(&detail.title);
                fill_list(&imp.alerts_list, &detail.alerts);
                imp.alerts_group.set_visible(!detail.alerts.is_empty());
                fill_list(&imp.state_list, &detail.state);
                fill_list(&imp.versions_list, &detail.versions);
                fill_list(&imp.links_list, &detail.links);
                fill_list(&imp.filtering_list, &detail.filtering);
                fill_list(&imp.details_list, &detail.details);
                imp.detail_stack.set_visible_child_name("gpo");
            }
            Detail::List(detail) => {
                imp.detail_title.set_title(&detail.title);
                imp.detail_title.set_subtitle(&detail.subtitle);
                if let Some(title) = &detail.page_title {
                    imp.detail_page.set_title(title);
                }
                imp.container_group.set_title(&detail.group_title);
                imp.container_group
                    .set_description(Some(&detail.description));
                fill_list(&imp.container_list, &detail.rows);
                imp.detail_stack.set_visible_child_name("conteneur");
            }
        }
    }

    // --- Trials -----------------------------------------------------------------------------

    /// The tree and the comparison are read (trials).
    pub fn trial_ready(&self) -> bool {
        self.imp().model.borrow().ready()
    }

    /// Seconds from the reading asked to the tree drawn (trials).
    pub fn trial_measure(&self) -> Option<f64> {
        let imp = self.imp();
        Some(
            imp.drawn_at
                .get()?
                .duration_since(imp.asked_at.get()?)
                .as_secs_f64(),
        )
    }

    /// Chooses the node of key `key` (trials).
    pub fn trial_choose(&self, key: &str) -> bool {
        let Some(model) = self
            .imp()
            .tree_selection
            .model()
            .and_downcast::<gtk::TreeListModel>()
        else {
            return false;
        };
        self.choose_again(&model, Some(key));
        self.chosen_node().is_some_and(|n| n.key() == key)
    }

    /// Activates an action of the window (trials).
    pub fn trial_action(&self, name: &str) {
        let _ = WidgetExt::activate_action(self, &format!("gpo.{name}"), None);
    }

    /// The texts of the detail shown (trials): title, subtitle, then each row.
    pub fn trial_detail(&self) -> Vec<String> {
        let imp = self.imp();
        let mut out = vec![
            imp.detail_title.title().to_string(),
            imp.detail_title.subtitle().to_string(),
            imp.sysvol_banner.title().to_string(),
        ];
        let lists = [
            &imp.alerts_list,
            &imp.state_list,
            &imp.versions_list,
            &imp.links_list,
            &imp.filtering_list,
            &imp.details_list,
            &imp.container_list,
        ];
        let page = imp.detail_stack.visible_child_name().unwrap_or_default();
        for (i, list) in lists.iter().enumerate() {
            if (page == "gpo") != (i < 6) {
                continue;
            }
            let mut n = 0;
            while let Some(r) = list.row_at_index(n) {
                if let Some(r) = r.downcast_ref::<adw::ActionRow>() {
                    out.push(
                        format!("{} = {}", r.title(), r.subtitle().unwrap_or_default())
                            .replace('\n', " "),
                    );
                }
                n += 1;
            }
        }
        out
    }

    /// The key of a node found by a description (trials): `gpo:NAME` (the GPO of that name),
    /// `conteneur:NAME` (domain or OU), `lien:CONTAINER:GPO`, `orphelin:NAME`, `=` (the
    /// chosen node).
    pub fn trial_find(&self, spec: &str) -> Option<String> {
        if spec == "=" {
            return self.chosen_node().map(|n| n.key());
        }
        wv::find_node(self.imp().model.borrow().roots(), spec)
    }

    /// Every node of the tree, depth first, with its subtitle (trials).
    pub fn trial_tree(&self) -> Vec<String> {
        wv::tree_lines(self.imp().model.borrow().roots())
    }
}
