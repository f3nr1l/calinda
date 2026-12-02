// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 René Onier

//! « Shares » window (ADR 0023, J8.2) and the dialogs of a share (J8.6) and of its
//! permissions (J8.3). Structures in `partages.blp`, `dialogue-partage.blp` and
//! `dialogue-partage-droits.blp`; texts in `share_views`; reading and writing by `srvsvc`
//! in the core (`annuaire_core::srvsvc`, `share_write`). A window apart, as « DNS » and
//! « Password Policies »: a file server is a machine of the domain, not an object of the tree.
//!
//! The server is chosen among the servers of the directory (domain controllers, computers
//! whose operating system is a server, then those with a mark of a file service: see
//! `annuaire_core::file_servers`), those already opened under this profile (key
//! `serveurs-fichiers`), or typed. Each share is read again just before a dialog opens; the
//! state read is the « before » of the changeset, which the writer compares with the server
//! before writing (ADR 0006). Everything goes through the common preview (journal, Ctrl+Z).
//! Read-only profile: the list only.

use std::cell::{Cell, OnceCell, RefCell};
use std::rc::Rc;
use std::sync::Arc;

use adw::prelude::*;
use adw::subclass::prelude::*;
use annuaire_codecs::Sid;
use annuaire_core::cache::Source;
use annuaire_core::changes::{Report, ShareSpec};
use annuaire_core::source::Item;
use annuaire_core::sysvol::Protection;
use gtk::{gio, glib};

use crate::delegation::{MAX_RESULTS, candidate_row, object_sid};
use crate::errors;
use crate::feed::Feed;
use crate::gpo_dialogs::count_text;
use crate::i18n::tr;
use crate::scope::TemplateScope;
use crate::security_views as sv;
use crate::share_form::{
    self as sf, Known, LevelChoice, Listing, PermissionsForm, ShareForm, ShareInput, ShareRow,
};
use crate::share_views::Names;
use crate::sheet_views::{self as sheet, ElementView};
use crate::writes::{self, Options};

fn empty(list: &gtk::ListBox) {
    while let Some(child) = list.row_at_index(0) {
        list.remove(&child);
    }
}

/// What follows a write of a dialog (the window reads again).
type Finished = Rc<dyn Fn(Option<&Report>)>;

/// What follows a share read again.
type Then = Box<dyn FnOnce(&SharesWindow, ShareSpec)>;

fn protection(source: &Arc<dyn Source>) -> Protection {
    Protection::of_profile(source.profile().smb2_signing)
}

/// The main window (the profile store), through the windows `window` is transient for.
fn main_window(window: &impl IsA<gtk::Window>) -> Option<crate::window::Window> {
    let mut current = Some(window.clone().upcast::<gtk::Window>());
    while let Some(w) = current {
        if let Ok(main) = w.clone().downcast::<crate::window::Window>() {
            return Some(main);
        }
        current = w.transient_for();
    }
    None
}

// --- The window -------------------------------------------------------------------------------

mod imp {
    use super::*;

    #[derive(Default, gtk::CompositeTemplate)]
    #[template(resource = "/io/github/f3nr1l/Calinda/ui/partages.ui")]
    pub struct SharesWindow {
        #[template_child]
        pub title: TemplateChild<adw::WindowTitle>,
        #[template_child]
        pub new_button: TemplateChild<gtk::Button>,
        #[template_child]
        pub server_entry: TemplateChild<gtk::Entry>,
        #[template_child]
        pub servers_popover: TemplateChild<gtk::Popover>,
        #[template_child]
        pub servers_list: TemplateChild<gtk::ListBox>,
        #[template_child]
        pub state: TemplateChild<gtk::Stack>,
        #[template_child]
        pub error: TemplateChild<adw::StatusPage>,
        #[template_child]
        pub shares_group: TemplateChild<adw::PreferencesGroup>,
        #[template_child]
        pub shares_list: TemplateChild<gtk::ListBox>,
        #[template_child]
        pub none_label: TemplateChild<gtk::Label>,
        #[template_child]
        pub special_group: TemplateChild<adw::PreferencesGroup>,
        #[template_child]
        pub special_row: TemplateChild<adw::ExpanderRow>,
        #[template_child]
        pub toasts: TemplateChild<adw::ToastOverlay>,
        pub source: OnceCell<Arc<dyn Source>>,
        /// The server whose shares are shown (or being read).
        pub server: RefCell<Option<String>>,
        /// What was read of it (`share_form::Listing`): its shares, the names of their SIDs,
        /// and whether it is a Samba server whose registry configuration the account opens.
        pub listing: RefCell<Listing>,
        pub known: RefCell<Vec<Known>>,
        pub special_rows: RefCell<Vec<adw::ActionRow>>,
        pub generation: Cell<u64>,
    }

    impl std::fmt::Debug for SharesWindow {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("SharesWindow").finish_non_exhaustive()
        }
    }

    #[glib::object_subclass]
    impl ObjectSubclass for SharesWindow {
        const NAME: &'static str = "AnnuairePartages";
        type Type = super::SharesWindow;
        type ParentType = adw::Window;

        fn class_init(klass: &mut Self::Class) {
            klass.bind_template();
            klass.set_template_scope(&TemplateScope::new::<super::SharesWindow>(&[(
                "open",
                |w, _| {
                    w.open_typed();
                    None
                },
            )]));
        }

        fn instance_init(obj: &glib::subclass::InitializingObject<Self>) {
            obj.init_template();
        }
    }

    impl ObjectImpl for SharesWindow {}
    impl WidgetImpl for SharesWindow {}

    impl WindowImpl for SharesWindow {
        fn close_request(&self) -> glib::Propagation {
            self.generation.set(self.generation.get() + 1);
            self.parent_close_request()
        }
    }

    impl AdwWindowImpl for SharesWindow {}
}

glib::wrapper! {
    /// The shares of a file server of the domain (`AnnuairePartages`).
    pub struct SharesWindow(ObjectSubclass<imp::SharesWindow>)
        @extends adw::Window, gtk::Window, gtk::Widget,
        @implements gio::ActionGroup, gio::ActionMap, gtk::Accessible, gtk::Buildable,
            gtk::ConstraintTarget, gtk::Native, gtk::Root, gtk::ShortcutManager;
}

impl SharesWindow {
    pub fn new(source: Arc<dyn Source>, parent: &crate::window::Window) -> Self {
        let window: Self = glib::Object::builder()
            .property("transient-for", parent)
            .build();
        let imp = window.imp();
        imp.title.set_subtitle(&source.profile().domain);
        let remembered = parent.file_servers(&source.profile().domain);
        let _ = imp.source.set(source);
        if let Some(last) = remembered.last() {
            imp.server_entry.set_text(last);
        }
        *imp.known.borrow_mut() = remembered.into_iter().map(Known::remembered).collect();
        imp.shares_list.connect_row_activated({
            let weak = window.downgrade();
            move |_, row| {
                if let Some(window) = weak.upgrade() {
                    window.row_activated(row);
                }
            }
        });
        imp.servers_list.connect_row_activated({
            let weak = window.downgrade();
            move |_, row| {
                if let Some(window) = weak.upgrade() {
                    let name = row.widget_name().to_string();
                    window.imp().servers_popover.popdown();
                    window.imp().server_entry.set_text(&name);
                    window.open_server(&name);
                }
            }
        });
        window.install_actions();
        window.show_known();
        window.read_known();
        imp.state.set_visible_child_name("vide");
        window
    }

    pub fn source(&self) -> &Arc<dyn Source> {
        self.imp().source.get().expect("set by new")
    }

    pub fn add_toast(&self, toast: adw::Toast) {
        self.imp().toasts.add_toast(toast);
    }

    fn read_only(&self) -> bool {
        self.source().profile().read_only
    }

    fn server(&self) -> Option<String> {
        self.imp().server.borrow().clone()
    }

    fn install_actions(&self) {
        let group = gio::SimpleActionGroup::new();
        type Handler = fn(&SharesWindow);
        let plain: [(&str, Handler); 3] = [
            ("actualiser", Self::reload),
            ("nouveau", Self::new_share),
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
            if name == "nouveau" {
                action.set_enabled(!self.read_only());
            }
            group.add_action(&action);
        }
        self.insert_action_group("partages", Some(&group));
        let shortcuts = gtk::ShortcutController::new();
        for (trigger, action) in [
            ("F5", "partages.actualiser"),
            ("<Control>r", "partages.actualiser"),
            ("<Control>n", "partages.nouveau"),
        ] {
            shortcuts.add_shortcut(gtk::Shortcut::new(
                gtk::ShortcutTrigger::parse_string(trigger),
                Some(gtk::NamedAction::new(action)),
            ));
        }
        // Ctrl+Z undoes the last change, not while the field of the server has the focus.
        let weak = self.downgrade();
        shortcuts.add_shortcut(gtk::Shortcut::new(
            gtk::ShortcutTrigger::parse_string("<Control>z"),
            Some(gtk::CallbackAction::new(move |_, _| {
                let Some(window) = weak.upgrade() else {
                    return glib::Propagation::Proceed;
                };
                let free = window.visible_dialog().is_none()
                    && !GtkWindowExt::focus(&window).is_some_and(|f| {
                        f.is::<gtk::Editable>() || f.ancestor(gtk::Text::static_type()).is_some()
                    });
                if free {
                    crate::history::undo_last(&window);
                }
                free.into()
            })),
        ));
        let weak = self.downgrade();
        shortcuts.add_shortcut(gtk::Shortcut::new(
            gtk::ShortcutTrigger::parse_string("Escape"),
            Some(gtk::CallbackAction::new(move |_, _| {
                if let Some(window) = weak.upgrade() {
                    window.close();
                }
                glib::Propagation::Stop
            })),
        ));
        self.add_controller(shortcuts);
        self.imp().new_button.set_visible(!self.read_only());
        self.imp().new_button.set_sensitive(false);
    }

    // --- Servers ------------------------------------------------------------------------------

    /// The servers of the directory (`file_servers`), read on the DC of the writes; those of
    /// the profile it does not offer stay, after them.
    fn read_known(&self) {
        let Some(context) = writes::context(self) else {
            return;
        };
        let (connection, weak) = (context.connection.clone(), self.downgrade());
        glib::spawn_future_local(async move {
            let read = gio::spawn_blocking(move || sf::read_servers(&connection)).await;
            let Some(window) = weak.upgrade() else { return };
            // A directory that cannot be read leaves the servers of the profile and the
            // field: the error of the server itself says more.
            if let Ok(Ok(found)) = read {
                let imp = window.imp();
                let offered = sf::offered(found, &imp.known.borrow());
                *imp.known.borrow_mut() = offered;
                window.show_known();
            }
        });
    }

    fn show_known(&self) {
        let imp = self.imp();
        empty(&imp.servers_list);
        for known in imp.known.borrow().iter() {
            let row = adw::ActionRow::builder()
                .title(glib::markup_escape_text(&known.name).as_str())
                .subtitle(glib::markup_escape_text(&known.about).as_str())
                .activatable(true)
                .build();
            row.set_widget_name(&known.name);
            imp.servers_list.append(&row);
        }
        if imp.known.borrow().is_empty() {
            let row = adw::ActionRow::builder()
                .title(tr("No file server known yet: type its name."))
                .build();
            imp.servers_list.append(&row);
        }
    }

    fn open_typed(&self) {
        let text = self.imp().server_entry.text().trim().to_lowercase();
        if !text.is_empty() {
            self.open_server(&text);
        }
    }

    /// Lists the shares of `server`.
    pub fn open_server(&self, server: &str) {
        *self.imp().server.borrow_mut() = Some(sf::server_name(server));
        self.reload();
    }

    // --- Reading ------------------------------------------------------------------------------

    pub fn reload(&self) {
        let imp = self.imp();
        let Some(server) = self.server() else {
            imp.state.set_visible_child_name("vide");
            return;
        };
        let Some(context) = writes::context(self) else {
            imp.error.set_title(&tr("No domain is open."));
            imp.state.set_visible_child_name("erreur");
            return;
        };
        imp.generation.set(imp.generation.get() + 1);
        let generation = imp.generation.get();
        imp.state.set_visible_child_name("chargement");
        imp.title.set_subtitle(&server);
        imp.new_button.set_sensitive(false);
        let protection = protection(self.source());
        let (connection, weak) = (context.connection.clone(), self.downgrade());
        let target = server.clone();
        glib::spawn_future_local(async move {
            let read =
                gio::spawn_blocking(move || sf::list(&connection, &target, protection)).await;
            let Some(window) = weak.upgrade() else { return };
            let imp = window.imp();
            if generation != imp.generation.get() {
                return;
            }
            match read {
                Ok(Ok(listing)) => {
                    *imp.listing.borrow_mut() = listing;
                    window.remember(&server);
                    window.show();
                }
                Ok(Err(error)) => {
                    let (title, description) = sf::list_failure(&error, &server);
                    imp.error.set_title(&title);
                    imp.error
                        .set_description(Some(&glib::markup_escape_text(&description)));
                    imp.state.set_visible_child_name("erreur");
                }
                Err(_) => {}
            }
        });
    }

    /// A server read keeps its place in the profile and in the list offered.
    fn remember(&self, server: &str) {
        let domain = self.source().profile().domain.clone();
        if let Some(main) = main_window(self) {
            main.remember_file_server(&domain, server);
        }
        let imp = self.imp();
        if !imp.known.borrow().iter().any(|k| k.name == server) {
            imp.known
                .borrow_mut()
                .push(Known::remembered(server.to_owned()));
            self.show_known();
        }
    }

    fn show(&self) {
        let imp = self.imp();
        empty(&imp.shares_list);
        for row in imp.special_rows.take() {
            imp.special_row.remove(&row);
        }
        let ((ordinary, special), note) = {
            let listing = imp.listing.borrow();
            (listing.rows(), listing.note())
        };
        for share in &ordinary {
            imp.shares_list.append(&self.row(share));
        }
        for (name, subtitle) in special {
            let row = adw::ActionRow::builder()
                .title(glib::markup_escape_text(&name).as_str())
                .subtitle(glib::markup_escape_text(&subtitle).as_str())
                .subtitle_lines(0)
                .build();
            imp.special_row.add_row(&row);
            imp.special_rows.borrow_mut().push(row);
        }
        let n = imp.special_rows.borrow().len();
        imp.special_group.set_visible(n > 0);
        imp.shares_group
            .set_description(Some(&glib::markup_escape_text(&note)));
        imp.shares_list.set_visible(!ordinary.is_empty());
        imp.none_label.set_visible(ordinary.is_empty());
        imp.new_button.set_sensitive(!self.read_only());
        imp.state.set_visible_child_name("contenu");
    }

    fn row(&self, share: &ShareRow) -> adw::ActionRow {
        let row = adw::ActionRow::builder()
            .title(glib::markup_escape_text(&share.name).as_str())
            .subtitle(glib::markup_escape_text(&share.subtitle).as_str())
            .activatable(!self.read_only())
            .subtitle_lines(0)
            .build();
        row.set_widget_name(&share.index.to_string());
        // The folders and their NTFS permissions, read-only profile included (J8.4).
        let text = tr("Folders and NTFS permissions");
        let button = gtk::Button::builder()
            .icon_name("folder-open-symbolic")
            .valign(gtk::Align::Center)
            .tooltip_text(text.as_str())
            .build();
        button.add_css_class("flat");
        button.update_property(&[gtk::accessible::Property::Label(&format!(
            "{text} : {}",
            share.name
        ))]);
        let (weak, name) = (self.downgrade(), share.name.clone());
        button.connect_clicked(move |_| {
            if let Some(window) = weak.upgrade() {
                window.folders(&name);
            }
        });
        row.add_suffix(&button);
        // Effective access to the root of the share (J8.5), read-only profile included.
        let text = tr("Effective Access");
        let button = gtk::Button::builder()
            .icon_name("avatar-default-symbolic")
            .valign(gtk::Align::Center)
            .tooltip_text(text.as_str())
            .build();
        button.add_css_class("flat");
        button.update_property(&[gtk::accessible::Property::Label(&format!(
            "{text} : {}",
            share.name
        ))]);
        let (weak, name) = (self.downgrade(), share.name.clone());
        button.connect_clicked(move |_| {
            if let Some(window) = weak.upgrade() {
                window.access(&name);
            }
        });
        row.add_suffix(&button);
        if !self.read_only() && share.complete {
            type Handler = fn(&SharesWindow, String);
            let actions: [(&str, String, Handler); 3] = [
                (
                    "system-users-symbolic",
                    tr("Permissions"),
                    Self::permissions,
                ),
                ("document-edit-symbolic", tr("Edit"), Self::edit),
                ("user-trash-symbolic", tr("Delete"), Self::delete),
            ];
            for (icon, text, handler) in actions {
                let button = gtk::Button::builder()
                    .icon_name(icon)
                    .valign(gtk::Align::Center)
                    .tooltip_text(text.as_str())
                    .build();
                button.add_css_class("flat");
                button.update_property(&[gtk::accessible::Property::Label(&format!(
                    "{text} : {}",
                    share.name
                ))]);
                let (weak, name) = (self.downgrade(), share.name.clone());
                button.connect_clicked(move |_| {
                    if let Some(window) = weak.upgrade() {
                        handler(&window, name.clone());
                    }
                });
                row.add_suffix(&button);
            }
        }
        row
    }

    fn row_activated(&self, row: &gtk::ListBoxRow) {
        if self.read_only() {
            return;
        }
        let name = row
            .widget_name()
            .parse::<usize>()
            .ok()
            .and_then(|i| self.imp().listing.borrow().modifiable(i));
        if let Some(name) = name {
            self.edit(name);
        }
    }

    // --- Writes -----------------------------------------------------------------------------

    fn finished(&self) -> Finished {
        let weak = self.downgrade();
        Rc::new(move |report: Option<&Report>| {
            if let (Some(window), Some(_)) = (weak.upgrade(), report) {
                window.reload();
            }
        })
    }

    /// The dialog of a share, new (`origin` None) or read again.
    fn share_dialog(&self, server: &str, origin: Option<ShareSpec>) -> ShareDialog {
        let listing = self.imp().listing.borrow();
        let kept = listing.options_kept(origin.as_ref());
        let others = listing.others(origin.as_ref().map(|o| o.name.as_str()));
        ShareDialog::new(
            ShareForm::new(server, origin, others),
            &listing.names,
            listing.samba,
            kept,
            self.finished(),
        )
    }

    fn new_share(&self) {
        let Some(server) = self.server() else { return };
        if self.read_only() || writes::context(self).is_none() {
            return;
        }
        self.share_dialog(&server, None).present(Some(self));
    }

    /// The share read again just before a dialog or a deletion.
    fn read_again(&self, name: String, then: Then) {
        let Some(server) = self.server() else { return };
        let protection = protection(self.source());
        let weak = self.downgrade();
        let target = server.clone();
        glib::spawn_future_local(async move {
            let read =
                gio::spawn_blocking(move || sf::read_again(&target, &name, protection)).await;
            let Some(window) = weak.upgrade() else { return };
            match read {
                Ok(Ok(Some(spec))) => then(&window, spec),
                Ok(Ok(None)) => {
                    writes::announce(&window, &tr("This share no longer exists."), None);
                    window.reload();
                }
                Ok(Err(error)) => {
                    let problem = errors::share_problem(&error, &server);
                    writes::show_error(
                        &window,
                        &tr("Share cannot be read"),
                        &problem.message,
                        &problem.detail,
                    );
                }
                Err(_) => {}
            }
        });
    }

    fn edit(&self, name: String) {
        self.read_again(
            name,
            Box::new(|window, spec| {
                let Some(server) = window.server() else {
                    return;
                };
                window
                    .share_dialog(&server, Some(spec))
                    .present(Some(window));
            }),
        );
    }

    fn permissions(&self, name: String) {
        self.read_again(
            name,
            Box::new(|window, spec| {
                let Some(server) = window.server() else {
                    return;
                };
                let names = window.imp().listing.borrow().names.clone();
                PermissionsDialog::new(
                    window.source().clone(),
                    PermissionsForm::new(&server, spec, names),
                    window.finished(),
                )
                .present(Some(window));
            }),
        );
    }

    fn delete(&self, name: String) {
        self.read_again(
            name,
            Box::new(|window, spec| {
                let Some(server) = window.server() else {
                    return;
                };
                let finished = window.finished();
                writes::propose(
                    window,
                    sf::deletion(&server, spec),
                    Options {
                        destructive: true,
                        finished: Some(Box::new(move |report| finished(report))),
                        ..Options::default()
                    },
                );
            }),
        );
    }

    /// The folders of the share `name` and their NTFS permissions, in a window of their own.
    pub fn folders(&self, name: &str) -> Option<crate::folders::FoldersWindow> {
        let server = self.server()?;
        let window = crate::folders::FoldersWindow::new(
            self.source().clone(),
            &server,
            name,
            protection(self.source()),
            self,
        );
        window.present();
        Some(window)
    }

    /// The effective access of an account to the root of the share `name`.
    pub fn access(&self, name: &str) -> Option<crate::access::AccessDialog> {
        let server = self.server()?;
        let dialog = crate::access::AccessDialog::new(
            self.source().clone(),
            writes::context(self).map(|c| c.connection.clone()),
            &server,
            name,
            "",
            true,
        );
        dialog.present(Some(self));
        Some(dialog)
    }

    /// Called by the common preview after a write (undo by the toast included).
    pub fn after_write(&self, _report: &Report) {
        if self.server().is_some() {
            self.reload();
        }
    }

    // --- Trials ------------------------------------------------------------------------------

    /// The list is shown (trials).
    pub fn trial_ready(&self) -> bool {
        self.imp().state.visible_child_name().as_deref() == Some("contenu")
    }

    /// The page shown: `contenu`, `erreur`, `chargement`, `vide` (trials).
    pub fn trial_state(&self) -> String {
        self.imp()
            .state
            .visible_child_name()
            .map(|s| s.to_string())
            .unwrap_or_default()
    }

    /// The texts shown: each share, then the special ones (trials).
    pub fn trial_rows(&self) -> Vec<String> {
        let imp = self.imp();
        let mut out = Vec::new();
        let mut i = 0;
        while let Some(row) = imp.shares_list.row_at_index(i) {
            if let Some(r) = row.downcast_ref::<adw::ActionRow>() {
                out.push(format!(
                    "{} | {}",
                    r.title(),
                    r.subtitle().unwrap_or_default()
                ));
            }
            i += 1;
        }
        for r in imp.special_rows.borrow().iter() {
            out.push(format!(
                "({}) | {}",
                r.title(),
                r.subtitle().unwrap_or_default()
            ));
        }
        out
    }

    /// The servers offered (trials).
    pub fn trial_servers(&self) -> Vec<String> {
        self.imp()
            .known
            .borrow()
            .iter()
            .map(|k| format!("{} | {}", k.name, k.about))
            .collect()
    }

    /// Opens the dialog of a new share, or the one of `name` (trials).
    pub fn trial_open(&self, name: Option<&str>) {
        match name {
            None => self.new_share(),
            Some(name) => self.edit(name.to_owned()),
        }
    }

    /// Opens the permissions of `name` (trials).
    pub fn trial_permissions(&self, name: &str) {
        self.permissions(name.to_owned());
    }

    /// Deletes `name` through the preview (trials).
    pub fn trial_delete(&self, name: &str) {
        self.delete(name.to_owned());
    }
}

// --- The dialog of a share --------------------------------------------------------------------

mod share_imp {
    use super::*;

    #[derive(Default, gtk::CompositeTemplate)]
    #[template(resource = "/io/github/f3nr1l/Calinda/ui/dialogue-partage.ui")]
    pub struct ShareDialog {
        #[template_child]
        pub title: TemplateChild<adw::WindowTitle>,
        #[template_child]
        pub name_entry: TemplateChild<adw::EntryRow>,
        #[template_child]
        pub path_entry: TemplateChild<adw::EntryRow>,
        #[template_child]
        pub remark_entry: TemplateChild<adw::EntryRow>,
        #[template_child]
        pub limit_switch: TemplateChild<adw::SwitchRow>,
        #[template_child]
        pub limit_spin: TemplateChild<adw::SpinRow>,
        #[template_child]
        pub options_group: TemplateChild<adw::PreferencesGroup>,
        #[template_child]
        pub caching_row: TemplateChild<adw::ComboRow>,
        #[template_child]
        pub abe_switch: TemplateChild<adw::SwitchRow>,
        #[template_child]
        pub permissions_row: TemplateChild<adw::ActionRow>,
        #[template_child]
        pub problems_group: TemplateChild<adw::PreferencesGroup>,
        #[template_child]
        pub problems: TemplateChild<gtk::Label>,
        #[template_child]
        pub continue_button: TemplateChild<gtk::Button>,
        /// The share being typed (`share_form::ShareForm`): what it starts from, what it
        /// checks.
        pub form: RefCell<Option<ShareForm>>,
        pub finished: RefCell<Option<Finished>>,
        pub spec: RefCell<Option<ShareSpec>>,
        pub ready: Cell<bool>,
    }

    impl std::fmt::Debug for ShareDialog {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("ShareDialog").finish_non_exhaustive()
        }
    }

    #[glib::object_subclass]
    impl ObjectSubclass for ShareDialog {
        const NAME: &'static str = "AnnuaireDialoguePartage";
        type Type = super::ShareDialog;
        type ParentType = adw::Dialog;

        fn class_init(klass: &mut Self::Class) {
            klass.bind_template();
            klass.set_template_scope(&TemplateScope::new::<super::ShareDialog>(&[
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

    impl ObjectImpl for ShareDialog {}
    impl WidgetImpl for ShareDialog {}
    impl AdwDialogImpl for ShareDialog {}
}

glib::wrapper! {
    /// A share, new (`origin` None) or to modify (`AnnuaireDialoguePartage`).
    pub struct ShareDialog(ObjectSubclass<share_imp::ShareDialog>)
        @extends adw::Dialog, gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget, gtk::ShortcutManager;
}

impl ShareDialog {
    fn new(form: ShareForm, names: &Names, samba: bool, kept: bool, finished: Finished) -> Self {
        let dialog: Self = glib::Object::new();
        let imp = dialog.imp();
        // Samba's « access based share enum » hides the share itself (ADR 0023 § 9).
        if samba {
            imp.abe_switch.set_subtitle(&sf::samba_enumeration_note());
        }
        // Said only where Samba keeps the options: a share of smb.conf (J8.7).
        if kept {
            imp.options_group
                .set_description(Some(&sf::options_kept_note()));
        }
        *imp.finished.borrow_mut() = Some(finished);
        let (title, subtitle) = form.permissions(names);
        if form.origin().is_some() {
            let input = form.initial();
            imp.title
                .set_subtitle(&glib::markup_escape_text(&form.subtitle()));
            imp.name_entry.set_text(&input.name);
            imp.name_entry.set_editable(false);
            imp.name_entry.set_tooltip_text(Some(&sf::rename_note()));
            imp.path_entry.set_text(&input.path);
            imp.remark_entry.set_text(&input.remark);
            if let Some(limit) = input.limit {
                imp.limit_switch.set_active(true);
                imp.limit_spin.set_value(f64::from(limit));
            }
            imp.caching_row.set_selected(input.caching as u32);
            imp.abe_switch.set_active(input.abe);
            imp.permissions_row
                .set_title(&glib::markup_escape_text(&title));
            imp.permissions_row.set_subtitle(&subtitle);
            dialog.set_focus(Some(&*imp.path_entry));
        } else {
            imp.title.set_subtitle(&form.subtitle());
            imp.permissions_row.set_title(&title);
            imp.permissions_row.set_subtitle(&subtitle);
        }
        *imp.form.borrow_mut() = Some(form);
        imp.ready.set(true);
        dialog.changed();
        dialog
    }

    /// What the fields hold.
    fn input(&self) -> ShareInput {
        let imp = self.imp();
        ShareInput {
            name: imp.name_entry.text().to_string(),
            path: imp.path_entry.text().to_string(),
            remark: imp.remark_entry.text().to_string(),
            limit: imp
                .limit_switch
                .is_active()
                .then(|| imp.limit_spin.value() as u32),
            caching: imp.caching_row.selected() as usize,
            abe: imp.abe_switch.is_active(),
        }
    }

    fn changed(&self) {
        let imp = self.imp();
        if !imp.ready.get() {
            return;
        }
        let input = self.input();
        let Some(read) = imp.form.borrow().as_ref().map(|f| f.read(&input)) else {
            return;
        };
        let errors = read.as_ref().err().cloned().unwrap_or_default();
        imp.problems.set_label(&errors.join("\n"));
        imp.problems_group.set_visible(!errors.is_empty());
        imp.continue_button.set_sensitive(read.is_ok());
        *imp.spec.borrow_mut() = read.ok();
    }

    fn proceed(&self) {
        self.changed();
        let imp = self.imp();
        let Some(spec) = imp.spec.borrow().clone() else {
            return;
        };
        let Some(changeset) = imp.form.borrow().as_ref().map(|f| f.changeset(spec)) else {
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

    /// The preview closed without writing leaves the dialog open.
    fn written(&self, report: Option<&Report>) {
        if report.is_none() {
            return;
        }
        let finished = self.imp().finished.take();
        self.close();
        if let Some(finished) = finished {
            finished(report);
        }
    }

    /// Fills the dialog and continues (trials).
    pub fn trial(&self, name: Option<&str>, path: Option<&str>, remark: Option<&str>) {
        let imp = self.imp();
        if let Some(name) = name {
            imp.name_entry.set_text(name);
        }
        if let Some(path) = path {
            imp.path_entry.set_text(path);
        }
        if let Some(remark) = remark {
            imp.remark_entry.set_text(remark);
        }
        self.proceed();
    }

    /// The problems shown (trials).
    pub fn trial_problems(&self) -> String {
        self.imp().problems.label().to_string()
    }

    /// Sets the limit (0: none), the offline caching (index of the choices) and the
    /// access-based enumeration (trials, J8.7).
    pub fn trial_options(&self, limit: u32, caching: u32, abe: bool) {
        let imp = self.imp();
        imp.limit_switch.set_active(limit != 0);
        if limit != 0 {
            imp.limit_spin.set_value(f64::from(limit));
        }
        imp.caching_row.set_selected(caching);
        imp.abe_switch.set_active(abe);
    }

    /// The note of the options group: what Samba keeps, or nothing (trials, J8.7).
    pub fn trial_note(&self) -> String {
        self.imp()
            .options_group
            .description()
            .map(|d| d.to_string())
            .unwrap_or_default()
    }
}

// --- The dialog of the permissions of a share ---------------------------------------------------

mod rights_imp {
    use super::*;

    #[derive(Default, gtk::CompositeTemplate)]
    #[template(resource = "/io/github/f3nr1l/Calinda/ui/dialogue-partage-droits.ui")]
    pub struct PermissionsDialog {
        #[template_child]
        pub title: TemplateChild<adw::WindowTitle>,
        #[template_child]
        pub principals_list: TemplateChild<gtk::ListBox>,
        #[template_child]
        pub nobody_label: TemplateChild<gtk::Label>,
        #[template_child]
        pub principal_entry: TemplateChild<gtk::SearchEntry>,
        #[template_child]
        pub candidates_list: TemplateChild<gtk::ListBox>,
        #[template_child]
        pub candidates_count: TemplateChild<gtk::Label>,
        #[template_child]
        pub problems_group: TemplateChild<adw::PreferencesGroup>,
        #[template_child]
        pub problems: TemplateChild<gtk::Label>,
        #[template_child]
        pub continue_button: TemplateChild<gtk::Button>,
        pub source: OnceCell<Arc<dyn Source>>,
        /// The draft of the permissions (`share_form::PermissionsForm`).
        pub form: RefCell<Option<PermissionsForm>>,
        pub finished: RefCell<Option<Finished>>,
        pub search: RefCell<Option<Rc<Feed>>>,
        pub received: RefCell<Vec<(ElementView, Option<Sid>)>>,
        pub after: RefCell<Option<Vec<u8>>>,
    }

    impl std::fmt::Debug for PermissionsDialog {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("PermissionsDialog").finish_non_exhaustive()
        }
    }

    #[glib::object_subclass]
    impl ObjectSubclass for PermissionsDialog {
        const NAME: &'static str = "AnnuaireDialoguePartageDroits";
        type Type = super::PermissionsDialog;
        type ParentType = adw::Dialog;

        fn class_init(klass: &mut Self::Class) {
            klass.bind_template();
            klass.set_template_scope(&TemplateScope::new::<super::PermissionsDialog>(&[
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
                ("add_administrators", |d, _| {
                    d.add_well_known("S-1-5-32-544");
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

    impl ObjectImpl for PermissionsDialog {}
    impl WidgetImpl for PermissionsDialog {}

    impl AdwDialogImpl for PermissionsDialog {
        fn closed(&self) {
            self.obj().stop();
            self.parent_closed();
        }
    }
}

glib::wrapper! {
    /// The permissions of a share, as the « Share » tab of Windows
    /// (`AnnuaireDialoguePartageDroits`).
    pub struct PermissionsDialog(ObjectSubclass<rights_imp::PermissionsDialog>)
        @extends adw::Dialog, gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget, gtk::ShortcutManager;
}

impl PermissionsDialog {
    fn new(source: Arc<dyn Source>, form: PermissionsForm, finished: Finished) -> Self {
        let dialog: Self = glib::Object::new();
        let imp = dialog.imp();
        let _ = imp.source.set(source);
        imp.title
            .set_subtitle(&glib::markup_escape_text(&form.unc()));
        *imp.form.borrow_mut() = Some(form);
        *imp.finished.borrow_mut() = Some(finished);
        let weak = dialog.downgrade();
        imp.candidates_list.connect_row_activated(move |_, row| {
            if let Some(dialog) = weak.upgrade() {
                dialog.chosen(row);
            }
        });
        dialog.show_entries();
        dialog
    }

    fn source(&self) -> Arc<dyn Source> {
        self.imp().source.get().expect("set by new").clone()
    }

    /// `work` on the draft; it is borrowed for the time of `work`: no widget is touched from
    /// it.
    fn with_form<T>(&self, work: impl FnOnce(&mut PermissionsForm) -> T) -> Option<T> {
        self.imp().form.borrow_mut().as_mut().map(work)
    }

    fn show_entries(&self) {
        let imp = self.imp();
        empty(&imp.principals_list);
        let rows = self.with_form(|f| f.rows()).unwrap_or_default();
        for (index, entry) in rows.iter().enumerate() {
            let row = adw::ActionRow::builder()
                .title(glib::markup_escape_text(&entry.name).as_str())
                .subtitle(entry.sid.as_str())
                .build();
            for level in &entry.levels {
                row.add_suffix(&self.level_choice(index, level));
            }
            let button = gtk::Button::builder()
                .icon_name("list-remove-symbolic")
                .valign(gtk::Align::Center)
                .tooltip_text(tr("Remove"))
                .build();
            button.add_css_class("flat");
            button.update_property(&[gtk::accessible::Property::Label(&entry.remove)]);
            let weak = self.downgrade();
            button.connect_clicked(move |_| {
                if let Some(dialog) = weak.upgrade() {
                    dialog.with_form(|f| f.remove(index));
                    dialog.show_entries();
                }
            });
            row.add_suffix(&button);
            imp.principals_list.append(&row);
        }
        imp.principals_list.set_visible(!rows.is_empty());
        self.changed();
    }

    /// « Allowed » or « Denied » of the entry at `index`: its caption over its choice.
    fn level_choice(&self, index: usize, level: &LevelChoice) -> gtk::Box {
        let texts: Vec<&str> = level.choices.iter().map(|(_, t)| t.as_str()).collect();
        let choice = gtk::DropDown::from_strings(&texts);
        choice.set_valign(gtk::Align::Center);
        choice.set_tooltip_text(Some(&level.label));
        choice.update_property(&[gtk::accessible::Property::Label(&level.accessible)]);
        choice.set_selected(level.selected as u32);
        let box_ = gtk::Box::new(gtk::Orientation::Vertical, 2);
        let caption = gtk::Label::new(Some(&level.label));
        caption.add_css_class("caption");
        caption.add_css_class("dim-label");
        box_.append(&caption);
        box_.append(&choice);
        box_.set_valign(gtk::Align::Center);
        let weak = self.downgrade();
        let (deny, choices) = (level.deny, level.choices.clone());
        choice.connect_selected_notify(move |d| {
            let Some(dialog) = weak.upgrade() else { return };
            let chosen = choices.get(d.selected() as usize).and_then(|(l, _)| *l);
            dialog.with_form(|f| f.set_level(index, deny, chosen));
            dialog.changed();
        });
        box_
    }

    fn add(&self, sid: Sid) {
        self.with_form(|f| f.add(sid));
        self.show_entries();
    }

    fn add_well_known(&self, text: &str) {
        if let Ok(sid) = text.parse::<Sid>() {
            self.add(sid);
        }
    }

    fn changed(&self) {
        let imp = self.imp();
        let Some((nobody, read)) = self.with_form(|f| (f.nobody(), f.read())) else {
            return;
        };
        imp.nobody_label.set_visible(nobody);
        let error = read.as_ref().err().cloned().unwrap_or_default();
        imp.problems.set_label(&error);
        imp.problems_group.set_visible(!error.is_empty());
        imp.continue_button.set_sensitive(read.is_ok());
        *imp.after.borrow_mut() = read.ok();
    }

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
            dialog.with_form(|f| f.add_name(sid, &title, &target));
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

    fn proceed(&self) {
        self.changed();
        let Some(descriptor) = self.imp().after.borrow().clone() else {
            return;
        };
        let Some(changeset) = self.with_form(|f| f.changeset(descriptor)) else {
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
        if report.is_none() {
            return;
        }
        let finished = self.imp().finished.take();
        self.close();
        if let Some(finished) = finished {
            finished(report);
        }
    }

    /// The groups and accounts shown, with their levels (trials).
    pub fn trial_rows(&self) -> Vec<String> {
        self.with_form(|f| f.lines()).unwrap_or_default()
    }

    /// Adds a well-known identity with Read, or removes every entry of `sid`; then continues
    /// if `proceed` (trials).
    pub fn trial(&self, add: Option<&str>, remove: Option<&str>, proceed: bool) {
        if let Some(sid) = add {
            self.add_well_known(sid);
        }
        if let Some(sid) = remove.and_then(|s| s.parse::<Sid>().ok()) {
            self.with_form(|f| f.remove_sid(&sid));
            self.show_entries();
        }
        if proceed {
            self.proceed();
        }
    }
}
