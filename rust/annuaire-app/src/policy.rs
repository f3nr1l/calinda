// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 René Onier

//! « Policy » tab of the sheet (J5.7, `annuaire.ui.strategie`): « Which GPOs apply to this
//! account? ». Structure in `strategie.blp`; computation in `annuaire_core::gpo` (LSDOU,
//! security filtering on `tokenGroups`), texts, rows and state of the tab in `policy_views`
//! (`PolicyTab`). For a user, the user
//! configuration; for a computer, the computer configuration. Nothing is read until the tab
//! is shown; the reading goes through the write connection of the window (PDC emulator), as
//! the window of the group policies (ADR 0012).

use std::sync::Arc;

use adw::prelude::*;
use adw::subclass::prelude::*;
use annuaire_core::connection::Connection;
use gtk::{gio, glib};

use crate::policy_views as pv;

mod imp {
    use std::cell::RefCell;

    use adw::subclass::prelude::*;
    use gtk::glib;

    use crate::policy_views as pv;
    use crate::scope::TemplateScope;

    #[derive(Debug, Default, gtk::CompositeTemplate)]
    #[template(resource = "/io/github/f3nr1l/Calinda/ui/strategie.ui")]
    pub struct PolicyPage {
        #[template_child]
        pub state: TemplateChild<gtk::Stack>,
        #[template_child]
        pub error: TemplateChild<adw::StatusPage>,
        #[template_child]
        pub summary_group: TemplateChild<adw::PreferencesGroup>,
        #[template_child]
        pub remarks_list: TemplateChild<gtk::ListBox>,
        #[template_child]
        pub computer_entry: TemplateChild<adw::EntryRow>,
        #[template_child]
        pub loopback_row: TemplateChild<adw::ActionRow>,
        #[template_child]
        pub applied_list: TemplateChild<gtk::ListBox>,
        #[template_child]
        pub denied_group: TemplateChild<adw::PreferencesGroup>,
        #[template_child]
        pub denied_list: TemplateChild<gtk::ListBox>,
        /// The account shown, whether it is up to date, the generation of the readings.
        pub model: RefCell<pv::PolicyTab>,
    }

    #[glib::object_subclass]
    impl ObjectSubclass for PolicyPage {
        const NAME: &'static str = "AnnuairePageStrategie";
        type Type = super::PolicyPage;
        type ParentType = adw::Bin;

        fn class_init(klass: &mut Self::Class) {
            klass.bind_template();
            klass.set_template_scope(&TemplateScope::new::<super::PolicyPage>(&[
                ("reload", |p, _| {
                    p.imp().model.borrow_mut().invalidate();
                    let dn = p.imp().model.borrow().dn().to_owned();
                    p.load(&dn);
                    None
                }),
                ("loopback", |p, _| {
                    p.loopback();
                    None
                }),
            ]));
        }

        fn instance_init(obj: &glib::subclass::InitializingObject<Self>) {
            obj.init_template();
        }
    }

    impl ObjectImpl for PolicyPage {}
    impl WidgetImpl for PolicyPage {}
    impl BinImpl for PolicyPage {}
}

glib::wrapper! {
    /// « Policy » tab: GPOs applied by priority, and the others with their reason
    /// (`AnnuairePageStrategie`).
    pub struct PolicyPage(ObjectSubclass<imp::PolicyPage>)
        @extends adw::Bin, gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget;
}

fn empty(list: &gtk::ListBox) {
    while let Some(row) = list.row_at_index(0) {
        list.remove(&row);
    }
}

fn row(title: &str, subtitle: &str, alert: bool) -> adw::ActionRow {
    let row = adw::ActionRow::builder()
        .title(glib::markup_escape_text(title).as_str())
        .subtitle(glib::markup_escape_text(subtitle).as_str())
        .title_lines(0)
        .subtitle_lines(0)
        .build();
    if alert {
        let image = gtk::Image::from_icon_name("dialog-warning-symbolic");
        image.add_css_class("warning");
        image.update_property(&[gtk::accessible::Property::Label(&pv::alert_label())]);
        row.add_prefix(&image);
    }
    row
}

impl PolicyPage {
    pub fn invalidate(&self) {
        self.imp().model.borrow_mut().invalidate();
    }

    /// The write connection of the window, and the domain (`contexte`).
    fn writes(&self) -> Option<(Arc<Connection>, String)> {
        let window = self.root().and_downcast::<crate::window::Window>()?;
        let domain = window.source()?.profile().domain.clone();
        Some((window.writes()?, domain))
    }

    /// Computes the policy of `dn`, unless it is already up to date for it (`charger`).
    pub fn load(&self, dn: &str) {
        let imp = self.imp();
        let Some(generation) = imp.model.borrow_mut().load(dn) else {
            return;
        };
        let Some((connection, domain)) = self.writes() else {
            self.failed(&pv::PolicyTab::no_domain());
            return;
        };
        imp.state.set_visible_child_name("chargement");
        let (asked, weak) = (dn.to_owned(), self.downgrade());
        let reading = connection.clone();
        glib::spawn_future_local(async move {
            let read = gio::spawn_blocking(move || pv::read(&reading, &asked)).await;
            let Some(page) = weak.upgrade() else { return };
            let Ok(read) = read else {
                page.imp().model.borrow_mut().abandoned(generation);
                return;
            };
            let outcome = page
                .imp()
                .model
                .borrow_mut()
                .loaded(generation, read, &domain);
            match outcome {
                Some(pv::LoadOutcome::Shown(loaded)) => {
                    page.show_policy(&loaded.view);
                    page.show_loopback(connection, *loaded, generation, &domain);
                }
                Some(pv::LoadOutcome::Failed(failure)) => page.failed(&failure),
                None => {}
            }
        });
    }

    /// Computer: its mode, read in the `Registry.pol` of the GPOs applied to it. User: the
    /// input of a computer, to compute again with its mode (`_montrer_boucle`).
    fn show_loopback(
        &self,
        connection: Arc<Connection>,
        loaded: pv::Loaded,
        generation: u64,
        domain: &str,
    ) {
        let imp = self.imp();
        imp.computer_entry.set_visible(loaded.computer_entry);
        imp.loopback_row.set_subtitle(&loaded.loopback);
        let Some(data) = loaded.read_mode else {
            return;
        };
        let (weak, domain) = (self.downgrade(), domain.to_owned());
        glib::spawn_future_local(async move {
            let read = gio::spawn_blocking(move || pv::read_mode(&connection, &data)).await;
            let Some(page) = weak.upgrade() else { return };
            let Ok(read) = read else { return };
            let text = page
                .imp()
                .model
                .borrow()
                .mode_read(generation, read, &domain);
            if let Some(text) = text {
                page.imp().loopback_row.set_subtitle(&text);
            }
        });
    }

    /// The user part on the computer typed in (`loopback`).
    fn loopback(&self) {
        let imp = self.imp();
        let Some((connection, domain)) = self.writes() else {
            return;
        };
        let request = imp.model.borrow_mut().loopback(&imp.computer_entry.text());
        let (generation, dn, computer) = match request {
            pv::LoopbackRequest::Reload { dn } => {
                self.load(&dn);
                return;
            }
            pv::LoopbackRequest::Compute {
                generation,
                dn,
                computer,
                loopback,
            } => {
                imp.loopback_row.set_subtitle(&loopback);
                (generation, dn, computer)
            }
        };
        let weak = self.downgrade();
        glib::spawn_future_local(async move {
            let read =
                gio::spawn_blocking(move || pv::read_loopback(&connection, &dn, &computer)).await;
            let Some(page) = weak.upgrade() else { return };
            let Ok(read) = read else { return };
            let outcome = page
                .imp()
                .model
                .borrow()
                .loopback_read(generation, read, &domain);
            if let Some(outcome) = outcome {
                if let Some(view) = &outcome.view {
                    page.show_policy(view);
                }
                page.imp().loopback_row.set_subtitle(&outcome.loopback);
            }
        });
    }

    fn failed(&self, failure: &pv::PageFailure) {
        let imp = self.imp();
        imp.error.set_title(&failure.title);
        imp.error.set_description(Some(&failure.detail));
        imp.state.set_visible_child_name("erreur");
    }

    /// `_afficher`.
    fn show_policy(&self, view: &pv::PolicyView) {
        let imp = self.imp();
        imp.summary_group.set_title(&view.title);
        imp.summary_group.set_description(Some(&view.summary));
        empty(&imp.remarks_list);
        for remark in &view.remarks {
            imp.remarks_list
                .append(&row(&remark.title, &remark.subtitle, remark.alert));
        }
        imp.remarks_list.set_visible(!view.remarks.is_empty());
        empty(&imp.applied_list);
        empty(&imp.denied_list);
        for line in &view.applied {
            imp.applied_list
                .append(&row(&line.title, &line.subtitle, line.alert));
        }
        for line in &view.denied {
            imp.denied_list
                .append(&row(&line.title, &line.subtitle, line.alert));
        }
        imp.denied_group.set_visible(view.denied_visible);
        imp.state.set_visible_child_name("contenu");
    }

    /// The user part on `computer`, as if typed in the entry (trials).
    pub fn trial_loopback(&self, computer: &str) {
        self.imp().computer_entry.set_text(computer);
        self.loopback();
    }

    /// Every row once shown, the loopback mode read (trials).
    pub fn trial_lines(&self) -> Option<Vec<String>> {
        let imp = self.imp();
        if imp.state.visible_child_name().as_deref() != Some("contenu")
            || imp.loopback_row.subtitle().as_deref() == Some(pv::reading_mode_text().as_str())
        {
            return None;
        }
        let mut out = vec![
            imp.summary_group.title().to_string(),
            imp.summary_group
                .description()
                .unwrap_or_default()
                .to_string(),
            imp.loopback_row.subtitle().unwrap_or_default().to_string(),
        ];
        for list in [&*imp.remarks_list, &*imp.applied_list, &*imp.denied_list] {
            let mut i = 0;
            while let Some(row) = list.row_at_index(i) {
                if let Some(row) = row.downcast_ref::<adw::ActionRow>() {
                    out.push(format!(
                        "{}\t{}",
                        row.title(),
                        row.subtitle().unwrap_or_default()
                    ));
                }
                i += 1;
            }
        }
        Some(out)
    }
}
