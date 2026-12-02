// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 René Onier

//! Calinda, formerly Annuaire (plan, step R4; ADR 0019, 0022): the screens of the Python application 1.0, built from
//! the same Blueprint files with English as the source language, on the Rust core
//! (`annuaire-core`).

mod a11y;
mod access;
mod accounts;
mod application;
mod attributes;
mod bulk;
mod config;
mod delegation;
mod deleted;
mod dialogs;
mod dns;
mod dns_health;
mod dns_record;
mod feed;
mod file_security;
mod folders;
mod gpo;
mod gpo_dialogs;
mod gpo_editor;
mod gpo_security;
mod history;
mod home;
mod i18n;
mod members;
mod objects;
mod policy;
mod preferences;
mod pso;
mod recovery;
mod scope;
mod search;
mod security;
mod settings;
mod shares;
mod sheet;
mod templates;
mod trial;
mod window;
mod writes;

// What the screens show and decide, without GTK (`annuaire-views`): named from the root, as
// when these modules were part of this crate.
use annuaire_views::{
    access_views, account_views, attribute_views, bulk_views, deleted_views, dns_form, dns_state,
    dns_views, errors, gpo_dialog_views, gpo_editor_views, gpo_security_model, gpo_security_views,
    gpo_views, gpo_window_views, gpo_write_views, health_views, ntfs_editor, policy_views,
    preference_models, preference_views, preview_views, pso_views, security_views, share_form,
    share_session, share_views, sheet_views, template_model, template_views, texts, views,
};
use gtk::glib;

fn main() -> glib::ExitCode {
    i18n::init();
    if let Err(message) = config::register_resources() {
        eprintln!("calinda: {message}");
        return glib::ExitCode::FAILURE;
    }
    if !config::schema_available() {
        eprintln!(
            "calinda: settings schema {} not found: install it, or run through \"meson devenv\"",
            config::SCHEMA_ID
        );
        return glib::ExitCode::FAILURE;
    }
    application::run()
}
