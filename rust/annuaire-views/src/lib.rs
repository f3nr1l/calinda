// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 René Onier

//! What the screens of Calinda show, without a toolkit: an object of the directory becomes
//! texts, rows, trees and forms; an input is checked and becomes a value to write; an error
//! becomes a message. The GTK application (`annuaire-app`) builds its widgets from these
//! modules, and any other interface can do the same.
//!
//! The crate reads the directory through `annuaire-core` and needs two things from the
//! platform, neither of them a library of a toolkit: a translator, registered once by the
//! application ([`i18n::set_translator`]; without one, the texts stay in English), and the
//! time zone database of the system ([`localtime`]).

#![forbid(unsafe_code)]

pub mod access_views;
pub mod account_actions;
pub mod account_views;
pub mod attribute_editor;
pub mod attribute_views;
pub mod bulk_flow;
pub mod bulk_views;
pub mod catalog;
pub mod codec_texts;
pub mod countries;
pub mod delegation_model;
pub mod deleted_model;
pub mod deleted_views;
pub mod dns_form;
pub mod dns_state;
pub mod dns_views;
pub mod domain_model;
pub mod errors;
pub mod feed;
pub mod gpo_dialog_views;
pub mod gpo_editor_views;
pub mod gpo_security_model;
pub mod gpo_security_views;
pub mod gpo_views;
pub mod gpo_window_views;
pub mod gpo_write_views;
pub mod health_views;
pub mod history_views;
pub mod i18n;
pub mod inputs;
pub mod localtime;
pub mod member_picker;
pub mod ntfs_editor;
pub mod policy_views;
pub mod preference_models;
pub mod preference_views;
pub mod preview_views;
pub mod profile_form;
pub mod pso_views;
pub mod recovery_views;
pub mod search_model;
pub mod security_model;
pub mod security_views;
pub mod share_form;
pub mod share_session;
pub mod share_views;
pub mod sheet_model;
pub mod sheet_secrets;
pub mod sheet_tabs;
pub mod sheet_views;
pub mod template_model;
pub mod template_views;
pub mod texts;
pub mod unicode;
pub mod views;
pub mod write_flow;
