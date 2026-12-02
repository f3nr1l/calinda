// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 René Onier

//! Writes of the « Security » tab, without a toolkit (J4.3): the delegation wizard
//! ([`Wizard`]: to whom, which tasks, preview in clear and in SDDL), an entry typed in SDDL
//! ([`AceDraft`]) and the step they share, [`prepare`], that reads the descriptor of the
//! object on the write connection and builds the changeset. The sentences come from
//! `security_views`.
//!
//! The interface keeps the widgets, searches the delegates through its feed of pages and
//! gives the changeset to its common preview; the blocking steps ([`prepare`], [`read_sid`],
//! `annuaire_core::security::name_sids`) run off its main thread.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use annuaire_codecs::Sid;
use annuaire_codecs::sd::Ace;
use annuaire_core::actions::{self, ActionError, ReadObject};
use annuaire_core::cache::Source;
use annuaire_core::changes::Changeset;
use annuaire_core::connection::{Connection, Failure};
use annuaire_core::model::Object;
use annuaire_core::search::SearchError;
use annuaire_core::security::{self, Nomenclature, SecurityReading, SidName, Template};
use annuaire_core::source::{Item, name_from_dn};

use crate::account_views::action_error;
use crate::errors;
use crate::i18n::{fill, tr, tr_n};
use crate::security_views::{self as sv, AceInput};
use crate::sheet_views::{self as shv, ElementView};

/// Results shown in the wizard (`RESULTATS_MAX`).
pub const MAX_RESULTS: usize = 20;

// --- Preparation of a write --------------------------------------------------------------

/// Error of the preparation of a write: failure of the connection, or of the action.
#[derive(Debug)]
pub enum Prepared {
    Failure(Failure),
    Action(ActionError),
}

/// Reads the descriptor of `dn` on the write connection (version included) and builds the
/// changeset with `build`. Blocking: to run off the interface thread.
pub fn prepare(
    connection: &Connection,
    dn: &str,
    build: impl FnOnce(&ReadObject) -> Result<Changeset, ActionError>,
) -> Result<Changeset, Prepared> {
    let asked = dn.to_owned();
    let objects = actions::read_descriptors(connection, std::slice::from_ref(&asked))
        .map_err(Prepared::Failure)?;
    let object = objects
        .first()
        .ok_or_else(|| Prepared::Action(ActionError::UnreadableDescriptor(asked)))?;
    build(object).map_err(Prepared::Action)
}

/// What the error dialog says of a preparation that failed: message and detail.
pub fn prepared_problem(error: &Prepared, domain: &str) -> (String, String) {
    match error {
        Prepared::Failure(f) => {
            let problem = errors::failure_problem(f, domain);
            (problem.message, problem.detail)
        }
        Prepared::Action(e) => (action_error(e), String::new()),
    }
}

/// The changeset as the common preview gets it: its operations, with these remarks
/// (`proposer`).
pub fn with_remarks(changeset: Changeset, remarks: Vec<String>) -> Changeset {
    Changeset {
        operations: changeset.operations,
        remarks,
    }
}

/// SID of a group or of an account found by a search; None if the item does not carry it.
pub fn object_sid(item: &Item) -> Option<Sid> {
    match item {
        Item::Object(object) => match &**object {
            Object::Group { sid, .. } => *sid,
            other => other.account().and_then(|a| a.sid),
        },
        Item::Unreadable { .. } => None,
    }
}

// --- Delegation wizard -------------------------------------------------------------------

/// Reads the SID of `dn` on the DC: the local copy may not carry it. Blocking.
pub fn read_sid(source: &Arc<dyn Source>, dn: &str) -> Result<Option<Sid>, Failure> {
    Ok(source.record(dn, &["objectSid"])?.and_then(|record| {
        record
            .values("objectSid")
            .first()
            .and_then(|v| Sid::decode(v).ok())
    }))
}

/// Title of the error when the SID of the delegate cannot be read.
pub fn unreadable_sid_title() -> String {
    tr("Unreadable SID of the delegate")
}

/// The delegate chosen among the results.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Chosen {
    /// What the row « Delegate » shows: name and place.
    pub label: String,
    /// The SID was not in the result: DN to give to [`read_sid`], whose answer goes to
    /// [`Wizard::sid_read`].
    pub sid_to_read: Option<String>,
}

/// What the wizard will write, shown before « Continue ».
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Preview {
    /// Each ACE in clear, one per line.
    pub plain: String,
    /// Each ACE in SDDL, one per line.
    pub sddl: String,
}

/// The write the wizard asks for: what [`prepare`] and `actions::delegate` need, and what
/// the common preview says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plan {
    /// The object delegated on.
    pub dn: String,
    pub sid: Sid,
    pub templates: Vec<Template>,
    /// Title of the error when the write cannot be prepared.
    pub error_title: String,
    pub remarks: Vec<String>,
}

/// The delegation wizard on an object whose descriptor was read (`AnnuaireDialogueDelegation`).
#[derive(Debug, Clone)]
pub struct Wizard {
    reading: SecurityReading,
    nomenclature: Option<Arc<Nomenclature>>,
    /// Every result of the search in progress, shown or not.
    received: Vec<(ElementView, Option<Sid>)>,
    /// DN and name of the delegate chosen.
    delegate: Option<(String, String)>,
    sid: Option<Sid>,
}

impl Wizard {
    pub fn new(reading: SecurityReading, nomenclature: Option<Arc<Nomenclature>>) -> Self {
        Self {
            reading,
            nomenclature,
            received: Vec::new(),
            delegate: None,
            sid: None,
        }
    }

    /// Name of the object delegated on, under the title.
    pub fn subtitle(&self) -> String {
        name_from_dn(&self.reading.dn)
    }

    /// A new search replaces the results: the filter to search with, None if the input is
    /// empty (`search`).
    pub fn start_search(&mut self, input: &str) -> Option<String> {
        self.received.clear();
        sv::delegates_filter(input)
    }

    /// Results arrived: those to add to the list, the first `MAX_RESULTS` only.
    pub fn receive(&mut self, items: &[Item]) -> Vec<ElementView> {
        let mut shown = Vec::new();
        for item in items {
            let view = shv::element_from_item(item);
            if self.received.len() < MAX_RESULTS {
                shown.push(view.clone());
            }
            self.received.push((view, object_sid(item)));
        }
        shown
    }

    /// The list of the results has something to show.
    pub fn has_results(&self) -> bool {
        !self.received.is_empty()
    }

    /// What the counter says, during the search and once it is `finished` (`_compter`).
    pub fn count_text(&self, finished: bool) -> String {
        let n = self.received.len();
        if finished && n == 0 {
            tr("No group or account found.")
        } else if n > MAX_RESULTS {
            fill(
                &tr("First {montres} results out of {n}: refine the search."),
                &[("montres", &MAX_RESULTS.to_string()), ("n", &n.to_string())],
            )
        } else {
            fill(
                &tr_n("{n} result", "{n} results", n as u64),
                &[("n", &n.to_string())],
            )
        }
    }

    /// What the counter says of a search that failed.
    pub fn search_failed(error: &SearchError, domain: &str) -> String {
        errors::search_problem(error, domain).message
    }

    /// The result `dn` is chosen as the delegate; None if it is not among the results
    /// (`_choisi`).
    pub fn choose(&mut self, dn: &str) -> Option<Chosen> {
        let (view, sid) = self.received.iter().find(|(v, _)| v.dn == dn).cloned()?;
        self.delegate = Some((view.dn.clone(), view.title.clone()));
        self.sid = sid;
        Some(Chosen {
            label: format!("{} · {}", view.title, view.subtitle),
            sid_to_read: sid.is_none().then(|| view.dn.clone()),
        })
    }

    /// The delegate chosen by a search the interface runs itself (the common search of a
    /// group or an account), with its SID already known: what the row « Delegate » shows,
    /// as [`Wizard::choose`] says it.
    pub fn choose_found(&mut self, view: &ElementView, sid: Sid) -> String {
        self.received.clear();
        self.delegate = Some((view.dn.clone(), view.title.clone()));
        self.sid = Some(sid);
        format!("{} · {}", view.title, view.subtitle)
    }

    /// The answer of [`read_sid`] for the delegate.
    pub fn sid_read(&mut self, sid: Option<Sid>) {
        self.sid = sid;
    }

    /// A delegate is chosen.
    pub fn has_delegate(&self) -> bool {
        self.delegate.is_some()
    }

    /// The SID of the delegate is known.
    pub fn has_sid(&self) -> bool {
        self.sid.is_some()
    }

    /// Name of the delegate in the sentences.
    pub fn who(&self) -> String {
        self.delegate
            .as_ref()
            .map(|(dn, name)| {
                if name.is_empty() {
                    name_from_dn(dn)
                } else {
                    name.clone()
                }
            })
            .unwrap_or_default()
    }

    /// The preview of the tasks ticked; None while the wizard cannot continue: no SID of a
    /// delegate, or no task (`_actualiser`).
    pub fn preview(&self, templates: &[Template]) -> Option<Preview> {
        let sid = self.sid.filter(|_| !templates.is_empty())?;
        let (sddl, clear) = sv::delegation_preview(
            &self.who(),
            &sid,
            templates,
            &self.reading.classes,
            self.nomenclature.as_deref(),
        );
        Some(Preview {
            plain: clear.join("\n"),
            sddl: sddl.join("\n"),
        })
    }

    /// « Continue »: the write to prepare; None while the wizard cannot continue (`next`).
    pub fn plan(&self, templates: &[Template]) -> Option<Plan> {
        let sid = self.sid.filter(|_| !templates.is_empty())?;
        let dn = self.reading.dn.clone();
        Some(Plan {
            remarks: sv::delegation_remarks(&self.who(), templates, &dn, false),
            dn,
            sid,
            templates: templates.to_vec(),
            error_title: tr("Delegation not possible"),
        })
    }
}

impl Plan {
    /// The changeset of the delegation, from the descriptor read by [`prepare`].
    pub fn build(&self, object: &ReadObject) -> Result<Changeset, ActionError> {
        actions::delegate(object, &self.sid, &self.templates)
    }
}

// --- Entry typed in SDDL -----------------------------------------------------------------

/// What the dialog shows of the entry typed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AceShown {
    /// The entry in clear, the invitation to type one, or why it is refused.
    pub plain: String,
    /// The form the tool will write; empty while the entry is not read.
    pub sddl: String,
    /// Remarks on the entry, one per line; empty without remark.
    pub remarks: String,
    /// The input is refused: the field is marked.
    pub refused: bool,
    /// « Continue » can be used.
    pub ready: bool,
}

/// The addition of the entry typed: what [`prepare`] needs and what the preview says.
#[derive(Debug, Clone)]
pub struct Addition {
    pub dn: String,
    pub ace: Ace,
    /// Title of the error when the write cannot be prepared.
    pub error_title: String,
    pub remarks: Vec<String>,
}

impl Addition {
    /// The changeset of the addition, from the descriptor read by [`prepare`].
    pub fn build(&self, object: &ReadObject) -> Result<Changeset, ActionError> {
        actions::add_aces(object, std::slice::from_ref(&self.ace))
    }

    /// Title and message of the error when the DACL already carries the entry (the changeset
    /// is empty).
    pub fn already_present() -> (String, String) {
        (tr("Nothing to add"), tr("This entry is already present."))
    }
}

/// An entry typed in SDDL, to add to the DACL of an object whose descriptor was read
/// (`AnnuaireDialogueAce`).
#[derive(Debug, Clone)]
pub struct AceDraft {
    reading: SecurityReading,
    nomenclature: Option<Arc<Nomenclature>>,
    /// Names of the SIDs: those of the descriptor, then those looked up for the entry.
    names: HashMap<Sid, SidName>,
    /// SIDs already looked up, found or not.
    asked: HashSet<Sid>,
    input: Option<AceInput>,
}

impl AceDraft {
    pub fn new(reading: SecurityReading, nomenclature: Option<Arc<Nomenclature>>) -> Self {
        Self {
            names: reading.names.clone(),
            reading,
            nomenclature,
            asked: HashSet::new(),
            input: None,
        }
    }

    /// DN of the object, under the title.
    pub fn subtitle(&self) -> &str {
        &self.reading.dn
    }

    /// The text of the field changed (`entry_changed`).
    pub fn input_changed(&mut self, text: &str) -> AceShown {
        self.input = None;
        if text.trim().is_empty() {
            return AceShown {
                plain: tr("Type an entry in parentheses, for example (A;;RP;;;AU)."),
                sddl: String::new(),
                remarks: String::new(),
                refused: false,
                ready: false,
            };
        }
        let read = sv::ace_input(
            text,
            self.nomenclature.as_deref(),
            &self.reading.classes,
            &self.names,
        );
        match read {
            Err(problem) => AceShown {
                plain: problem,
                sddl: String::new(),
                remarks: String::new(),
                refused: true,
                ready: false,
            },
            Ok(input) => {
                let shown = AceShown {
                    plain: input.text.clone(),
                    sddl: input.sddl.clone(),
                    remarks: input.remarks.join("\n"),
                    refused: false,
                    ready: true,
                };
                self.input = Some(input);
                shown
            }
        }
    }

    /// The SIDs of the entry read (holder, condition) whose name is neither known nor already
    /// asked: to give to `annuaire_core::security::name_sids`, whose answer goes to
    /// [`AceDraft::named`]. They count as asked from now on (`_nommer`).
    pub fn sids_to_name(&mut self) -> HashSet<Sid> {
        let Some(input) = &self.input else {
            return HashSet::new();
        };
        let unknown: HashSet<Sid> = security::ace_sids(&input.ace)
            .into_iter()
            .filter(|s| !self.names.contains_key(s) && !self.asked.contains(s))
            .collect();
        self.asked.extend(unknown.iter().copied());
        unknown
    }

    /// Names found: the input is to read again ([`AceDraft::input_changed`]) to say the
    /// sentence with them.
    pub fn named(&mut self, names: HashMap<Sid, SidName>) {
        self.names.extend(names);
    }

    /// « Continue »: the write to prepare; None while no entry is read (`next`).
    pub fn addition(&self) -> Option<Addition> {
        let input = self.input.as_ref()?;
        let dn = self.reading.dn.clone();
        let mut remarks = vec![fill(
            &tr("Entry added on {dn}: {texte}"),
            &[("dn", &dn), ("texte", &input.text)],
        )];
        remarks.extend(input.remarks.iter().cloned());
        remarks.push(sv::undo_remark());
        Some(Addition {
            dn,
            ace: input.ace.clone(),
            error_title: tr("Cannot add"),
            remarks,
        })
    }
}

#[cfg(test)]
mod tests {
    use annuaire_codecs::sd::SecurityDescriptor;
    use annuaire_core::model::Common;

    use super::*;

    const DOMAIN: &str = "S-1-5-21-1-2-3";

    fn sid(rid: u32) -> Sid {
        format!("{DOMAIN}-{rid}").parse().unwrap()
    }

    fn reading() -> SecurityReading {
        SecurityReading {
            dn: "OU=Paris,OU=Labo,DC=lab,DC=test".into(),
            classes: vec!["top".into(), "organizationalUnit".into()],
            raw: Vec::new(),
            descriptor: SecurityDescriptor {
                revision: 1,
                control: 0,
                owner: None,
                group: None,
                sacl: None,
                dacl: None,
            },
            sacl_read: false,
            ancestors: Vec::new(),
            names: HashMap::new(),
            dc: "dc1.lab.test".into(),
        }
    }

    fn group(name: &str, sid: Option<Sid>) -> Item {
        Item::Object(Box::new(Object::Group {
            common: Common {
                dn: format!("CN={name},OU=Labo,DC=lab,DC=test"),
                classes: vec!["top".into(), "group".into()],
                name: name.into(),
                guid: None,
                description: String::new(),
                created: None,
                modified: None,
                usn_changed: None,
            },
            sam_account_name: name.into(),
            sid,
            group_type: None,
            mail: String::new(),
            member_of: Vec::new(),
            members: Vec::new(),
            members_partial: false,
        }))
    }

    #[test]
    fn search_and_count() {
        let mut wizard = Wizard::new(reading(), None);
        assert_eq!(wizard.subtitle(), "Paris");
        // An empty input searches nothing.
        assert_eq!(wizard.start_search("  "), None);
        assert!(wizard.start_search("help").is_some());
        assert!(!wizard.has_results());
        assert_eq!(wizard.count_text(false), "0 results");
        assert_eq!(wizard.count_text(true), "No group or account found.");
        let first: Vec<Item> = (0..15)
            .map(|i| group(&format!("g{i}"), Some(sid(1000 + i))))
            .collect();
        assert_eq!(wizard.receive(&first).len(), 15);
        assert_eq!(wizard.count_text(false), "15 results");
        // Beyond the limit, the results are counted but no longer shown.
        let more: Vec<Item> = (15..30)
            .map(|i| group(&format!("g{i}"), Some(sid(1000 + i))))
            .collect();
        let shown = wizard.receive(&more);
        assert_eq!(shown.len(), MAX_RESULTS - 15);
        assert_eq!(
            wizard.count_text(true),
            "First 20 results out of 30: refine the search."
        );
        assert!(wizard.receive(&[group("late", None)]).is_empty());
        // A new search forgets them.
        assert!(wizard.start_search("other").is_some());
        assert!(!wizard.has_results());
        assert_eq!(wizard.receive(&[group("one", None)]).len(), 1);
        assert_eq!(wizard.count_text(true), "1 result");
    }

    #[test]
    fn delegate_and_plan() {
        let mut wizard = Wizard::new(reading(), None);
        let templates = [Template::ResetPasswords];
        assert_eq!(wizard.preview(&templates), None);
        assert_eq!(wizard.plan(&templates), None);
        wizard.start_search("help");
        wizard.receive(&[group("Helpdesk", Some(sid(1105))), group("NoSid", None)]);
        assert_eq!(wizard.choose("CN=absent,DC=lab,DC=test"), None);
        assert!(!wizard.has_delegate());
        // The SID came with the result: nothing more to read.
        let chosen = wizard.choose("CN=Helpdesk,OU=Labo,DC=lab,DC=test").unwrap();
        assert!(chosen.label.starts_with("Helpdesk · "));
        assert_eq!(chosen.sid_to_read, None);
        assert!(wizard.has_delegate() && wizard.has_sid());
        assert_eq!(wizard.who(), "Helpdesk");
        // A delegate without task cannot continue.
        assert_eq!(wizard.preview(&[]), None);
        assert_eq!(wizard.plan(&[]), None);
        let preview = wizard.preview(&templates).unwrap();
        assert!(!preview.plain.is_empty());
        assert!(preview.sddl.contains("S-1-5-21-1-2-3-1105"));
        assert_eq!(
            preview.sddl.lines().count(),
            actions::template_aces(&templates, &sid(1105)).len()
        );
        let plan = wizard.plan(&templates).unwrap();
        assert_eq!(plan.dn, "OU=Paris,OU=Labo,DC=lab,DC=test");
        assert_eq!(plan.sid, sid(1105));
        assert_eq!(plan.templates, templates);
        assert_eq!(plan.error_title, "Delegation not possible");
        assert_eq!(
            plan.remarks,
            sv::delegation_remarks("Helpdesk", &templates, &plan.dn, false)
        );
        // The other result has no SID: it is to read on the DC, and nothing continues until
        // it is.
        let chosen = wizard.choose("CN=NoSid,OU=Labo,DC=lab,DC=test").unwrap();
        assert_eq!(
            chosen.sid_to_read.as_deref(),
            Some("CN=NoSid,OU=Labo,DC=lab,DC=test")
        );
        assert!(!wizard.has_sid());
        assert_eq!(wizard.plan(&templates), None);
        wizard.sid_read(Some(sid(1106)));
        assert_eq!(wizard.plan(&templates).map(|p| p.sid), Some(sid(1106)));
        // Unreadable: back to waiting.
        wizard.sid_read(None);
        assert_eq!(wizard.preview(&templates), None);
    }

    #[test]
    fn delegate_found_elsewhere() {
        let mut wizard = Wizard::new(reading(), None);
        let templates = [Template::GroupMembers];
        let view = shv::element_from_item(&group("Helpdesk", None));
        let label = wizard.choose_found(&view, sid(1107));
        assert!(label.starts_with("Helpdesk · "));
        assert!(wizard.has_delegate() && wizard.has_sid());
        assert_eq!(wizard.who(), "Helpdesk");
        let plan = wizard.plan(&templates).unwrap();
        assert_eq!(plan.sid, sid(1107));
        assert_eq!(plan.templates, templates);
    }

    #[test]
    fn sid_of_an_item() {
        assert_eq!(object_sid(&group("g", Some(sid(7)))), Some(sid(7)));
        assert_eq!(object_sid(&group("g", None)), None);
    }

    #[test]
    fn entry_typed() {
        let mut draft = AceDraft::new(reading(), None);
        assert_eq!(draft.subtitle(), "OU=Paris,OU=Labo,DC=lab,DC=test");
        let empty = draft.input_changed("  ");
        assert_eq!(
            empty.plain,
            "Type an entry in parentheses, for example (A;;RP;;;AU)."
        );
        assert!(!empty.refused && !empty.ready);
        assert!(draft.addition().is_none());
        assert!(draft.sids_to_name().is_empty());
        let refused = draft.input_changed("(nothing)");
        assert!(refused.refused && !refused.ready && refused.sddl.is_empty());
        assert!(draft.addition().is_none());
        let text = format!("(A;;RP;;;{})", sid(1105));
        let read = draft.input_changed(&text);
        assert!(!read.refused && read.ready);
        assert!(read.sddl.contains("S-1-5-21-1-2-3-1105"));
        let addition = draft.addition().unwrap();
        assert_eq!(addition.dn, "OU=Paris,OU=Labo,DC=lab,DC=test");
        assert_eq!(addition.error_title, "Cannot add");
        assert_eq!(
            addition.remarks.first().map(String::as_str),
            Some(format!("Entry added on {}: {}", addition.dn, read.plain).as_str())
        );
        assert_eq!(addition.remarks.last(), Some(&sv::undo_remark()));
        // The holder is asked once, found or not.
        let unknown = draft.sids_to_name();
        assert_eq!(unknown, HashSet::from([sid(1105)]));
        assert!(draft.sids_to_name().is_empty());
        // Named: the sentence says the name.
        draft.named(HashMap::from([(
            sid(1105),
            SidName {
                sid: sid(1105),
                name: "Helpdesk".into(),
                dn: "CN=Helpdesk,OU=Labo,DC=lab,DC=test".into(),
                classes: vec!["group".into()],
            },
        )]));
        let named = draft.input_changed(&text);
        assert!(named.plain.contains("Helpdesk"));
        // A refused input forgets the entry read.
        draft.input_changed("(");
        assert!(draft.addition().is_none());
        assert_eq!(
            Addition::already_present(),
            (
                "Nothing to add".to_owned(),
                "This entry is already present.".to_owned()
            )
        );
    }

    #[test]
    fn problems_of_a_preparation() {
        let error = Prepared::Action(ActionError::NoTemplate);
        let (message, detail) = prepared_problem(&error, "lab.test");
        assert_eq!(message, action_error(&ActionError::NoTemplate));
        assert_eq!(detail, "");
        let changeset = with_remarks(
            Changeset {
                operations: Vec::new(),
                remarks: vec!["old".into()],
            },
            vec!["new".into()],
        );
        assert_eq!(changeset.remarks, vec!["new".to_owned()]);
    }
}
