// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 René Onier

//! Models of the security settings of a GPO, driven as an interface would, without a directory;
//! the texts are those of the source language (no catalogue in the tests).

#![allow(clippy::indexing_slicing)]

use annuaire_core::security_policy::{AccountScope, Reach, SecurityProblem};

use super::*;

const GROUP: &str = "S-1-5-21-1-2-3-1105";
const ADMINS: &str = "*S-1-5-32-544";

fn setting(key: &str) -> &'static SettingDef {
    sp::setting(key).unwrap()
}

fn security(inf: Inf, exists: bool) -> SecurityRead {
    SecurityRead {
        dn: "CN={X},CN=Policies,CN=System,DC=lab,DC=test".into(),
        name: "Essai".into(),
        inf,
        exists,
        scope: AccountScope {
            reach: Reach::Domain,
            prior: Vec::new(),
        },
        domain: sp::domain_policy(&[("minPwdLength".into(), Some(b"7".to_vec()))]),
        samba: true,
        prior_names: Vec::new(),
        psos: Vec::new(),
    }
}

fn model(inf: Inf) -> SecurityModel {
    SecurityModel::new(security(inf, true), Names::new())
}

fn group_entry() -> String {
    format!("*{GROUP}")
}

#[test]
fn pages_and_file() {
    for page in SecurityPage::ALL {
        assert_eq!(page_of_key(page_key(page)), Some(page));
    }
    assert_eq!(page_of_key("ailleurs"), None);
    assert_eq!(
        inf_file(),
        ContentFile::new(
            Part::Computer,
            "Microsoft\\Windows NT\\SecEdit\\GptTmpl.inf"
        )
    );
    assert_eq!(SecuritySession::files(), [inf_file()]);
}

#[test]
fn form_of_a_setting() {
    let inf = sp::set(&Inf::new_gpmc(), setting("MaximumPasswordAge"), Some(-1)).unwrap();
    let m = model(inf);
    let rows = m.setting_rows(sp::Page::Password);
    let row = |key: &str| rows.iter().find(|x| x.setting.key == key).unwrap();

    // « Never »: the number proposes the suggested value, the switch says the rest.
    let age = row("MaximumPasswordAge");
    let form = SettingForm::of(age);
    assert!(form.defined && form.never);
    assert_eq!(form.number, age.setting.suggested);
    assert_eq!(form.value(age.setting), Some(-1));
    let numbered = SettingForm {
        never: false,
        number: 90,
        ..form
    };
    assert_eq!(numbered.value(age.setting), Some(90));

    // Not defined: the suggested value is ready, and nothing is said.
    let length = row("MinimumPasswordLength");
    let form = SettingForm::of(length);
    assert!(!form.defined && !form.never);
    assert_eq!(form.number, length.setting.suggested);
    assert_eq!(form.value(length.setting), None);
    let defined = SettingForm {
        defined: true,
        number: 12,
        // A setting without « never » ignores the switch it does not have.
        never: true,
        ..form
    };
    assert_eq!(defined.value(length.setting), Some(12));

    // Boolean: the number is ignored.
    let complexity = row("PasswordComplexity");
    let form = SettingForm {
        defined: true,
        enabled: true,
        never: false,
        number: 7,
    };
    assert_eq!(form.value(complexity.setting), Some(1));
    let off = SettingForm {
        enabled: false,
        ..form
    };
    assert_eq!(off.value(complexity.setting), Some(0));
}

#[test]
fn texts_of_a_setting() {
    let length = setting("MinimumPasswordLength");
    assert_eq!(setting_subtitle(length, Some(12), ""), "12 characters");
    assert_eq!(
        setting_subtitle(length, Some(12), "7 characters"),
        "12 characters · domain: 7 characters"
    );
    assert_eq!(setting_subtitle(length, None, ""), "Not Defined");
    assert_eq!(unit_title("MaximumPasswordAge"), "Days");
    assert_eq!(unit_title("PasswordHistorySize"), "Passwords remembered");
    assert_eq!(unit_title("PasswordComplexity"), "");
    assert_eq!(capitalize("élan VITAL"), "Élan vital");
}

#[test]
fn settings_enter_and_leave_the_draft() {
    let inf = sp::set(&Inf::new_gpmc(), setting("LockoutBadCount"), Some(5)).unwrap();
    let mut m = model(inf);
    assert_eq!((m.changes(), m.summary().as_str()), (0, "No change"));
    assert!(m.save_step(false).is_none());

    m.set_setting(setting("LockoutBadCount"), Some(10));
    assert_eq!((m.changes(), m.summary().as_str()), (1, "1 change"));
    m.set_setting(setting("MinimumPasswordLength"), Some(12));
    assert_eq!(m.summary(), "2 changes");
    assert_eq!(sp::value(&m.inf(), setting("LockoutBadCount")), Some(10));
    let lockout = m.setting_rows(sp::Page::Lockout);
    assert_eq!(lockout[0].text, "10 invalid sign-in attempts");
    let summaries = m.page_summaries();
    assert_eq!(
        summaries[0],
        (SecurityPage::Password, "1 item defined".to_owned())
    );
    assert_eq!(
        summaries[2],
        (SecurityPage::Rights, "Nothing defined".to_owned())
    );

    // A read-only profile saves nothing; otherwise the step carries the draft.
    assert!(m.save_step(true).is_none());
    assert_eq!(m.save_step(false).unwrap().draft, m.draft);

    // Back to the values read: out of the draft.
    m.set_setting(setting("LockoutBadCount"), Some(5));
    m.set_setting(setting("MinimumPasswordLength"), None);
    assert_eq!(m.changes(), 0);
    assert!(m.modifications().is_empty());
}

#[test]
fn state_of_the_dialog() {
    let read = SecurityModel::new(security(Inf::new_gpmc(), true), Names::new());
    assert_eq!(
        read.state_text(false),
        "GptTmpl.inf file read on the PDC emulator."
    );
    let absent = SecurityModel::new(security(Inf::new_gpmc(), false), Names::new());
    assert_eq!(
        absent.state_text(true),
        "This GPO has no security settings yet: the file will be created. Read-only profile: nothing will be written."
    );
    assert_eq!(cannot_read_text("refused"), "Cannot read: refused");
    assert!(read.pso_rows(SecurityPage::Password).is_empty());
    assert!(!read.accounts_banner().alert);
}

#[test]
fn rights() {
    let inf = Inf::new_gpmc().set_right("SeBackupPrivilege", Some(&[ADMINS.to_owned()]));
    let mut m = model(inf);
    let rows = m.right_rows();
    let backup = rows
        .iter()
        .find(|x| x.name == "SeBackupPrivilege")
        .unwrap()
        .clone();
    let request = m.right_request(&backup);
    assert_eq!(request.title, "Back up files and directories");
    assert_eq!(request.subtitle, "Essai");
    assert_eq!(request.entries.as_deref(), Some(&[ADMINS.to_owned()][..]));
    assert!(request.definable && !request.choose_group);

    // The filter reads the title and the name of the constant, case ignored.
    assert!(right_visible(&rows, "SeBackupPrivilege", "  "));
    assert!(right_visible(&rows, "SeBackupPrivilege", " back UP "));
    assert!(right_visible(&rows, "SeBackupPrivilege", "sebackup"));
    assert!(!right_visible(&rows, "SeBackupPrivilege", "restore"));
    assert!(!right_visible(&rows, "SeUnknown", "back"));

    m.set_right("SeBackupPrivilege", None);
    assert_eq!(m.changes(), 1);
    assert_eq!(m.inf().right("SeBackupPrivilege"), None);
    m.set_right("SeBackupPrivilege", Some(vec![ADMINS.to_owned()]));
    assert_eq!(m.changes(), 0);
    m.set_right("SeDebugPrivilege", Some(Vec::new()));
    assert_eq!(m.names_list(Some(&[])), "Nobody");
    assert_eq!(m.inf().right("SeDebugPrivilege"), Some(Vec::new()));
}

#[test]
fn names_remembered() {
    let mut m = model(Inf::new_gpmc());
    assert_ne!(m.entry_name(&group_entry()), "GG-Helpdesk");
    m.name(&group_entry(), "GG-Helpdesk");
    assert_eq!(m.entry_name(&group_entry()), "GG-Helpdesk");
    // The first name stays, and an account name has no SID to remember.
    m.name(&group_entry(), "Autre");
    m.name("Invité", "Invité");
    assert_eq!(m.entry_name(&group_entry()), "GG-Helpdesk");
    assert_eq!(m.names.len(), 1);
}

#[test]
fn restricted_groups() {
    let inf = Inf::new_gpmc().set_group(ADMINS, &[group_entry()], &[]);
    let mut m = model(inf);
    assert_eq!(m.group_rows().len(), 1);

    // A group chosen is shown, to be defined, without entering the draft.
    m.add_group("*S-1-5-32-555".to_owned());
    m.add_group("*S-1-5-32-555".to_owned());
    m.add_group(ADMINS.to_owned());
    let rows = m.group_rows();
    assert_eq!(rows.len(), 2);
    assert_eq!(m.changes(), 0);
    assert_eq!(
        rows[1].summary,
        "To be defined: choose its members or the groups it is a member of."
    );
    assert_eq!(rows[1].members, "Not Defined");
    assert!(
        rows[0].summary.starts_with("Members: "),
        "{}",
        rows[0].summary
    );
    assert!(rows[0].summary.ends_with(" · Member of: Nobody"));

    // Its members chosen: in the draft, the other list kept empty.
    let request = m.group_request(&rows[1].group, true);
    assert!(request.title.starts_with("Members of "));
    assert!(!request.definable && request.entries.is_none());
    m.set_group_list(&rows[1].group, true, Some(vec![group_entry()]));
    assert_eq!(m.changes(), 1);
    let rows = m.group_rows();
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[1].group.members.as_deref(), Some(&[group_entry()][..]));
    assert_eq!(rows[1].group.member_of.as_deref(), Some(&[][..]));
    // « Member of » replaced, the members kept.
    let request = m.group_request(&rows[1].group, false);
    assert!(request.title.ends_with(" is a member of"));
    m.set_group_list(&rows[1].group, false, Some(vec![ADMINS.to_owned()]));
    let rows = m.group_rows();
    assert_eq!(rows[1].group.members.as_deref(), Some(&[group_entry()][..]));
    assert_eq!(
        rows[1].group.member_of.as_deref(),
        Some(&[ADMINS.to_owned()][..])
    );

    // Removed: a group the file did not have is forgotten, one it had is removed from it.
    m.remove_group("*S-1-5-32-555");
    assert_eq!((m.changes(), m.group_rows().len()), (0, 1));
    m.remove_group(ADMINS);
    assert_eq!((m.changes(), m.group_rows().len()), (1, 0));
    assert_eq!(m.draft.groups, [(ADMINS.to_owned(), None)]);
    // The lists read given back: out of the draft.
    m.put_group(ADMINS, Some((vec![group_entry()], Vec::new())));
    assert_eq!(m.changes(), 0);

    let request = m.add_group_request();
    assert!(request.choose_group && request.entries.is_none());
    assert_eq!(group_labels().remove, "Remove this restricted group");
}

#[test]
fn discard_forgets_the_draft_and_the_groups_chosen() {
    let mut m = model(Inf::new_gpmc());
    m.add_group(ADMINS.to_owned());
    m.set_setting(setting("MinimumPasswordLength"), Some(12));
    assert_eq!((m.changes(), m.groups().len()), (1, 1));
    m.discard();
    assert_eq!((m.changes(), m.groups().len()), (0, 0));
}

#[test]
fn modification_replayed_on_the_file_read_again() {
    let mut m = model(Inf::new_gpmc());
    m.set_setting(setting("MinimumPasswordLength"), Some(12));
    m.set_right("SeBackupPrivilege", Some(vec![ADMINS.to_owned()]));
    let modifications = m.modifications();
    assert_eq!(modifications.len(), 1);
    let modification = &modifications[0];
    assert_eq!(modification.file, inf_file());
    assert_eq!(modification.extension, Some(sp::extension()));
    assert!(modification.remove_extensions.is_empty());
    assert_eq!(modification.lines.len(), 2);
    assert_eq!(
        modification.lines[0],
        "Minimum password length : 12 characters"
    );

    // File absent when writing: created.
    let written = (modification.modify)(None).unwrap().unwrap();
    let inf = Inf::read(&written).unwrap();
    assert_eq!(sp::value(&inf, setting("MinimumPasswordLength")), Some(12));
    assert_eq!(
        inf.right("SeBackupPrivilege"),
        Some(vec![ADMINS.to_owned()])
    );

    // Meanwhile someone defined another setting: it is kept.
    let again = sp::set(&Inf::new_gpmc(), setting("LockoutBadCount"), Some(5))
        .unwrap()
        .write()
        .unwrap();
    let written = (modification.modify)(Some(&again)).unwrap().unwrap();
    let inf = Inf::read(&written).unwrap();
    assert_eq!(sp::value(&inf, setting("LockoutBadCount")), Some(5));
    assert_eq!(sp::value(&inf, setting("MinimumPasswordLength")), Some(12));
    // An empty file is the file the GPMC would create.
    assert!((modification.modify)(Some(&[])).unwrap().is_some());
}

#[test]
fn modification_refused() {
    // The rule holds on the file read again, not on the one shown.
    let mut m = model(Inf::new_gpmc());
    m.set_setting(setting("MinimumPasswordAge"), Some(10));
    let modify = m.modifications()[0].modify.clone();
    assert!(modify(None).is_ok());
    let again = sp::set(&Inf::new_gpmc(), setting("MaximumPasswordAge"), Some(5))
        .unwrap()
        .write()
        .unwrap();
    match modify(Some(&again)) {
        Err(GpoError::Security(problems)) => {
            assert_eq!(problems, [SecurityProblem::MinimumAge { min: 10, max: 5 }])
        }
        other => panic!("{other:?}"),
    }

    // A value out of range: the pages keep showing what was read, the write is refused.
    let mut m = model(Inf::new_gpmc());
    m.set_setting(setting("MinimumPasswordLength"), Some(99));
    assert_eq!(sp::value(&m.inf(), setting("MinimumPasswordLength")), None);
    let modify = m.modifications()[0].modify.clone();
    assert!(matches!(
        modify(None),
        Err(GpoError::Security(problems))
            if matches!(problems[..], [SecurityProblem::OutOfBounds { n: 99, .. }])
    ));
}

#[test]
fn modification_that_empties_the_file() {
    let inf = Inf::new_gpmc().set_right("SeBackupPrivilege", Some(&[ADMINS.to_owned()]));
    let bytes = inf.write().unwrap();
    let mut m = model(inf);
    m.set_right("SeBackupPrivilege", None);
    let modifications = m.modifications();
    let modification = &modifications[0];
    // Nothing left: the extension is no longer declared.
    assert_eq!(modification.extension, None);
    assert_eq!(modification.remove_extensions, [sp::extension()]);
    assert_eq!(
        modification.lines,
        ["Back up files and directories : Not Defined"]
    );
    // The file stays, emptied; absent meanwhile, it is not created.
    let written = (modification.modify)(Some(&bytes)).unwrap().unwrap();
    assert!(Inf::read(&written).unwrap().is_empty());
    assert_eq!((modification.modify)(None).unwrap(), None);
}

#[test]
fn session_from_reading_to_ready() {
    let mut session = SecuritySession::new();
    assert!(matches!(session.state(), SessionState::Reading));
    assert!(session.model().is_none() && session.modifications().is_empty());

    // The editor read the file: the step carries it; absent, it carries « absent ».
    let bytes = Inf::new_gpmc().write().unwrap();
    let step = session.load(&HashMap::from([(inf_file(), Some(bytes.clone()))]));
    assert_eq!(step.contents, Some(Some(bytes)));
    let step = session.load(&HashMap::new());
    assert_eq!(step.contents, Some(None));
    // The dialog lets the step read the file.
    let stale = session.open();
    assert_eq!(stale.contents, None);
    let step = session.open();

    // The outcome of a reading overtaken is dropped.
    let outcome = |step: &ReadStep, result| ReadOutcome {
        generation: step.generation,
        result,
    };
    assert!(!session.loaded(outcome(&stale, Ok(model(Inf::new_gpmc())))));
    assert!(session.model().is_none());
    assert!(session.loaded(outcome(&step, Ok(model(Inf::new_gpmc())))));
    assert!(session.error().is_none());

    session
        .model_mut()
        .unwrap()
        .set_setting(setting("MinimumPasswordLength"), Some(12));
    assert_eq!(session.modifications().len(), 1);
    session.discard();
    assert!(session.modifications().is_empty());
    assert_eq!(session.model().unwrap().changes(), 0);

    // Read again: the draft is gone with the model, until the new outcome.
    session
        .model_mut()
        .unwrap()
        .set_setting(setting("MinimumPasswordLength"), Some(12));
    let step = session.load(&HashMap::new());
    assert!(session.model().is_none() && session.modifications().is_empty());
    assert!(session.loaded(outcome(&step, Err(GpoError::EmptyName))));
    assert!(matches!(session.error(), Some(GpoError::EmptyName)));
    assert!(session.model().is_none());
    session.discard();
    assert!(session.modifications().is_empty());
}

#[test]
fn nodes_of_the_section() {
    assert!(SecuritySession::nodes(Part::User).is_empty());
    let nodes = SecuritySession::nodes(Part::Computer);
    assert_eq!(nodes.len(), 1);
    assert_eq!(nodes[0].0, Anchor::WindowsSettings);
    let root = &nodes[0].1[0];
    assert_eq!(
        (root.key.as_str(), root.title.as_str()),
        ("secu:ordinateur", "Security Settings")
    );
    assert_eq!(SecuritySession::node_page(root), None);
    let keys: Vec<&str> = root.children.iter().map(|n| n.key.as_str()).collect();
    assert_eq!(keys, ["secu:comptes", "secu:locales", "secu:groupes"]);
    let accounts = &root.children[0].children;
    assert_eq!(accounts[0].key, "secu:mot-de-passe");
    assert_eq!(accounts[0].section, SECTION);
    assert_eq!(
        SecuritySession::node_page(&accounts[0]),
        Some(SecurityPage::Password)
    );
    assert_eq!(
        SecuritySession::node_page(&accounts[1]),
        Some(SecurityPage::Lockout)
    );
    assert_eq!(
        SecuritySession::node_page(&root.children[1].children[0]),
        Some(SecurityPage::Rights)
    );
    assert_eq!(
        SecuritySession::node_page(&root.children[2]),
        Some(SecurityPage::Groups)
    );
}

fn request(entries: Option<&[&str]>, choose_group: bool, definable: bool) -> PrincipalsRequest {
    PrincipalsRequest {
        title: "Titre".into(),
        subtitle: "Essai".into(),
        explanation: String::new(),
        entries: entries.map(|e| e.iter().map(|x| (*x).to_owned()).collect()),
        choose_group,
        definable,
    }
}

#[test]
fn principals_of_a_right() {
    // Not defined: nothing to validate but « not defined ».
    let mut p = Principals::new(&request(None, false, true));
    assert!(p.defined_visible() && p.list_visible());
    assert!(!p.defined && !p.list_sensitive());
    assert_eq!(
        p.description(),
        "Not defined: the GPO says nothing about this setting."
    );
    assert_eq!(p.result(), None);
    assert_eq!(p.search_labels(), None);
    assert_eq!(p.known(None).len(), gsv::KNOWN_PRINCIPALS.len());
    assert_eq!(
        (p.known_tooltip(), p.candidate_tooltip()),
        ("Add".into(), "Add".into())
    );

    // Adding someone defines the setting.
    assert_eq!(p.add(ADMINS), Added::Appended(0));
    assert!(p.defined && p.list_sensitive());
    assert_eq!(p.description(), "");
    assert_eq!(p.result(), Some(vec![ADMINS.to_owned()]));
    let (title, subtitle) = Principals::row_texts(&p.rows[0], None);
    assert_eq!(title, gsv::entry_name(ADMINS, None));
    assert_eq!(subtitle, "Will be added · S-1-5-32-544");

    // Switched off, the entry is no longer kept; added again (case ignored), it is back.
    p.set_active(0, false);
    p.set_active(7, false);
    assert_eq!(p.result(), Some(Vec::new()));
    assert_eq!(p.description(), "No one: the list is defined and empty.");
    assert_eq!(p.add("*s-1-5-32-544"), Added::Reactivated(0));
    assert_eq!(p.rows.len(), 1);
    assert_eq!(p.add("Invité"), Added::Appended(1));
    assert_eq!(
        p.result(),
        Some(vec![ADMINS.to_owned(), "Invité".to_owned()])
    );

    // Back to « not defined »: the entries stay shown, the result says nothing.
    p.defined = false;
    assert_eq!(p.result(), None);
    assert_eq!(p.entries().len(), 2);
}

#[test]
fn principals_read_and_lists_of_a_group() {
    let p = Principals::new(&request(Some(&[ADMINS, "Invité"]), false, true));
    assert!(p.defined);
    assert_eq!(p.result().unwrap().len(), 2);
    let (_, subtitle) = Principals::row_texts(&p.rows[0], None);
    assert_eq!(subtitle, "S-1-5-32-544");
    let (title, subtitle) = Principals::row_texts(&p.rows[1], None);
    assert_eq!(
        (title.as_str(), subtitle.as_str()),
        ("Invité", "account name, without SID")
    );
    // An empty list read is defined and empty.
    let p = Principals::new(&request(Some(&[]), false, true));
    assert_eq!(p.description(), "No one: the list is defined and empty.");
    assert_eq!(p.result(), Some(Vec::new()));

    // The lists of a restricted group are always defined, and say so without a switch.
    let p = Principals::new(&request(None, false, false));
    assert!(p.defined && !p.defined_visible() && p.list_visible());
    assert_eq!(p.result(), Some(Vec::new()));
}

#[test]
fn principals_choosing_a_group() {
    let mut p = Principals::new(&request(None, true, true));
    assert!(!p.defined_visible() && !p.list_visible() && p.list_sensitive());
    assert_eq!(
        p.search_labels(),
        Some((
            "Group to restrict".into(),
            "Group name or identifier".into()
        ))
    );
    assert_eq!(p.known_tooltip(), "Choose");
    assert_eq!(p.candidate_tooltip(), "Choose this group");
    let known = p.known(None);
    assert!(!known.is_empty() && known.len() < gsv::KNOWN_PRINCIPALS.len());
    assert!(known.iter().all(|k| k.sid.starts_with("S-1-5-32-")));
    assert_eq!(known[0].entry, ADMINS);
    // The choice closes the dialog: nothing joins a list.
    assert_eq!(p.add(ADMINS), Added::Chosen(ADMINS.to_owned()));
    assert!(p.rows.is_empty());
    assert_eq!(p.filter("  "), None);
    assert_eq!(p.filter("adm"), groups_filter("adm"));
    let accounts = Principals::new(&request(None, false, true));
    assert_eq!(accounts.filter("adm"), secv::delegates_filter("adm"));
    assert_ne!(accounts.filter("adm"), p.filter("adm"));
}

#[test]
fn results_of_the_search() {
    let mut p = Principals::new(&request(None, false, true));
    let items: Vec<Item> = (0..5)
        .map(|i| Item::Unreadable {
            dn: format!("CN=u{i},DC=lab,DC=test"),
            name: format!("u{i}"),
            error: String::new(),
        })
        .collect();
    // Everything is counted, the first ones only are shown.
    assert_eq!(p.receive(&items[..2], 3).len(), 2);
    let shown = p.receive(&items[2..], 3);
    assert_eq!(shown.len(), 1);
    assert_eq!(shown[0].dn, "CN=u2,DC=lab,DC=test");
    assert_eq!(p.received(), 5);
    let candidate = p.candidate("CN=u4,DC=lab,DC=test").unwrap();
    assert_eq!(candidate.sid, None);
    assert!(!candidate.name().is_empty());
    assert_eq!(p.candidate("CN=absent,DC=lab,DC=test"), None);
    p.clear_candidates();
    assert_eq!(p.received(), 0);

    let unnamed = Candidate {
        view: shv::ElementView {
            dn: "CN=x,DC=lab,DC=test".into(),
            ..shv::ElementView::default()
        },
        sid: None,
    };
    assert_eq!(unnamed.name(), "CN=x,DC=lab,DC=test");
}

#[test]
fn filter_of_the_groups() {
    assert_eq!(groups_filter(""), None);
    let filter = groups_filter(" adm ").unwrap();
    assert!(filter.contains("(objectClass=group)"), "{filter}");
    assert!(filter.contains("(sAMAccountName=adm*)"), "{filter}");
    assert!(!filter.contains("displayName"), "{filter}");
}
