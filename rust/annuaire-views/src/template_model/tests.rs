// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 René Onier

//! The section of the administrative templates without a screen: loading, store, draft,
//! modifications, page, sheet of a policy. On the two templates written for the tests
//! (`tests/modeles/`).

#![allow(clippy::indexing_slicing)]

use std::path::PathBuf;

use annuaire_core::admx::TemplateFile;
use annuaire_core::sysvol::SysvolError;

use super::*;
use crate::gpo_editor_views::NodeData;

const SIMPLE: &str = "Annuaire.Essai.Socle:Simple";
const OPTIONS: &str = "Annuaire.Essai:Options";
const SIMPLE_KEY: &str = "Software\\Policies\\Annuaire\\Socle";

fn store() -> Store {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/modeles");
    let files: Vec<TemplateFile> = ["essai", "socle"]
        .iter()
        .map(|stem| {
            let adml = ["fr-FR", "en-US"]
                .iter()
                .find_map(|lg| std::fs::read(dir.join(lg).join(format!("{stem}.adml"))).ok());
            (
                format!("{stem}.admx"),
                std::fs::read(dir.join(format!("{stem}.admx"))).unwrap(),
                adml,
            )
        })
        .collect();
    admx::analyze(&files, "fr-FR")
}

fn loading(store: Option<Store>) -> Loading {
    Loading {
        dc: "dc1.lab.test".into(),
        path: String::new(),
        store,
        from_cache: false,
        plan: None,
        durations: Vec::new(),
    }
}

fn dword(key: &str, name: &str, v: u32) -> Entry {
    Entry {
        key: key.into(),
        value_name: name.into(),
        rtype: rp::REG_DWORD,
        data: v.to_le_bytes().to_vec(),
    }
}

fn contents(
    computer: Option<Vec<u8>>,
    user: Option<Vec<u8>>,
) -> HashMap<ContentFile, Option<Vec<u8>>> {
    HashMap::from([
        (ContentFile::new(Part::Computer, gc::REGISTRY_POL), computer),
        (ContentFile::new(Part::User, gc::REGISTRY_POL), user),
    ])
}

fn file(entries: &[Entry]) -> Option<Vec<u8>> {
    Some(rp::encode(entries).unwrap())
}

/// A model loaded with `entries` in the computer part, the store of the tests read.
fn model(entries: &[Entry]) -> TemplatesModel {
    let mut m = TemplatesModel::new();
    assert!(m.load(&contents(file(entries), None)));
    m.store_reading();
    assert_eq!(
        m.store_read(Ok(loading(Some(store()))), "lab.test"),
        StoreEffect::Rebuild
    );
    m
}

fn keys(nodes: &[(Anchor, Vec<EditorNode>)]) -> Vec<String> {
    nodes
        .iter()
        .flat_map(|(_, list)| list)
        .flat_map(|root| &root.children)
        .map(|n| n.key.clone())
        .collect()
}

fn view(part: Part, kind: ViewKind) -> TemplateView {
    TemplateView::new(part, kind)
}

fn category(part: Part, ident: &str) -> TemplateView {
    TemplateView {
        part,
        kind: ViewKind::Category,
        category: Some(ident.to_owned()),
    }
}

fn decode(m: &Modification, raw: Option<&[u8]>) -> Vec<Entry> {
    rp::read(&(m.modify)(raw).unwrap().unwrap()).unwrap()
}

// --- Loading and store ----------------------------------------------------------------------

#[test]
fn files_are_the_registry_pol_of_each_part() {
    assert_eq!(
        TemplatesModel::new().files(),
        [
            ContentFile::new(Part::Computer, "Registry.pol"),
            ContentFile::new(Part::User, "Registry.pol"),
        ]
    );
}

#[test]
fn loading_then_store() {
    let simple = dword(SIMPLE_KEY, "Simple", 1);
    let mut m = TemplatesModel::new();
    // Not read yet: the interface is asked to read the store.
    assert!(m.load(&contents(
        file(std::slice::from_ref(&simple)),
        Some(Vec::new())
    )));
    assert!(matches!(m.store_state(), StoreState::NotRead));
    assert_eq!(m.raw_entries(Part::Computer), std::slice::from_ref(&simple));
    assert!(m.raw_entries(Part::User).is_empty());
    assert_eq!(m.banner(), None);
    // Without a store: the raw registry only, and the list waits.
    assert_eq!(keys(&m.nodes(Part::Computer)), ["admx:ordinateur:brut"]);
    let page = m.page(&view(Part::Computer, ViewKind::Root), "", false, false);
    assert!(!page.search_visible);
    assert!(matches!(page.content, PageContent::Waiting));
    m.store_reading();
    assert!(matches!(m.store_state(), StoreState::Reading));
    // A second loading while the store is being read does not ask for it again.
    assert!(!m.load(&contents(file(std::slice::from_ref(&simple)), None)));
    assert!(matches!(
        m.page(&view(Part::Computer, ViewKind::Root), "", false, false)
            .content,
        PageContent::Waiting
    ));
    assert_eq!(
        m.store_read(Ok(loading(Some(store()))), "lab.test"),
        StoreEffect::Rebuild
    );
    assert!(m.store().is_some());
    assert_eq!(m.banner(), None);
    // The state of the policy the file configures is read; the user part has none.
    assert_eq!(
        m.states(Part::Computer).setting(SIMPLE).state,
        State::Enabled
    );
    assert_eq!(
        m.states(Part::User).setting(SIMPLE).state,
        State::NotConfigured
    );
    // Nothing the templates do not know: no « Extra Registry Settings ».
    assert!(m.extra(Part::Computer).is_empty());
    let nodes = keys(&m.nodes(Part::Computer));
    assert!(
        nodes.contains(&"admx:ordinateur:tous".to_owned()),
        "{nodes:?}"
    );
    assert!(!nodes.contains(&"admx:ordinateur:supplementaires".to_owned()));
    assert_eq!(
        nodes.last().map(String::as_str),
        Some("admx:ordinateur:brut")
    );
    // Loaded again (after a write): the store stays, the states follow the new file.
    assert!(!m.load(&contents(None, None)));
    assert_eq!(
        m.states(Part::Computer).setting(SIMPLE).state,
        State::NotConfigured
    );
}

#[test]
fn extra_entries_get_their_node() {
    let unknown = dword("Software\\Ailleurs", "X", 1);
    let m = model(&[dword(SIMPLE_KEY, "Simple", 1), unknown.clone()]);
    assert_eq!(m.extra(Part::Computer), std::slice::from_ref(&unknown));
    assert!(keys(&m.nodes(Part::Computer)).contains(&"admx:ordinateur:supplementaires".to_owned()));
    assert!(!keys(&m.nodes(Part::User)).contains(&"admx:utilisateur:supplementaires".to_owned()));
    let page = m.page(&view(Part::Computer, ViewKind::Extra), "", false, false);
    assert!(!page.search_visible);
    let PageContent::Entries(content) = page.content else {
        panic!("entries expected");
    };
    assert_eq!(content.title, "Extra Registry Settings");
    assert_eq!(content.rows.len(), 1);
    assert_eq!(content.rows[0].entry, unknown);
    // Removed in the draft: the node goes with it.
    let mut m = m;
    m.remove(Part::Computer, &unknown);
    assert!(m.extra(Part::Computer).is_empty());
}

#[test]
fn no_central_store() {
    let mut m = TemplatesModel::new();
    assert!(m.load(&contents(None, None)));
    m.store_reading();
    assert_eq!(
        m.store_read(Ok(loading(None)), "lab.test"),
        StoreEffect::Rebuild
    );
    assert!(matches!(m.store_state(), StoreState::Read(None)));
    assert_eq!(
        m.banner().as_deref(),
        Some("No central store of templates: only the raw registry is shown.")
    );
    assert_eq!(keys(&m.nodes(Part::User)), ["admx:utilisateur:brut"]);
    let page = m.page(&view(Part::User, ViewKind::Root), "", false, false);
    assert!(!page.search_visible);
    assert!(matches!(page.content, PageContent::Absent));
    // The store is read: a later loading does not ask for it.
    assert!(!m.load(&contents(None, None)));
    // A setting cannot be written without the store; a raw entry can.
    m.set(Part::User, SIMPLE, Setting::new(State::Enabled));
    assert!(m.modifications().is_empty());
    m.put(Part::User, None, dword("K", "V", 1));
    let modifications = m.modifications();
    assert_eq!(modifications.len(), 1);
    assert_eq!(modifications[0].lines.len(), 1);
    assert_eq!(decode(&modifications[0], None), [dword("K", "V", 1)]);
}

#[test]
fn unreadable_store() {
    let mut m = TemplatesModel::new();
    assert!(m.load(&contents(None, None)));
    m.store_reading();
    let error = LoadError::Sysvol(SysvolError::status(0xC000_0022, "lab.test\\Policies"));
    assert_eq!(m.store_read(Err(error), "lab.test"), StoreEffect::Refresh);
    assert!(matches!(m.store_state(), StoreState::Error(_)));
    assert!(m.store().is_none());
    let banner = m.banner().unwrap();
    assert!(
        banner.starts_with("Unreadable administrative templates: "),
        "{banner}"
    );
    assert!(matches!(
        m.page(&view(Part::Computer, ViewKind::All), "", false, false)
            .content,
        PageContent::Absent
    ));
    // Not tried again at the next loading.
    assert!(!m.load(&contents(None, None)));
}

#[test]
fn store_with_problems_is_said() {
    let mut m = TemplatesModel::new();
    m.load(&contents(None, None));
    let mut s = store();
    s.errors = vec!["a.admx".into(), "b.admx".into()];
    m.store_read(Ok(loading(Some(s))), "lab.test");
    assert_eq!(
        m.banner().as_deref(),
        Some("2 problem(s) in the central store (files skipped or without texts).")
    );
}

#[test]
fn unreadable_registry_pol_blocks_its_part() {
    let mut m = TemplatesModel::new();
    m.load(&contents(
        Some(b"not a Registry.pol".to_vec()),
        file(&[dword("K", "V", 1)]),
    ));
    m.store_read(Ok(loading(Some(store()))), "lab.test");
    assert!(m.raw_entries(Part::Computer).is_empty());
    let refusal = m.refusal(Part::Computer, false).unwrap();
    assert!(
        refusal.starts_with("The Registry.pol of this part is unreadable (")
            && refusal.ends_with("): nothing will be written to it."),
        "{refusal}"
    );
    // The other part is not touched; the unreadable file wins over the read-only profile.
    assert_eq!(m.refusal(Part::User, false), None);
    assert_eq!(
        m.refusal(Part::User, true).as_deref(),
        Some("Read-only profile.")
    );
    assert_eq!(m.refusal(Part::Computer, true), Some(refusal));
    let banner = m.banner().unwrap();
    assert!(
        banner.starts_with("Computer Configuration: unreadable Registry.pol ("),
        "{banner}"
    );
    let PageContent::Entries(content) = m
        .page(&view(Part::Computer, ViewKind::Raw), "", false, false)
        .content
    else {
        panic!("entries expected");
    };
    assert!(!content.writable && content.rows.is_empty());
    // A readable file at the next loading: the part is free again.
    m.load(&contents(None, None));
    assert_eq!(m.refusal(Part::Computer, false), None);
    assert_eq!(m.banner(), None);
}

// --- Draft and modifications ----------------------------------------------------------------

#[test]
fn setting_in_the_draft_and_back() {
    let other = dword("Software\\Ailleurs", "X", 7);
    let mut m = model(std::slice::from_ref(&other));
    assert!(m.modifications().is_empty());
    m.set(Part::Computer, SIMPLE, Setting::new(State::Enabled));
    assert!(m.states(Part::Computer).in_draft(SIMPLE));
    let modifications = m.modifications();
    assert_eq!(modifications.len(), 1);
    let modification = &modifications[0];
    assert_eq!(
        modification.file,
        ContentFile::new(Part::Computer, "Registry.pol")
    );
    assert_eq!(
        modification.extension,
        Some(gc::registry_extension(Part::Computer))
    );
    assert!(modification.remove_extensions.is_empty());
    let label = store().policy(SIMPLE).unwrap().label.clone();
    assert_eq!(
        modification.lines,
        [format!(
            "Computer Configuration — Policy “{label}”: Enabled"
        )]
    );
    // Replayed on the file read again: what another tool wrote meanwhile is kept.
    let simple = dword(SIMPLE_KEY, "Simple", 1);
    assert_eq!(decode(modification, None), std::slice::from_ref(&simple));
    assert_eq!(
        decode(modification, Some(&[])),
        std::slice::from_ref(&simple)
    );
    let meanwhile = rp::encode(&[other.clone(), dword("K", "New", 2)]).unwrap();
    assert_eq!(
        decode(modification, Some(&meanwhile)),
        [other, dword("K", "New", 2), simple]
    );
    // A file that does not read any more is refused, not overwritten.
    assert!(matches!(
        (modification.modify)(Some(b"broken")),
        Err(GpoError::Invalid(_))
    ));
    // Back to what the file says: nothing left to write.
    m.set(Part::Computer, SIMPLE, Setting::new(State::NotConfigured));
    assert!(!m.states(Part::Computer).in_draft(SIMPLE));
    assert!(m.modifications().is_empty());
}

#[test]
fn one_modification_per_part() {
    let mut m = model(&[]);
    m.set(Part::User, SIMPLE, Setting::new(State::Disabled));
    m.put(Part::Computer, None, dword("K", "V", 1));
    let modifications = m.modifications();
    let files: Vec<Part> = modifications.iter().map(|x| x.file.part).collect();
    assert_eq!(files, [Part::Computer, Part::User]);
    assert_eq!(
        modifications[1].extension,
        Some(gc::registry_extension(Part::User))
    );
    assert!(modifications[1].lines[0].starts_with("User Configuration — Policy “"));
    assert!(modifications[1].lines[0].ends_with("”: Disabled"));
}

#[test]
fn raw_draft() {
    let (a, b) = (dword("K", "A", 1), dword("K", "B", 2));
    let mut m = model(&[a.clone(), b.clone()]);
    // An entry added, then changed before being written: one addition, without origin.
    let (c, c2) = (dword("K", "C", 3), dword("K", "C", 30));
    m.put(Part::Computer, None, c.clone());
    assert!(m.typed(Part::Computer, &c));
    assert!(!m.typed(Part::User, &c) && !m.typed(Part::Computer, &a));
    m.put(Part::Computer, Some(&c), c2.clone());
    assert!(!m.typed(Part::Computer, &c) && m.typed(Part::Computer, &c2));
    assert_eq!(
        m.raw_entries(Part::Computer),
        [a.clone(), b.clone(), c2.clone()]
    );
    // An entry of the file changed twice: the draft keeps the entry of the file.
    let (b2, b3) = (dword("K", "B", 20), dword("K", "B", 200));
    m.put(Part::Computer, Some(&b), b2.clone());
    m.put(Part::Computer, Some(&b2), b3.clone());
    assert_eq!(
        m.raw_entries(Part::Computer),
        [a.clone(), b3.clone(), c2.clone()]
    );
    let modifications = m.modifications();
    assert_eq!(modifications.len(), 1);
    let lines = &modifications[0].lines;
    assert_eq!(lines.len(), 2, "{lines:?}");
    assert!(
        lines[0].contains("HKLM\\K\\C added (") && lines[0].contains("30"),
        "{lines:?}"
    );
    assert!(
        lines[1].contains("HKLM\\K\\B changed (") && lines[1].contains("200"),
        "{lines:?}"
    );
    // Removing the changed entry removes the one of the file; removing the added one only
    // takes it out of the draft.
    m.remove(Part::Computer, &b3);
    m.remove(Part::Computer, &c2);
    assert_eq!(m.raw_entries(Part::Computer), std::slice::from_ref(&a));
    m.remove(Part::Computer, &a);
    m.remove(Part::Computer, &a);
    assert!(m.raw_entries(Part::Computer).is_empty());
    let modifications = m.modifications();
    assert_eq!(
        modifications[0].lines,
        [
            tv::removal_line(Part::Computer, &b),
            tv::removal_line(Part::Computer, &a)
        ]
    );
    // Replayed on a file that got an entry meanwhile.
    let meanwhile = rp::encode(&[a, b, dword("L", "Z", 9)]).unwrap();
    assert_eq!(
        decode(&modifications[0], Some(&meanwhile)),
        [dword("L", "Z", 9)]
    );
}

#[test]
fn settings_are_written_after_the_raw_gestures() {
    let simple = dword(SIMPLE_KEY, "Simple", 1);
    let mut m = model(std::slice::from_ref(&simple));
    // The raw entry is removed and the policy disabled: the setting has the last word.
    m.remove(Part::Computer, &simple);
    m.set(Part::Computer, SIMPLE, Setting::new(State::Disabled));
    let modifications = m.modifications();
    assert_eq!(modifications[0].lines.len(), 2);
    assert!(modifications[0].lines[0].contains("Policy “"));
    assert!(modifications[0].lines[1].ends_with("removed"));
    let written = decode(&modifications[0], file(&[simple]).as_deref());
    let expected = pol::modify(
        &[],
        store().policy(SIMPLE).unwrap(),
        &Setting::new(State::Disabled),
    );
    assert_eq!(written, expected);
    assert!(!written.is_empty());
}

#[test]
fn discard_empties_the_draft() {
    let a = dword("K", "A", 1);
    let mut m = model(std::slice::from_ref(&a));
    m.set(Part::Computer, SIMPLE, Setting::new(State::Enabled));
    m.put(Part::User, None, dword("K", "V", 1));
    m.remove(Part::Computer, &a);
    assert_eq!(m.modifications().len(), 2);
    m.discard();
    assert!(m.modifications().is_empty());
    assert!(!m.states(Part::Computer).in_draft(SIMPLE));
    assert_eq!(m.raw_entries(Part::Computer), [a]);
    assert!(m.raw_entries(Part::User).is_empty());
    assert!(m.store().is_some());
}

#[test]
fn loading_again_empties_the_draft() {
    let mut m = model(&[]);
    m.set(Part::Computer, SIMPLE, Setting::new(State::Enabled));
    m.put(Part::Computer, None, dword("K", "V", 1));
    assert!(!m.load(&contents(file(&[dword(SIMPLE_KEY, "Simple", 1)]), None)));
    assert!(m.modifications().is_empty());
    assert_eq!(
        m.states(Part::Computer).setting(SIMPLE).state,
        State::Enabled
    );
    assert!(!m.states(Part::Computer).in_draft(SIMPLE));
}

// --- The page -------------------------------------------------------------------------------

fn list(m: &TemplatesModel, view: &TemplateView, search: &str, configured: bool) -> ListContent {
    let page = m.page(view, search, configured, false);
    assert!(page.search_visible);
    match page.content {
        PageContent::List(list) => list,
        other => panic!("list expected: {other:?}"),
    }
}

#[test]
fn page_of_policies() {
    let mut m = model(&[]);
    let root = category(Part::Computer, "Annuaire.Essai.Socle:Racine");
    let rows = list(&m, &root, "", false).rows;
    let titles: Vec<&str> = rows.iter().map(|r| r.title.as_str()).collect();
    assert_eq!(titles, ["System", "Simple setting"]);
    assert_eq!(rows[1].subtitle, "Not Configured");
    assert!(!rows[1].changed);
    // The draft shows in the row.
    m.set(Part::Computer, SIMPLE, Setting::new(State::Enabled));
    let rows = list(&m, &root, "", false).rows;
    assert_eq!(rows[1].subtitle, "Enabled");
    assert!(rows[1].changed);
    assert_eq!(rank_of(&rows, Some(SIMPLE)), Some(1));
    assert_eq!(rank_of(&rows, Some("Annuaire.Essai:Valeurs")), None);
    assert_eq!(rank_of(&rows, None), None);
    // Configured only: the folders go, the policies configured stay.
    let configured = list(&m, &root, "", true);
    assert_eq!(configured.rows.len(), 1);
    assert_eq!(configured.empty, None);
    // A search covers the part and says where the policy is.
    let found = list(&m, &root, "simple", false).rows;
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].subtitle, "Enabled · Root");
}

#[test]
fn empty_list_says_why() {
    let m = model(&[]);
    let root = view(Part::Computer, ViewKind::Root);
    let empty = |search: &str, configured: bool| {
        let content = list(&m, &root, search, configured);
        assert!(content.rows.is_empty());
        content.empty.unwrap()
    };
    assert_eq!(empty(" zzz ", true).description, "Nothing matches “zzz”.");
    assert_eq!(empty("", true).description, "No setting configured here.");
    assert_eq!(empty("  ", true).title, "No Policy");
    let nowhere = category(Part::Computer, "Annuaire.Essai:Nulle");
    assert_eq!(
        list(&m, &nowhere, "", false).empty.unwrap().description,
        "This folder is empty."
    );
}

#[test]
fn page_of_raw_entries() {
    let known = dword(SIMPLE_KEY, "Simple", 1);
    // An instruction the dialog cannot reproduce: it can only be removed.
    let odd = Entry {
        key: "K".into(),
        value_name: "**soft.V".into(),
        rtype: rp::REG_SZ,
        data: rp::DEL_DATA.to_vec(),
    };
    let mut m = model(&[known.clone(), odd.clone()]);
    let typed = dword("K", "T", 5);
    m.put(Part::Computer, None, typed.clone());
    let raw = view(Part::Computer, ViewKind::Raw);
    let PageContent::Entries(content) = m.page(&raw, "ignored", true, false).content else {
        panic!("entries expected");
    };
    assert_eq!(content.title, "All entries of Registry.pol");
    assert!(content.writable);
    let rows = &content.rows;
    assert_eq!(rows.len(), 3);
    assert_eq!(rows[0].name, format!("HKLM\\{SIMPLE_KEY}\\Simple"));
    assert_eq!(rows[0].detail, "DWORD 1");
    assert_eq!(
        rows[0].remove_label,
        format!("Remove the entry HKLM\\{SIMPLE_KEY}\\Simple")
    );
    assert!(rows[0].editable && !rows[0].typed);
    let of = |entry: &Entry| rows.iter().find(|r| &r.entry == entry).unwrap();
    assert!(!of(&odd).editable);
    assert!(of(&typed).typed && of(&typed).editable);
    assert_eq!(
        removed_text(Part::Computer, &typed),
        "Entry HKLM\\K\\T removed in the draft (Ctrl+S saves)."
    );
    // Read-only: nothing can be opened, added or removed.
    let PageContent::Entries(content) = m.page(&raw, "", false, true).content else {
        panic!("entries expected");
    };
    assert!(!content.writable);
    assert!(content.rows.iter().all(|r| !r.editable));
    // The extra settings are what the templates do not know, draft included.
    let PageContent::Entries(content) = m
        .page(&view(Part::Computer, ViewKind::Extra), "", false, false)
        .content
    else {
        panic!("entries expected");
    };
    let extra: Vec<&Entry> = content.rows.iter().map(|r| &r.entry).collect();
    assert_eq!(extra, [&odd, &typed]);
    // An empty part still has its page.
    let PageContent::Entries(content) = m
        .page(&view(Part::User, ViewKind::Raw), "", false, false)
        .content
    else {
        panic!("entries expected");
    };
    assert!(content.rows.is_empty() && content.writable);
    assert_eq!(content.empty_title, "No entry");
}

#[test]
fn opening_a_row() {
    let m = model(&[dword(SIMPLE_KEY, "Simple", 1)]);
    let root = category(Part::Computer, "Annuaire.Essai.Socle:Racine");
    let rows = list(&m, &root, "", false).rows;
    match m.open(&root, &rows[0], false) {
        Some(Opening::Category(key)) => {
            assert_eq!(key, "admx:ordinateur:Annuaire.Essai.Socle:Systeme");
            // The key is that of the node of the tree.
            let nodes = m.nodes(Part::Computer);
            let found = nodes[0].1[0]
                .children
                .iter()
                .flat_map(|c| &c.children)
                .any(|n| n.key == key && matches!(n.data, NodeData::Templates(_)));
            assert!(found);
        }
        other => panic!("category expected: {other:?}"),
    }
    match m.open(&root, &rows[1], false) {
        Some(Opening::Policy(form)) => {
            assert_eq!(form.policy.ident, SIMPLE);
            assert_eq!(form.part, Part::Computer);
            assert_eq!(form.state, State::Enabled);
            assert_eq!(form.refusal, None);
        }
        other => panic!("policy expected: {other:?}"),
    }
    match m.open(&root, &rows[1], true) {
        Some(Opening::Policy(form)) => {
            assert_eq!(form.refusal.as_deref(), Some("Read-only profile."));
            assert_eq!(form.description, "Read-only profile.");
        }
        other => panic!("policy expected: {other:?}"),
    }
    // A policy that is not in the store: nothing opens.
    let mut gone = rows[1].clone();
    gone.policy = Some("Annuaire.Essai:Disparue".into());
    assert!(m.open(&root, &gone, false).is_none());
}

// --- Sheet of a policy ----------------------------------------------------------------------

fn options_form(setting: &Setting, refusal: Option<&str>) -> PolicyForm {
    let s = store();
    PolicyForm::new(
        s.policy(OPTIONS).unwrap(),
        Part::User,
        setting,
        Some(&s),
        refusal.map(str::to_owned),
    )
}

/// What the controls hold when the sheet opens, as an interface fills them.
fn inputs(form: &PolicyForm) -> Vec<FieldInput> {
    form.fields()
        .map(|f| match &f.kind {
            FieldKind::Switch { active } => FieldInput::Switch(*active),
            FieldKind::Number { minimum, value, .. } => {
                FieldInput::Number(value.unwrap_or(*minimum))
            }
            FieldKind::Text { text, .. } => FieldInput::Text(text.clone()),
            FieldKind::Choice { selected, .. } => FieldInput::Choice(*selected),
            FieldKind::Lines { text, .. } => FieldInput::Lines(text.clone()),
        })
        .collect()
}

fn rank(form: &PolicyForm, id: &str) -> usize {
    form.fields().position(|f| f.element.id == id).unwrap()
}

fn field<'a>(form: &'a PolicyForm, id: &str) -> &'a OptionField {
    form.fields().find(|f| f.element.id == id).unwrap()
}

#[test]
fn sheet_texts() {
    let form = options_form(&Setting::new(State::NotConfigured), None);
    assert_eq!(form.title, "Toutes les options");
    assert_eq!(form.subtitle, "Root › System › Options d'essai");
    assert_eq!(form.description, "User Configuration");
    assert_eq!(form.supported, "Every version");
    assert_eq!(form.registry, "HKCU\\Software\\Policies\\Annuaire\\Options");
    assert_eq!(form.file, "essai.admx · Options");
    assert_eq!(form.help, "Un élément de chaque genre.");
    assert_eq!(form.state, State::NotConfigured);
    assert!(form.has_options());
    // A policy with a value of its own, without element nor explanation of its category path.
    let s = store();
    let simple = PolicyForm::new(
        s.policy(SIMPLE).unwrap(),
        Part::Computer,
        &Setting::new(State::Undetermined),
        None,
        None,
    );
    assert_eq!(simple.subtitle, "Computer Configuration");
    assert_eq!(simple.registry, format!("HKLM\\{SIMPLE_KEY}\\Simple"));
    assert!(
        simple
            .description
            .starts_with("The Registry.pol sets values of this policy")
    );
    assert!(!simple.has_options() && simple.items.is_empty());
    // The reason of a refusal replaces the description, even undetermined.
    let refused = PolicyForm::new(
        s.policy(SIMPLE).unwrap(),
        Part::Computer,
        &Setting::new(State::Undetermined),
        Some(&s),
        Some("Read-only profile.".into()),
    );
    assert_eq!(refused.description, "Read-only profile.");
    // Texts the template does not give.
    let mut bare = s.policy(SIMPLE).unwrap().clone();
    bare.supported.clear();
    bare.explain.clear();
    let bare = PolicyForm::new(
        &bare,
        Part::Computer,
        &Setting::new(State::Enabled),
        None,
        None,
    );
    assert_eq!(bare.supported, "(not specified)");
    assert_eq!(bare.help, "No explanation in the template.");
}

#[test]
fn sheet_options_as_the_presentation() {
    let form = options_form(&Setting::new(State::NotConfigured), None);
    assert_eq!(
        form.items.first(),
        Some(&OptionItem::Static("Réglages de l'essai :".into()))
    );
    let titles: Vec<&str> = form.fields().map(|f| f.title.as_str()).collect();
    assert_eq!(
        titles,
        [
            "Case simple",
            "Case à valeurs",
            "Nombre",
            "Nombre écrit en texte",
            "Grand nombre",
            "Texte court",
            "Chemin",
            "Choix",
            "Éléments",
            "Noms et valeurs",
            "Valeurs brutes",
            "Lignes"
        ]
    );
    // Not configured: the values proposed by the presentation.
    assert_eq!(
        field(&form, "Case").kind,
        FieldKind::Switch { active: true }
    );
    assert_eq!(
        field(&form, "CaseValeurs").kind,
        FieldKind::Switch { active: false }
    );
    assert_eq!(
        field(&form, "Nombre").kind,
        FieldKind::Number {
            minimum: 1,
            maximum: 99,
            step: 5,
            value: Some(5)
        }
    );
    assert!(matches!(
        field(&form, "Grand").kind,
        FieldKind::Number {
            maximum: 9_000_000_000,
            step: 1,
            value: Some(4_000_000_000),
            ..
        }
    ));
    assert_eq!(
        field(&form, "Texte").kind,
        FieldKind::Text {
            text: "abc".into(),
            suggestions: Vec::new()
        }
    );
    assert_eq!(
        field(&form, "Chemin").kind,
        FieldKind::Text {
            text: "%windir%".into(),
            suggestions: vec!["%temp%".into(), "C:\\".into()]
        }
    );
    // `noSort`: the order of the template.
    assert_eq!(
        field(&form, "Choix").kind,
        FieldKind::Choice {
            labels: vec!["Un".into(), "Deux".into(), "Aucun".into()],
            selected: Some(1)
        }
    );
    assert_eq!(
        field(&form, "Noms").kind,
        FieldKind::Lines {
            explicit: true,
            hint: "One “name = value” line per entry".into(),
            text: String::new()
        }
    );
    assert!(matches!(
        &field(&form, "Lignes").kind,
        FieldKind::Lines { explicit: false, hint, .. } if hint == "One value per line"
    ));
}

#[test]
fn sheet_of_an_enabled_policy_shows_its_options() {
    let mut setting = Setting::new(State::Enabled);
    setting
        .options
        .insert("Nombre".into(), Some(OptionValue::Int(7)));
    setting
        .options
        .insert("Choix".into(), Some(OptionValue::Int(2)));
    setting.options.insert("Texte".into(), None);
    setting.options.insert(
        "Noms".into(),
        Some(OptionValue::Pairs(vec![
            ("a".into(), "1".into()),
            ("b".into(), "2".into()),
        ])),
    );
    setting.options.insert(
        "Lignes".into(),
        Some(OptionValue::Texts(vec!["x".into(), "y".into()])),
    );
    let form = options_form(&setting, None);
    assert_eq!(form.state, State::Enabled);
    assert!(matches!(
        field(&form, "Nombre").kind,
        FieldKind::Number { value: Some(7), .. }
    ));
    assert!(matches!(
        field(&form, "Choix").kind,
        FieldKind::Choice {
            selected: Some(2),
            ..
        }
    ));
    // What the file does not say takes the value proposed by default.
    assert!(matches!(&field(&form, "Texte").kind, FieldKind::Text { text, .. } if text == "abc"));
    assert_eq!(
        field(&form, "Case").kind,
        FieldKind::Switch { active: true }
    );
    assert!(matches!(
        &field(&form, "Noms").kind,
        FieldKind::Lines { text, .. } if text == "a = 1\nb = 2"
    ));
    assert!(
        matches!(&field(&form, "Lignes").kind, FieldKind::Lines { text, .. } if text == "x\ny")
    );
}

#[test]
fn options_without_presentation_come_last_and_sorted() {
    let s = store();
    let mut policy = s.policy(OPTIONS).unwrap().clone();
    policy
        .presentation
        .retain(|c| c.ref_id != "Choix" && c.ref_id != "Texte");
    let form = PolicyForm::new(
        &policy,
        Part::User,
        &Setting::new(State::NotConfigured),
        Some(&s),
        None,
    );
    let ids: Vec<&str> = form.fields().map(|f| f.element.id.as_str()).collect();
    assert_eq!(ids[ids.len() - 2..], ["Texte", "Choix"]);
    // Under its identifier, the choices sorted, none selected (no default any more).
    let choice = field(&form, "Choix");
    assert_eq!(choice.title, "Choix");
    assert_eq!(
        choice.kind,
        FieldKind::Choice {
            labels: vec!["Aucun".into(), "Deux".into(), "Un".into()],
            selected: None
        }
    );
    // The rank shown gives back the rank in the template.
    assert_eq!(
        choice.value(&FieldInput::Choice(Some(0))),
        Some(OptionValue::Int(2))
    );
    assert_eq!(
        choice.value(&FieldInput::Choice(Some(2))),
        Some(OptionValue::Int(0))
    );
    assert_eq!(choice.value(&FieldInput::Choice(Some(3))), None);
    assert_eq!(choice.value(&FieldInput::Choice(None)), None);
    // And a value of the file selects the right label.
    let mut setting = Setting::new(State::Enabled);
    setting
        .options
        .insert("Choix".into(), Some(OptionValue::Int(0)));
    let form = PolicyForm::new(&policy, Part::User, &setting, Some(&s), None);
    assert!(matches!(
        field(&form, "Choix").kind,
        FieldKind::Choice {
            selected: Some(2),
            ..
        }
    ));
}

#[test]
fn field_values() {
    let form = options_form(&Setting::new(State::NotConfigured), None);
    assert_eq!(
        field(&form, "Case").value(&FieldInput::Switch(false)),
        Some(OptionValue::Bool(false))
    );
    assert_eq!(
        field(&form, "Grand").value(&FieldInput::Number(5_000_000_000)),
        Some(OptionValue::Int(5_000_000_000))
    );
    assert_eq!(
        field(&form, "Texte").value(&FieldInput::Text(" a ".into())),
        Some(OptionValue::Text(" a ".into()))
    );
    // One value per line, blank lines left out, spaces around trimmed.
    assert_eq!(
        field(&form, "Lignes").value(&FieldInput::Lines(" x \n\n   \ny".into())),
        Some(OptionValue::Texts(vec!["x".into(), "y".into()]))
    );
    assert_eq!(
        field(&form, "Liste").value(&FieldInput::Lines(String::new())),
        Some(OptionValue::Texts(Vec::new()))
    );
    // « name = value »: cut at the first « = »; a line without one is a name alone.
    assert_eq!(
        field(&form, "Noms").value(&FieldInput::Lines("a = 1\n b=c=d \nseul".into())),
        Some(OptionValue::Pairs(vec![
            ("a".into(), "1".into()),
            ("b".into(), "c=d".into()),
            ("seul".into(), String::new())
        ]))
    );
    // An input of another kind of control is no value.
    assert_eq!(
        field(&form, "Case").value(&FieldInput::Text("x".into())),
        None
    );
}

#[test]
fn sheet_checked_and_applied() {
    let form = options_form(&Setting::new(State::NotConfigured), None);
    let start = inputs(&form);
    // Not configured: the options are not typed, nothing is checked, « Apply » is offered.
    let check = form.check(Some(State::NotConfigured), &start);
    assert!(!check.options_sensitive && check.can_apply && check.valid);
    assert_eq!(check.description, None);
    assert_eq!(check.errors.len(), 12);
    assert_eq!(
        form.setting(Some(State::NotConfigured), &start),
        Some(Setting::new(State::NotConfigured))
    );
    // Enabled with the values proposed: accepted, the options go with the setting.
    let check = form.check(Some(State::Enabled), &start);
    assert!(
        check.options_sensitive && check.can_apply && check.valid,
        "{check:?}"
    );
    let setting = form.setting(Some(State::Enabled), &start).unwrap();
    assert_eq!(setting.state, State::Enabled);
    assert_eq!(setting.options.len(), 12);
    assert_eq!(setting.option("Nombre"), Some(&OptionValue::Int(5)));
    assert_eq!(setting.option("Choix"), Some(&OptionValue::Int(1)));
    assert_eq!(
        setting.option("Chemin"),
        Some(&OptionValue::Text("%windir%".into()))
    );
    assert_eq!(
        pol::validate(&form.policy, &setting.options),
        BTreeMap::new()
    );
    // Disabled: the options typed do not count.
    assert_eq!(
        form.setting(Some(State::Disabled), &start),
        Some(Setting::new(State::Disabled))
    );
}

#[test]
fn sheet_refuses_bad_options() {
    let form = options_form(&Setting::new(State::NotConfigured), None);
    let mut bad = inputs(&form);
    bad[rank(&form, "Nombre")] = FieldInput::Number(500);
    bad[rank(&form, "Texte")] = FieldInput::Text("more than ten".into());
    bad[rank(&form, "Choix")] = FieldInput::Choice(None);
    let check = form.check(Some(State::Enabled), &bad);
    assert!(check.options_sensitive && !check.can_apply && !check.valid);
    assert_eq!(
        check.errors[rank(&form, "Nombre")].as_deref(),
        Some("Between 1 and 99.")
    );
    assert_eq!(
        check.errors[rank(&form, "Texte")].as_deref(),
        Some("10 characters at most.")
    );
    assert_eq!(
        check.errors[rank(&form, "Choix")].as_deref(),
        Some("Value required.")
    );
    assert_eq!(check.errors.iter().flatten().count(), 3);
    // One line per error, in the order of the sheet, under the label of the option.
    assert_eq!(
        check.description.as_deref(),
        Some(
            "Nombre : Between 1 and 99.\nTexte court : 10 characters at most.\nChoix : Value required."
        )
    );
    assert_eq!(form.setting(Some(State::Enabled), &bad), None);
    // The same inputs do not prevent disabling.
    let check = form.check(Some(State::Disabled), &bad);
    assert!(check.can_apply && check.valid && check.description.is_none());
    assert_eq!(
        form.setting(Some(State::Disabled), &bad),
        Some(Setting::new(State::Disabled))
    );
}

#[test]
fn sheet_without_state_or_refused() {
    // Undetermined: no state is checked, nothing to apply until one is chosen.
    let form = options_form(&Setting::new(State::Undetermined), None);
    let start = inputs(&form);
    let check = form.check(None, &start);
    assert!(!check.can_apply && check.valid && !check.options_sensitive);
    assert_eq!(form.setting(None, &start), None);
    // A part that cannot be written: the sheet is read, never applied.
    let form = options_form(
        &Setting::new(State::NotConfigured),
        Some("Read-only profile."),
    );
    let check = form.check(Some(State::Enabled), &start);
    assert!(!check.can_apply && check.valid && check.options_sensitive);
    assert_eq!(form.setting(Some(State::Enabled), &start), None);
    assert_eq!(form.setting(Some(State::Disabled), &start), None);
}

#[test]
fn sheet_setting_goes_to_the_draft() {
    let mut m = model(&[]);
    let user = category(Part::User, "Annuaire.Essai:Options");
    let rows = list(&m, &user, "", false).rows;
    let row = rows
        .iter()
        .find(|r| r.policy.as_deref() == Some(OPTIONS))
        .unwrap();
    let Some(Opening::Policy(form)) = m.open(&user, row, false) else {
        panic!("policy expected");
    };
    let setting = form.setting(Some(State::Enabled), &inputs(&form)).unwrap();
    m.set(form.part, &form.policy.ident, setting.clone());
    let modifications = m.modifications();
    assert_eq!(modifications.len(), 1);
    assert_eq!(modifications[0].file.part, Part::User);
    assert!(
        modifications[0].lines[0]
            .starts_with("User Configuration — Policy “Toutes les options”: Enabled ; "),
        "{:?}",
        modifications[0].lines
    );
    let written = decode(&modifications[0], None);
    assert_eq!(
        written,
        pol::modify(&[], store().policy(OPTIONS).unwrap(), &setting)
    );
    // Opened again: the sheet shows the draft.
    let Some(Opening::Policy(again)) = m.open(&user, row, false) else {
        panic!("policy expected");
    };
    assert_eq!(again.state, State::Enabled);
    assert_eq!(inputs(&again), inputs(&form));
}
