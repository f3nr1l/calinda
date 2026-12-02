// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 René Onier

//! The models of the preferences without a screen: section and draft, gestures of a page,
//! dialog of an element, dialog of a targeting filter. The texts are those of the source
//! language (no catalogue in the tests); nothing reads a directory.

#![allow(clippy::indexing_slicing)]

use std::path::PathBuf;

use annuaire_core::xml::Node;
use serde_json::Value;

use super::*;

const INSTANT: i64 = 1_792_011_909;
const UID: &str = "{01234567-89AB-4CDE-8F01-23456789ABCD}";

/// The bytes of a file of the shared vectors.
fn vector(id: &str) -> Vec<u8> {
    let path =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/vecteurs/preferences.json");
    let all: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let v = all["vecteurs"]
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["id"] == id)
        .unwrap();
    let hex = v["hex"].as_str().unwrap();
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

/// A section loaded with one file, the others absent.
fn section(part: Part, family: Family, content: &[u8]) -> Section {
    let mut section = Section::new();
    section.load(&HashMap::from([(
        ContentFile::new(part, &family.path()),
        Some(content.to_vec()),
    )]));
    section
}

fn drive_form(path: &str, letter: &str) -> Form {
    Form::Drive(pv::DriveForm {
        path: path.into(),
        letter: letter.into(),
        ..pv::DriveForm::default()
    })
}

/// A new mapped drive, as the dialog makes it.
fn drive(letter: &str, uid: &str) -> Element {
    pv::to_element(
        Family::Drives,
        &drive_form("\\\\srv\\partage", letter),
        &Common::default(),
        &[],
        None,
        uid,
        INSTANT,
    )
    .unwrap()
}

/// A file with one mapped drive.
fn one_drive() -> Vec<u8> {
    gpp::write(&gpp::add(
        &gpp::new_document(Family::Drives),
        drive("H", UID),
    ))
}

fn changed(effect: Effect) -> (String, Option<String>) {
    match effect {
        Effect::Changed { choose, announce } => (choose, announce),
        other => panic!("{other:?}"),
    }
}

fn names(section: &Section, part: Part, family: Family) -> Vec<String> {
    section
        .document(part, family)
        .elements()
        .iter()
        .map(|e| e.name().to_owned())
        .collect()
}

// --- Section ----------------------------------------------------------------------------------

#[test]
fn files_of_the_section() {
    let files = Section::files();
    // Drives and shared printers exist only in the user part.
    assert_eq!(files.len(), 6);
    assert!(files.contains(&ContentFile::new(
        Part::User,
        "Preferences\\Drives\\Drives.xml"
    )));
    assert!(!files.contains(&ContentFile::new(Part::Computer, &Family::Drives.path())));
    assert!(files.contains(&ContentFile::new(Part::Computer, &Family::Registry.path())));
}

#[test]
fn nodes_under_their_anchors() {
    let section = section(Part::User, Family::Drives, &vector("lecteurs-console"));
    let nodes = section.nodes(Part::User);
    let keys = |a: Anchor| -> Vec<String> {
        nodes
            .iter()
            .filter(|(x, _)| *x == a)
            .flat_map(|(_, list)| list.iter().map(|n| n.key.clone()))
            .collect()
    };
    assert_eq!(
        keys(Anchor::PreferencesWindows),
        [
            "pref:utilisateur:Drives",
            "pref:utilisateur:Shortcuts",
            "pref:utilisateur:Registry"
        ]
    );
    assert_eq!(
        keys(Anchor::PreferencesControlPanel),
        ["pref:utilisateur:Printers"]
    );
    let drives = &nodes[0].1[0];
    assert_eq!(drives.title, "Drive Maps");
    assert_eq!(drives.section, SECTION);
    assert_eq!(drives.icon, "drive-harddisk-symbolic");
    assert_eq!(
        drives.data,
        NodeData::Preferences(Part::User, Family::Drives)
    );
    assert_eq!(drives.accessible_name(), "Drive Maps, 2 item(s)");
    assert_eq!(nodes[0].1[1].accessible_name(), "Shortcuts, 0 item(s)");
    // The computer part: shortcuts and registry, under one anchor.
    let computer = section.nodes(Part::Computer);
    assert_eq!(computer.len(), 1);
    assert_eq!(computer[0].0, Anchor::PreferencesWindows);
    assert_eq!(computer[0].1.len(), 2);
}

#[test]
fn draft_and_modifications() {
    let mut section = Section::new();
    section.load(&HashMap::new());
    assert!(section.modifications().is_empty());
    assert!(section.draft(Part::User, Family::Drives).is_empty());
    section.add_operation(Part::User, Family::Drives, Operation::Add(drive("H", UID)));
    assert_eq!(section.draft(Part::User, Family::Drives).len(), 1);
    assert_eq!(names(&section, Part::User, Family::Drives), ["H:"]);
    // The node counts the element of the draft.
    assert_eq!(
        section.nodes(Part::User)[0].1[0].accessible_name(),
        "Drive Maps, 1 item(s)"
    );
    let modifications = section.modifications();
    assert_eq!(modifications.len(), 1);
    let m = &modifications[0];
    assert_eq!(m.file, ContentFile::new(Part::User, &Family::Drives.path()));
    let d = Family::Drives.description();
    assert_eq!(m.extension, Some((d.cse.to_owned(), d.tool.to_owned())));
    assert!(m.remove_extensions.is_empty());
    assert_eq!(m.lines, ["Drive Maps (User Configuration): added H:."]);
    // Replayed on an absent file: the file with the element.
    let written = (m.modify)(None).unwrap().unwrap();
    let read = gpp::read(&written, Family::Drives).unwrap();
    assert_eq!(read.elements().len(), 1);
    assert_eq!(read.elements()[0].uid(), UID);
    // Replayed on what another tool wrote meanwhile: its element stays, ours follows.
    let other = gpp::write(&gpp::add(
        &gpp::new_document(Family::Drives),
        drive("K", "{AAAAAAAA-0000-4000-8000-000000000001}"),
    ));
    let merged = (m.modify)(Some(&other)).unwrap().unwrap();
    let read = gpp::read(&merged, Family::Drives).unwrap();
    let merged_names: Vec<&str> = read.elements().iter().map(|e| e.name()).collect();
    assert_eq!(merged_names, ["K:", "H:"]);
    // Dropping the draft leaves the files read.
    section.discard();
    assert!(section.modifications().is_empty());
    assert!(names(&section, Part::User, Family::Drives).is_empty());
}

#[test]
fn last_element_removed_removes_the_extension() {
    let content = one_drive();
    let mut section = section(Part::User, Family::Drives, &content);
    let uid = section.document(Part::User, Family::Drives).elements()[0]
        .uid()
        .to_owned();
    section.add_operation(Part::User, Family::Drives, Operation::Remove { uid });
    let modifications = section.modifications();
    let m = &modifications[0];
    assert_eq!(m.extension, None);
    let d = Family::Drives.description();
    assert_eq!(
        m.remove_extensions,
        [
            (d.cse.to_owned(), d.tool.to_owned()),
            (gpp::NULL_CSE.to_owned(), d.tool.to_owned())
        ]
    );
    assert_eq!(
        m.lines,
        [
            "Drive Maps (User Configuration): removed H:.",
            "Drive Maps (User Configuration): no items left, the file is deleted."
        ]
    );
    // No element left: the file is deleted.
    assert_eq!((m.modify)(Some(&content)).unwrap(), None);
    // Loading again empties the draft.
    section.load(&HashMap::from([(
        ContentFile::new(Part::User, &Family::Drives.path()),
        Some(content),
    )]));
    assert!(section.modifications().is_empty());
    assert_eq!(names(&section, Part::User, Family::Drives), ["H:"]);
}

#[test]
fn a_family_without_operation_gives_no_modification() {
    let mut section = Section::new();
    section.add_operation(Part::User, Family::Drives, Operation::Add(drive("H", UID)));
    section.add_operation(
        Part::Computer,
        Family::Registry,
        Operation::Remove { uid: "x".into() },
    );
    let files: Vec<ContentFile> = section
        .modifications()
        .into_iter()
        .map(|m| m.file)
        .collect();
    // In the order of the first gesture of each family.
    assert_eq!(
        files,
        [
            ContentFile::new(Part::User, &Family::Drives.path()),
            ContentFile::new(Part::Computer, &Family::Registry.path())
        ]
    );
}

#[test]
fn stored_password_alert() {
    let with = section(Part::User, Family::Drives, &vector("lecteurs-cpassword"));
    let alert = with.passwords_alert();
    assert!(alert.contains("MS14-025") && alert.contains("(User Configuration)"));
    let mut page = Page::new(Part::User, Family::Drives);
    let view = page.refresh(&with, None, None);
    assert_eq!(view.banner, alert);
    assert!(!view.rows[0].alert.is_empty());
    let without = section(Part::User, Family::Drives, &vector("lecteurs-console"));
    assert_eq!(without.passwords_alert(), "");
    assert_eq!(page.refresh(&without, None, None).banner, "");
    assert_eq!(Section::new().passwords_alert(), "");
}

#[test]
fn netbios_read_once() {
    let mut section = Section::new();
    assert_eq!(section.netbios(), None);
    assert_eq!(section.set_netbios(Some("LAB".into())), "LAB");
    assert_eq!(section.netbios(), Some("LAB"));
    // A reading that failed is kept too: the names go without the domain.
    let mut section = Section::new();
    assert_eq!(section.set_netbios(None), "");
    assert_eq!(section.netbios(), Some(""));
}

// --- Page -------------------------------------------------------------------------------------

#[test]
fn page_rows_and_buttons() {
    let section = section(
        Part::User,
        Family::Registry,
        &vector("registre-gpmc-lab-utilisateur"),
    );
    let mut page = Page::new(Part::User, Family::Registry);
    assert_eq!(page.key(), "pref:utilisateur:Registry");
    assert_eq!(page.title(), "Registry");
    assert_eq!(page.description(), "User Configuration");
    let view = page.refresh(&section, None, None);
    let n = view.rows.len();
    assert!(n >= 5 && page.shown().len() == n);
    assert_eq!(view.choose, None);
    assert_eq!(view.rows[0].title, "1. Chaine");
    assert_eq!(view.rows[0].action, "Update");
    assert_eq!(
        view.rows[1].subtitle,
        "HKEY_CURRENT_USER\\Software\\Essai J7F: Entier = 0000002A"
    );
    // Read from the file: no mark.
    assert_eq!(view.rows[0].mark, "");
    assert!(view.rows[0].accessible.starts_with("1. Chaine, Update, "));
    assert!(!view.rows[0].accessible.ends_with(", changed"));

    let none = Buttons::default();
    assert_eq!(
        page.update(&section, false, None),
        Buttons { add: true, ..none }
    );
    let all = Buttons {
        add: true,
        edit: true,
        delete: true,
        up: true,
        down: true,
    };
    assert_eq!(
        page.update(&section, false, Some(0)),
        Buttons { up: false, ..all }
    );
    assert_eq!(page.update(&section, false, Some(1)), all);
    assert_eq!(
        page.update(&section, false, Some(n - 1)),
        Buttons { down: false, ..all }
    );
    // A rank out of the list is no row chosen.
    assert_eq!(
        page.update(&section, false, Some(n)),
        Buttons { add: true, ..none }
    );
    assert_eq!(page.update(&section, true, Some(1)), none);
    assert_eq!(page.buttons(), none);
}

#[test]
fn element_changed_in_the_draft_is_marked() {
    let row = element_row(2, Family::Drives, &drive("H", UID));
    assert_eq!(row.title, "3. H:");
    assert_eq!(row.subtitle, "\\\\srv\\partage");
    assert_eq!(row.mark, "modified");
    assert_eq!(row.accessible, "3. H:, Update, \\\\srv\\partage, changed");
    // Summary and targeting on two lines.
    let read = gpp::read(&vector("lecteurs-console"), Family::Drives).unwrap();
    let row = element_row(0, Family::Drives, read.elements()[0]);
    let lines: Vec<&str> = row.subtitle.split('\n').collect();
    assert_eq!(lines.len(), 2);
    assert_eq!(lines[0], "\\\\srv-fichiers\\Partage commun");
    assert!(lines[1].starts_with("Targeting: "));
}

#[test]
fn unreadable_file() {
    let section = section(Part::User, Family::Drives, b"<Drives");
    let mut page = Page::new(Part::User, Family::Drives);
    let view = page.refresh(&section, None, None);
    assert!(
        view.banner
            .starts_with("Unreadable file, cannot be edited here: Preferences: ")
    );
    assert!(view.rows.is_empty());
    assert_eq!(page.update(&section, false, None), Buttons::default());
    let mut section = section;
    assert!(matches!(
        page.gesture(&mut section, Gesture::Add, None),
        Effect::Nothing
    ));
}

#[test]
fn gestures_move_and_remove() {
    let mut section = section(
        Part::User,
        Family::Registry,
        &vector("registre-gpmc-lab-utilisateur"),
    );
    let (part, family) = (Part::User, Family::Registry);
    let mut page = Page::new(part, family);
    page.refresh(&section, None, None);
    let before = names(&section, part, family);
    let uids: Vec<String> = page.shown().iter().map(|e| e.uid().to_owned()).collect();
    let n = uids.len();

    // The first row does not go up; nothing chosen, nothing moves.
    page.update(&section, false, Some(0));
    assert!(matches!(
        page.gesture(&mut section, Gesture::Up, Some(0)),
        Effect::Nothing
    ));
    page.update(&section, false, None);
    assert!(matches!(
        page.gesture(&mut section, Gesture::Down, None),
        Effect::Nothing
    ));
    assert!(section.modifications().is_empty());

    // Down: the draft moves the element, the same element stays chosen.
    page.update(&section, false, Some(0));
    let (choose, announce) = changed(page.gesture(&mut section, Gesture::Down, Some(0)));
    assert_eq!((choose.as_str(), announce), (uids[0].as_str(), None));
    assert_eq!(
        section.draft(part, family),
        [Operation::Shift {
            uid: uids[0].clone(),
            offset: 1
        }]
    );
    let view = page.refresh(&section, Some(choose), Some(0));
    assert_eq!(view.choose, Some(1));
    let after = names(&section, part, family);
    assert_eq!((&after[0], &after[1]), (&before[1], &before[0]));
    assert_eq!(
        section.modifications()[0].lines,
        ["Registry (User Configuration): item order changed."]
    );

    // Without a uid to choose, the row chosen before is found again by its uid.
    assert_eq!(page.refresh(&section, None, Some(1)).choose, Some(1));

    // Delete in the middle: the next row takes the place.
    page.update(&section, false, Some(1));
    let (choose, announce) = changed(page.gesture(&mut section, Gesture::Delete, Some(1)));
    assert_eq!(choose, uids[2]);
    assert_eq!(
        announce,
        Some(format!(
            "“{}” removed in the draft (Ctrl+S saves).",
            before[0]
        ))
    );
    let view = page.refresh(&section, Some(choose), Some(1));
    assert_eq!((view.rows.len(), view.choose), (n - 1, Some(1)));

    // Delete at the end: the previous row.
    page.update(&section, false, Some(n - 2));
    let (choose, _) = changed(page.gesture(&mut section, Gesture::Delete, Some(n - 2)));
    assert_eq!(choose, uids[n - 2]);
    let view = page.refresh(&section, Some(choose), None);
    assert_eq!((view.rows.len(), view.choose), (n - 2, Some(n - 3)));

    // Read-only: no gesture.
    page.update(&section, true, Some(0));
    for gesture in [
        Gesture::Add,
        Gesture::Edit,
        Gesture::Delete,
        Gesture::Up,
        Gesture::Down,
    ] {
        assert!(matches!(
            page.gesture(&mut section, gesture, Some(0)),
            Effect::Nothing
        ));
    }
    assert_eq!(section.draft(part, family).len(), 3);
}

#[test]
fn deleting_the_only_element_chooses_nothing() {
    let mut section = section(Part::User, Family::Drives, &one_drive());
    let mut page = Page::new(Part::User, Family::Drives);
    page.refresh(&section, None, None);
    page.update(&section, false, Some(0));
    let (choose, announce) = changed(page.gesture(&mut section, Gesture::Delete, Some(0)));
    // No other row: the uid asked for is the one removed, which the list no longer has.
    assert_eq!(choose, "{01234567-89AB-4CDE-8F01-23456789ABCD}");
    assert_eq!(
        announce.as_deref(),
        Some("“H:” removed in the draft (Ctrl+S saves).")
    );
    let view = page.refresh(&section, Some(choose), Some(0));
    assert!(view.rows.is_empty() && view.choose.is_none());
    assert_eq!(
        page.update(&section, false, None),
        Buttons {
            add: true,
            ..Buttons::default()
        }
    );
}

#[test]
fn gestures_open_the_dialog() {
    let mut section = section(Part::User, Family::Registry, &vector("registre-collection"));
    let mut page = Page::new(Part::User, Family::Registry);
    page.refresh(&section, None, None);
    let shown: Vec<Element> = page.shown().to_vec();
    assert_eq!(shown.len(), 2);

    page.update(&section, false, None);
    let Effect::Open(editor) = page.gesture(&mut section, Gesture::Add, None) else {
        panic!()
    };
    assert_eq!(
        (editor.part(), editor.family()),
        (Part::User, Family::Registry)
    );
    assert_eq!(editor.form(), pv::form(Family::Registry, None, Part::User));
    // Nothing chosen: nothing to edit.
    assert!(matches!(
        page.gesture(&mut section, Gesture::Edit, None),
        Effect::Nothing
    ));

    // A collection of the console is shown and cannot be edited here.
    page.update(&section, false, Some(0));
    let Effect::Announce(text) = page.gesture(&mut section, Gesture::Edit, Some(0)) else {
        panic!()
    };
    assert_eq!(
        text,
        "This item cannot be edited here (type managed by the GPMC)."
    );

    page.update(&section, false, Some(1));
    let Effect::Open(editor) = page.gesture(&mut section, Gesture::Edit, Some(1)) else {
        panic!()
    };
    assert_eq!(
        editor.form(),
        pv::form(Family::Registry, Some(&shown[1]), Part::User)
    );
    assert_eq!(editor.filters(), shown[1].filters());
    // Opening a dialog does not touch the draft.
    assert!(section.modifications().is_empty());
}

#[test]
fn shift_without_asking_the_buttons() {
    let mut section = section(
        Part::User,
        Family::Registry,
        &vector("registre-gpmc-lab-utilisateur"),
    );
    let mut page = Page::new(Part::User, Family::Registry);
    page.refresh(&section, None, None);
    let uid = page.shown()[0].uid().to_owned();
    let (choose, announce) = changed(page.shift(&mut section, Some(0), -1));
    assert_eq!((choose, announce), (uid, None));
    assert!(matches!(page.shift(&mut section, None, 1), Effect::Nothing));
    // Moving the first row up leaves the order as it is.
    let before = gpp::read(&vector("registre-gpmc-lab-utilisateur"), Family::Registry).unwrap();
    let wanted: Vec<&str> = before.elements().iter().map(|e| e.name()).collect();
    assert_eq!(names(&section, Part::User, Family::Registry), wanted);
}

// --- Dialog of an element ---------------------------------------------------------------------

#[test]
fn new_element_dialog() {
    let editor = ElementEditor::new(Part::User, Family::Drives, None);
    assert_eq!(editor.subtitle(), "User Configuration");
    assert_eq!(editor.form(), Form::Drive(pv::DriveForm::default()));
    assert_eq!(gpp::ACTIONS[editor.action_rank()], "U");
    assert_eq!(editor.common(), Common::default());
    assert!(editor.filters().is_empty() && editor.targets().is_empty());

    // As opened: the share is missing.
    let common = Common::default();
    let check = editor.check(&editor.form(), &common);
    assert!(!check.ok());
    assert!(check.in_error("chemin") && !check.in_error("lettre"));
    assert_eq!(check.message(), "Enter the share location.");
    assert_eq!(
        editor.proceed_at(&editor.form(), &common, UID, INSTANT),
        Outcome::Refused
    );

    let form = drive_form("\\\\srv\\partage", "K");
    let check = editor.check(&form, &common);
    assert!(check.ok() && check.message().is_empty());
    let Outcome::Done { operation, choose } = editor.proceed_at(&form, &common, UID, INSTANT)
    else {
        panic!()
    };
    assert_eq!(choose, UID);
    let Operation::Add(element) = operation else {
        panic!()
    };
    assert_eq!((element.name(), element.uid()), ("K:", UID));
    assert_eq!(
        element,
        pv::to_element(Family::Drives, &form, &common, &[], None, UID, INSTANT).unwrap()
    );
    // « Continue » now gives a uid of its own.
    let Outcome::Done { choose, .. } = editor.proceed(&form, &common) else {
        panic!()
    };
    assert!(choose.starts_with('{') && choose.len() == 38);
}

#[test]
fn several_problems_one_by_line() {
    let editor = ElementEditor::new(Part::User, Family::Drives, None);
    let common = Common {
        remove_when_not_applied: true,
        ..Common::default()
    };
    let check = editor.check(&drive_form("partage", "K"), &common);
    assert_eq!(
        check.message(),
        "A share is written \\\\server\\share.\n“Remove when no longer applied” requires the “Replace” action."
    );
    assert!(check.in_error("chemin") && check.in_error("retirer"));
    // With « Replace », the option is accepted.
    let Form::Drive(mut f) = drive_form("\\\\srv\\partage", "K") else {
        panic!()
    };
    f.action = "R".into();
    assert!(editor.check(&Form::Drive(f), &common).ok());
    // A drive in the computer part is refused whatever the fields.
    let computer = ElementEditor::new(Part::Computer, Family::Drives, None);
    let check = computer.check(&drive_form("\\\\srv\\partage", "K"), &Common::default());
    assert!(check.in_error("partie") && !check.ok());
}

#[test]
fn changed_element_keeps_its_uid() {
    let read = gpp::read(&vector("lecteurs-console"), Family::Drives).unwrap();
    let old = read.elements()[0].clone();
    let editor = ElementEditor::new(Part::User, Family::Drives, Some(old.clone()));
    assert_eq!(editor.common(), old.common());
    assert_eq!(editor.filters(), old.filters());
    assert_eq!(editor.action_rank(), 2);
    let Form::Drive(mut f) = editor.form() else {
        panic!()
    };
    f.label = "Autre".into();
    let Outcome::Done { operation, choose } =
        editor.proceed_at(&Form::Drive(f), &editor.common(), UID, INSTANT)
    else {
        panic!()
    };
    assert_eq!(choose, old.uid());
    let Operation::Replace { uid, element } = operation else {
        panic!()
    };
    assert_eq!(uid, old.uid());
    assert_eq!(element.uid(), old.uid());
    assert_eq!(element.property("label").as_deref(), Some("Autre"));
    assert_eq!(element.filters(), old.filters());
    // An action the dialog does not know opens on « Update ».
    let mut odd = old;
    if let Some(p) = odd.node.find_mut("Properties") {
        p.set("action", "X");
    }
    let editor = ElementEditor::new(Part::User, Family::Drives, Some(odd));
    assert_eq!(editor.action_rank(), 2);
    assert!(
        editor
            .check(&editor.form(), &editor.common())
            .in_error("action")
    );
}

#[test]
fn spaces_around_port_and_icon_index() {
    let printer = ElementEditor::new(Part::User, Family::Printers, None);
    let form = Form::Printer(pv::PrinterForm {
        path: "\\\\srv\\laser".into(),
        port: " lpt1 ".into(),
        ..pv::PrinterForm::default()
    });
    assert!(printer.check(&form, &Common::default()).ok());
    let Outcome::Done {
        operation: Operation::Add(element),
        ..
    } = printer.proceed_at(&form, &Common::default(), UID, INSTANT)
    else {
        panic!()
    };
    assert_eq!(element.property("port").as_deref(), Some("LPT1"));
    let refused = Form::Printer(pv::PrinterForm {
        path: "\\\\srv\\laser".into(),
        port: "LPT0".into(),
        ..pv::PrinterForm::default()
    });
    assert!(printer.check(&refused, &Common::default()).in_error("port"));

    let shortcut = ElementEditor::new(Part::Computer, Family::Shortcuts, None);
    let form = Form::Shortcut(pv::ShortcutForm {
        path: "%DesktopDir%\\Essai".into(),
        target: "C:\\essai.exe".into(),
        icon_index: " 3 ".into(),
        ..pv::ShortcutForm::default()
    });
    assert!(shortcut.check(&form, &Common::default()).ok());
    let Outcome::Done {
        operation: Operation::Add(element),
        ..
    } = shortcut.proceed_at(&form, &Common::default(), UID, INSTANT)
    else {
        panic!()
    };
    assert_eq!(element.property("iconIndex").as_deref(), Some("3"));
    let refused = Form::Shortcut(pv::ShortcutForm {
        path: "%DesktopDir%\\Essai".into(),
        target: "C:\\essai.exe".into(),
        icon_index: "  ".into(),
        ..pv::ShortcutForm::default()
    });
    let check = shortcut.check(&refused, &Common::default());
    assert!(check.in_error("indice_icone"));
    assert_eq!(
        shortcut.proceed_at(&refused, &Common::default(), UID, INSTANT),
        Outcome::Refused
    );
}

#[test]
fn targeting_filters_of_the_dialog() {
    let mut editor = ElementEditor::new(Part::User, Family::Drives, None);
    editor.add_filter(pv::group_filter(
        "LAB\\GG",
        "S-1-5-32-544",
        false,
        false,
        false,
    ));
    editor.add_filter(pv::computer_filter("PC1", false, true, true));
    editor.add_filter(Filter::Raw(Node::new("FilterRunOnce")));
    let targets = editor.targets();
    assert_eq!(
        targets[0],
        TargetRow {
            text: "the user is a member of LAB\\GG".into(),
            note: String::new(),
            removable: true,
        }
    );
    assert_eq!(targets[1].text, "or the computer name is not PC1");
    assert_eq!(
        targets[2],
        TargetRow {
            text: "and FilterRunOnce (cannot be edited here)".into(),
            note: "Cannot be edited here, kept as is".into(),
            removable: false,
        }
    );
    assert_eq!(no_filter_text(), "No filter");
    assert_eq!(remove_filter_text(), "Remove this filter");

    // The element made carries the filters, in order.
    let form = drive_form("\\\\srv\\partage", "K");
    let Outcome::Done {
        operation: Operation::Add(element),
        ..
    } = editor.proceed_at(&form, &Common::default(), UID, INSTANT)
    else {
        panic!()
    };
    assert_eq!(element.filters(), editor.filters());

    editor.remove_filter(0);
    editor.remove_filter(7); // out of the list: nothing
    let texts: Vec<String> = editor.targets().into_iter().map(|t| t.text).collect();
    assert_eq!(
        texts,
        [
            "the computer name is not PC1",
            "and FilterRunOnce (cannot be edited here)"
        ]
    );

    // The dialog of a new filter is that of the part of the element.
    let target = editor.new_target(Target::Group, "LAB".into());
    assert!(!target.layout().for_computer_set);
    let computer = ElementEditor::new(Part::Computer, Family::Registry, None);
    assert!(
        computer
            .new_target(Target::Group, String::new())
            .layout()
            .for_computer_set
    );
}

#[test]
fn choices_and_registry_layout() {
    assert_eq!(choice_rank(&LETTERS, "H"), 7);
    assert_eq!(choice_rank(&LETTERS, "é"), 0);
    assert_eq!(choice_value(&pv::DISPLAY, 1), "SHOW");
    assert_eq!(choice_value(&pv::DISPLAY, 3), "");
    assert_eq!(LETTERS.len(), 26);
    assert_eq!(
        registry_layout("REG_MULTI_SZ", false),
        RegistryLayout {
            multiple: true,
            decimal: false,
            name: true
        }
    );
    assert_eq!(
        registry_layout("REG_QWORD", true),
        RegistryLayout {
            multiple: false,
            decimal: true,
            name: false
        }
    );
    assert!(!registry_layout("REG_SZ", false).decimal);
}

// --- Targeting filter -------------------------------------------------------------------------

fn principal(name: &str, account: &str, sid: Option<&str>) -> Principal {
    Principal {
        dn: format!("CN={name},OU=Labo,DC=lab,DC=test"),
        name: name.into(),
        account: account.into(),
        sid: sid.map(str::to_owned),
    }
}

#[test]
fn target_layouts() {
    let layout = |part, target| TargetEditor::new(part, target, String::new()).layout();
    assert_eq!(
        layout(Part::User, Target::Group),
        TargetLayout {
            typed: false,
            for_computer: true,
            for_computer_set: false,
            direct: false
        }
    );
    assert_eq!(
        layout(Part::Computer, Target::Ou),
        TargetLayout {
            typed: false,
            for_computer: true,
            for_computer_set: true,
            direct: true
        }
    );
    let computer = layout(Part::User, Target::Computer);
    assert!(computer.typed && !computer.for_computer && !computer.direct);
    assert!(!layout(Part::User, Target::User).for_computer);
    let title = |target| TargetEditor::new(Part::User, target, String::new()).title();
    assert_eq!(title(Target::Group), "Security group");
    assert_eq!(title(Target::Ou), "Organizational unit");
    assert_eq!(title(Target::Computer), "Computer name");
    assert_eq!(title(Target::User), "User");
}

#[test]
fn search_steps() {
    let mut editor = TargetEditor::new(Part::User, Target::Group, "LAB".into());
    assert_eq!(TargetEditor::searching_text(), "Searching…");
    // Nothing typed, or no connection: nothing to run.
    assert_eq!(editor.begin_search("  ", true), None);
    assert_eq!(editor.begin_search("gg", false), None);
    let first = editor.begin_search(" gg ", true).unwrap();
    assert_eq!(
        first,
        Search {
            generation: 3,
            target: Target::Group,
            text: "gg".into()
        }
    );
    // Typed again before the answer: the first answer is no longer wanted.
    let second = editor.begin_search("gg-", true).unwrap();
    let found = vec![principal(
        "GG-Essai",
        "GG-Essai",
        Some("S-1-5-21-1-2-3-1105"),
    )];
    assert_eq!(
        editor.end_search(first.generation, Ok(Some(found.clone())), "lab.test"),
        None
    );
    assert!(editor.found().is_empty());
    let shown = editor
        .end_search(second.generation, Ok(Some(found.clone())), "lab.test")
        .unwrap();
    assert_eq!(shown.count, "1 result(s); Enter on a row chooses it.");
    assert_eq!(
        shown.rows,
        [Candidate {
            name: "GG-Essai".into(),
            dn: "CN=GG-Essai,OU=Labo,DC=lab,DC=test".into()
        }]
    );
    assert_eq!(editor.found(), found);

    // Too many results: said, and the results before stay those one can choose from.
    let third = editor.begin_search("g", true).unwrap();
    let shown = editor
        .end_search(third.generation, Ok(None), "lab.test")
        .unwrap();
    assert_eq!(shown.count, "Too many results: refine the search.");
    assert!(shown.rows.is_empty());
    assert_eq!(editor.found(), found);

    // None: said; many: twenty shown, all counted and kept.
    let search = editor.begin_search("zz", true).unwrap();
    let shown = editor
        .end_search(search.generation, Ok(Some(Vec::new())), "lab.test")
        .unwrap();
    assert_eq!((shown.count.as_str(), shown.rows.len()), ("No results.", 0));
    let many: Vec<Principal> = (0..25)
        .map(|i| principal(&format!("G{i:02}"), "", None))
        .collect();
    let search = editor.begin_search("g", true).unwrap();
    let shown = editor
        .end_search(search.generation, Ok(Some(many)), "lab.test")
        .unwrap();
    assert_eq!(shown.count, "25 result(s); Enter on a row chooses it.");
    assert_eq!(shown.rows.len(), CANDIDATES_SHOWN);
    assert_eq!(editor.found().len(), 25);
}

fn with_found(part: Part, target: Target, netbios: &str, found: Vec<Principal>) -> TargetEditor {
    let mut editor = TargetEditor::new(part, target, netbios.into());
    let search = editor.begin_search("x", true).unwrap();
    editor.end_search(search.generation, Ok(Some(found)), "lab.test");
    editor
}

#[test]
fn group_filter_made() {
    let found = vec![
        principal("GG Essai", "GG-Essai", Some("S-1-5-21-1-2-3-1105")),
        principal("Sans SID", "", None),
    ];
    let mut editor = with_found(Part::Computer, Target::Group, "LAB", found.clone());
    let input = TargetInput {
        for_computer: true,
        not: true,
        ..TargetInput::default()
    };
    // Nothing chosen yet.
    assert!(!editor.can_continue(""));
    assert_eq!(editor.filter(&input), None);
    assert_eq!(editor.choose(5), None);
    // A result without a SID cannot make a filter of group.
    assert_eq!(editor.choose(1).as_deref(), Some("LAB\\Sans SID"));
    assert!(!editor.can_continue(""));
    assert_eq!(editor.filter(&input), None);
    assert_eq!(editor.choose(0).as_deref(), Some("LAB\\GG-Essai"));
    assert!(editor.can_continue(""));
    assert_eq!(
        editor.filter(&input),
        Some(pv::group_filter(
            "LAB\\GG-Essai",
            "S-1-5-21-1-2-3-1105",
            true,
            true,
            false
        ))
    );
    // Without the NetBIOS name of the domain: the account alone.
    let mut bare = with_found(Part::User, Target::User, "", found);
    assert_eq!(bare.choose(0).as_deref(), Some("GG-Essai"));
    assert_eq!(
        bare.filter(&TargetInput {
            or: true,
            ..TargetInput::default()
        }),
        Some(pv::user_filter(
            "GG-Essai",
            "S-1-5-21-1-2-3-1105",
            false,
            true
        ))
    );
}

#[test]
fn ou_and_computer_filters_made() {
    let found = vec![Principal {
        dn: "OU=Labo,DC=lab,DC=test".into(),
        name: "Labo".into(),
        account: String::new(),
        sid: None,
    }];
    let mut ou = with_found(Part::User, Target::Ou, "LAB", found);
    // An OU is named by its DN and needs no SID.
    assert_eq!(ou.choose(0).as_deref(), Some("OU=Labo,DC=lab,DC=test"));
    assert!(ou.can_continue(""));
    let input = TargetInput {
        direct: true,
        ..TargetInput::default()
    };
    assert_eq!(
        ou.filter(&input),
        Some(pv::ou_filter(
            "OU=Labo,DC=lab,DC=test",
            false,
            true,
            false,
            false
        ))
    );

    let computer = TargetEditor::new(Part::User, Target::Computer, "LAB".into());
    assert!(!computer.can_continue("   "));
    assert_eq!(computer.filter(&TargetInput::default()), None);
    let input = TargetInput {
        computer: " PC1.lab.test ".into(),
        dns: true,
        ..TargetInput::default()
    };
    assert!(computer.can_continue(&input.computer));
    assert_eq!(
        computer.filter(&input),
        Some(pv::computer_filter("PC1.lab.test", true, false, false))
    );
}
