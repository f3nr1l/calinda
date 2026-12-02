// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 René Onier

// The content editor of a GPO driven without a window, as `GpoEditorModel` drives it: the
// readings pumped until no job runs, a node chosen by its key, its page asked, each gesture
// given to the bridge, the draft saved through the preview and applied, then the GPO read
// again and the page asked anew.
//
//   calinda-essai gpo-edit <domain> [--dc <name>] [--gpo ee-editeur]
//                          [--steps read,templates,raw,security,preferences,clean]
//                          [--search autoplay] [--principal 'Domain Adm']
//
// Every step but `read` writes, in the GPO `--gpo` (default `ee-editeur`), created by the
// first step if it is not there; `clean` deletes it. The content of the SYSVOL is to be read
// independently afterwards (`Registry.pol`, `GptTmpl.inf`, the XML of the preferences,
// `GPT.INI`), on the PDC emulator.

import CalindaBridge
import Foundation

@MainActor
final class EditorTrial {
    let opened: Domain
    let editor: GpoContentEditor

    init(opened: Domain, gpo: EditedGpoView) {
        self.opened = opened
        editor = GpoContentEditor(domain: opened, gpo: gpo)
    }

    /// Reads the GPO again and pumps until no job runs.
    func reload(quiet: Bool = true) async throws {
        let start = ContinuousClock.now
        editor.reload()
        while let updates = await editor.next() {
            for update in updates {
                switch update {
                case .failed(let message, let detail):
                    throw Failure(description: "editor: \(message) \(detail)")
                case .tree(let rows, let expand, let choose):
                    if !quiet {
                        print(
                            "  tree after \(format(milliseconds(since: start))) ms: \(rows.count) rows,"
                                + " \(expand.count) unfolded, chosen \(choose ?? "nothing")")
                    }
                case .banner(let text):
                    if !quiet, !text.isEmpty { print("  banner « \(text) »") }
                case .draft(let draft):
                    if !quiet { print("  draft: « \(draft.summary) », save \(draft.canSave)") }
                case .page:
                    break
                }
            }
        }
        print("    editor read again in \(format(milliseconds(since: start))) ms")
    }

    /// Chooses `key` and gives its page.
    func page(_ key: String, search: String = "", configured: Bool = false) -> EditorPage {
        _ = editor.choose(key: key)
        return editor.page(search: search, configured: configured)
    }

    /// The draft saved through the preview, applied, and the GPO read again.
    func save(_ label: String) async throws {
        print("  draft before « \(label) »: \(editor.draft().summary)")
        for line in editor.draftLines() { print("    - \(line)") }
        switch await editor.prepareSave() {
        case .proposal(let proposal, _):
            let driven = try await drive(opened, proposal, label: label)
            guard driven.written else { throw Failure(description: "\(label): not written") }
            try await reload()
            print("  draft after: « \(editor.draft().summary) »")
        case .failed(let message):
            throw Failure(description: "\(label): \(message.title) — \(message.text) \(message.detail)")
        case .nothing:
            throw Failure(description: "\(label): nothing to save")
        }
    }
}

func printPage(_ page: EditorPage, rows limit: Int = 8) {
    switch page {
    case .empty:
        print("    page empty")
    case .folder(let title, let subtitle, let rows):
        print("    folder « \(title) » — \(subtitle): " + rows.map(\.title).joined(separator: ", "))
    case .templates(let title, let subtitle, let search, let content):
        print("    templates « \(title) » — \(subtitle), search \(search)")
        switch content {
        case .waiting(let text): print("      \(text)")
        case .absent(let title, _): print("      \(title)")
        case .list(let rows, let emptyTitle, let emptyText):
            print("      \(rows.count) rows\(rows.isEmpty ? " — \(emptyTitle): \(emptyText)" : "")")
            for row in rows.prefix(limit) {
                print("      [\(row.index)] \(row.kind) \(row.title) — \(row.subtitle)\(row.changed ? " (changed)" : "")")
            }
        case .entries(let entries):
            print("      \(entries.title): \(entries.rows.count) entries, writable \(entries.writable)")
            for row in entries.rows.prefix(limit) {
                print(
                    "      [\(row.index)] \(row.name) = \(row.detail)"
                        + (row.typed ? " (typed)" : "") + (row.editable ? "" : " (not editable)"))
            }
        }
    case .security(let title, let subtitle, let page):
        print("    security « \(title) » — \(subtitle)")
        printSecurityPage(page, rows: limit)
    case .preferences(let title, let subtitle, let page):
        print("    preferences « \(title) » — \(subtitle)")
        printPreferencePage(page, rows: limit)
    }
}

func printSecurityPage(_ page: SecurityPageView, rows limit: Int) {
    switch page {
    case .reading(let text): print("      \(text)")
    case .unreadable(let title, let text): print("      \(title): \(text)")
    case .accounts(let banner, let state, let settings, let psos):
        print("      banner « \(banner.title) »\(banner.alert ? " (!)" : ""): \(banner.text)")
        print("      \(state)")
        for row in settings.prefix(limit) {
            print("      \(row.key): \(row.title) — \(row.subtitle) [\(row.kind)]")
        }
        for pso in psos { print("      PSO \(pso.title): \(pso.text)") }
    case .rights(_, _, let rows):
        print("      \(rows.count) rights")
        for row in rows.prefix(limit) {
            print("      \(row.name)\(row.sensitive ? " (!)" : ""): \(row.title) — \(row.value)")
        }
    case .groups(_, let noneTitle, _, _, _, _, let rows):
        if rows.isEmpty { print("      \(noneTitle)") }
        for row in rows.prefix(limit) {
            print("      \(row.group): \(row.title) — \(row.summary)")
        }
    }
}

func printPreferencePage(_ page: PreferencePageView, rows limit: Int) {
    if !page.banner.isEmpty { print("      banner: \(page.banner)") }
    print("      \(page.rows.count) items; chosen \(page.choose.map(String.init) ?? "none"); buttons \(page.buttons)")
    for row in page.rows.prefix(limit) {
        print("      [\(row.index)] \(row.title) — \(row.action)\(row.mark.isEmpty ? "" : " (\(row.mark))")")
        for line in row.subtitle.split(separator: "\n") { print("          \(line)") }
    }
}

/// The first policy (not a folder) of a list page.
func firstPolicy(_ page: EditorPage) -> PolicyRow? {
    guard case .templates(_, _, _, .list(let rows, _, _)) = page else { return nil }
    return rows.first { $0.kind != .folder }
}

func entries(_ page: EditorPage) -> [RawEntryRow] {
    guard case .templates(_, _, _, .entries(let entries)) = page else { return [] }
    return entries.rows
}

/// The inputs a sheet starts with, as the window fills its controls.
func startingInputs(_ view: PolicySheetView) -> [FieldValue] {
    view.items.compactMap { item in
        guard case .field(_, let field) = item else { return nil }
        switch field {
        case .toggle(let on): return .toggle(on: on)
        case .number(let minimum, let maximum, _, let value):
            return .number(value: value ?? min(max(0, minimum), maximum))
        case .text(let text, _): return .text(text: text)
        case .choice(let labels, let selected):
            return .choice(rank: selected ?? (labels.isEmpty ? nil : 0))
        case .lines(_, let text): return .lines(text: text)
        }
    }
}

@MainActor
func gpoEdit(domain: String, options: [String: String]) async throws {
    let steps = Set((options["steps"] ?? "read").split(separator: ",").map(String.init))
    let name = options["gpo"] ?? "ee-editeur"
    guard name.hasPrefix("ee-") else { throw Failure(description: "the GPO of the trial is named ee-…") }
    _ = try saveProfile(
        original: nil,
        draft: ProfileDraft(domain: domain, preferredDc: options["dc"], mode: .sealed, ca: nil))
    let profile = try setProfileReadOnly(domain: domain, readOnly: false)
    print("profile: \(profile.summary)")
    let opened = try await openDomain(domain: domain)
    print("opened on \(opened.info().dc), \(opened.info().access)")
    let window = GpoTrial(opened: opened)
    try await window.reload(nil)
    if window.key("gpo:\(name)") == nil {
        if steps == ["read"] { throw Failure(description: "no GPO \(name) to read") }
        try await window.gesture("create \(name)", .create(name: name))
    }
    try window.select("gpo:\(name)")
    guard let gpo = window.window.editedGpo() else { throw Failure(description: "\(name) not chosen") }
    print("GPO « \(gpo.name) » \(gpo.guid)")

    let trial = EditorTrial(opened: opened, gpo: gpo)
    print("editor « \(trial.editor.title()) »:")
    try await trial.reload(quiet: false)
    let lines = trial.editor.treeLines()
    print("  tree: \(lines.count) nodes")
    for line in lines.prefix(Int(options["lines"] ?? "30") ?? 30) { print("    \(line)") }
    if let chosen = trial.editor.chosen() {
        print("  chosen \(chosen):")
        printPage(trial.editor.page(search: "", configured: false))
    }
    printPage(trial.page("partie:ordinateur"))
    print("  reload question without a draft: \(trial.editor.reloadQuestion().map(\.title) ?? "none")")

    // --- Administrative templates ---
    if steps.contains("templates") {
        print("templates:")
        let root = trial.page("ancre:ordinateur:modeles")
        printPage(root, rows: 4)
        if case .templates(_, _, _, .list(let rows, _, _)) = root,
            let folder = rows.first(where: { $0.kind == .folder })
        {
            if case .category(let key) = trial.editor.openPolicyRow(index: folder.index) {
                print("  « \(folder.title) » opens \(key); parents \(trial.editor.choose(key: key))")
                printPage(trial.editor.page(search: "", configured: false), rows: 3)
            }
        }
        let search = options["search"] ?? "autoplay"
        var chosen: [(String, String)] = []
        for (part, wanted) in [("ordinateur", PolicyState.enabled), ("utilisateur", PolicyState.disabled)] {
            let page = trial.page("admx:\(part):tous", search: search)
            printPage(page, rows: 4)
            guard let row = firstPolicy(page) else { throw Failure(description: "no policy for « \(search) » in \(part)") }
            guard case .policy(let sheet) = trial.editor.openPolicyRow(index: row.index) else {
                throw Failure(description: "\(row.title): no sheet")
            }
            let view = sheet.view()
            // The state read changes: written again by a second run of the trial.
            let state: PolicyState = view.state == wanted ? .notConfigured : wanted
            print("  sheet « \(view.title) » — \(view.subtitle)")
            print("    \(view.description); state \(view.state.map { "\($0)" } ?? "none"); registry \(view.registry); \(view.file)")
            for item in view.items {
                switch item {
                case .note(let text): print("    note: \(text)")
                case .field(let title, let field): print("    field « \(title) »: \(field)")
                }
            }
            let inputs = startingInputs(view)
            let none = sheet.check(state: nil, inputs: inputs)
            let check = sheet.check(state: state, inputs: inputs)
            print("    apply without a state: \(none.canApply); \(state): \(check.canApply), options \(check.optionsSensitive)")
            guard trial.editor.applyPolicy(sheet: sheet, state: state, inputs: inputs) != nil else {
                throw Failure(description: "\(row.title): refused")
            }
            printPage(trial.editor.page(search: search, configured: true), rows: 3)
            chosen.append((part, sheet.ident()))
        }
        // A policy with a number among those of a key: typed out of bounds, then applied.
        let desktop = trial.page(
            "admx:utilisateur:tous", search: options["search-options"] ?? "Control Panel\\Desktop")
        if case .templates(_, _, _, .list(let rows, _, _)) = desktop {
            for row in rows where row.kind != .folder {
                guard case .policy(let sheet) = trial.editor.openPolicyRow(index: row.index) else { continue }
                let view = sheet.view()
                let inputs = startingInputs(view)
                guard inputs.count == 1, case .number = inputs[0] else { continue }
                print("  sheet « \(view.title) »: \(view.registry)")
                for item in view.items {
                    if case .field(let title, let field) = item { print("    field « \(title) »: \(field)") }
                }
                let wrong = sheet.check(state: .enabled, inputs: [.number(value: 999_999)])
                print("    999999: apply \(wrong.canApply), errors \(wrong.errors), « \(wrong.description ?? "") »")
                let value: Int64 = view.state == .enabled ? 900 : 600
                guard trial.editor.applyPolicy(sheet: sheet, state: .enabled, inputs: [.number(value: value)]) != nil
                else { throw Failure(description: "\(view.title): \(value) refused") }
                print("    \(value) applied")
                break
            }
        }
        print("  close question with a draft: \(trial.editor.closeQuestion().map { "\($0.title) [\($0.cancel)|\($0.confirm)]" } ?? "none (closed!)")")
        print("  reload question with a draft: \(trial.editor.reloadQuestion().map(\.title) ?? "none")")
        try await trial.save("templates")
        for (part, _) in chosen {
            printPage(trial.page("admx:\(part):tous", search: search, configured: true), rows: 3)
        }
    }

    // --- Raw registry ---
    if steps.contains("raw") {
        print("raw registry:")
        printPage(trial.page("admx:ordinateur:brut"), rows: 4)
        let typed: [(String, RawEntryInput)] = [
            ("ordinateur", RawEntryInput(
                partRank: 0, actionRank: 0, key: "Software\\Calinda\\ee-essai", name: "Texte",
                typeRank: 0, data: "bonjour", decimal: true)),
            ("ordinateur", RawEntryInput(
                partRank: 0, actionRank: 0, key: "Software\\Calinda\\ee-essai", name: "Liste",
                typeRank: 4, data: "un\ndeux", decimal: true)),
            ("utilisateur", RawEntryInput(
                partRank: 1, actionRank: 0, key: "Software\\Calinda\\ee-essai", name: "Nombre",
                typeRank: 2, data: "42", decimal: true)),
        ]
        for (part, input) in typed {
            _ = trial.page("admx:\(part):brut")
            guard let dialog = trial.editor.rawEntryDialog(index: nil) else {
                throw Failure(description: "no dialog in \(part)")
            }
            let start = dialog.start()
            let bad = RawEntryInput(
                partRank: input.partRank, actionRank: 0, key: "HKLM\\Software", name: input.name,
                typeRank: input.typeRank, data: input.data, decimal: true)
            print("  dialog « \(start.title) », part \(start.parts[Int(start.partRank)]); hive refused: \(dialog.check(input: bad).message)")
            let check = dialog.check(input: input)
            print("    \(input.name): apply \(check.canApply)\(check.message.isEmpty ? "" : " — \(check.message)")")
            guard trial.editor.putRawEntry(dialog: dialog, input: input) != nil else {
                throw Failure(description: "\(input.name) refused")
            }
        }
        printPage(trial.page("admx:ordinateur:brut"), rows: 6)
        try await trial.save("raw entries")
        printPage(trial.page("admx:ordinateur:brut"), rows: 6)
        printPage(trial.page("admx:utilisateur:brut"), rows: 6)

        // The text changed, the number removed.
        let computer = entries(trial.page("admx:ordinateur:brut"))
        guard let texte = computer.first(where: { $0.name.contains("Texte") }),
            let dialog = trial.editor.rawEntryDialog(index: texte.index)
        else { throw Failure(description: "no entry Texte to edit") }
        let start = dialog.start()
        print("  edit « \(start.title) »: part locked \(start.partLocked), data « \(start.data) »")
        let changed = RawEntryInput(
            partRank: start.partRank, actionRank: start.actionRank, key: start.key, name: start.name,
            typeRank: start.typeRank, data: "bonsoir", decimal: start.decimal)
        guard trial.editor.putRawEntry(dialog: dialog, input: changed) != nil else {
            throw Failure(description: "Texte not changed")
        }
        let user = entries(trial.page("admx:utilisateur:brut"))
        guard let nombre = user.first(where: { $0.name.contains("Nombre") }),
            let removed = trial.editor.removeRawEntry(index: nombre.index)
        else { throw Failure(description: "no entry Nombre to remove") }
        print("  \(removed.text)")
        try await trial.save("raw entries changed")
        printPage(trial.page("admx:ordinateur:brut"), rows: 6)
        printPage(trial.page("admx:utilisateur:brut"), rows: 6)
    }

    if steps.contains("security") {
        try await securityTrial(trial, options: options)
    }
    if steps.contains("preferences") {
        try await preferencesTrial(trial, options: options)
    }

    // --- Clean ---
    if steps.contains("clean") {
        print("clean:")
        try await window.reload(nil)
        try window.select("gpo:\(name)")
        try await window.gesture("delete \(name)", .delete)
        print("    \(name) after: \(window.key("gpo:\(name)") ?? "gone")")
    }
    window.window.close()
    await opened.close()
}

@MainActor
func securityTrial(_ trial: EditorTrial, options: [String: String]) async throws {
    print("security:")
    // Account policies: the minimum length alternates 12 / 14, complexity on, lockout at 5.
    var page = trial.page("secu:mot-de-passe")
    printPage(page, rows: 8)
    guard case .security(_, _, .accounts(_, _, let settings, _)) = page,
        let length = settings.first(where: { $0.key == "MinimumPasswordLength" }),
        let complexity = settings.first(where: { $0.key == "PasswordComplexity" })
    else { throw Failure(description: "no password page") }
    let wanted: Int64 = length.input.defined && length.input.number == 12 ? 14 : 12
    var input = length.input
    guard
        trial.editor.setSecuritySetting(
            key: length.key,
            input: SecuritySettingInput(defined: true, enabled: input.enabled, never: false, number: wanted))
            != nil
    else { throw Failure(description: "length refused") }
    input = complexity.input
    _ = trial.editor.setSecuritySetting(
        key: complexity.key,
        input: SecuritySettingInput(defined: true, enabled: true, never: input.never, number: input.number))
    page = trial.page("secu:verrouillage")
    if case .security(_, _, .accounts(_, _, let settings, _)) = page,
        let count = settings.first(where: { $0.key == "LockoutBadCount" })
    {
        _ = trial.editor.setSecuritySetting(
            key: count.key,
            input: SecuritySettingInput(defined: true, enabled: false, never: false, number: 5))
    }
    printPage(trial.page("secu:mot-de-passe"), rows: 8)

    // A right: Administrators (built-in) and an account found by the search.
    _ = trial.page("secu:droits")
    let right = "SeRemoteInteractiveLogonRight"
    guard let rights = trial.editor.rightDialog(name: right) else { throw Failure(description: "no dialog for \(right)") }
    var view = rights.view()
    print("  dialog « \(view.title) » — \(view.subtitle); defined \(view.defined) (\(view.definedVisible)); \(view.known.count) known; « \(view.description) »")
    if case .shown(let shown) = rights.addKnown(entry: "*S-1-5-32-544") { view = shown }
    if let text = options["principal"] {
        guard let found = await rights.search(text: text) else { throw Failure(description: "search overtaken") }
        print("    search « \(text) »: \(found.count); " + found.results.prefix(4).map(\.title).joined(separator: ", "))
        if let first = found.results.first, case .shown(let shown) = await rights.addFound(dn: first.dn) {
            view = shown
        }
    }
    print("    rows: " + view.rows.map { "\($0.title) (\($0.subtitle))\($0.active ? "" : " off")" }.joined(separator: ", "))
    guard trial.editor.confirmPrincipals(dialog: rights) != nil else { throw Failure(description: "right refused") }
    printPage(trial.page("secu:droits", search: "remote"), rows: 4)

    // A restricted group: Remote Desktop Users, its members.
    _ = trial.page("secu:groupes")
    guard let add = trial.editor.addGroupDialog() else { throw Failure(description: "no dialog to add a group") }
    let adding = add.view()
    print("  dialog « \(adding.title) »: list \(adding.listVisible), search « \(adding.searchTitle ?? "") »; known: " + adding.known.map(\.title).joined(separator: ", "))
    guard case .chosen = add.addKnown(entry: "*S-1-5-32-555") else { throw Failure(description: "group not chosen") }
    _ = trial.editor.confirmPrincipals(dialog: add)
    page = trial.page("secu:groupes")
    printPage(page, rows: 4)
    guard case .security(_, _, .groups(_, _, _, _, _, _, let groups)) = page, let group = groups.first(where: { $0.group.contains("S-1-5-32-555") }) else {
        throw Failure(description: "no restricted group")
    }
    guard let members = trial.editor.groupDialog(group: group.group, members: true) else {
        throw Failure(description: "no members dialog")
    }
    if case .shown(let shown) = members.addKnown(entry: "*S-1-5-32-544") {
        print("    members: " + shown.rows.map(\.title).joined(separator: ", "))
    }
    _ = trial.editor.confirmPrincipals(dialog: members)
    try await trial.save("security")
    printPage(trial.page("secu:mot-de-passe"), rows: 8)
    printPage(trial.page("secu:verrouillage"), rows: 3)
    printPage(trial.page("secu:droits", search: "remote"), rows: 3)
    printPage(trial.page("secu:groupes"), rows: 3)

    // The restricted group removed, written again.
    if options["keep-group"] == nil, let draft = trial.editor.removeRestrictedGroup(group: group.group) {
        print("  group removed: \(draft.summary)")
        try await trial.save("security, group removed")
        printPage(trial.page("secu:groupes"), rows: 3)
    }
}

/// The field `id` of the sheet of an item, whatever its section.
func prefField(_ view: PreferenceDialogView, _ id: String) -> PreferenceField? {
    view.sections.flatMap(\.fields).first { $0.id == id }
}

@MainActor
func preferencesTrial(_ trial: EditorTrial, options: [String: String]) async throws {
    print("preferences:")
    let keys = trial.editor.treeLines().compactMap { line -> String? in
        guard let open = line.range(of: "[pref:"), line.hasSuffix("]") else { return nil }
        return String(line[open.upperBound..<line.index(before: line.endIndex)]).isEmpty
            ? nil : "pref:" + String(line[open.upperBound..<line.index(before: line.endIndex)])
    }
    print("  nodes: " + keys.joined(separator: ", "))
    func key(_ part: String, _ word: String) throws -> String {
        guard let key = keys.first(where: { $0.hasPrefix("pref:\(part):") && $0.lowercased().contains(word) }) else {
            throw Failure(description: "no node of preferences \(part) \(word)")
        }
        return key
    }

    /// An item added in the page `node`, its fields typed, then « Continue ».
    func add(_ node: String, _ typing: [(String, Any)], target: (PreferenceTargetKind, String)? = nil) async throws {
        guard case .preferences(let title, _, _) = trial.page(node) else { throw Failure(description: "\(node): no page") }
        guard case .open(let dialog) = trial.editor.preferenceGesture(gesture: .add, chosen: nil) else {
            throw Failure(description: "\(title): add refused")
        }
        var view = dialog.view()
        print("  sheet « \(view.title) » — \(view.subtitle): " + view.sections.map { "\($0.title) (\($0.fields.count))" }.joined(separator: ", ")
            + "; continue \(view.canContinue) « \(view.message) »")
        for (id, value) in typing {
            switch value {
            case let text as String: view = dialog.setText(id: id, text: text)
            case let on as Bool: view = dialog.setOn(id: id, on: on)
            case let rank as Int: view = dialog.setRank(id: id, rank: UInt32(rank))
            default: break
            }
        }
        if let (kind, text) = target {
            let filter = dialog.newTarget(kind: kind)
            let shown = filter.view()
            guard let found = await filter.search(text: text) else { throw Failure(description: "targeting search overtaken") }
            print("    filter « \(shown.title) »: search « \(text) » — \(found.count); " + found.rows.prefix(3).joined(separator: ", "))
            if !found.rows.isEmpty {
                let chosen = filter.choose(index: 0) ?? ""
                let input = TargetInputView(
                    computer: "", dns: false, not: false, or: false, forComputer: shown.forComputer, direct: false)
                print("    chosen « \(chosen) », continue \(filter.canContinue(computer: ""))")
                if let added = dialog.addTarget(target: filter, input: input) { view = added }
            }
            print("    targets: " + view.targets.map(\.text).joined(separator: " | "))
        }
        print("    continue \(view.canContinue)\(view.message.isEmpty ? "" : " « \(view.message) »")")
        switch trial.editor.preferenceContinue(dialog: dialog) {
        case .done(let draft): print("    in the draft: \(draft.summary)")
        case .rejected(let title, let message): throw Failure(description: "\(title): \(message)")
        case .refused: throw Failure(description: "\(view.title): refused")
        }
    }

    let drives = try key("utilisateur", "drive")
    try await add(drives, [("chemin", "\\\\fs1.lab.test\\ee-partage"), ("lettre", 10), ("label", "Essai")],
        target: (.group, options["target"] ?? "Domain Users"))
    try await add(drives, [("chemin", "\\\\fs1.lab.test\\ee-second"), ("lettre", 11)])
    try await add(try key("utilisateur", "shortcut"), [("chemin", "%DesktopDir%\\ee-raccourci"), ("cible", "C:\\Windows\\notepad.exe")])
    try await add(try key("ordinateur", "registry"), [("ruche", 0), ("cle", "Software\\Calinda\\ee-pref"), ("nom", "Valeur"), ("donnees", "oui")])
    try await add(try key("utilisateur", "printer"), [("chemin", "\\\\fs1.lab.test\\ee-imprimante")])
    printPage(trial.page(drives), rows: 4)
    // The second drive moved before the first.
    if case .changed(let draft, _) = trial.editor.preferenceGesture(gesture: .up, chosen: 1) {
        print("  moved up: \(draft.summary)")
    }
    printPage(trial.page(drives), rows: 4)
    try await trial.save("preferences")
    printPage(trial.page(drives), rows: 4)
    printPage(trial.page(try key("utilisateur", "shortcut")), rows: 2)
    printPage(trial.page(try key("ordinateur", "registry")), rows: 2)
    printPage(trial.page(try key("utilisateur", "printer")), rows: 2)

    // The first drive changed (its label), the shortcut removed.
    _ = trial.page(drives)
    if case .open(let dialog) = trial.editor.preferenceGesture(gesture: .edit, chosen: 0) {
        let view = dialog.setText(id: "label", text: "Modifié")
        print("  edit « \(view.title) »: label « \(prefField(view, "label").map { "\($0.kind)" } ?? "") »")
        _ = trial.editor.preferenceContinue(dialog: dialog)
    }
    _ = trial.page(try key("utilisateur", "shortcut"))
    if case .changed(_, let announce) = trial.editor.preferenceGesture(gesture: .delete, chosen: 0) {
        print("  \(announce ?? "")")
    }
    try await trial.save("preferences changed")
    printPage(trial.page(drives), rows: 4)
    printPage(trial.page(try key("utilisateur", "shortcut")), rows: 2)
}
