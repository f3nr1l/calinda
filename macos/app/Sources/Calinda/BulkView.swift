// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 René Onier

// Export to CSV, import from CSV and change in bulk, from the « Actions » of the domain in
// front (menu « Bulk »): each opens a window of its own with the objects of the list or of
// the selection; the file is chosen with the panels of macOS; an import or a change ends in
// the dialog of its series (`SeriesSheet.swift`), over this window. What is decided, checked
// and written is the bridge's (`bulk.rs`).

import AppKit
import CalindaBridge
import SwiftUI
import UniformTypeIdentifiers

enum BulkScenes {
    static let bulk = "bulk"
}

/// What a window of the bulk work is opened on.
struct BulkTarget: Codable, Hashable {
    enum Kind: String, Codable { case export, importing, change }
    let domain: String
    let kind: Kind
    /// Every object of the list, by DN.
    let listed: [String]
    /// The objects selected.
    let selected: [String]
    /// The only object selected, if it is a group: its members can be the selection.
    let group: String?
    /// The container shown: where the lines of an import go by default.
    let container: String?
}

/// The windows of the bulk work open, by domain: they close with the domain window.
@MainActor
enum BulkWindows {
    private static var open: [String: Set<BulkTarget>] = [:]

    static func opened(_ target: BulkTarget) {
        open[target.domain, default: []].insert(target)
    }

    static func closed(_ target: BulkTarget) {
        open[target.domain]?.remove(target)
    }

    static func close(domain: String, _ dismiss: DismissWindowAction) {
        for target in open.removeValue(forKey: domain) ?? [] {
            dismiss(id: BulkScenes.bulk, value: target)
        }
    }
}

@MainActor
@Observable
final class BulkModel {
    let domain: Domain
    let door: WriteDoor
    let target: BulkTarget
    var problem: String?
    var busy = false
    // Export.
    let exportTexts: ExportTexts
    var onlySelected: Bool
    var columns: String
    var separator: UInt32 = 0
    var valuesSeparator: String
    var readable = true
    var bom = true
    // Import.
    var file: URL?
    var kind: UInt32 = 0
    var parent: String
    var importSeparator: UInt32 = 0
    var generate = false
    var enable = true
    var changeAtNextLogon = true
    // Change.
    let choices = changeChoices()
    var choice: UInt32 = 0
    var membersOfGroup = false
    var attribute = ""
    var values = ""
    var group = ""
    var destination = ""
    var date = ""

    init(domain: Domain, target: BulkTarget) {
        self.domain = domain
        self.target = target
        door = WriteDoor(domain: domain)
        exportTexts = CalindaBridge.exportTexts(
            listed: UInt32(target.listed.count), selected: UInt32(target.selected.count))
        onlySelected = !target.selected.isEmpty
        columns = exportTexts.columns
        valuesSeparator = exportTexts.valuesSeparator
        parent = target.container ?? ""
    }

    var title: String {
        switch target.kind {
        case .export: t("Export to CSV")
        case .importing: t("Import from CSV")
        case .change: t("Change in Bulk")
        }
    }

    // --- Export ----------------------------------------------------------------------------

    func export(close: @escaping () -> Void) {
        let panel = NSSavePanel()
        panel.allowedContentTypes = [.commaSeparatedText]
        panel.nameFieldStringValue = "export.csv"
        guard panel.runModal() == .OK, let url = panel.url else { return }
        let objects = onlySelected ? target.selected : target.listed
        let choice = ExportChoice(
            columns: columns, separator: separator, values: valuesSeparator, readable: readable,
            bom: bom)
        busy = true
        Task { [self] in
            let outcome = await domain.exportCsv(objects: objects, choice: choice, path: url.path)
            busy = false
            switch outcome {
            case .done(let notice):
                door.announce(notice, undo: nil)
                problem = nil
                close()
            case .problem(let text): problem = text
            case .failed(let message): door.alert = .message(message)
            }
        }
    }

    // --- Import ----------------------------------------------------------------------------

    func chooseFile() {
        let panel = NSOpenPanel()
        panel.allowedContentTypes = [.commaSeparatedText, .plainText, .tabSeparatedText]
        panel.allowsMultipleSelection = false
        if panel.runModal() == .OK { file = panel.url }
    }

    func check() {
        guard let file else { return }
        let choice = ImportChoice(
            kind: kind, parent: parent, separator: importSeparator, generate: generate,
            enable: enable, changeAtNextLogon: changeAtNextLogon)
        busy = true
        Task { [self] in
            let checked = await domain.checkImport(path: file.path, choice: choice)
            busy = false
            switch checked {
            case .problem(let text):
                problem = text
            case .ready(let summary, let ready):
                problem = summary
                // The generated passwords go to a file chosen now, written by the bridge.
                if ready.needsPasswordsFile() {
                    let panel = NSSavePanel()
                    panel.nameFieldStringValue = "mots-de-passe.csv"
                    guard panel.runModal() == .OK, let url = panel.url else { return }
                    if let error = ready.writePasswords(path: url.path) {
                        problem = error
                        return
                    }
                }
                door.show(ready.series())
            }
        }
    }

    // --- Change ----------------------------------------------------------------------------

    var fields: ChangeChoice? {
        choices.indices.contains(Int(choice)) ? choices[Int(choice)] : nil
    }

    func change() {
        let typed = ChangeTyped(
            choice: choice, objects: target.selected,
            membersOf: membersOfGroup ? target.group : nil,
            attribute: attribute, values: values, group: group, target: destination, date: date)
        busy = true
        Task { [self] in
            let planned = await domain.changeInBulk(typed: typed)
            busy = false
            switch planned {
            case .problem(let text): problem = text
            case .opened(let opened):
                problem = nil
                door.show(opened)
            }
        }
    }
}

struct BulkWindowView: View {
    let target: BulkTarget
    @State private var model: BulkModel?
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        Group {
            if let model {
                BulkView(model: model, close: { dismiss() })
            } else {
                ContentUnavailableView(t("No domain is open."), systemImage: "tablecells")
            }
        }
        .frame(minWidth: 560, minHeight: 420)
        .onAppear {
            BulkWindows.opened(target)
            guard model == nil, let opened = OpenDomains.model(of: target.domain) else { return }
            model = BulkModel(domain: opened.domain, target: target)
        }
        .onDisappear { BulkWindows.closed(target) }
    }
}

private struct BulkView: View {
    @Bindable var model: BulkModel
    let close: () -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            Form {
                switch model.target.kind {
                case .export: exportForm
                case .importing: importForm
                case .change: changeForm
                }
                if let problem = model.problem {
                    FormMessage(text: problem)
                }
            }
            .formStyle(.grouped)
            HStack {
                Spacer()
                if model.busy { ProgressView().controlSize(.small) }
                Button(t("Cancel"), role: .cancel, action: close)
                    .keyboardShortcut(.cancelAction)
                action
                    .keyboardShortcut(.defaultAction)
                    .disabled(model.busy)
            }
            .padding(14)
        }
        .navigationTitle(model.title)
        .writeDoor(model.door)
    }

    @ViewBuilder private var action: some View {
        switch model.target.kind {
        case .export: Button(t("Export…")) { model.export(close: close) }
        case .importing: Button(t("Check"), action: model.check).disabled(model.file == nil)
        case .change: Button(t("Continue"), action: model.change)
        }
    }

    @ViewBuilder private var exportForm: some View {
        Section(t("Objects")) {
            Text(model.exportTexts.listed)
            Toggle(t("Only the selected objects"), isOn: $model.onlySelected)
                .disabled(model.target.selected.isEmpty)
            if !model.target.selected.isEmpty {
                Text(model.exportTexts.selected).foregroundStyle(.secondary)
            }
        }
        Section {
            TextField(t("Attributes"), text: $model.columns)
                .autocorrectionDisabled()
        } header: {
            Text(t("Columns"))
        } footer: {
            Text(t("LDAP names of the attributes, separated by commas; “dn” is the distinguished name. The header of the file repeats them, so that the import reads it back."))
                .font(.caption).foregroundStyle(.secondary)
        }
        Section(t("Format")) {
            Picker(t("Field separator"), selection: $model.separator) {
                Text(t("Semicolon")).tag(UInt32(0))
                Text(t("Comma")).tag(UInt32(1))
                Text(t("Tab")).tag(UInt32(2))
            }
            TextField(t("Separator of the values of a multivalued attribute"), text: $model.valuesSeparator)
            Toggle(isOn: $model.readable) {
                Text(t("Readable values"))
                Text(t("Dates in local time, SID and GUID as text, security descriptors in SDDL. Unchecked: the values as stored."))
            }
            Toggle(isOn: $model.bom) {
                Text(t("UTF-8 with byte order mark"))
                Text(t("Excel needs it to read the accents."))
            }
        }
    }

    @ViewBuilder private var importForm: some View {
        Section {
            LabeledContent(t("File")) {
                HStack {
                    Text(model.file?.lastPathComponent ?? t("None chosen"))
                        .foregroundStyle(model.file == nil ? .secondary : .primary)
                    Button(t("Choose…"), action: model.chooseFile)
                }
            }
        } footer: {
            Text(t("Each line creates a user, a group, a contact or a computer. The columns are read by their LDAP name, by the label of the sheet, or by the names of New-ADUser (Name, Path, AccountPassword, Enabled, ChangePasswordAtLogon, GroupScope, GroupCategory), plus type and memberOf. Every line is checked before anything is written."))
                .font(.caption).foregroundStyle(.secondary)
        }
        Section {
            Picker(t("Lines without a “type” column"), selection: $model.kind) {
                Text(t("Users")).tag(UInt32(0))
                Text(t("Groups")).tag(UInt32(1))
                Text(t("Contacts")).tag(UInt32(2))
                Text(t("Computers")).tag(UInt32(3))
            }
            TextField(t("Container of the lines without a “path” column"), text: $model.parent)
                .autocorrectionDisabled()
            Picker(t("Field separator"), selection: $model.importSeparator) {
                Text(t("Found from the first line")).tag(UInt32(0))
                Text(t("Semicolon")).tag(UInt32(1))
                Text(t("Comma")).tag(UInt32(2))
                Text(t("Tab")).tag(UInt32(3))
            }
        }
        Section(t("Accounts")) {
            Toggle(isOn: $model.generate) {
                Text(t("Generate every password"))
                Text(t("Otherwise read in the file; generated for an enabled account without one. The generated passwords go to a file you choose before the import."))
            }
            Toggle(isOn: $model.enable) {
                Text(t("Enable the accounts"))
                Text(t("For the lines without an “enabled” column."))
            }
            Toggle(isOn: $model.changeAtNextLogon) {
                Text(t("User must change password at next logon"))
                Text(t("For the lines without a “changePasswordAtLogon” column."))
            }
        }
    }

    @ViewBuilder private var changeForm: some View {
        Section(t("Objects")) {
            Text(bulkSelectionText(n: UInt32(model.target.selected.count)))
            if model.target.group != nil {
                Toggle(isOn: $model.membersOfGroup) {
                    Text(t("The members of the selected group"))
                    Text(t("Instead of the group itself."))
                }
            }
        }
        Section(t("Change")) {
            Picker(t("Change"), selection: $model.choice) {
                ForEach(Array(model.choices.enumerated()), id: \.offset) { index, choice in
                    Text(choice.label).tag(UInt32(index))
                }
            }
            if let fields = model.fields {
                if fields.attribute {
                    TextField(t("Attribute (LDAP name)"), text: $model.attribute)
                        .autocorrectionDisabled()
                }
                if fields.values {
                    TextField(t("Values, separated by |"), text: $model.values)
                }
                if fields.group {
                    TextField(t("Group (distinguished name or logon name)"), text: $model.group)
                        .autocorrectionDisabled()
                }
                if fields.target {
                    TextField(t("Destination container (distinguished name)"), text: $model.destination)
                        .autocorrectionDisabled()
                }
                if fields.date {
                    TextField(t("Expires at the end of (DD/MM/YYYY, empty: never)"), text: $model.date)
                }
            }
        }
    }
}

/// « Export… », « Import from CSV », « Change in Bulk » for the domain in front.
struct BulkCommands: Commands {
    @FocusedValue(\.accountActions) private var actions
    @Environment(\.openWindow) private var openWindow

    var body: some Commands {
        // In the bar only while the window of a domain is in front.
        if let actions {
            CommandMenu(t("Changes in Bulk")) {
                Button(t("Export…")) { open(.export) }
                Button(t("Import from CSV")) { open(.importing) }
                Button(t("Change in Bulk")) { open(.change) }
                    .disabled(actions.selection.isEmpty)
            }
        }
    }

    private func open(_ kind: BulkTarget.Kind) {
        guard let actions else { return }
        let window = actions.window
        let selected = actions.selection
        let group = selected.count == 1
            ? window.rows.first { $0.dn == selected[0].dn && $0.icon == .group }?.dn : nil
        openWindow(
            id: BulkScenes.bulk,
            value: BulkTarget(
                domain: window.info.domain, kind: kind, listed: window.rows.map(\.dn),
                selected: selected.map(\.dn), group: group, container: window.selection))
    }
}
