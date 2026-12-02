// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 René Onier

// The « Security » tab of the sheet: the permissions of the object in plain words, by
// section, the owner and the auditing, the entries and the SDDL of the descriptor. A
// permission or an entry is removed through the preview; « Add… » types an entry in SDDL,
// « Delegate… » opens the delegation wizard. The model is the bridge's (`ObjectSecurity`);
// the tab reads again after each write.

import AppKit
import CalindaBridge
import SwiftUI

/// The pages of the tab.
enum SecurityPageKind: Hashable {
    case plain, owner, entries
}

/// An entry typed in SDDL while its dialog is open.
@MainActor
@Observable
final class AceEntryState: Identifiable {
    let id = UUID()
    let entry: AceEntry
    var text = ""
    private(set) var shown: AceEntryShown

    init(_ entry: AceEntry) {
        self.entry = entry
        shown = entry.input(text: "")
    }

    func typed(_ text: String) {
        self.text = text
        shown = entry.input(text: text)
        Task { [self] in
            if let named = await entry.nameSids(text: text), self.text == text { shown = named }
        }
    }
}

/// The delegation wizard while its dialog is open.
@MainActor
@Observable
final class DelegationState: Identifiable {
    let id = UUID()
    let wizard: DelegationWizard
    let tasks: [DelegationTask]
    private(set) var delegate: String
    private(set) var ticked = Set<UInt32>()
    private(set) var preview: DelegationPreview?

    init(_ wizard: DelegationWizard) {
        self.wizard = wizard
        tasks = wizard.tasks()
        delegate = wizard.noDelegate()
    }

    func tick(_ index: UInt32, _ on: Bool) {
        if on { ticked.insert(index) } else { ticked.remove(index) }
        preview = wizard.preview(ticked: Array(ticked))
    }

    func chosen(_ label: String) {
        delegate = label
        preview = wizard.preview(ticked: Array(ticked))
    }
}

@MainActor
@Observable
final class SecurityModel {
    let security: ObjectSecurity
    let door: WriteDoor
    private(set) var page: SecurityPage?
    private(set) var failure: (title: String, detail: String)?
    private(set) var busy = false
    var kind: SecurityPageKind = .plain
    var aceEntry: AceEntryState?
    var delegation: DelegationState?
    private var visible = false

    init(security: ObjectSecurity, door: WriteDoor) {
        self.security = security
        self.door = door
    }

    func shown(_ visible: Bool) {
        self.visible = visible
        if visible { read(again: false) }
    }

    /// The sheet was read again: the tab reads again when it is shown.
    func invalidate() {
        page = nil
        failure = nil
        if visible { read(again: true) }
    }

    func read(again: Bool) {
        busy = true
        Task { [self] in
            let load = again ? await security.reload() : await security.load()
            busy = false
            switch load {
            case .shown(let page):
                self.page = page
                failure = nil
            case .failed(let title, let detail):
                failure = (title, detail)
            case .unchanged:
                break
            }
        }
    }

    private func carry(_ write: SecurityWrite) {
        switch write {
        case .propose(let proposal):
            door.propose(proposal) { [weak self] written in
                if written { self?.read(again: true) }
            }
        case .failed(let message):
            door.alert = .message(message)
        case .nothing:
            break
        }
    }

    func remove(_ removal: UInt32) {
        Task { [self] in carry(await security.remove(removal: removal)) }
    }

    func copySddl() {
        guard let sddl = page?.sddl else { return }
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(sddl, forType: .string)
    }

    func openAceEntry() {
        guard let entry = security.aceEntry() else { return }
        aceEntry = AceEntryState(entry)
    }

    func addEntry() {
        guard let state = aceEntry else { return }
        Task { [self] in
            let write = await state.entry.proposal()
            aceEntry = nil
            carry(write)
        }
    }

    func openDelegation() {
        guard let wizard = security.delegation() else { return }
        delegation = DelegationState(wizard)
    }

    func choose(_ element: Element) {
        guard let state = delegation else { return }
        Task { [self] in
            switch await state.wizard.choose(dn: element.dn) {
            case .chosen(let label): state.chosen(label)
            case .failed(let message): door.alert = .message(message)
            case .nothing: break
            }
        }
    }

    func delegate() {
        guard let state = delegation else { return }
        Task { [self] in
            let write = await state.wizard.proposal(ticked: Array(state.ticked))
            state.wizard.close()
            delegation = nil
            carry(write)
        }
    }

    func closeDelegation() {
        delegation?.wizard.close()
        delegation = nil
    }
}

// --- Views ---------------------------------------------------------------------------------

struct SecurityTab: View {
    @Bindable var model: SecurityModel

    var body: some View {
        VStack(spacing: 8) {
            HStack {
                Picker("", selection: $model.kind) {
                    Text(t("In plain words")).tag(SecurityPageKind.plain)
                    Text(t("Owner and auditing")).tag(SecurityPageKind.owner)
                    Text(t("ACEs and SDDL")).tag(SecurityPageKind.entries)
                }
                .pickerStyle(.segmented)
                .labelsHidden()
                .fixedSize()
                Spacer()
                if model.busy { ProgressView().controlSize(.small) }
                Button {
                    model.read(again: true)
                } label: {
                    Label(t("Read Again"), systemImage: "arrow.clockwise")
                }
                .labelStyle(.iconOnly)
                .help(t("Read Again"))
                if model.page?.delegable == true {
                    Button(t("Delegate…"), action: model.openDelegation)
                        .help(t("Delegate tasks on this object to a group or an account"))
                }
            }
            content
        }
        .padding(8)
        .doorSheet(item: $model.aceEntry, over: model.door) { state in
            AceEntrySheet(model: model, state: state)
        }
        .doorSheet(item: $model.delegation, over: model.door) { state in
            DelegationSheet(model: model, state: state)
        }
    }

    @ViewBuilder private var content: some View {
        if let failure = model.failure {
            ContentUnavailableView(
                failure.title, systemImage: "exclamationmark.triangle",
                description: Text(failure.detail))
        } else if let page = model.page {
            switch model.kind {
            case .plain: plain(page)
            case .owner: owner(page)
            case .entries: entries(page)
            }
        } else {
            ProgressView().frame(maxWidth: .infinity, maxHeight: .infinity)
        }
    }

    private func plain(_ page: SecurityPage) -> some View {
        Form {
            if let note = page.withoutEffect {
                Text(note).font(.callout).foregroundStyle(.secondary)
            }
            ForEach(page.sections.filter { $0.kind != .audit }, id: \.kind) { section in
                Section {
                    ForEach(Array(section.rows.enumerated()), id: \.offset) { _, row in
                        SecurityRowView(model: model, row: row)
                    }
                } header: {
                    Text(Self.title(section.kind))
                } footer: {
                    if let footer = Self.footer(section.kind) {
                        Text(footer).font(.caption).foregroundStyle(.secondary)
                    }
                }
            }
        }
        .formStyle(.grouped)
    }

    private func owner(_ page: SecurityPage) -> some View {
        Form {
            Section(t("Owner and auditing")) {
                LabeledContent(t("Owner")) { Text(page.owner).textSelection(.enabled) }
                LabeledContent(t("Auditing (SACL)")) { Text(page.audit).textSelection(.enabled) }
            }
            ForEach(page.sections.filter { $0.kind == .audit }, id: \.kind) { section in
                Section(t("Auditing")) {
                    ForEach(Array(section.rows.enumerated()), id: \.offset) { _, row in
                        SecurityRowView(model: model, row: row)
                    }
                }
            }
        }
        .formStyle(.grouped)
    }

    private func entries(_ page: SecurityPage) -> some View {
        Form {
            Section(t("SDDL of the security descriptor")) {
                Text(page.sddl)
                    .font(.system(.body, design: .monospaced))
                    .textSelection(.enabled)
                    .accessibilityLabel(t("SDDL of the security descriptor"))
                Button(t("Copy the SDDL"), action: model.copySddl)
            }
            Section {
                ForEach(Array(page.entries.enumerated()), id: \.offset) { _, row in
                    SecurityRowView(model: model, row: row, monospaced: true)
                }
            } header: {
                HStack {
                    Text(t("Access control entries"))
                    Spacer()
                    if page.writable {
                        Button(t("Add…"), action: model.openAceEntry)
                            .help(t("Add an entry typed in SDDL, conditional or not"))
                    }
                }
            } footer: {
                Text(t("In the order of the descriptor: DACL, then SACL if it was read."))
                    .font(.caption).foregroundStyle(.secondary)
            }
        }
        .formStyle(.grouped)
    }

    static func title(_ kind: SecuritySectionKind) -> String {
        switch kind {
        case .deny: t("Deny")
        case .delegations: t("Delegations")
        case .explicit: t("Explicit permissions")
        case .inherited: t("Inherited permissions")
        case .audit: t("Auditing (SACL)")
        }
    }

    static func footer(_ kind: SecuritySectionKind) -> String? {
        switch kind {
        case .deny: t("A Deny entry takes precedence over an Allow entry of the same rank.")
        case .delegations: t("Recognized delegated tasks (templates of the Delegation of Control Wizard).")
        case .inherited: t("Inherited from a parent object; they are changed where they are defined.")
        default: nil
        }
    }
}

private struct SecurityRowView: View {
    let model: SecurityModel
    let row: SecurityRow
    var monospaced = false

    var body: some View {
        HStack(alignment: .firstTextBaseline) {
            VStack(alignment: .leading, spacing: 2) {
                Text(row.title)
                    .font(monospaced ? .system(.body, design: .monospaced) : .body)
                    .textSelection(.enabled)
                Text(row.subtitle).font(.caption).foregroundStyle(.secondary)
                    .textSelection(.enabled)
            }
            Spacer()
            if let removal = row.removal {
                Button {
                    model.remove(removal)
                } label: {
                    Image(systemName: "minus.circle")
                }
                .buttonStyle(.borderless)
                .help(row.removalLabel ?? "")
                .accessibilityLabel(row.removalLabel ?? t("Remove"))
            }
        }
        .accessibilityElement(children: .contain)
    }
}

private struct AceEntrySheet: View {
    let model: SecurityModel
    let state: AceEntryState

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text(t("Add an Entry")).font(.headline)
            Text(state.entry.subtitle()).font(.caption).foregroundStyle(.secondary)
                .textSelection(.enabled)
            TextField(
                t("Entry in SDDL"),
                text: Binding(get: { state.text }, set: { state.typed($0) }))
                .textFieldStyle(.roundedBorder)
                .font(.system(.body, design: .monospaced))
                .autocorrectionDisabled()
                .accessibilityLabel(t("Entry"))
            Text(t("Samba or Windows form, for example (A;;RPWP;;;AU) or (XA;;WP;;;AU;(Member_of {SID(S-1-5-21-…-1105)}))."))
                .font(.caption).foregroundStyle(.secondary)
            GroupBox(t("What will be written")) {
                VStack(alignment: .leading, spacing: 6) {
                    Text(state.shown.plain)
                        .foregroundStyle(state.shown.refused ? Color.red : Color.primary)
                        .accessibilityLabel(t("Entry in plain words"))
                    if !state.shown.sddl.isEmpty {
                        Text(state.shown.sddl)
                            .font(.system(.body, design: .monospaced))
                            .textSelection(.enabled)
                            .accessibilityLabel(t("Entry written, in SDDL"))
                    }
                    if !state.shown.remarks.isEmpty {
                        Text(state.shown.remarks).font(.callout).foregroundStyle(.orange)
                    }
                }
                .frame(maxWidth: .infinity, alignment: .leading)
            }
            HStack {
                Spacer()
                Button(t("Cancel"), role: .cancel) { model.aceEntry = nil }
                    .keyboardShortcut(.cancelAction)
                Button(t("Continue…"), action: model.addEntry)
                    .keyboardShortcut(.defaultAction)
                    .disabled(!state.shown.ready)
            }
        }
        .padding(18)
        .frame(minWidth: 520, idealWidth: 580)
    }
}

private struct DelegationSheet: View {
    let model: SecurityModel
    let state: DelegationState

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text(t("Delegation of Control")).font(.headline)
            Text(state.wizard.subtitle()).font(.caption).foregroundStyle(.secondary)
            Form {
                Section {
                    LabeledContent(t("Delegate"), value: state.delegate)
                    PrincipalPicker(
                        prompt: t("Name or logon name of the group or account"),
                        hint: t("Search for the delegated group or account"),
                        action: t("Delegate"),
                        search: { await state.wizard.search(text: $0) },
                        chosen: model.choose)
                } header: {
                    Text(t("Delegate to"))
                } footer: {
                    Text(t("Preferably a group: the delegation follows its members."))
                        .font(.caption).foregroundStyle(.secondary)
                }
                Section {
                    ForEach(state.tasks, id: \.index) { task in
                        Toggle(
                            task.title,
                            isOn: Binding(
                                get: { state.ticked.contains(task.index) },
                                set: { state.tick(task.index, $0) }))
                    }
                } header: {
                    Text(t("Tasks to delegate"))
                } footer: {
                    Text(t("Like the Windows Delegation of Control Wizard (delegwiz.inf): explicit permissions, inherited by the objects of this OU."))
                        .font(.caption).foregroundStyle(.secondary)
                }
                if let preview = state.preview {
                    Section(t("What will be written")) {
                        Text(preview.plain).accessibilityLabel(t("Rights granted, in plain words"))
                        Text(preview.sddl)
                            .font(.system(.caption, design: .monospaced))
                            .textSelection(.enabled)
                            .accessibilityLabel(t("Entries added, in SDDL"))
                    }
                }
            }
            .formStyle(.grouped)
            HStack {
                Spacer()
                Button(t("Cancel"), role: .cancel, action: model.closeDelegation)
                    .keyboardShortcut(.cancelAction)
                Button(t("Continue…"), action: model.delegate)
                    .keyboardShortcut(.defaultAction)
                    .disabled(state.preview == nil)
            }
        }
        .padding(18)
        .frame(minWidth: 560, idealWidth: 620, minHeight: 560)
    }
}
