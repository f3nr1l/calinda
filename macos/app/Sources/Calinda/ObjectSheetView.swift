// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 René Onier

// The window of the sheet of an object, opened by a double click or Return on a row of the
// table: tabs as in a window of properties of macOS (General, Account, Members, Member Of,
// LAPS, BitLocker), grouped forms, the bar of the pending changes at the bottom (« Discard »,
// « Apply… », Cmd+S), the preview of the write as a sheet of this window. Under a read-only
// profile the entries are values and the switches are disabled.

import AppKit
import CalindaBridge
import SwiftUI

/// The window of a sheet, by its domain and its object; it closes with the domain.
struct ObjectSheetScene: View {
    let target: ObjectTarget
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        if let domain = DomainRegistry.shared.domain(target.domain) {
            ObjectSheetView(domain: domain, dn: target.dn)
        } else {
            Color.clear.onAppear { dismiss() }
        }
    }
}

struct ObjectSheetView: View {
    @State private var model: ObjectSheetModel
    @Environment(\.openWindow) private var openWindow

    init(domain: Domain, dn: String) {
        _model = State(
            initialValue: ObjectSheetModel(sheet: domain.sheet(dn: dn), door: WriteDoor(domain: domain)))
    }

    var body: some View {
        content
            .frame(minWidth: 560, idealWidth: 620, minHeight: 520, idealHeight: 680)
            .navigationTitle(model.shown?.title ?? t("Properties"))
            .toolbar {
                ToolbarItem(placement: .primaryAction) {
                    Button(action: model.load) {
                        Label(t("Refresh"), systemImage: "arrow.clockwise")
                    }
                    .help(t("Read the object again from the controller"))
                    .keyboardShortcut("r")
                }
            }
            .safeAreaInset(edge: .bottom, spacing: 0) {
                if model.bar.revealed { changesBar }
            }
            .background(
                CloseGuard(
                    pending: !model.bar.canClose,
                    closing: model.closing,
                    ask: { model.askingToDiscard = true }))
            .confirmationDialog(
                model.texts.discardHeading, isPresented: $model.askingToDiscard
            ) {
                Button(model.texts.discard, role: .destructive) {
                    model.forgetChanges()
                    model.closing = true
                }
                Button(model.texts.keepEditing, role: .cancel) {}
            } message: {
                Text(model.texts.discardBody)
            }
            .onAppear(perform: model.load)
            .onDisappear(perform: model.close)
            .onReceive(NotificationCenter.default.publisher(for: .calindaObjectsWritten)) { note in
                guard note.object as? String == model.door.key else { return }
                model.written(note.userInfo?["dns"] as? [String] ?? [])
            }
            .writeDoor(model.door)
    }

    @ViewBuilder private var content: some View {
        if let failure = model.failure {
            ContentUnavailableView(
                failure.title, systemImage: "exclamationmark.triangle",
                description: Text(failure.detail))
        } else if let shown = model.shown {
            VStack(spacing: 0) {
                header(shown)
                if shown.readOnly {
                    Label(model.texts.readOnlyBanner, systemImage: "lock")
                        .font(.callout)
                        .frame(maxWidth: .infinity)
                        .padding(6)
                        .background(.yellow.opacity(0.18))
                }
                TabView(selection: $model.tab) {
                    GeneralTab(model: model, shown: shown)
                        .tabItem { Text(t("General")) }
                        .tag(SheetTab.general)
                    if shown.sections.accountTab {
                        AccountTab(model: model, shown: shown)
                            .tabItem { Text(t("Account")) }
                            .tag(SheetTab.account)
                    }
                    if shown.sections.delegationTab {
                        DelegationTab(model: model)
                            .tabItem { Text(t("Delegation")) }
                            .tag(SheetTab.delegation)
                    }
                    if shown.sections.membersTab {
                        MembersTab(model: model, open: open)
                            .tabItem { Text(t("Members")) }
                            .tag(SheetTab.members)
                    }
                    if shown.sections.groupsTab {
                        MemberOfTab(model: model, open: open)
                            .tabItem { Text(t("Member Of")) }
                            .tag(SheetTab.memberOf)
                    }
                    if shown.sections.lapsTab {
                        SecretsTab(model: model, sections: model.laps)
                            .tabItem { Text(t("LAPS")) }
                            .tag(SheetTab.laps)
                    }
                    if shown.sections.bitlockerTab {
                        SecretsTab(model: model, sections: model.bitlocker)
                            .tabItem { Text(t("BitLocker")) }
                            .tag(SheetTab.bitlocker)
                    }
                    if shown.sections.policyTab {
                        PolicyTabView(model: model.policy)
                            .tabItem { Text(t("Policy")) }
                            .tag(SheetTab.policy)
                    }
                    AttributesTab(model: model.attributes, door: model.door)
                        .tabItem { Text(t("Attributes")) }
                        .tag(SheetTab.attributes)
                    SecurityTab(model: model.security)
                        .tabItem { Text(t("Security")) }
                        .tag(SheetTab.security)
                }
                .padding([.horizontal, .bottom], 12)
                .disabled(model.loading)
                .sheet(item: $model.hoursEditor) { editor in
                    LogonHoursSheet(
                        editor: editor, save: model.saveHours, cancel: { model.hoursEditor = nil })
                }
            }
        } else {
            ProgressView().frame(maxWidth: .infinity, maxHeight: .infinity)
        }
    }

    private func header(_ shown: SheetShown) -> some View {
        HStack(spacing: 12) {
            Image(systemName: shown.icon.symbol)
                .font(.system(size: 28))
                .foregroundStyle(.secondary)
                .frame(width: 40)
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 2) {
                Text(shown.heading).font(.title2.bold()).textSelection(.enabled)
                Text(shown.kind).foregroundStyle(.secondary)
            }
            Spacer()
            if model.loading { ProgressView().controlSize(.small) }
        }
        .padding(12)
        .accessibilityElement(children: .combine)
    }

    private var changesBar: some View {
        HStack {
            Text(model.bar.summary)
            Spacer()
            Button(t("Discard"), action: model.discard)
            Button(t("Apply…"), action: model.apply)
                .keyboardShortcut("s")
                .buttonStyle(.borderedProminent)
                .disabled(!model.bar.canApply || model.preparing)
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 8)
        .background(.bar)
        .overlay(alignment: .top) { Divider() }
    }

    private func open(_ dn: String) {
        openWindow(id: "object", value: ObjectTarget(domain: model.door.key, dn: dn))
    }
}

// --- Rows ----------------------------------------------------------------------------------

/// A row named after an attribute: an entry the sheet lets type (with its problem), a value
/// otherwise.
private struct AttributeField: View {
    let model: ObjectSheetModel
    let row: AttributeRow

    var body: some View {
        if model.editable(row.attribute) {
            VStack(alignment: .trailing, spacing: 2) {
                TextField(
                    row.label,
                    text: Binding(
                        get: { model.entries[row.attribute] ?? "" },
                        set: { model.input(row.attribute, $0) }))
                if let problem = model.problems[row.attribute] {
                    Label(problem, systemImage: "exclamationmark.circle")
                        .font(.caption)
                        .foregroundStyle(.red)
                }
            }
        } else {
            ValueRow(label: row.label, value: model.value(row.attribute))
        }
    }
}

private struct ValueRow: View {
    let label: String
    let value: String

    var body: some View {
        LabeledContent(label) {
            Text(value)
                .textSelection(.enabled)
                .lineLimit(2)
                .truncationMode(.middle)
                .multilineTextAlignment(.trailing)
        }
    }
}

// --- Tabs ----------------------------------------------------------------------------------

private struct GeneralTab: View {
    @Bindable var model: ObjectSheetModel
    let shown: SheetShown

    var body: some View {
        Form {
            Section {
                ForEach(SheetLayout.header) { AttributeField(model: model, row: $0) }
            }
            if shown.sections.identity {
                Section(t("Identity")) {
                    ForEach(SheetLayout.identity) { AttributeField(model: model, row: $0) }
                }
            }
            if shown.sections.contact {
                Section(t("Contact")) {
                    ForEach(SheetLayout.contact) { AttributeField(model: model, row: $0) }
                    if let countries = shown.countries {
                        Picker(
                            t("Country/region"),
                            selection: Binding(
                                get: { model.country }, set: { model.setCountry($0) })
                        ) {
                            ForEach(Array(countries.labels.enumerated()), id: \.offset) {
                                Text($0.element).tag(UInt32($0.offset))
                            }
                        }
                    } else {
                        ValueRow(label: t("Country/region"), value: model.value("co"))
                    }
                }
            }
            if shown.sections.organization {
                Section(t("Organization")) {
                    ForEach(SheetLayout.organization) { AttributeField(model: model, row: $0) }
                    ValueRow(label: t("Manager"), value: shown.manager)
                }
            }
            if shown.sections.group {
                Section(t("Group")) {
                    ValueRow(label: t("Type"), value: shown.groupCategory ?? "—")
                    ValueRow(label: t("Scope"), value: shown.groupScope ?? "—")
                    ForEach(SheetLayout.group) { AttributeField(model: model, row: $0) }
                }
            }
            if shown.sections.computer {
                Section(t("Computer")) {
                    ForEach(SheetLayout.computer) { AttributeField(model: model, row: $0) }
                }
            }
            Section(t("In the directory")) {
                ValueRow(label: t("Container"), value: shown.location)
                ValueRow(label: t("Distinguished name"), value: shown.dn)
                ValueRow(label: t("Created"), value: shown.created)
                ValueRow(label: t("Modified"), value: shown.modified)
                // Read after the display (the DACL of the object), as ADUC.
                Toggle(
                    isOn: Binding(
                        get: { model.protection.active }, set: { model.setProtection($0) })
                ) {
                    Text(t("Protect object from accidental deletion"))
                    if !model.protection.subtitle.isEmpty {
                        Text(model.protection.subtitle)
                    }
                }
                .disabled(!model.protection.sensitive)
            }
        }
        .formStyle(.grouped)
    }
}

private struct AccountTab: View {
    @Bindable var model: ObjectSheetModel
    let shown: SheetShown

    var body: some View {
        Form {
            if shown.sections.logon {
                Section(t("Logon")) {
                    ForEach(SheetLayout.logon) { AttributeField(model: model, row: $0) }
                    if shown.sections.principal, let account = shown.account {
                        ValueRow(label: t("SID"), value: account.sid)
                    }
                }
            }
            if shown.sections.restrictions {
                Section(t("Logon restrictions")) {
                    LabeledContent {
                        Button(model.tabs?.hoursButton ?? t("Edit…"), action: model.editHours)
                    } label: {
                        Text(t("Logon hours"))
                        Text(model.tabs?.hoursSummary ?? "")
                    }
                    ForEach(SheetLayout.restrictions) { AttributeField(model: model, row: $0) }
                }
            }
            if shown.sections.state, let account = shown.account {
                Section(t("Status")) {
                    ValueRow(label: t("Account status"), value: model.accountState)
                    ValueRow(label: t("Password last changed"), value: account.password)
                    if let policy = shown.resultantPolicy {
                        ValueRow(label: t("Password Policy"), value: policy)
                    }
                    activity
                }
            }
            if shown.sections.options, let account = shown.account {
                Section(t("Account options")) {
                    if shown.sections.changePassword {
                        Toggle(
                            isOn: Binding(
                                get: { model.mustChange }, set: { model.setMustChange($0) })
                        ) {
                            Text(t("User must change password at next logon"))
                            if !model.change.subtitle.isEmpty {
                                Text(model.change.subtitle)
                            }
                        }
                        .disabled(model.readOnly || !model.change.possible)
                    }
                    ForEach(account.options, id: \.key) { option in
                        Toggle(
                            SheetLayout.optionLabel(option.key),
                            isOn: Binding(
                                get: { model.options[option.key] ?? false },
                                set: { model.setOption(option.key, $0) }))
                    }
                    .disabled(model.readOnly)
                }
            }
            if shown.sections.expiration, let account = shown.account {
                Section(t("Account expiration")) {
                    if model.readOnly {
                        ValueRow(label: t("Last valid day"), value: account.expirationShown)
                    } else {
                        Toggle(
                            t("Account expires"),
                            isOn: Binding(
                                get: { model.expires },
                                set: { model.setExpiration(expires: $0, day: model.expirationDay) }))
                        if model.expires {
                            TextField(
                                t("Last valid day (DD/MM/YYYY)"),
                                text: Binding(
                                    get: { model.expirationDay },
                                    set: { model.setExpiration(expires: true, day: $0) }))
                            if let problem = model.expirationProblem {
                                Label(problem, systemImage: "exclamationmark.circle")
                                    .font(.caption)
                                    .foregroundStyle(.red)
                            }
                        }
                    }
                }
            }
            if shown.sections.profile {
                Section(t("Profile")) {
                    ForEach(SheetLayout.profile) { AttributeField(model: model, row: $0) }
                    // Offered only when the folder is missing on its share (ADR 0027).
                    if let missing = model.missingHomeFolder {
                        LabeledContent {
                            Button(t("Create Home Folder"), action: model.createHomeFolder)
                                .disabled(model.creatingHomeFolder)
                        } label: {
                            Text(t("The home folder does not exist on the server"))
                            Text(missing)
                        }
                    }
                }
            }
        }
        .formStyle(.grouped)
    }

    /// The last activity, read on every DC; the most recent value marked.
    @ViewBuilder private var activity: some View {
        if let activity = model.activity {
            DisclosureGroup {
                ForEach(Array(activity.sources.enumerated()), id: \.offset) { _, source in
                    LabeledContent(source.title) {
                        HStack(spacing: 4) {
                            Text(source.text)
                            if source.chosen {
                                Image(systemName: "checkmark")
                                    .help(model.texts.mostRecent)
                                    .accessibilityLabel(model.texts.mostRecent)
                            }
                        }
                    }
                }
            } label: {
                LabeledContent(t("Last activity"), value: activity.summary)
            }
        } else {
            LabeledContent(t("Last activity")) {
                HStack(spacing: 6) {
                    ProgressView().controlSize(.small)
                    Text(model.texts.activityChecking)
                }
            }
        }
    }
}

private struct MemberOfTab: View {
    let model: ObjectSheetModel
    let open: (String) -> Void

    var body: some View {
        Form {
            if let groups = model.groups {
                if let error = groups.error {
                    Section(t("Primary group")) { Text(error).foregroundStyle(.red) }
                } else {
                    if model.shown?.sections.principal ?? false {
                        Section(t("Primary group")) {
                            LabeledContent(groups.primaryTitle, value: groups.primarySubtitle)
                        }
                    }
                    Section(t("Direct groups")) { elements(groups.direct) }
                    Section(t("All groups")) { elements(groups.recursive) }
                }
            } else {
                HStack(spacing: 6) {
                    ProgressView().controlSize(.small)
                    Text(model.texts.reading)
                }
            }
        }
        .formStyle(.grouped)
    }

    private func elements(_ list: [Element]) -> some View {
        ForEach(list, id: \.dn) { element in
            Button {
                open(element.dn)
            } label: {
                ElementLabel(element: element)
            }
            .buttonStyle(.plain)
        }
    }
}

private struct ElementLabel: View {
    let element: Element
    var trailing: String = ""

    var body: some View {
        HStack {
            Image(systemName: element.icon.symbol)
                .foregroundStyle(.secondary)
                .frame(width: 18)
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 1) {
                Text(element.title)
                Text(element.subtitle).font(.caption).foregroundStyle(.secondary)
            }
            Spacer()
            if !trailing.isEmpty {
                Text(trailing).font(.caption).foregroundStyle(.orange)
            }
        }
        .contentShape(Rectangle())
        .accessibilityElement(children: .combine)
    }
}

private struct MembersTab: View {
    @Bindable var model: ObjectSheetModel
    let open: (String) -> Void
    @State private var selection = Set<String>()

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack {
                Text(model.members?.count ?? model.texts.readingMembers)
                    .foregroundStyle(.secondary)
                Spacer()
                if !model.readOnly {
                    Button {
                        model.removeMembers(selection)
                        selection = []
                    } label: {
                        Label(t("Remove the selected members"), systemImage: "minus")
                    }
                    .help(t("Remove the selected members"))
                    .disabled(selection.isEmpty)
                    Button {
                        model.addingMembers = true
                    } label: {
                        Label(t("Add Members"), systemImage: "plus")
                    }
                    .help(t("Add Members"))
                }
            }
            .labelStyle(.iconOnly)
            if let members = model.members {
                if members.rows.isEmpty {
                    ContentUnavailableView(t("No direct members"), systemImage: "person.2")
                } else {
                    MembersTable(
                        rows: members.rows, selection: $selection,
                        accessibilityLabel: t("Direct members"), open: open,
                        remove: model.readOnly
                            ? nil
                            : {
                                model.removeMembers(selection)
                                selection = []
                            })
                }
                if let error = members.error {
                    Text(error).font(.callout).foregroundStyle(.red)
                }
            } else {
                ProgressView().frame(maxWidth: .infinity, maxHeight: .infinity)
            }
            Text(t("Accounts for which this group is the primary group are not listed (primaryGroupID)."))
                .font(.caption)
                .foregroundStyle(.secondary)
        }
        .padding(8)
        .sheet(isPresented: $model.addingMembers) {
            MemberPicker(model: model)
        }
    }
}

/// « Add Members »: a search of the objects of the domain; a result chosen goes to the draft.
private struct MemberPicker: View {
    let model: ObjectSheetModel
    @Environment(\.dismiss) private var dismiss
    @State private var text = ""
    @State private var found: Candidates?
    @State private var added = Set<String>()

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text(t("Add Members")).font(.title3.bold())
            TextField(t("Search the domain"), text: $text)
                .textFieldStyle(.roundedBorder)
                .onSubmit(search)
            if let found {
                if let empty = found.empty {
                    ContentUnavailableView(empty, systemImage: "magnifyingglass")
                } else {
                    List(found.results, id: \.dn) { element in
                        Button {
                            model.addMember(element.dn)
                            added.insert(element.dn)
                        } label: {
                            ElementLabel(
                                element: element,
                                trailing: added.contains(element.dn) ? model.texts.added : "")
                        }
                        .buttonStyle(.plain)
                        .help(model.texts.addMember)
                    }
                    Text(found.error ?? found.count).font(.caption).foregroundStyle(.secondary)
                }
            }
            HStack {
                Spacer()
                Button(model.texts.close) { dismiss() }
                    .keyboardShortcut(.cancelAction)
            }
        }
        .padding(16)
        .frame(width: 460, height: 420)
    }

    private func search() {
        let asked = text
        Task {
            if let result = await model.sheet.findCandidates(text: asked), asked == text {
                found = result
            }
        }
    }
}

/// LAPS or BitLocker: groups of rows; a secret stays masked until « Show », and « Copy »
/// empties the clipboard after a delay.
private struct SecretsTab: View {
    let model: ObjectSheetModel
    let sections: [SecretSection]?

    var body: some View {
        Form {
            if let sections {
                ForEach(Array(sections.enumerated()), id: \.offset) { index, section in
                    Section {
                        ForEach(Array(section.rows.enumerated()), id: \.offset) { _, row in
                            secretRow(row)
                        }
                    } header: {
                        HStack {
                            if let title = section.title { Text(title) }
                            Spacer()
                            if section.expire {
                                Button(model.expireButton.label) {
                                    model.expireLaps(UInt32(index))
                                }
                                .help(model.expireButton.help)
                            }
                        }
                    } footer: {
                        if let description = section.description { Text(description) }
                    }
                }
            } else {
                HStack(spacing: 6) {
                    ProgressView().controlSize(.small)
                    Text(model.texts.reading)
                }
            }
        }
        .formStyle(.grouped)
    }

    @ViewBuilder private func secretRow(_ row: SecretRow) -> some View {
        switch row {
        case .value(let title, let value):
            ValueRow(label: title, value: value)
        case .secret(let title, let id):
            let shown = model.revealed[id]
            LabeledContent(title) {
                HStack(spacing: 6) {
                    Text(shown ?? model.texts.hidden)
                        .monospaced()
                        .textSelection(.enabled)
                        .privacySensitive()
                    Button {
                        model.toggle(secret: id)
                    } label: {
                        Image(systemName: shown == nil ? "eye" : "eye.slash")
                    }
                    .buttonStyle(.borderless)
                    .help(shown == nil ? model.texts.show : model.texts.hide)
                    .accessibilityLabel(shown == nil ? model.texts.show : model.texts.hide)
                    Button {
                        model.copy(secret: id)
                    } label: {
                        Image(systemName: "doc.on.doc")
                    }
                    .buttonStyle(.borderless)
                    .help(model.texts.copy)
                    .accessibilityLabel(model.texts.copy)
                }
            }
        }
    }
}

// --- Closing with pending changes ----------------------------------------------------------

/// Asks before the window closes while changes are pending: the delegate of the window is
/// wrapped, everything else goes on to the delegate of SwiftUI. The close button shows the
/// mark of an edited document meanwhile.
private struct CloseGuard: NSViewRepresentable {
    let pending: Bool
    /// The changes were discarded after the question: the window closes.
    let closing: Bool
    let ask: () -> Void

    func makeCoordinator() -> Guard { Guard() }

    func makeNSView(context: Context) -> NSView {
        let view = NSView()
        DispatchQueue.main.async { context.coordinator.attach(to: view.window) }
        return view
    }

    func updateNSView(_ view: NSView, context: Context) {
        let coordinator = context.coordinator
        coordinator.pending = pending
        coordinator.ask = ask
        if coordinator.window == nil {
            DispatchQueue.main.async { coordinator.attach(to: view.window) }
        }
        coordinator.window?.isDocumentEdited = pending
        if closing, !pending, let window = coordinator.window {
            DispatchQueue.main.async { window.performClose(nil) }
        }
    }

    @MainActor
    final class Guard: NSObject, NSWindowDelegate {
        var pending = false
        var ask: () -> Void = {}
        weak var window: NSWindow?
        /// Read by the forwarding of AppKit, which is not isolated; set once, on the main
        /// thread, where AppKit also asks.
        nonisolated(unsafe) private weak var original: NSWindowDelegate?

        func attach(to window: NSWindow?) {
            guard let window, self.window == nil else { return }
            self.window = window
            original = window.delegate
            window.delegate = self
            window.isDocumentEdited = pending
        }

        func windowShouldClose(_ sender: NSWindow) -> Bool {
            if pending {
                ask()
                return false
            }
            return original?.windowShouldClose?(sender) ?? true
        }

        override func responds(to selector: Selector!) -> Bool {
            super.responds(to: selector) || (original?.responds(to: selector) ?? false)
        }

        override func forwardingTarget(for selector: Selector!) -> Any? {
            original?.responds(to: selector) == true ? original : super.forwardingTarget(for: selector)
        }
    }
}
