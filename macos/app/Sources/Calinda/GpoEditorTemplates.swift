// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 René Onier

// The administrative templates in the content editor of a GPO: the list of a category (its
// subcategories, then its policies) in a native table with its search and its « configured
// only » filter, the sheet of a policy (state and options), and the raw entries of a
// `Registry.pol` with their dialog. What each row says, what a sheet accepts and what goes in
// the draft is decided by the bridge (`GpoContentEditor`, `PolicySheet`, `RawEntryDialog`).

import AppKit
import CalindaBridge
import SwiftUI

extension PolicyRowKind {
    var symbol: String {
        switch self {
        case .folder: "folder"
        case .notConfigured: "doc.text"
        case .enabled: "checkmark.circle.fill"
        case .disabled: "nosign"
        case .undetermined: "questionmark.circle"
        }
    }

    var tint: Color {
        switch self {
        case .folder, .notConfigured: .secondary
        case .enabled: .green
        case .disabled: .red
        case .undetermined: .orange
        }
    }
}

// --- The page ------------------------------------------------------------------------------

struct TemplatesPage: View {
    let model: GpoEditorModel
    let title: String
    let subtitle: String
    let searchVisible: Bool
    let content: TemplatesContent

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            EditorPageHeading(title: title, subtitle: subtitle)
                .padding([.horizontal, .top], 16)
            if searchVisible {
                HStack(spacing: 12) {
                    EditorSearchField(
                        text: Binding(get: { model.search }, set: model.setSearch),
                        placeholder: t("Search for a policy (title, explanation, key)"),
                        focusRequest: model.searchFocusRequest)
                    Toggle(
                        t("Configured only"),
                        isOn: Binding(get: { model.configuredOnly }, set: model.setConfiguredOnly)
                    )
                    .toggleStyle(.checkbox)
                    .keyboardShortcut("f", modifiers: [.command, .shift])
                    .help(t("Show only enabled or disabled settings (Ctrl+Shift+F)"))
                }
                .padding(.horizontal, 16)
            }
            switch content {
            case .waiting(let text):
                VStack(spacing: 8) {
                    ProgressView()
                    Text(text).foregroundStyle(.secondary)
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            case .absent(let title, let text):
                ContentUnavailableView(title, systemImage: "folder.badge.questionmark", description: Text(text))
            case .list(let rows, let emptyTitle, let emptyText):
                if rows.isEmpty {
                    ContentUnavailableView(emptyTitle, systemImage: "doc.text.magnifyingglass", description: Text(emptyText))
                } else {
                    PolicyTable(model: model, rows: rows)
                }
            case .entries(let entries):
                RawEntriesList(model: model, entries: entries)
            }
        }
    }
}

/// The subcategories and the policies of the node chosen, in a native table: double click or
/// Return opens a row.
private struct PolicyTable: View {
    let model: GpoEditorModel
    let rows: [PolicyRow]
    @State private var selection: UInt32?

    var body: some View {
        Table(rows, selection: $selection) {
            TableColumn(t("Policy")) { row in
                HStack(spacing: 6) {
                    Image(systemName: row.kind.symbol)
                        .foregroundStyle(row.kind.tint)
                        .frame(width: 16)
                        .accessibilityHidden(true)
                    Text(row.title).lineLimit(1)
                    if row.changed {
                        Image(systemName: "pencil.circle.fill")
                            .foregroundStyle(.tint)
                            .help(t("Changed, not saved yet"))
                            .accessibilityHidden(true)
                    }
                }
                .accessibilityElement(children: .ignore)
                .accessibilityLabel(row.accessible)
            }
            TableColumn(t("State")) { row in
                Text(row.subtitle).foregroundStyle(.secondary).lineLimit(1)
                    .accessibilityHidden(true)
            }
            .width(min: 120, ideal: 260)
        }
        .contextMenu(forSelectionType: UInt32.self) { _ in
        } primaryAction: { indexes in
            if let index = indexes.first { model.openPolicyRow(index) }
        }
        .accessibilityLabel(t("Folders and policies"))
    }
}

extension PolicyRow: Identifiable {
    public var id: UInt32 { index }
}

extension RawEntryRow: Identifiable {
    public var id: UInt32 { index }
}

/// The search field of a page, native, which takes the focus at Cmd+F.
struct EditorSearchField: NSViewRepresentable {
    @Binding var text: String
    let placeholder: String
    /// Changes when the focus is asked.
    let focusRequest: Int

    func makeCoordinator() -> Coordinator { Coordinator(text: $text) }

    func makeNSView(context: Context) -> NSSearchField {
        let field = NSSearchField()
        field.placeholderString = placeholder
        field.setAccessibilityLabel(placeholder)
        field.delegate = context.coordinator
        field.stringValue = text
        context.coordinator.lastRequest = focusRequest
        return field
    }

    func updateNSView(_ field: NSSearchField, context: Context) {
        context.coordinator.text = $text
        if field.stringValue != text { field.stringValue = text }
        if context.coordinator.lastRequest != focusRequest {
            context.coordinator.lastRequest = focusRequest
            DispatchQueue.main.async { field.window?.makeFirstResponder(field) }
        }
    }

    @MainActor
    final class Coordinator: NSObject, NSSearchFieldDelegate {
        var text: Binding<String>
        var lastRequest = 0

        init(text: Binding<String>) {
            self.text = text
        }

        func controlTextDidChange(_ notification: Notification) {
            guard let field = notification.object as? NSSearchField else { return }
            text.wrappedValue = field.stringValue
        }
    }
}

// --- Raw entries ---------------------------------------------------------------------------

/// The raw entries of a part: double click edits, Delete removes in the draft, « Add a
/// registry entry » (Cmd+N) opens the dialog.
private struct RawEntriesList: View {
    let model: GpoEditorModel
    let entries: RawEntriesView
    @State private var selection: UInt32?

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(alignment: .firstTextBaseline) {
                VStack(alignment: .leading, spacing: 2) {
                    Text(entries.title).font(.headline)
                    Text(entries.description)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
                Spacer()
                Button(t("Add a registry entry"), systemImage: "plus") { model.rawEntry(nil) }
                    .keyboardShortcut("n")
                    .help(t("Add an entry (Ctrl+N)"))
                    .disabled(!entries.writable)
            }
            .padding(.horizontal, 16)
            if entries.rows.isEmpty {
                ContentUnavailableView(
                    entries.emptyTitle, systemImage: "doc.plaintext",
                    description: Text(entries.emptySubtitle))
            } else {
                List(entries.rows, selection: $selection) { row in
                    RawEntryLine(model: model, entries: entries, row: row)
                        .tag(row.index)
                }
                .contextMenu(forSelectionType: UInt32.self) { _ in
                } primaryAction: { indexes in
                    if let index = indexes.first,
                        entries.rows.first(where: { $0.index == index })?.editable == true
                    {
                        model.rawEntry(index)
                    }
                }
                .onDeleteCommand {
                    if let selection, entries.writable { model.removeRawEntry(selection) }
                }
                .accessibilityLabel(t("Registry entries"))
            }
        }
    }
}

private struct RawEntryLine: View {
    let model: GpoEditorModel
    let entries: RawEntriesView
    let row: RawEntryRow

    var body: some View {
        HStack(spacing: 8) {
            VStack(alignment: .leading, spacing: 2) {
                Text(row.name).lineLimit(1)
                Text(row.detail)
                    .font(.callout.monospaced())
                    .foregroundStyle(.secondary)
                    .lineLimit(2)
            }
            Spacer()
            if row.typed {
                Image(systemName: "pencil.circle.fill")
                    .foregroundStyle(.tint)
                    .help(entries.typedTooltip)
                    .accessibilityLabel(entries.typedDescription)
            }
            if entries.writable {
                Button {
                    model.removeRawEntry(row.index)
                } label: {
                    Image(systemName: "minus.circle")
                }
                .buttonStyle(.borderless)
                .help(entries.removeTooltip)
                .accessibilityLabel(row.removeLabel)
            }
        }
        .padding(.vertical, 2)
        .accessibilityElement(children: .contain)
    }
}

// --- The sheet of a policy -----------------------------------------------------------------

struct PolicyDialog: View {
    let model: GpoEditorModel
    let sheet: PolicySheet
    @State private var view: PolicySheetView?
    @State private var state: PolicyState?
    @State private var inputs: [FieldValue] = []
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            if let view {
                content(view)
            }
        }
        .padding(20)
        .frame(width: 640, height: 620)
        .onAppear {
            let shown = sheet.view()
            view = shown
            state = shown.state
            inputs = shown.items.compactMap { item in
                guard case .field(_, let field) = item else { return nil }
                return Self.input(field)
            }
        }
    }

    /// The input a field starts with.
    private static func input(_ field: FieldView) -> FieldValue {
        switch field {
        case .toggle(let on): .toggle(on: on)
        case .number(let minimum, let maximum, _, let value):
            .number(value: value ?? min(max(0, minimum), maximum))
        case .text(let text, _): .text(text: text)
        case .choice(_, let selected): .choice(rank: selected)
        case .lines(_, let text): .lines(text: text)
        }
    }

    @ViewBuilder private func content(_ view: PolicySheetView) -> some View {
        let check = sheet.check(state: state, inputs: inputs)
        VStack(alignment: .leading, spacing: 2) {
            Text(view.title).font(.title3.bold()).fixedSize(horizontal: false, vertical: true)
            Text(view.subtitle).foregroundStyle(.secondary).lineLimit(2)
        }
        .accessibilityElement(children: .combine)
        Form {
            Section(t("Status")) {
                Picker(t("Status"), selection: $state) {
                    Text(t("Not Configured")).tag(PolicyState?.some(.notConfigured))
                    Text(t("Enabled")).tag(PolicyState?.some(.enabled))
                    Text(t("Disabled")).tag(PolicyState?.some(.disabled))
                }
                .pickerStyle(.radioGroup)
                .labelsHidden()
                Text(view.description)
                    .font(.callout)
                    .foregroundStyle(view.refusal == nil ? Color.secondary : Color.red)
                    .fixedSize(horizontal: false, vertical: true)
            }
            if view.hasOptions {
                Section(t("Options")) {
                    options(view, check)
                    if let description = check.description {
                        Text(description)
                            .font(.callout)
                            .foregroundStyle(.red)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                }
                .disabled(!check.optionsSensitive)
            }
            Section(t("Help")) {
                Text(view.help)
                    .textSelection(.enabled)
                    .fixedSize(horizontal: false, vertical: true)
                    .accessibilityLabel(t("Policy explanation"))
            }
            Section(t("Information")) {
                LabeledContent(t("Supported on"), value: view.supported)
                LabeledContent(t("Registry")) {
                    Text(view.registry).textSelection(.enabled).font(.callout.monospaced())
                }
                LabeledContent(t("Template"), value: view.file)
            }
        }
        .formStyle(.grouped)
        HStack {
            Spacer()
            Button(t("Cancel"), role: .cancel) { dismiss() }
                .keyboardShortcut(.cancelAction)
            Button(t("Apply")) {
                if model.applyPolicy(sheet, state, inputs) { dismiss() }
            }
            .keyboardShortcut(.return, modifiers: .command)
            .help(t("Add this setting to the changes to save (Ctrl+Enter)"))
            .disabled(!check.canApply)
        }
    }

    @ViewBuilder private func options(_ view: PolicySheetView, _ check: PolicyCheckView) -> some View {
        let fields = view.items.enumerated().map { ($0.offset, $0.element) }
        ForEach(fields, id: \.0) { offset, item in
            switch item {
            case .note(let text):
                Text(text).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            case .field(let title, let field):
                let rank = fieldRank(view, offset)
                FieldControl(
                    title: title, field: field,
                    value: Binding(
                        get: { rank < inputs.count ? inputs[rank] : Self.input(field) },
                        set: { if rank < inputs.count { inputs[rank] = $0 } }),
                    error: rank < check.errors.count ? check.errors[rank] : nil)
            }
        }
    }

    /// The rank among the fields of the item at `offset`.
    private func fieldRank(_ view: PolicySheetView, _ offset: Int) -> Int {
        view.items.prefix(offset).filter {
            if case .field = $0 { return true }
            return false
        }.count
    }
}

/// The control of an option, as its kind says.
private struct FieldControl: View {
    let title: String
    let field: FieldView
    @Binding var value: FieldValue
    let error: String?

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            control
            if let error {
                Text(error).font(.caption).foregroundStyle(.red)
            }
        }
    }

    @ViewBuilder private var control: some View {
        switch field {
        case .toggle:
            Toggle(
                title,
                isOn: Binding(
                    get: { if case .toggle(let on) = value { on } else { false } },
                    set: { value = .toggle(on: $0) }))
        case .number(let minimum, let maximum, let step, _):
            let number = Binding<Int64>(
                get: { if case .number(let n) = value { n } else { minimum } },
                set: { value = .number(value: $0) })
            LabeledContent(title) {
                HStack(spacing: 4) {
                    TextField(title, value: number, format: .number)
                        .labelsHidden()
                        .frame(width: 120)
                        .multilineTextAlignment(.trailing)
                    Stepper(
                        title, value: number, in: minimum...max(minimum, maximum),
                        step: Int(clamping: max(1, step)))
                        .labelsHidden()
                }
            }
        case .text(_, let suggestions):
            let text = Binding<String>(
                get: { if case .text(let t) = value { t } else { "" } },
                set: { value = .text(text: $0) })
            LabeledContent(title) {
                HStack(spacing: 4) {
                    TextField(title, text: text).labelsHidden()
                    if !suggestions.isEmpty {
                        Menu {
                            ForEach(suggestions, id: \.self) { s in
                                Button(s) { text.wrappedValue = s }
                            }
                        } label: {
                            Image(systemName: "chevron.down")
                        }
                        .menuStyle(.borderlessButton)
                        .fixedSize()
                        .accessibilityLabel(title)
                    }
                }
            }
        case .choice(let labels, _):
            Picker(
                title,
                selection: Binding<UInt32?>(
                    get: { if case .choice(let r) = value { r } else { nil } },
                    set: { value = .choice(rank: $0) })
            ) {
                ForEach(Array(labels.enumerated()), id: \.offset) { offset, label in
                    Text(label).tag(UInt32?.some(UInt32(offset)))
                }
            }
        case .lines(let hint, _):
            VStack(alignment: .leading, spacing: 4) {
                Text(title)
                TextEditor(
                    text: Binding(
                        get: { if case .lines(let t) = value { t } else { "" } },
                        set: { value = .lines(text: $0) })
                )
                .font(.body.monospaced())
                .frame(minHeight: 80)
                .accessibilityLabel(title)
                Text(hint).font(.caption).foregroundStyle(.secondary)
            }
        }
    }
}

// --- The dialog of a raw entry -------------------------------------------------------------

struct RawEntrySheet: View {
    let model: GpoEditorModel
    let dialog: RawEntryDialog
    @State private var start: RawDialogStart?
    @State private var partRank: UInt32 = 0
    @State private var actionRank: UInt32 = 0
    @State private var key = ""
    @State private var name = ""
    @State private var typeRank: UInt32 = 0
    @State private var data = ""
    @State private var decimal = true
    @Environment(\.dismiss) private var dismiss
    @FocusState private var keyFocused: Bool

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            if let start {
                content(start)
            }
        }
        .padding(20)
        .frame(width: 560)
        .onAppear {
            let shown = dialog.start()
            start = shown
            partRank = shown.partRank
            actionRank = shown.actionRank
            key = shown.key
            name = shown.name
            typeRank = shown.typeRank
            data = shown.data
            decimal = shown.decimal
            keyFocused = true
        }
    }

    /// What the controls hold.
    private var input: RawEntryInput {
        RawEntryInput(
            partRank: partRank, actionRank: actionRank, key: key, name: name, typeRank: typeRank,
            data: data, decimal: decimal)
    }

    @ViewBuilder private func content(_ start: RawDialogStart) -> some View {
        let check = dialog.check(input: input)
        Text(start.title).font(.title2.bold())
        Text(
            t(
                "Give the key without the hive, which the part sets. Without a name, the value set is the key's default value."
            )
        )
        .foregroundStyle(.secondary)
        .fixedSize(horizontal: false, vertical: true)
        Form {
            Picker(t("Part"), selection: $partRank) {
                ForEach(Array(start.parts.enumerated()), id: \.offset) { offset, label in
                    Text(label).tag(UInt32(offset))
                }
            }
            .disabled(start.partLocked)
            .foregroundStyle(check.partError ? Color.red : Color.primary)
            Picker(t("Action"), selection: $actionRank) {
                ForEach(Array(start.actions.enumerated()), id: \.offset) { offset, label in
                    Text(label).tag(UInt32(offset))
                }
            }
            TextField(t("Key"), text: $key)
                .focused($keyFocused)
                .foregroundStyle(check.keyError ? Color.red : Color.primary)
            if check.nameVisible {
                TextField(t("Value name"), text: $name)
                    .foregroundStyle(check.nameError ? Color.red : Color.primary)
            }
            if check.typeVisible {
                Picker(t("Type"), selection: $typeRank) {
                    ForEach(Array(start.types.enumerated()), id: \.offset) { offset, label in
                        Text(label).tag(UInt32(offset))
                    }
                }
            }
            if check.dataVisible {
                TextField(t("Data"), text: $data)
                    .foregroundStyle(check.dataError ? Color.red : Color.primary)
            }
            if check.decimalVisible {
                Toggle(
                    t("Decimal (otherwise hexadecimal)"),
                    isOn: Binding(
                        get: { decimal },
                        set: { wanted in
                            data = dialog.convert(text: data, decimal: wanted)
                            decimal = wanted
                        }))
            }
            if check.multipleVisible {
                LabeledContent(t("Data")) {
                    VStack(alignment: .leading, spacing: 4) {
                        TextEditor(text: $data)
                            .font(.body.monospaced())
                            .frame(minHeight: 90)
                            .accessibilityLabel(t("Value data, one string per line"))
                        Text(t("One string per line.")).font(.caption).foregroundStyle(.secondary)
                    }
                }
            }
        }
        .formStyle(.grouped)
        if !check.message.isEmpty {
            Text(check.message)
                .font(.callout)
                .foregroundStyle(.red)
                .fixedSize(horizontal: false, vertical: true)
        }
        HStack {
            Spacer()
            Button(t("Cancel"), role: .cancel) { dismiss() }
                .keyboardShortcut(.cancelAction)
            Button(t("Apply")) {
                if model.putRawEntry(dialog, input) { dismiss() }
            }
            .keyboardShortcut(.return, modifiers: .command)
            .help(t("Put the entry in the draft (Ctrl+Enter)"))
            .disabled(!check.canApply)
        }
    }
}
