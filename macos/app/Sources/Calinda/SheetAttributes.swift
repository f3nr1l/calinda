// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 René Onier

// The « Attributes » tab of the sheet: every attribute of the object, filtered by name,
// « Set » and « Editable », in a table; a double click opens the values of one attribute in
// a sheet (one field, or the list with « Add » and the remove buttons); « Auxiliary
// Classes… » ticks the classes the schema offers. What is confirmed goes into the draft of
// the sheet (`AttributeTab`, in the bridge), applied with « Apply… » after the preview.

import CalindaBridge
import SwiftUI

/// The values of one attribute while their dialog is open.
@MainActor
@Observable
final class AttributeValuesState: Identifiable {
    let id = UUID()
    let dialog: AttributeDialog
    var value: String
    var addition = ""
    private(set) var values: AttributeValues
    private(set) var problem: String?
    private(set) var refusal: String?

    init(_ dialog: AttributeDialog) {
        self.dialog = dialog
        value = dialog.initial
        values = dialog.values
    }

    func typed(_ tab: AttributeTab, _ text: String) {
        value = text
        problem = tab.checkValue(text: text)
    }

    func add(_ tab: AttributeTab) {
        guard let added = tab.addValue(text: addition) else { return }
        problem = added.problem
        values = added.values
        if added.problem == nil { addition = "" }
    }

    func remove(_ tab: AttributeTab, at index: Int) {
        guard let rows = tab.removeValue(index: UInt32(index)) else { return }
        values = rows
    }

    func refused(_ message: String) {
        refusal = message
    }
}

/// The auxiliary classes while their dialog is open.
@MainActor
@Observable
final class AuxiliaryClassesState: Identifiable {
    let id = UUID()
    let classes: AuxiliaryClasses
    private(set) var chosen: Set<String>
    private(set) var change = ClassesChange(confirmable: false, message: "")
    private(set) var refusal: String?

    init(_ classes: AuxiliaryClasses) {
        self.classes = classes
        chosen = Set(classes.rows.filter(\.ticked).map(\.name))
    }

    func tick(_ tab: AttributeTab, _ name: String, _ on: Bool) {
        if on { chosen.insert(name) } else { chosen.remove(name) }
        change = tab.classesChange(chosen: Array(chosen)) ?? change
    }

    func refused(_ message: String) {
        refusal = message
    }
}

@MainActor
@Observable
final class AttributesModel {
    let tab: AttributeTab
    /// Gives the bar of the sheet after a change kept.
    @ObservationIgnored var kept: (SheetBar) -> Void = { _ in }
    private(set) var rows: AttributeRows?
    private(set) var failure: String?
    private(set) var reading = false
    var search = "" { didSet { filterChanged() } }
    var filled = false { didSet { filterChanged() } }
    var editableOnly = false { didSet { filterChanged() } }
    var selection = Set<String>()
    var values: AttributeValuesState?
    var classes: AuxiliaryClassesState?
    /// The tab is the one shown.
    private var visible = false

    init(tab: AttributeTab) {
        self.tab = tab
    }

    private var filter: AttributeFilter {
        AttributeFilter(
            search: search, filled: filled, editable: editableOnly, chosen: selection.first)
    }

    /// The tab is shown (true) or another is.
    func shown(_ visible: Bool) {
        self.visible = visible
        if visible { refresh() }
    }

    func refresh() {
        guard visible else { return }
        if rows == nil, failure == nil { reading = true }
        Task { [self] in
            let listing = await tab.refresh(filter: filter)
            reading = false
            switch listing {
            case .rows(let rows): show(rows)
            case .failed(let message):
                failure = message
                rows = nil
            case .unchanged: break
            }
        }
    }

    private func show(_ rows: AttributeRows) {
        failure = nil
        self.rows = rows
        if let index = rows.selected {
            selection = [rows.rows[Int(index)].name]
        } else {
            selection = []
        }
    }

    private func filterChanged() {
        guard rows != nil else { return }
        show(tab.filter(filter: filter))
    }

    /// The draft of the sheet changed: the rows are redone if the tab is shown.
    func draftChanged() {
        tab.draftChanged()
        refresh()
    }

    /// The sheet was read again.
    func invalidate() {
        tab.invalidate()
        rows = nil
        failure = nil
        values = nil
        classes = nil
        refresh()
    }

    func open(_ name: String) {
        guard let dialog = tab.openValues(name: name) else { return }
        values = AttributeValuesState(dialog)
    }

    func confirmValues() {
        guard let state = values, let answer = tab.confirmValues(value: state.value) else { return }
        switch answer {
        case .kept(let bar):
            values = nil
            kept(bar)
        case .refused(let message):
            state.refused(message)
        }
    }

    func closeValues() {
        tab.closeValues()
        values = nil
    }

    func openClasses() {
        guard let offered = tab.openClasses() else { return }
        classes = AuxiliaryClassesState(offered)
    }

    func confirmClasses() {
        guard let state = classes, let answer = tab.confirmClasses(chosen: Array(state.chosen))
        else { return }
        switch answer {
        case .kept(let bar):
            classes = nil
            kept(bar)
        case .refused(let message):
            state.refused(message)
        }
    }

    func closeClasses() {
        tab.closeClasses()
        classes = nil
    }
}

// --- Views ---------------------------------------------------------------------------------

struct AttributesTab: View {
    @Bindable var model: AttributesModel
    /// The door of the window of the sheet, which the dialogs cover.
    let door: WriteDoor

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack {
                TextField(t("Search for an attribute"), text: $model.search)
                    .textFieldStyle(.roundedBorder)
                    .help(t("Search for an attribute by name"))
                Toggle(t("Set"), isOn: $model.filled)
                    .toggleStyle(.button)
                    .help(t("Only attributes that have a value"))
                Toggle(t("Editable"), isOn: $model.editableOnly)
                    .toggleStyle(.button)
                    .help(t("Only attributes that this account can edit here"))
                Button(t("Auxiliary Classes…"), action: model.openClasses)
                    .help(t("Add or remove an auxiliary class (objectClass) and the attributes it brings"))
                    .disabled(!(model.rows?.classesEditable ?? false))
            }
            content
            if let rows = model.rows {
                Text(rows.count).font(.caption).foregroundStyle(.secondary)
            }
        }
        .padding(8)
        .doorSheet(item: $model.values, over: door) { state in
            AttributeValuesSheet(model: model, state: state)
        }
        .doorSheet(item: $model.classes, over: door) { state in
            AuxiliaryClassesSheet(model: model, state: state)
        }
    }

    @ViewBuilder private var content: some View {
        if let failure = model.failure {
            ContentUnavailableView(
                t("Cannot read"), systemImage: "exclamationmark.triangle",
                description: Text(failure))
        } else if let rows = model.rows {
            if rows.rows.isEmpty {
                ContentUnavailableView(t("No matching attribute"), systemImage: "magnifyingglass")
            } else {
                PlainTable(
                    columns: [
                        .init(title: t("Attribute"), width: 180), .init(title: t("Value"), width: 240),
                        .init(title: t("Type"), width: 130), .init(title: t("Status"), width: 80),
                    ],
                    lines: rows.rows.map {
                        PlainTable.Line(
                            key: $0.name, cells: [$0.name, $0.summary, $0.kind, $0.state],
                            marked: $0.modified, dimmed: $0.reason != nil)
                    },
                    selection: $model.selection,
                    accessibilityLabel: t("Object attributes"),
                    open: model.open)
            }
        } else {
            VStack(spacing: 8) {
                ProgressView()
                Text(t("Reading attributes and schema…")).foregroundStyle(.secondary)
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
        }
    }
}

private struct AttributeValuesSheet: View {
    let model: AttributesModel
    @Bindable var state: AttributeValuesState

    var body: some View {
        let dialog = state.dialog
        VStack(alignment: .leading, spacing: 10) {
            Text(dialog.title).font(.headline).textSelection(.enabled)
            LabeledContent(t("Syntax"), value: dialog.description)
            if let reason = dialog.reason {
                LabeledContent(t("Read-only"), value: reason)
            }
            if dialog.single {
                TextField(
                    t("Value (empty: clear the attribute)"),
                    text: Binding(get: { state.value }, set: { state.typed(model.tab, $0) }))
                    .textFieldStyle(.roundedBorder)
                    .accessibilityLabel(t("Value"))
            } else {
                Text(t("Values")).font(.subheadline)
                List {
                    ForEach(Array(state.values.rows.enumerated()), id: \.offset) { index, row in
                        HStack {
                            Text(row.text)
                                .textSelection(.enabled)
                                .foregroundStyle(row.toAdd ? Color.orange : Color.primary)
                            Spacer()
                            if let label = row.removeLabel {
                                Button {
                                    state.remove(model.tab, at: index)
                                } label: {
                                    Image(systemName: "minus.circle")
                                }
                                .buttonStyle(.borderless)
                                .accessibilityLabel(label)
                            }
                        }
                    }
                }
                .frame(minHeight: 140)
                .accessibilityLabel(t("Attribute values"))
                Text(state.values.count).font(.caption).foregroundStyle(.secondary)
                if dialog.addable {
                    HStack {
                        TextField(t("Add a value"), text: $state.addition)
                            .textFieldStyle(.roundedBorder)
                            .onSubmit { state.add(model.tab) }
                        Button(t("Add")) { state.add(model.tab) }
                            .disabled(state.addition.trimmingCharacters(in: .whitespaces).isEmpty)
                    }
                }
            }
            if let problem = state.problem {
                Label(problem, systemImage: "exclamationmark.circle")
                    .font(.caption).foregroundStyle(.red)
            } else if !dialog.help.isEmpty {
                Text(dialog.help).font(.caption).foregroundStyle(.secondary)
            }
            if let refusal = state.refusal {
                Label(refusal, systemImage: "exclamationmark.triangle")
                    .font(.callout).foregroundStyle(.red)
            }
            HStack {
                Spacer()
                if dialog.editable {
                    Button(t("Cancel"), role: .cancel, action: model.closeValues)
                        .keyboardShortcut(.cancelAction)
                    Button(t("Confirm"), action: model.confirmValues)
                        .keyboardShortcut(.defaultAction)
                        .help(t("Keep the change in the properties; it is applied with “Apply…”, after the preview"))
                        .disabled(!model.tab.valuesConfirmable(value: state.value, addition: state.addition))
                } else {
                    Button(t("Close"), action: model.closeValues)
                        .keyboardShortcut(.defaultAction)
                }
            }
        }
        .padding(18)
        .frame(minWidth: 460, idealWidth: 520)
    }
}

private struct AuxiliaryClassesSheet: View {
    let model: AttributesModel
    let state: AuxiliaryClassesState

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text(t("Auxiliary Classes")).font(.headline)
            Text(t("Offered by the schema for the class of the object and its parents (auxiliaryClass, systemAuxiliaryClass). The attributes of an added class are then filled in the editor, before applying."))
                .font(.callout).foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
            List {
                if state.classes.rows.isEmpty {
                    Text(state.classes.empty).foregroundStyle(.secondary)
                }
                ForEach(state.classes.rows, id: \.name) { row in
                    Toggle(
                        isOn: Binding(
                            get: { state.chosen.contains(row.name) },
                            set: { state.tick(model.tab, row.name, $0) })
                    ) {
                        VStack(alignment: .leading, spacing: 2) {
                            Text(row.name)
                            Text(row.details).font(.caption).foregroundStyle(.secondary)
                        }
                    }
                    .disabled(!row.changeable)
                }
            }
            .frame(minHeight: 220)
            .accessibilityLabel(t("Auxiliary Classes"))
            if !state.change.message.isEmpty {
                Text(state.change.message).font(.callout)
            }
            if let refusal = state.refusal {
                Label(refusal, systemImage: "exclamationmark.triangle")
                    .font(.callout).foregroundStyle(.red)
            }
            HStack {
                Spacer()
                Button(t("Cancel"), role: .cancel, action: model.closeClasses)
                    .keyboardShortcut(.cancelAction)
                Button(t("Confirm"), action: model.confirmClasses)
                    .keyboardShortcut(.defaultAction)
                    .help(t("Keep the change in the properties; it is applied with “Apply…”, after the preview"))
                    .disabled(!state.change.confirmable)
            }
        }
        .padding(18)
        .frame(minWidth: 480, idealWidth: 540, minHeight: 420)
    }
}
