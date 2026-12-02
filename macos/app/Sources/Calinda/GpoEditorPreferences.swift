// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 René Onier

// The preferences in the content editor of a GPO: the items of a family (mapped drives,
// shortcuts, registry items, shared printers) in their order of processing, their gestures,
// the sheet of an item and the sheet of a targeting filter. The fields of a sheet come from
// the bridge as a list (identifier, label, kind, value, error): one sheet serves the four
// families, and every change goes back to the bridge, which says what to show again
// (`gpo_editor_preferences.rs`).

import CalindaBridge
import SwiftUI

struct PreferencesPage: View {
    let model: GpoEditorModel
    let title: String
    let subtitle: String
    let page: PreferencePageView
    @State private var selection: UInt32?
    @State private var buttons: PreferenceButtons?

    private var allowed: PreferenceButtons { buttons ?? page.buttons }

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            EditorPageHeading(title: title, subtitle: page.description)
                .padding([.horizontal, .top], 16)
            if !page.banner.isEmpty {
                Label(page.banner, systemImage: "exclamationmark.triangle.fill")
                    .foregroundStyle(.orange)
                    .fixedSize(horizontal: false, vertical: true)
                    .padding(.horizontal, 16)
            }
            gestures.padding(.horizontal, 16)
            if page.rows.isEmpty {
                ContentUnavailableView(t("No items. Ctrl+N adds one."), systemImage: "tray")
            } else {
                List(page.rows, id: \.index, selection: $selection) { row in
                    PreferenceLine(row: row).tag(row.index)
                }
                .contextMenu(forSelectionType: UInt32.self) { _ in
                } primaryAction: { indexes in
                    if let index = indexes.first { gesture(.edit, index) }
                }
                .onDeleteCommand { gesture(.delete, selection) }
                .accessibilityLabel(t("Items, in processing order"))
            }
        }
        .onAppear { selection = page.choose }
        .onChange(of: page) { _, page in
            buttons = nil
            selection = page.choose
        }
        .onChange(of: selection) { _, chosen in
            buttons = model.editor.preferenceSelect(chosen: chosen)
        }
    }

    private func gesture(_ gesture: PreferenceGesture, _ chosen: UInt32?) {
        model.preferenceGesture(gesture, chosen)
    }

    private var gestures: some View {
        HStack(spacing: 8) {
            Button(t("Add an item"), systemImage: "plus") { gesture(.add, selection) }
                .keyboardShortcut("n")
                .help(t("Add an item (Ctrl+N)"))
                .disabled(!allowed.add)
            Button(t("Edit the selected item"), systemImage: "pencil") { gesture(.edit, selection) }
                .help(t("Edit the selected item (Enter)"))
                .disabled(!allowed.edit)
            Button(t("Delete the selected item"), systemImage: "minus") { gesture(.delete, selection) }
                .help(t("Delete the selected item (Delete)"))
                .disabled(!allowed.delete)
            Button(t("Move the selected item up"), systemImage: "arrow.up") { gesture(.up, selection) }
                .keyboardShortcut(.upArrow, modifiers: .option)
                .help(t("Move up (Alt+Up)"))
                .disabled(!allowed.up)
            Button(t("Move the selected item down"), systemImage: "arrow.down") { gesture(.down, selection) }
                .keyboardShortcut(.downArrow, modifiers: .option)
                .help(t("Move down (Alt+Down)"))
                .disabled(!allowed.down)
            Spacer()
        }
        .labelStyle(.iconOnly)
    }
}

private struct PreferenceLine: View {
    let row: PreferenceRow

    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: 8) {
            VStack(alignment: .leading, spacing: 2) {
                HStack(spacing: 6) {
                    Text(row.title)
                    if !row.mark.isEmpty {
                        Text(row.mark).font(.caption).foregroundStyle(.tint)
                    }
                }
                if !row.subtitle.isEmpty {
                    Text(row.subtitle).font(.callout).foregroundStyle(.secondary)
                }
            }
            Spacer()
            Text(row.action).font(.callout).foregroundStyle(.secondary)
            if !row.alert.isEmpty {
                Image(systemName: "exclamationmark.triangle.fill")
                    .foregroundStyle(.orange)
                    .help(row.alert)
            }
        }
        .padding(.vertical, 2)
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(row.accessible)
    }
}

// --- The sheet of an item ------------------------------------------------------------------

/// A targeting dialog, for `sheet(item:)`.
private struct TargetBox: Identifiable {
    let dialog: TargetDialog
    var id: ObjectIdentifier { ObjectIdentifier(dialog) }
}

/// An item refused by the bridge: its alert.
private struct Rejection: Identifiable {
    let id = UUID()
    let title: String
    let message: String
}

struct PreferenceSheet: View {
    let model: GpoEditorModel
    let dialog: PreferenceDialog
    @State private var view: PreferenceDialogView?
    @State private var target: TargetBox?
    @State private var rejected: Rejection?
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        VStack(spacing: 0) {
            if let view {
                content(view)
            }
        }
        .frame(width: 600, height: 680)
        .onAppear { view = dialog.view() }
        .sheet(item: $target) { box in
            TargetSheet(dialog: box.dialog) { input in
                guard let shown = dialog.addTarget(target: box.dialog, input: input) else { return false }
                view = shown
                return true
            }
        }
        .alert(
            rejected?.title ?? "",
            isPresented: Binding(get: { rejected != nil }, set: { if !$0 { rejected = nil } }),
            presenting: rejected
        ) { _ in
            Button(t("Close"), role: .cancel) {}
        } message: { rejection in
            Text(rejection.message)
        }
    }

    @ViewBuilder private func content(_ view: PreferenceDialogView) -> some View {
        VStack(spacing: 2) {
            Text(view.title).font(.headline).accessibilityAddTraits(.isHeader)
            Text(view.subtitle).foregroundStyle(.secondary)
        }
        .padding(.top, 14)
        Form {
            ForEach(view.sections, id: \.title) { section in
                Section(section.title) {
                    ForEach(section.fields, id: \.id) { field in
                        PreferenceFieldControl(field: field) { change in
                            self.view = change(dialog)
                        }
                    }
                }
            }
            Section {
                if view.targets.isEmpty {
                    Text(view.noFilter).foregroundStyle(.secondary)
                }
                ForEach(view.targets, id: \.index) { target in
                    HStack {
                        VStack(alignment: .leading, spacing: 2) {
                            Text(target.text)
                            if !target.note.isEmpty {
                                Text(target.note).font(.caption).foregroundStyle(.secondary)
                            }
                        }
                        Spacer()
                        if target.removable {
                            Button {
                                self.view = dialog.removeFilter(index: target.index)
                            } label: {
                                Image(systemName: "minus.circle")
                            }
                            .buttonStyle(.borderless)
                            .help(view.removeFilter)
                            .accessibilityLabel(view.removeFilter)
                        }
                    }
                }
                Menu(t("Add a targeting filter")) {
                    let kinds: [PreferenceTargetKind] = [.group, .ou, .computer, .user]
                    ForEach(Array(zip(kinds, view.targetKinds).enumerated()), id: \.offset) { _, pair in
                        Button(pair.1) { target = TargetBox(dialog: dialog.newTarget(kind: pair.0)) }
                    }
                }
                .fixedSize()
            } header: {
                Text(view.targetingTitle)
            } footer: {
                Text(view.targetingDescription)
            }
        }
        .formStyle(.grouped)
        if !view.message.isEmpty {
            Text(view.message)
                .font(.callout)
                .foregroundStyle(.red)
                .fixedSize(horizontal: false, vertical: true)
                .padding(.horizontal, 16)
        }
        HStack {
            Spacer()
            Button(t("Cancel"), role: .cancel) { dismiss() }
                .keyboardShortcut(.cancelAction)
            Button(t("Continue")) {
                switch model.preferenceContinue(dialog) {
                case .done: dismiss()
                case .rejected(let title, let message): rejected = Rejection(title: title, message: message)
                case .refused: break
                }
            }
            .keyboardShortcut(.defaultAction)
            .disabled(!view.canContinue)
        }
        .padding(16)
    }
}

/// The control of a field of the sheet of an item, as its kind says; a change goes to the
/// bridge (`change`), which gives the view again.
private struct PreferenceFieldControl: View {
    let field: PreferenceField
    let change: ((PreferenceDialog) -> PreferenceDialogView) -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 2) {
            control
                .foregroundStyle(field.error ? Color.red : Color.primary)
            if !field.subtitle.isEmpty {
                Text(field.subtitle).font(.caption).foregroundStyle(.secondary)
            }
        }
    }

    @ViewBuilder private var control: some View {
        let id = field.id
        switch field.kind {
        case .text(let text):
            TextField(
                field.label,
                text: Binding(get: { text }, set: { value in change { $0.setText(id: id, text: value) } }))
        case .toggle(let on):
            Toggle(
                field.label,
                isOn: Binding(get: { on }, set: { value in change { $0.setOn(id: id, on: value) } }))
        case .choice(let labels, let rank):
            Picker(
                field.label,
                selection: Binding(get: { rank }, set: { value in change { $0.setRank(id: id, rank: value) } })
            ) {
                ForEach(Array(labels.enumerated()), id: \.offset) { offset, label in
                    Text(label).tag(UInt32(offset))
                }
            }
        case .lines(let text):
            LabeledContent(field.label) {
                TextEditor(
                    text: Binding(get: { text }, set: { value in change { $0.setText(id: id, text: value) } })
                )
                .font(.body.monospaced())
                .frame(minHeight: 80)
                .accessibilityLabel(field.label)
            }
        }
    }
}

// --- The sheet of a targeting filter -------------------------------------------------------

private struct TargetSheet: View {
    let dialog: TargetDialog
    /// The filter made: true if the item took it.
    let add: (TargetInputView) -> Bool
    @State private var view: TargetDialogView?
    @State private var query = ""
    @State private var found: TargetCandidates?
    @State private var chosen: String?
    @State private var computer = ""
    @State private var dns = false
    @State private var not = false
    @State private var or = false
    @State private var forComputer = false
    @State private var direct = false
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        VStack(spacing: 0) {
            if let view {
                content(view)
            }
        }
        .frame(width: 520, height: 560)
        .onAppear {
            let shown = dialog.view()
            view = shown
            forComputer = shown.forComputer
        }
    }

    @ViewBuilder private func content(_ view: TargetDialogView) -> some View {
        VStack(spacing: 2) {
            Text(t("Targeting filter")).font(.headline).accessibilityAddTraits(.isHeader)
            Text(view.title).foregroundStyle(.secondary)
        }
        .padding(.top, 14)
        Form {
            if view.typed {
                Section(t("Computer name")) {
                    TextField(t("Name"), text: $computer)
                    Toggle(t("Fully qualified DNS name (otherwise NetBIOS name)"), isOn: $dns)
                }
            } else {
                Section(t("Choose from the directory")) {
                    TextField(t("Search the directory"), text: $query)
                        .autocorrectionDisabled()
                        .task(id: query) {
                            try? await Task.sleep(for: .milliseconds(300))
                            guard !Task.isCancelled else { return }
                            if let answer = await dialog.search(text: query) { found = answer }
                        }
                    if let found {
                        ForEach(Array(found.rows.enumerated()), id: \.offset) { offset, name in
                            Button(name) { chosen = dialog.choose(index: UInt32(offset)) }
                                .buttonStyle(.plain)
                        }
                        if !found.count.isEmpty {
                            Text(found.count).font(.callout).foregroundStyle(.secondary)
                        }
                    }
                    LabeledContent(t("Chosen")) {
                        Text(chosen ?? t("Nothing yet")).foregroundStyle(.secondary)
                    }
                }
            }
            Section {
                Toggle(t("Is not (negation)"), isOn: $not)
                Toggle(t("Combined with the previous filter by OR (otherwise AND)"), isOn: $or)
                if view.forComputerVisible {
                    Toggle(t("Evaluate for the computer (otherwise for the user)"), isOn: $forComputer)
                }
                if view.directVisible {
                    Toggle(t("Direct member of the OU only"), isOn: $direct)
                }
            }
        }
        .formStyle(.grouped)
        HStack {
            Spacer()
            Button(t("Cancel"), role: .cancel) { dismiss() }
                .keyboardShortcut(.cancelAction)
            Button(t("Continue")) {
                let input = TargetInputView(
                    computer: computer, dns: dns, not: not, or: or, forComputer: forComputer,
                    direct: direct)
                if add(input) { dismiss() }
            }
            .keyboardShortcut(.defaultAction)
            .disabled(!dialog.canContinue(computer: computer))
        }
        .padding(16)
    }
}
