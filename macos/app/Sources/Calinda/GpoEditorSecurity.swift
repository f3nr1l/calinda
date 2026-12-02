// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 René Onier

// The security settings in the content editor of a GPO: the account policies (password,
// lockout) with their banner, the user rights with their filter, the restricted groups; the
// sheet of an account setting and the sheet of the accounts and groups of a right or of a
// restricted group. What each row says, what a sheet accepts and what goes in the draft is
// decided by the bridge (`gpo_editor_security.rs`); the search of a group or an account is
// the common one (`PrincipalPicker`).

import CalindaBridge
import SwiftUI

struct GpoSecurityPage: View {
    let model: GpoEditorModel
    let title: String
    let subtitle: String
    let page: SecurityPageView

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            EditorPageHeading(title: title, subtitle: subtitle)
                .padding([.horizontal, .top], 16)
            switch page {
            case .reading(let text):
                VStack(spacing: 8) {
                    ProgressView()
                    Text(text).foregroundStyle(.secondary)
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            case .unreadable(let title, let text):
                ContentUnavailableView(title, systemImage: "exclamationmark.triangle", description: Text(text))
            case .accounts(let banner, let state, let settings, let psos):
                AccountsPage(model: model, banner: banner, state: state, settings: settings, psos: psos)
            case .rights(let warning, let sensitiveText, let rows):
                RightsPage(model: model, warning: warning, sensitiveText: sensitiveText, rows: rows)
            case .groups(
                let warning, let noneTitle, let noneText, let membersLabel, let memberOfLabel,
                let removeLabel, let rows):
                GroupsPage(
                    model: model, warning: warning, noneTitle: noneTitle, noneText: noneText,
                    membersLabel: membersLabel, memberOfLabel: memberOfLabel,
                    removeLabel: removeLabel, rows: rows)
            }
        }
    }
}

/// A text of warning or information above a list.
private struct PageNotice: View {
    let text: String
    var alert = false

    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: 8) {
            Image(systemName: alert ? "exclamationmark.triangle.fill" : "info.circle")
                .foregroundStyle(alert ? Color.orange : Color.secondary)
                .accessibilityHidden(true)
            Text(text).fixedSize(horizontal: false, vertical: true)
        }
        .font(.callout)
        .accessibilityElement(children: .combine)
    }
}

// --- Account policies ----------------------------------------------------------------------

private struct AccountsPage: View {
    let model: GpoEditorModel
    let banner: SecurityBanner
    let state: String
    let settings: [SecuritySettingRow]
    let psos: [PsoRow]

    var body: some View {
        Form {
            Section {
                VStack(alignment: .leading, spacing: 4) {
                    Text(banner.title).font(.headline)
                    PageNotice(text: banner.text, alert: banner.alert)
                }
                Text(state).font(.callout).foregroundStyle(.secondary)
            }
            Section {
                ForEach(settings, id: \.key) { row in
                    Button {
                        model.sheet = .setting(row)
                    } label: {
                        HStack {
                            VStack(alignment: .leading, spacing: 2) {
                                Text(row.title)
                                Text(row.subtitle).font(.callout).foregroundStyle(.secondary)
                            }
                            Spacer()
                            Image(systemName: "chevron.right").foregroundStyle(.tertiary)
                                .accessibilityHidden(true)
                        }
                        .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                    .accessibilityLabel("\(row.title), \(row.subtitle)")
                    .help(row.explanation)
                }
            } header: {
                Text(t("Settings"))
            } footer: {
                Text(
                    t(
                        "Turn on a setting's switch to define it in the GPO; off, the setting is “Not Defined” and the GPO says nothing about it."
                    ))
            }
            if !psos.isEmpty {
                Section {
                    ForEach(Array(psos.enumerated()), id: \.offset) { _, pso in
                        LabeledContent(pso.title) {
                            Text(pso.text).foregroundStyle(.secondary).multilineTextAlignment(.trailing)
                        }
                    }
                } header: {
                    Text(t("Fine-grained password policies (PSO)"))
                } footer: {
                    Text(
                        t(
                            "msDS-PasswordSettings objects: each replaces the domain policy for the accounts and groups it names, the lowest precedence winning. Read for information; they are managed in the “Password Policies” window (Ctrl+M)."
                        ))
                }
            }
        }
        .formStyle(.grouped)
    }
}

/// The sheet of an account setting: « Define », its value, its explanation.
struct SecuritySettingSheet: View {
    let model: GpoEditorModel
    let row: SecuritySettingRow
    @State private var defined = false
    @State private var enabled = false
    @State private var never = false
    @State private var number: Int64 = 0
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text(row.title).font(.title3.bold()).fixedSize(horizontal: false, vertical: true)
            Form {
                Section {
                    Toggle(t("Define this policy setting"), isOn: $defined)
                    switch row.kind {
                    case .boolean(let label):
                        Toggle(label, isOn: $enabled).disabled(!defined)
                    case .number(let unit, let minimum, let maximum, let neverLabel):
                        if let neverLabel {
                            Toggle(neverLabel, isOn: $never).disabled(!defined)
                        }
                        LabeledContent(unit) {
                            HStack(spacing: 4) {
                                TextField(unit, value: $number, format: .number)
                                    .labelsHidden()
                                    .frame(width: 100)
                                    .multilineTextAlignment(.trailing)
                                Stepper(unit, value: $number, in: minimum...max(minimum, maximum))
                                    .labelsHidden()
                            }
                        }
                        .disabled(!defined || never)
                    }
                }
                Section(t("Explanation")) {
                    Text(row.explanation).fixedSize(horizontal: false, vertical: true)
                }
            }
            .formStyle(.grouped)
            HStack {
                Spacer()
                Button(t("Cancel"), role: .cancel) { dismiss() }
                    .keyboardShortcut(.cancelAction)
                Button(t("Apply")) {
                    let input = SecuritySettingInput(
                        defined: defined, enabled: enabled, never: never, number: number)
                    if model.applySetting(row.key, input) { dismiss() }
                }
                .keyboardShortcut(.defaultAction)
            }
        }
        .padding(20)
        .frame(width: 520, height: 440)
        .onAppear {
            defined = row.input.defined
            enabled = row.input.enabled
            never = row.input.never
            number = row.input.number
        }
    }
}

// --- User rights ---------------------------------------------------------------------------

private struct RightsPage: View {
    let model: GpoEditorModel
    let warning: String
    let sensitiveText: String
    let rows: [SecurityRightRow]
    @State private var selection: String?

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            PageNotice(text: warning, alert: true).padding(.horizontal, 16)
            EditorSearchField(
                text: Binding(get: { model.search }, set: model.setSearch),
                placeholder: t("Filter rights by name"),
                focusRequest: model.searchFocusRequest
            )
            .padding(.horizontal, 16)
            List(rows, id: \.name, selection: $selection) { row in
                HStack(alignment: .firstTextBaseline, spacing: 6) {
                    VStack(alignment: .leading, spacing: 2) {
                        Text(row.title)
                        Text(row.value).font(.callout).foregroundStyle(.secondary).lineLimit(2)
                    }
                    Spacer()
                    if row.sensitive {
                        Image(systemName: "exclamationmark.shield")
                            .foregroundStyle(.orange)
                            .help(sensitiveText)
                            .accessibilityLabel(sensitiveText)
                    }
                }
                .help(row.explanation)
                .tag(row.name)
            }
            .contextMenu(forSelectionType: String.self) { _ in
            } primaryAction: { names in
                if let name = names.first { model.openRight(name) }
            }
            .accessibilityLabel(t("User rights"))
        }
    }
}

// --- Restricted groups ---------------------------------------------------------------------

private struct GroupsPage: View {
    let model: GpoEditorModel
    let warning: String
    let noneTitle: String
    let noneText: String
    let membersLabel: String
    let memberOfLabel: String
    let removeLabel: String
    let rows: [RestrictedGroupRow]

    var body: some View {
        Form {
            Section {
                PageNotice(text: warning, alert: true)
            }
            Section {
                if rows.isEmpty {
                    LabeledContent(noneTitle) { Text(noneText).foregroundStyle(.secondary) }
                }
                ForEach(rows, id: \.group) { row in
                    DisclosureGroup {
                        Button {
                            model.openGroup(row.group, members: true)
                        } label: {
                            LabeledContent(membersLabel) { Text(row.members).foregroundStyle(.secondary) }
                        }
                        .buttonStyle(.plain)
                        Button {
                            model.openGroup(row.group, members: false)
                        } label: {
                            LabeledContent(memberOfLabel) { Text(row.memberOf).foregroundStyle(.secondary) }
                        }
                        .buttonStyle(.plain)
                        Button(removeLabel, role: .destructive) { model.removeGroup(row.group) }
                    } label: {
                        VStack(alignment: .leading, spacing: 2) {
                            Text(row.title)
                            Text(row.summary).font(.callout).foregroundStyle(.secondary)
                        }
                    }
                }
            } header: {
                HStack {
                    Text(t("Restricted Groups"))
                    Spacer()
                    Button(t("Add Group…"), action: model.addGroup)
                }
            }
        }
        .formStyle(.grouped)
    }
}

// --- Accounts and groups of a setting ------------------------------------------------------

/// The accounts and groups of a right or of a restricted group (switches to keep them, the
/// built-in identities, the search), or the choice of the group to restrict.
struct PrincipalsSheet: View {
    let model: GpoEditorModel
    let dialog: PrincipalsDialog
    @State private var view: PrincipalsView?
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        VStack(spacing: 0) {
            if let view {
                content(view)
            }
        }
        .frame(width: 560, height: 620)
        .onAppear { view = dialog.view() }
        .onDisappear { dialog.stop() }
    }

    private func added(_ outcome: PrincipalsAdded) {
        switch outcome {
        case .shown(let view): self.view = view
        case .chosen:
            model.confirmPrincipals(dialog)
            dismiss()
        case .failed(let message): model.door.alert = .message(message)
        case .nothing: break
        }
    }

    @ViewBuilder private func content(_ view: PrincipalsView) -> some View {
        VStack(spacing: 2) {
            Text(view.title).font(.headline).accessibilityAddTraits(.isHeader)
            Text(view.subtitle).foregroundStyle(.secondary)
        }
        .padding(.top, 14)
        Form {
            if !view.explanation.isEmpty {
                Section {
                    Text(view.explanation).fixedSize(horizontal: false, vertical: true)
                }
            }
            if view.definedVisible {
                Section {
                    Toggle(
                        t("Define this policy setting"),
                        isOn: Binding(
                            get: { view.defined },
                            set: { self.view = dialog.setDefined(defined: $0) }))
                }
            }
            if view.listVisible {
                Section {
                    ForEach(view.rows, id: \.index) { row in
                        Toggle(
                            isOn: Binding(
                                get: { row.active },
                                set: { self.view = dialog.setActive(index: row.index, active: $0) })
                        ) {
                            VStack(alignment: .leading, spacing: 2) {
                                Text(row.title)
                                Text(row.subtitle).font(.caption).foregroundStyle(.secondary)
                            }
                        }
                    }
                } header: {
                    Text(t("Current accounts and groups"))
                } footer: {
                    if !view.description.isEmpty { Text(view.description) }
                }
                .disabled(!view.listSensitive)
            }
            Section {
                PrincipalPicker(
                    prompt: view.searchPlaceholder ?? t("Name or logon name of the group or account"),
                    hint: t("Search for the group or account to add"),
                    action: view.candidateTooltip,
                    search: { text in await dialog.search(text: text) },
                    chosen: { element in
                        Task { added(await dialog.addFound(dn: element.dn)) }
                    })
            } header: {
                Text(view.searchTitle ?? t("Add a group or an account"))
            }
            Section {
                ForEach(view.known, id: \.entry) { known in
                    Button {
                        added(dialog.addKnown(entry: known.entry))
                    } label: {
                        HStack {
                            VStack(alignment: .leading, spacing: 2) {
                                Text(known.title)
                                Text(known.sid).font(.caption).foregroundStyle(.secondary)
                            }
                            Spacer()
                            Image(systemName: "plus.circle").accessibilityHidden(true)
                        }
                        .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                    .help(view.knownTooltip)
                    .accessibilityLabel(known.title)
                    .accessibilityHint(view.knownTooltip)
                }
            } header: {
                Text(t("Built-in groups and identities"))
            } footer: {
                Text(t("Built-in local groups and Windows identities, which the directory does not always contain."))
            }
        }
        .formStyle(.grouped)
        HStack {
            Spacer()
            Button(t("Cancel"), role: .cancel) { dismiss() }
                .keyboardShortcut(.cancelAction)
            if view.listVisible {
                Button(t("Confirm")) {
                    model.confirmPrincipals(dialog)
                    dismiss()
                }
                .keyboardShortcut(.defaultAction)
            }
        }
        .padding(16)
    }
}
