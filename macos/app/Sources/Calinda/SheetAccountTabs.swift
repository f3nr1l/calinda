// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 René Onier

// The account tabs of a sheet that are not plain rows: the « Delegation » tab (choice of
// delegation, services, accounts allowed to delegate, service principal names) and the grid
// of the logon hours. Every gesture goes to the bridge (`sheet_account.rs`), which changes
// the draft of the sheet and answers the bar and the lists.

import CalindaBridge
import SwiftUI

extension HoursEditor: Identifiable {}
extension ServicesPicker: Identifiable {}

/// The three choices of the delegation, as the radio buttons of ADUC.
private enum DelegationKind: Hashable {
    case none, any, services
}

struct DelegationTab: View {
    @Bindable var model: ObjectSheetModel

    private var kind: Binding<DelegationKind> {
        Binding(
            get: {
                switch model.delegation {
                case .none: .none
                case .unconstrained: .any
                case .constrained: .services
                }
            },
            set: { kind in
                switch kind {
                case .none: model.chooseDelegation(.none)
                case .any: model.chooseDelegation(.unconstrained)
                case .services: model.chooseDelegation(.constrained(anyProtocol: false))
                }
            })
    }

    private var anyProtocol: Binding<Bool> {
        Binding(
            get: {
                if case let .constrained(any) = model.delegation { return any }
                return false
            },
            set: { model.chooseDelegation(.constrained(anyProtocol: $0)) })
    }

    var body: some View {
        Form {
            delegationSection
            if let tabs = model.tabs {
                list(
                    t("Services this account can delegate to"), tabs.services,
                    removable: tabs.removable, list: .services,
                    addLabel: tabs.addServicesVisible ? t("Add Services…") : nil)
                list(
                    t("Accounts allowed to delegate to this account"), tabs.rbcd,
                    removable: tabs.rbcdEditable, list: .rbcd, footer: tabs.rbcdDescription)
                list(
                    t("Service principal names"), tabs.spns, removable: tabs.removable,
                    list: .spns)
                if !model.readOnly { spnSection }
            }
        }
        .formStyle(.grouped)
        .autocorrectionDisabled()
        .sheet(item: $model.servicesPicker) { picker in
            ServicesPickerSheet(
                picker: picker, add: model.addServices, cancel: { model.servicesPicker = nil })
        }
    }

    private var delegationSection: some View {
        Section(t("Kerberos delegation")) {
            Picker(t("Kerberos delegation"), selection: kind) {
                Text(t("Do not trust this account for delegation")).tag(DelegationKind.none)
                Text(t("Trust this account for delegation to any service (Kerberos only)"))
                    .tag(DelegationKind.any)
                Text(t("Trust this account for delegation to specified services only"))
                    .tag(DelegationKind.services)
            }
            .pickerStyle(.radioGroup)
            .labelsHidden()
            if model.constrained {
                Picker(t("Kerberos delegation"), selection: anyProtocol) {
                    Text(t("Use Kerberos only")).tag(false)
                    Text(t("Use any authentication protocol")).tag(true)
                }
                .pickerStyle(.radioGroup)
                .labelsHidden()
                .padding(.leading, 20)
            }
        }
        .disabled(model.readOnly)
    }

    private var spnSection: some View {
        Section {
            HStack {
                TextField(t("Add a service principal name (service/host)"), text: $model.spnTyped)
                    .onSubmit(model.addSpn)
                Button(t("Add"), action: model.addSpn)
                    .disabled(model.spnTyped.trimmingCharacters(in: .whitespaces).isEmpty)
            }
            if let mark = model.spnMark {
                Label(mark, systemImage: "exclamationmark.circle")
                    .font(.caption)
                    .foregroundStyle(.red)
            }
        }
    }

    private func list(
        _ title: String, _ rows: [TabRowRecord], removable: Bool, list: TabList,
        footer: String? = nil, addLabel: String? = nil
    ) -> some View {
        Section {
            if let addLabel {
                Button(addLabel, action: model.openServices)
            }
            ForEach(rows, id: \.key) { row in
                HStack {
                    VStack(alignment: .leading, spacing: 1) {
                        Text(row.title).textSelection(.enabled)
                        if !row.subtitle.isEmpty {
                            Text(row.subtitle).font(.caption).foregroundStyle(.secondary)
                        }
                    }
                    Spacer()
                    if removable, !row.key.isEmpty {
                        Button {
                            model.remove(list, row.key)
                        } label: {
                            Image(systemName: "minus.circle")
                        }
                        .buttonStyle(.borderless)
                        .help(row.removeLabel)
                        .accessibilityLabel(row.removeLabel)
                    }
                }
            }
        } header: {
            Text(title)
        } footer: {
            if let footer { Text(footer).foregroundStyle(.secondary) }
        }
    }
}

/// The grid of the logon hours, in the local time of this computer: a cell per hour, a
/// button per day, « Allow All » and « Deny All ».
struct LogonHoursSheet: View {
    let editor: HoursEditor
    let save: () -> Void
    let cancel: () -> Void
    @State private var days: [HoursDay] = []

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text(editor.explanation())
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
            Grid(horizontalSpacing: 2, verticalSpacing: 2) {
                GridRow {
                    Color.clear.gridCellUnsizedAxes([.horizontal, .vertical])
                    ForEach(0..<24, id: \.self) { hour in
                        Text("\(hour)")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                            .frame(width: 24)
                            .accessibilityHidden(true)
                    }
                }
                ForEach(days, id: \.day) { day in
                    GridRow {
                        Button(day.name) {
                            editor.toggleDay(day: day.day)
                            refresh()
                        }
                        .buttonStyle(.borderless)
                        .gridColumnAlignment(.trailing)
                        .help(day.wholeLabel)
                        .accessibilityLabel(day.wholeLabel)
                        ForEach(day.cells, id: \.hour) { cell in
                            Toggle(
                                cell.label,
                                isOn: Binding(
                                    get: { cell.allowed },
                                    set: {
                                        editor.set(day: day.day, hour: cell.hour, allowed: $0)
                                        refresh()
                                    })
                            )
                            .toggleStyle(HourCellStyle())
                            .help(cell.label)
                        }
                    }
                }
            }
            .disabled(editor.readOnly())
            HStack {
                if !editor.readOnly() {
                    Button(t("Allow All")) {
                        editor.setAll(allowed: true)
                        refresh()
                    }
                    Button(t("Deny All")) {
                        editor.setAll(allowed: false)
                        refresh()
                    }
                }
                Spacer()
                if editor.readOnly() {
                    Button(t("Close"), action: cancel).keyboardShortcut(.defaultAction)
                } else {
                    Button(t("Cancel"), action: cancel).keyboardShortcut(.cancelAction)
                    Button(t("OK"), action: save).keyboardShortcut(.defaultAction)
                }
            }
        }
        .padding(18)
        .navigationTitle(t("Logon Hours"))
        .onAppear(perform: refresh)
    }

    private func refresh() {
        days = editor.days()
    }
}

/// A cell of the grid: filled with the accent colour when the hour is allowed, as ADUC.
private struct HourCellStyle: ToggleStyle {
    func makeBody(configuration: Configuration) -> some View {
        Button {
            configuration.isOn.toggle()
        } label: {
            RoundedRectangle(cornerRadius: 3)
                .fill(configuration.isOn ? Color.accentColor : Color.secondary.opacity(0.18))
                .frame(width: 24, height: 24)
        }
        .buttonStyle(.plain)
        // VoiceOver sees a switch named after its hour (« Monday, 08:00 to 09:00 »).
        .accessibilityRepresentation {
            Toggle(isOn: configuration.$isOn) { configuration.label }
        }
    }
}

/// « Add Services »: the accounts whose name starts with the text typed, each of their SPNs
/// a row to tick.
struct ServicesPickerSheet: View {
    let picker: ServicesPicker
    let add: () -> Void
    let cancel: () -> Void
    @State private var text = ""
    @State private var status = ""
    @State private var rows: [ServiceRowRecord] = []
    @State private var ticked = Set<Int>()
    @State private var canAdd = false
    @State private var search: Task<Void, Never>?

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            TextField(t("Name of a user or computer"), text: $text)
                .textFieldStyle(.roundedBorder)
                .autocorrectionDisabled()
                .onChange(of: text) { find() }
            Text(status).foregroundStyle(.secondary)
            List(Array(rows.enumerated()), id: \.offset) { index, row in
                Toggle(
                    isOn: Binding(
                        get: { ticked.contains(index) },
                        set: { on in
                            if on { ticked.insert(index) } else { ticked.remove(index) }
                            canAdd = picker.tick(row: UInt32(index), ticked: on)
                        })
                ) {
                    Text(row.spn)
                    Text(row.account)
                }
            }
            .accessibilityLabel(t("Services found"))
            HStack {
                Spacer()
                Button(t("Cancel"), action: cancel).keyboardShortcut(.cancelAction)
                Button(t("Add"), action: add)
                    .keyboardShortcut(.defaultAction)
                    .disabled(!canAdd)
            }
        }
        .padding(16)
        .frame(width: 520, height: 480)
        .navigationTitle(t("Add Services"))
        .onAppear { status = picker.invitation() }
    }

    private func find() {
        search?.cancel()
        rows = []
        ticked = []
        canAdd = false
        let typed = text
        status = typed.trimmingCharacters(in: .whitespaces).isEmpty
            ? picker.invitation() : picker.searching()
        search = Task {
            try? await Task.sleep(for: .milliseconds(250))
            guard !Task.isCancelled, let found = await picker.search(typed: typed) else { return }
            status = found.status
            rows = found.rows
        }
    }
}
