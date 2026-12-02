// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 René Onier

// The DNS window of a domain: the zones and their names in the sidebar, the records of the
// name chosen on the right, the properties of its zone in the inspector, a filter of the
// names. Opened from the domain window (menu, toolbar, Cmd-D); it shares its connection
// and closes with it. The writes go through the dialog of a record (`DnsRecordSheet`) or
// straight to the preview (deletion), by the gate of the window.

import CalindaBridge
import SwiftUI

/// The window, found by the name of its domain; empty if the domain window is gone.
struct DnsWindow: View {
    let domain: String
    @State private var model: DnsModel?

    var body: some View {
        Group {
            if let model {
                DnsView(model: model)
            } else {
                ContentUnavailableView(t("No domain open"), systemImage: "globe")
            }
        }
        .frame(minWidth: 760, minHeight: 420)
        .onAppear {
            guard model == nil, let opened = OpenDomains.model(of: domain) else { return }
            model = DnsModel(domain: opened.domain, info: opened.info)
        }
        .onDisappear { model?.close() }
    }
}

struct DnsView: View {
    @Bindable var model: DnsModel
    @Environment(\.openWindow) private var openWindow

    var body: some View {
        NavigationSplitView {
            sidebar
                .navigationSplitViewColumnWidth(min: 220, ideal: 300)
        } detail: {
            detail
                .safeAreaInset(edge: .bottom, spacing: 0) { statusBar }
        }
        .navigationTitle(t("DNS"))
        .navigationSubtitle(model.domain)
        .searchable(text: $model.filterText, placement: .sidebar, prompt: t("Filter"))
        .inspector(isPresented: $model.inspectorShown) {
            ZoneInspector(zone: model.inspectedZone)
                .inspectorColumnWidth(min: 240, ideal: 300)
        }
        .toolbar { toolbar }
        .doorSheet(item: $model.recordForm, over: model.door) { form in
            DnsRecordSheet(model: form)
        }
        .writeDoor(model.door)
        .onReceive(NotificationCenter.default.publisher(for: .calindaObjectsWritten)) { note in
            guard note.object as? String == model.door.key,
                let report = note.userInfo?["report"] as? WrittenReport
            else { return }
            model.afterWrite(report)
        }
        .alert(
            model.problem?.title ?? "",
            isPresented: Binding(
                // A sheet over the window would hide it: it waits for the sheet to go.
                get: { model.problem != nil && model.door.uncovered },
                set: { if !$0 { model.problem = nil } }),
            presenting: model.problem
        ) { _ in
            Button(t("Close"), role: .cancel) {}
        } message: { problem in
            Text(problem.body)
        }
    }

    // --- Sidebar -------------------------------------------------------------------------

    @ViewBuilder private var sidebar: some View {
        switch model.phase {
        case .loading:
            VStack(spacing: 8) {
                ProgressView()
                Text(t("Reading the zones on the controller…")).foregroundStyle(.secondary)
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
        case let .failed(problem):
            ContentUnavailableView {
                Label(problem.message, systemImage: "exclamationmark.triangle")
            } description: {
                Text(problem.detail)
            } actions: {
                Button(t("Try Again"), action: model.refresh)
            }
        case .empty:
            ContentUnavailableView(t("No DNS zone in the directory"), systemImage: "globe")
        case .ready:
            DnsOutline(model: model)
                .overlay {
                    if let found = model.filtered, found.isEmpty {
                        ContentUnavailableView(t("No results"), systemImage: "magnifyingglass")
                    }
                }
        }
    }

    // --- Records -------------------------------------------------------------------------

    @ViewBuilder private var detail: some View {
        if let view = model.view {
            VStack(alignment: .leading, spacing: 0) {
                header(view)
                Divider()
                if let empty = view.empty {
                    ContentUnavailableView {
                        Label(empty.title, systemImage: empty.icon.symbol)
                    } description: {
                        Text(empty.description)
                    }
                } else {
                    records(view)
                }
            }
        } else if model.readingName {
            VStack(spacing: 8) {
                ProgressView()
                Text(t("Reading the zone…")).foregroundStyle(.secondary)
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
        } else {
            ContentUnavailableView(t("Records"), systemImage: "network")
        }
    }

    private func header(_ view: DnsNameView) -> some View {
        VStack(alignment: .leading, spacing: 3) {
            Text(view.title).font(.title3.weight(.semibold)).textSelection(.enabled)
            Text(view.subtitle).foregroundStyle(.secondary)
            Text(view.summary).font(.callout).foregroundStyle(.secondary)
            if let settings = view.settingsSummary {
                Button {
                    model.inspectorShown = true
                } label: {
                    Label(settings, systemImage: "slider.horizontal.3")
                        .font(.callout)
                        .lineLimit(2)
                        .multilineTextAlignment(.leading)
                }
                .buttonStyle(.link)
                .help(t("Properties"))
            }
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 10)
        .frame(maxWidth: .infinity, alignment: .leading)
    }

    private func records(_ view: DnsNameView) -> some View {
        Table(view.records, selection: $model.recordSelection) {
            TableColumn(t("Type"), value: \.rtype)
                .width(min: 50, ideal: 70, max: 100)
            TableColumn(t("Data")) { record in
                Text(record.data).help(record.data)
            }
            .width(min: 160, ideal: 320)
            TableColumn(t("TTL"), value: \.ttl)
                .width(min: 70, ideal: 110)
            TableColumn(t("Timestamp")) { record in
                Text(record.timestamp)
                    .help(t("Last refresh of a dynamic record; “static”: never ages"))
            }
            .width(min: 80, ideal: 130)
            TableColumn(t("Note")) { record in
                Text(record.remark).help(record.remark)
            }
            .width(min: 60, ideal: 160)
        }
        .contextMenu(forSelectionType: UInt32.self) { _ in
            writeButtons
        } primaryAction: { _ in
            // Return or a double click edits the record.
            model.editRecord()
        }
        .onDeleteCommand(perform: model.deleteRecord)
        .accessibilityLabel(t("Records of the selected name"))
    }

    // --- Gestures ------------------------------------------------------------------------

    /// The gestures of the writes, as the bridge offers them.
    @ViewBuilder private var writeButtons: some View {
        let actions = model.actions
        Button(t("New record"), systemImage: "plus", action: model.newRecord)
            .disabled(!(actions?.add ?? false))
        Button(t("Edit the record"), systemImage: "pencil", action: model.editRecord)
            .disabled(!(actions?.modify ?? false))
        Button(t("Delete the record"), systemImage: "trash", action: model.deleteRecord)
            .disabled(!(actions?.delete ?? false))
    }

    @ToolbarContentBuilder private var toolbar: some ToolbarContent {
        ToolbarItemGroup(placement: .primaryAction) {
            let actions = model.actions
            Button(t("New record"), systemImage: "plus", action: model.newRecord)
                .help(t("New record"))
                .disabled(!(actions?.add ?? false))
            Button(t("Edit the record"), systemImage: "pencil", action: model.editRecord)
                .help(t("Edit the record"))
                .disabled(!(actions?.modify ?? false))
            Button(t("Delete the record"), systemImage: "trash", action: model.deleteRecord)
                .help(t("Delete the record"))
                .disabled(!(actions?.delete ?? false))
            Button(t("Refresh"), systemImage: "arrow.clockwise", action: model.refresh)
                .help(t("Refresh"))
                .keyboardShortcut("r")
            Button(t("DNS Health"), systemImage: "stethoscope") {
                openWindow(id: DnsScenes.health, value: model.domain)
            }
            .help(t("DNS Health"))
            Menu {
                Toggle(t("Show deleted names (tombstone)"), isOn: $model.showTombstones)
                Divider()
                Button(t("Undo the last change")) { model.door.undoLast() }
                    .disabled(!(actions?.undo ?? false))
            } label: {
                Label(t("DNS menu"), systemImage: "ellipsis.circle")
            }
            .help(t("DNS menu"))
            Button(t("Properties"), systemImage: "info.circle") {
                model.inspectorShown.toggle()
            }
            .help(t("Properties"))
            .keyboardShortcut("i")
        }
    }

    private var statusBar: some View {
        HStack(spacing: 8) {
            if model.readingName {
                ProgressView().controlSize(.small)
            }
            Text(model.view?.freshness ?? "")
            Spacer()
            // Why the writes are not offered; otherwise the access of the profile.
            if let notice = model.actions?.notice, !notice.isEmpty {
                Label(notice, systemImage: "lock")
            } else {
                Text(model.access)
            }
        }
        .font(.callout)
        .foregroundStyle(.secondary)
        .lineLimit(1)
        .padding(.horizontal, 12)
        .frame(height: 26)
        .frame(maxWidth: .infinity)
        .background(.bar)
        .overlay(alignment: .top) { Divider() }
    }
}

/// The properties of the zone of the name chosen.
private struct ZoneInspector: View {
    let zone: DnsZone?

    var body: some View {
        if let zone {
            Form {
                Section {
                    LabeledContent(t("Name"), value: zone.name)
                    LabeledContent(t("Location"), value: zone.subtitle)
                    LabeledContent(t("Distinguished name")) {
                        Text(zone.dn).textSelection(.enabled).multilineTextAlignment(.trailing)
                    }
                    if !zone.modified.isEmpty {
                        LabeledContent(t("Modified"), value: zone.modified)
                    }
                }
                Section(t("Settings")) {
                    ForEach(zone.settings) { setting in
                        LabeledContent(setting.name) {
                            Text(setting.value).multilineTextAlignment(.trailing)
                        }
                    }
                }
            }
            .formStyle(.grouped)
        } else {
            ContentUnavailableView(t("Properties"), systemImage: "info.circle")
        }
    }
}

/// The identifiers of the DNS scenes, which the domain window opens.
enum DnsScenes {
    static let dns = "dns"
    static let health = "dns-health"
}

/// The commands that open the DNS windows of the domain in front.
struct DnsCommands: Commands {
    @FocusedValue(\.openDomain) private var domain
    @Environment(\.openWindow) private var openWindow

    var body: some Commands {
        CommandGroup(before: .windowList) {
            Button(t("DNS window")) {
                if let domain { openWindow(id: DnsScenes.dns, value: domain) }
            }
            .keyboardShortcut("d")
            .disabled(domain == nil)
            Button(t("DNS Health")) {
                if let domain { openWindow(id: DnsScenes.health, value: domain) }
            }
            .keyboardShortcut("d", modifiers: [.command, .shift])
            .disabled(domain == nil)
            Divider()
        }
    }
}
