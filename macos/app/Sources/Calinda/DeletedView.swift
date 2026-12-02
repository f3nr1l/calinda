// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 René Onier

// The « Deleted Objects » window of a domain (Window menu, Opt-Cmd-D): the deleted objects
// read on the PDC emulator, filtered by text, kind and period, in a table; what the object
// chosen kept; « Restore… » opens the dialog of a restoration (where, under which name, with
// the objects that were under it), checked on the DC, then the preview over the dialog. The
// model is the bridge's (`DeletedObjects`).

import CalindaBridge
import SwiftUI

enum DeletedScenes {
    static let deleted = "deleted-objects"
}

/// The dialog of a restoration while it is open.
@MainActor
@Observable
final class RestoreState: Identifiable {
    let id = UUID()
    let dialog: RestoreDialog
    let shown: RestoreShown
    let door: WriteDoor
    var elsewhere = false { didSet { if elsewhere, destinations == nil { search() } } }
    var query = "" { didSet { search() } }
    var destination: String?
    var name: String
    var children = true
    private(set) var destinations: [RestoreDestination]?
    private(set) var problem: String?
    private(set) var busy = false

    init(_ dialog: RestoreDialog, door: WriteDoor) {
        self.dialog = dialog
        shown = dialog.shown()
        name = shown.name ?? ""
        self.door = door
    }

    private func search() {
        let typed = query
        Task { [self] in
            if let found = await dialog.destinations(text: typed) { destinations = found }
        }
    }

    /// « Continue »: checked on the DC, then the preview over the dialog; `restored` once
    /// written.
    func proceed(restored: @escaping () -> Void) {
        busy = true
        Task { [self] in
            let outcome = await dialog.proceed(
                elsewhere: elsewhere, destination: destination, name: name, children: children)
            busy = false
            switch outcome {
            case .propose(let proposal):
                problem = nil
                door.propose(proposal) { written in
                    if written { restored() }
                }
            case .refused(let message, let free):
                problem = message
                if let free, shown.name != nil { name = free }
            case .failed(let message):
                problem = message
            }
        }
    }
}

@MainActor
@Observable
final class DeletedModel {
    let objects: DeletedObjects
    let door: WriteDoor
    let filters = deletedFilters()
    private(set) var banner: String?
    private(set) var failure: (title: String, description: String)?
    private(set) var listing: DeletedListing?
    private(set) var reading = false
    var text = "" { didSet { refilter() } }
    var kind: UInt32 = 0 { didSet { refilter() } }
    var period: UInt32 = 0 { didSet { refilter() } }
    var selection = Set<String>() { didSet { chosen = objects.selection(keys: Array(selection)) } }
    private(set) var chosen = DeletedSelection(detail: "", restorable: false)
    var restoring: RestoreState?

    init(domain: Domain) {
        objects = domain.deletedObjects()
        door = WriteDoor(domain: domain)
    }

    func read() {
        reading = true
        Task { [self] in
            let load = await objects.read()
            reading = false
            switch load {
            case .read(let banner):
                self.banner = banner
                failure = nil
                refilter()
            case .failed(let title, let description):
                failure = (title, description)
            case .stale:
                break
            }
        }
    }

    private func refilter() {
        listing = objects.listing(text: text, kind: kind, period: period)
        let keys = Set(listing?.rows.map(\.key) ?? [])
        if !selection.isSubset(of: keys) { selection = selection.intersection(keys) }
        chosen = objects.selection(keys: Array(selection))
    }

    func restore() {
        guard chosen.restorable, let dialog = objects.restore(keys: Array(selection)) else { return }
        restoring = RestoreState(dialog, door: WriteDoor(domain: door.domain, relay: door))
    }

    func restored() {
        restoring = nil
        selection = []
        read()
    }
}

extension FocusedValues {
    /// The « Deleted Objects » window in front.
    @Entry var deletedModel: DeletedModel?
}

struct DeletedWindowView: View {
    let domain: String
    @State private var model: DeletedModel?

    var body: some View {
        Group {
            if let model {
                DeletedView(model: model)
            } else {
                ContentUnavailableView(t("No domain is open."), systemImage: "trash")
            }
        }
        .frame(minWidth: 760, minHeight: 460)
        .onAppear {
            guard model == nil, let opened = OpenDomains.model(of: domain) else { return }
            let made = DeletedModel(domain: opened.domain)
            model = made
            made.read()
        }
    }
}

struct DeletedView: View {
    @Bindable var model: DeletedModel

    var body: some View {
        VStack(spacing: 0) {
            if let banner = model.banner {
                Label(banner, systemImage: "info.circle")
                    .font(.callout)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(8)
                    .background(.quaternary.opacity(0.5))
            }
            HStack {
                TextField(t("Name, class, last parent, attribute kept…"), text: $model.text)
                    .textFieldStyle(.roundedBorder)
                    .accessibilityLabel(t("Filter the deleted objects"))
                Picker(t("Kind of object"), selection: $model.kind) {
                    ForEach(Array(model.filters.kinds.enumerated()), id: \.offset) { index, label in
                        Text(label).tag(UInt32(index))
                    }
                }
                .fixedSize()
                Picker(t("Deleted since"), selection: $model.period) {
                    ForEach(Array(model.filters.periods.enumerated()), id: \.offset) { index, label in
                        Text(label).tag(UInt32(index))
                    }
                }
                .fixedSize()
            }
            .padding(8)
            content
        }
        .navigationTitle(t("Deleted Objects"))
        .toolbar {
            ToolbarItemGroup(placement: .primaryAction) {
                if model.reading { ProgressView().controlSize(.small) }
                Button(action: model.read) {
                    Label(t("Read Again"), systemImage: "arrow.clockwise")
                }
                .help(t("Refresh (F5)"))
                .keyboardShortcut("r")
                Button(t("Restore…"), action: model.restore)
                    .help(t("Restore the selected objects (Enter)"))
                    .disabled(!model.chosen.restorable)
            }
        }
        .doorSheet(item: $model.restoring, over: model.door) { state in
            RestoreSheet(state: state, close: { model.restoring = nil }, restored: model.restored)
                .writeDoor(state.door)
        }
        .focusedSceneValue(\.deletedModel, model)
        .writeDoor(model.door)
    }

    @ViewBuilder private var content: some View {
        if let failure = model.failure {
            ContentUnavailableView(
                failure.title, systemImage: "exclamationmark.triangle",
                description: Text(failure.description))
        } else if let listing = model.listing {
            HSplitView {
                VStack(alignment: .leading, spacing: 4) {
                    PlainTable(
                        columns: [
                            .init(title: t("Name"), width: 220), .init(title: t("Location"), width: 300),
                            .init(title: t("Status"), width: 160),
                        ],
                        lines: listing.rows.map {
                            PlainTable.Line(
                                key: $0.key, cells: [$0.name, $0.subtitle, $0.unrestorable ?? ""],
                                dimmed: $0.unrestorable != nil)
                        },
                        selection: $model.selection,
                        multiple: true,
                        accessibilityLabel: t("Deleted objects"),
                        open: { _ in model.restore() })
                    Text(listing.count).font(.caption).foregroundStyle(.secondary).padding(.horizontal, 8)
                }
                .frame(minWidth: 420)
                ScrollView {
                    VStack(alignment: .leading, spacing: 6) {
                        Text(t("Attributes kept")).font(.headline)
                        Text(model.chosen.detail).textSelection(.enabled)
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(10)
                }
                .frame(minWidth: 220, idealWidth: 280)
            }
        } else {
            ProgressView().frame(maxWidth: .infinity, maxHeight: .infinity)
        }
    }
}

private struct RestoreSheet: View {
    @Bindable var state: RestoreState
    let close: () -> Void
    let restored: () -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text(state.shown.title).font(.headline)
            Form {
                Section(t("Where")) {
                    Toggle(t("In another container"), isOn: $state.elsewhere)
                    if state.elsewhere {
                        TextField(t("Search for a destination"), text: $state.query)
                        List(state.destinations ?? [], id: \.dn, selection: $state.destination) { place in
                            VStack(alignment: .leading) {
                                Text(place.label)
                                Text(place.dn).font(.caption).foregroundStyle(.secondary)
                            }
                            .tag(place.dn)
                        }
                        .frame(minHeight: 140)
                        .accessibilityLabel(t("Destinations"))
                    } else {
                        Text(t("Otherwise under its last known parent, restored first if it was deleted too."))
                            .font(.caption).foregroundStyle(.secondary)
                    }
                }
                if state.shown.name != nil {
                    Section(t("Name")) {
                        TextField(t("Name of the restored object"), text: $state.name)
                    }
                }
                if state.shown.childrenOffered {
                    Section {
                        Toggle(t("Also restore the objects that were under it"), isOn: $state.children)
                    } footer: {
                        Text(t("The deleted objects whose last known parent is a restored object."))
                            .font(.caption).foregroundStyle(.secondary)
                    }
                }
            }
            .formStyle(.grouped)
            if let problem = state.problem {
                FormMessage(text: problem)
            }
            HStack {
                Spacer()
                if state.busy { ProgressView().controlSize(.small) }
                Button(t("Cancel"), role: .cancel, action: close)
                    .keyboardShortcut(.cancelAction)
                Button(t("Continue")) { state.proceed(restored: restored) }
                    .keyboardShortcut(.defaultAction)
                    .disabled(state.busy)
            }
        }
        .padding(18)
        .frame(minWidth: 520, idealWidth: 560, minHeight: 440)
    }
}

/// « Deleted Objects » in the Window menu, for the domain in front.
struct DeletedCommands: Commands {
    @FocusedValue(\.openDomain) private var domain
    @Environment(\.openWindow) private var openWindow

    var body: some Commands {
        CommandGroup(before: .windowList) {
            Button(t("Deleted Objects")) {
                if let domain { openWindow(id: DeletedScenes.deleted, value: domain) }
            }
            .keyboardShortcut("d", modifiers: [.command, .option])
            .disabled(domain == nil)
        }
    }
}
