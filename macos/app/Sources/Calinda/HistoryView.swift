// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 René Onier

// The history of the changes made from this computer in a domain, in a window of its own
// (menu Edit, Cmd+Y): the list from the most recent, the detail of the one chosen, and its
// undo through the preview.

import CalindaBridge
import SwiftUI

@MainActor
@Observable
final class HistoryModel {
    let door: WriteDoor
    private(set) var history: History?
    private(set) var rows: [HistoryRow] = []
    var selection: String? {
        didSet { chosen() }
    }
    private(set) var undoLabel = t("Undo this change")

    init(door: WriteDoor) {
        self.door = door
    }

    var entry: HistoryRow? {
        rows.first { $0.id == selection }
    }

    func read() {
        Task { [self] in
            let history = await door.domain.history()
            self.history = history
            rows = history.rows()
            if selection.map({ id in !rows.contains { $0.id == id } }) ?? false { selection = nil }
            chosen()
        }
    }

    /// A deletion whose objects are still under `Deleted Objects` is undone by their
    /// restoration: the button says so once the DC answered.
    private func chosen() {
        guard let history else { return }
        undoLabel = history.undoLabel(restorable: false)
        guard let id = selection else { return }
        Task { [self] in
            let restorable = await history.restorable(id: id)
            if selection == id, restorable { undoLabel = history.undoLabel(restorable: true) }
        }
    }

    func undo() {
        guard let id = selection, let proposal = history?.undo(id: id) else { return }
        door.propose(proposal) { [weak self] _ in self?.read() }
    }
}

struct HistoryView: View {
    @State private var model: HistoryModel

    init(door: WriteDoor) {
        _model = State(initialValue: HistoryModel(door: door))
    }

    var body: some View {
        VStack(spacing: 0) {
            if model.rows.isEmpty {
                ContentUnavailableView(
                    t("No change recorded for this domain"),
                    systemImage: "clock.arrow.circlepath",
                    description: Text(
                        t(
                            "The local log ($XDG_STATE_HOME/calinda/changes.jsonl) keeps every write made from this computer."
                        )))
            } else {
                List(model.rows, selection: $model.selection) { row in
                    VStack(alignment: .leading, spacing: 2) {
                        Text(row.title)
                        Text(row.subtitle).font(.callout).foregroundStyle(.secondary)
                    }
                    .accessibilityElement(children: .combine)
                }
                .accessibilityLabel(t("Changes in the log"))
                if let entry = model.entry {
                    Divider()
                    ScrollView {
                        Text(entry.detail)
                            .textSelection(.enabled)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .padding(12)
                    }
                    .frame(height: 160)
                }
            }
        }
        .navigationTitle(t("Change History"))
        .toolbar {
            ToolbarItem(placement: .primaryAction) {
                Button(action: model.read) {
                    Label(t("Read the log again"), systemImage: "arrow.clockwise")
                }
                .help(t("Read the log again"))
                .keyboardShortcut("r")
            }
            ToolbarItem(placement: .primaryAction) {
                Button(model.undoLabel, action: model.undo)
                    .disabled(!(model.entry?.undoable ?? false))
            }
        }
        .frame(minWidth: 560, minHeight: 380)
        .onAppear(perform: model.read)
        .onReceive(NotificationCenter.default.publisher(for: .calindaObjectsWritten)) { note in
            if note.object as? String == model.door.key { model.read() }
        }
        .writeDoor(model.door)
    }
}

/// The window of the history of a domain, by its key; it closes with the domain.
struct HistoryScene: View {
    let key: String
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        if let domain = DomainRegistry.shared.domain(key) {
            HistoryView(door: WriteDoor(domain: domain))
        } else {
            Color.clear.onAppear { dismiss() }
        }
    }
}
