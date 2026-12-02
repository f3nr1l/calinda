// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 René Onier

// The preview of a write, as a sheet of the window that proposed it: the table object /
// action / attribute / before / after, the prior verification, the read-only banner,
// « Apply », « Cancel », and the progress of a propagation with « Stop ». The state machine
// is in the bridge (`WritePreview`); this model only carries out its effects.

import CalindaBridge
import SwiftUI

@MainActor
@Observable
final class PreviewModel: Identifiable {
    let id = UUID()
    let preview: WritePreview
    private(set) var rows: [PreviewRow]
    let summary: String
    let warnings: String?
    let banner: String?
    /// A deletion: « Apply » in the destructive role.
    let destructive: Bool

    private(set) var checking = true
    private(set) var state = ""
    private(set) var problems: String?
    private(set) var ready = false
    private(set) var applying = false
    /// The progress of a propagation, while it is written.
    private(set) var progressText: String?
    private(set) var fraction: Double?
    private(set) var canStop = true
    /// The flow said its end, or the sheet is gone: nothing more is sent.
    private var done = false

    private weak var door: WriteDoor?
    private let finished: ((Bool) -> Void)?
    private var pumping = false
    private var again = false

    init(_ preview: WritePreview, door: WriteDoor, finished: ((Bool) -> Void)?) {
        self.preview = preview
        self.door = door
        self.finished = finished
        let shown = preview.shown()
        rows = shown.rows
        summary = shown.summary
        warnings = shown.warnings
        banner = shown.banner
        destructive = shown.destructive
    }

    func start() {
        carry(preview.start())
    }

    func apply() {
        guard ready, !applying else { return }
        carry(preview.send(event: .apply))
    }

    func stop() {
        carry(preview.send(event: .stop))
    }

    /// « Cancel ».
    func cancel() {
        guard !applying else { return }
        door?.preview = nil
    }

    /// The sheet went away: if the flow did not end it, it was closed without applying.
    func dismissed() {
        guard !done else { return }
        carry(preview.send(event: .closed))
    }

    /// Carries out the effects in order, then awaits those of the jobs started.
    private func carry(_ effects: [PreviewEffect]) {
        handle(effects)
        awaitJobs()
    }

    /// Awaits `next` until no job runs. A job started while the loop is ending (its last
    /// `next` answered, its continuation not yet run) makes it go round once more.
    private func awaitJobs() {
        if pumping {
            again = true
            return
        }
        pumping = true
        Task { [self] in
            repeat {
                again = false
                while let next = await preview.next() { handle(next) }
            } while again
            pumping = false
        }
    }

    private func handle(_ effects: [PreviewEffect]) {
        for effect in effects {
            switch effect {
            case .rows(let rows):
                self.rows = rows
            case .checked(let state, let problems, let ready):
                checking = false
                self.state = state
                self.problems = problems
                self.ready = ready
            case .applying(let progress):
                applying = true
                if let progress {
                    progressText = progress
                    followProgress()
                }
            case .stopping(let text):
                canStop = false
                progressText = text
            case .close:
                done = true
                door?.preview = nil
            case .announce(let announcement):
                door?.tell(announcement)
            case .propagation(let outcome):
                door?.tell(outcome)
            case .reread(let objects, let report):
                door?.reread(objects, report: report)
            case .finished(let written):
                done = true
                finished?(written)
            }
        }
    }

    /// Reads the progress of the propagations again and again while they are written.
    private func followProgress() {
        Task { [self] in
            while applying, !done {
                try? await Task.sleep(for: .milliseconds(200))
                guard let progress = preview.progress() else { continue }
                progressText = progress.text
                fraction = progress.fraction
                if progress.finished { canStop = false }
            }
        }
    }
}

struct PreviewSheet: View {
    let model: PreviewModel

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text(t("Preview of Changes")).font(.title2.bold())
            if let banner = model.banner {
                Label(banner, systemImage: "lock")
                    .padding(8)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(.yellow.opacity(0.2), in: RoundedRectangle(cornerRadius: 6))
            }
            Text(model.summary)
            Table(model.rows.indices.map { IndexedRow(index: $0, row: model.rows[$0]) }) {
                TableColumn(t("Object"), value: \.row.object)
                    .width(min: 120, ideal: 220)
                TableColumn(t("Action"), value: \.row.action)
                    .width(min: 70, ideal: 100)
                TableColumn(t("Attribute"), value: \.row.attribute)
                    .width(min: 80, ideal: 120)
                TableColumn(t("Before"), value: \.row.before)
                    .width(min: 80, ideal: 160)
                TableColumn(t("After"), value: \.row.after)
                    .width(min: 80, ideal: 160)
            }
            .frame(minHeight: 140)
            .accessibilityLabel(t("Planned changes"))
            if let warnings = model.warnings {
                Label(warnings, systemImage: "exclamationmark.triangle")
                    .foregroundStyle(.orange)
            }
            HStack(spacing: 8) {
                if model.checking {
                    ProgressView().controlSize(.small)
                    Text(t("Checking beforehand…"))
                } else {
                    Text(model.state)
                }
            }
            if let problems = model.problems {
                Text(problems)
                    .foregroundStyle(.red)
                    .textSelection(.enabled)
            }
            if let progress = model.progressText {
                VStack(alignment: .leading, spacing: 4) {
                    if let fraction = model.fraction {
                        ProgressView(value: fraction)
                    } else {
                        ProgressView()
                            .progressViewStyle(.linear)
                    }
                    HStack {
                        Text(progress).font(.callout)
                        Spacer()
                        Button(t("Stop"), action: model.stop)
                            .disabled(!model.canStop)
                            .help(
                                t(
                                    "Stops the propagation after the batch being written; what is written stays written and saved"
                                ))
                    }
                }
                .accessibilityElement(children: .contain)
                .accessibilityLabel(t("Progress of the propagation"))
            }
            HStack {
                Spacer()
                Button(t("Cancel"), role: .cancel, action: model.cancel)
                    .keyboardShortcut(.cancelAction)
                    .disabled(model.applying)
                Button(role: model.destructive ? .destructive : nil, action: model.apply) {
                    if model.applying {
                        ProgressView().controlSize(.small)
                    } else {
                        Text(t("Apply"))
                    }
                }
                .keyboardShortcut(.defaultAction)
                .disabled(!model.ready || model.applying)
            }
        }
        .padding(20)
        .frame(minWidth: 720, idealWidth: 820, minHeight: 360)
        // The write cannot be left halfway.
        .interactiveDismissDisabled(model.applying)
    }
}

/// A row of the preview with its place: two rows may read the same.
private struct IndexedRow: Identifiable {
    let index: Int
    let row: PreviewRow
    var id: Int { index }
}
