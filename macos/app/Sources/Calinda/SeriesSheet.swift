// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 René Onier

// The dialog of a series (an import, a change in bulk, the undo of either): one row per
// object, the prior verification of every batch, then the batches written one after the
// other with their progress and « Stop »; a series stopped can be resumed, written over the
// changes made since, or its written part undone. The machine is the bridge's
// (`SeriesWindow`), pumped as the preview is (`PreviewModel`).

import CalindaBridge
import SwiftUI

@MainActor
@Observable
final class SeriesModel: Identifiable {
    let id = UUID()
    let series: SeriesWindow
    let shown: SeriesShown
    private(set) var checking = true
    private(set) var state = ""
    private(set) var problems: String?
    private(set) var batches: String
    private(set) var ready = false
    private(set) var writing = false
    private(set) var canStop = true
    private(set) var progress: SeriesProgress?
    private(set) var paused: (text: String, resume: String?, overwrite: Bool, undo: Bool)?
    private(set) var done = false

    private weak var door: WriteDoor?
    private var pumping = false
    private var again = false

    init(_ series: SeriesWindow, door: WriteDoor) {
        self.series = series
        self.door = door
        shown = series.shown()
        batches = shown.batches
    }

    func start() { carry(series.start()) }
    func apply() { if ready, !writing { carry(series.send(action: .apply)) } }
    func stop() { carry(series.send(action: .stop)) }
    func resume() { carry(series.send(action: .resume)) }
    func overwrite() { carry(series.send(action: .overwrite)) }
    func undo() { carry(series.send(action: .undo)) }

    func close() {
        guard !writing else { return }
        done = true
        door?.series = nil
    }

    private func carry(_ steps: [SeriesStep]) {
        handle(steps)
        guard !pumping else {
            again = true
            return
        }
        pumping = true
        Task { [self] in
            repeat {
                again = false
                while let next = await series.next() { handle(next) }
            } while again
            pumping = false
        }
    }

    private func handle(_ steps: [SeriesStep]) {
        for step in steps {
            switch step {
            case .unchecked(let text):
                checking = false
                state = text
                ready = false
            case .checked(let state, let problems, let batches, let ready, _):
                checking = false
                self.state = state
                self.problems = problems
                if let batches { self.batches = batches }
                self.ready = ready
            case .writing:
                writing = true
                ready = false
                paused = nil
                canStop = true
                followProgress()
            case .stopping(let text):
                canStop = false
                progress = SeriesProgress(fraction: progress?.fraction ?? 0, text: text)
            case .ended:
                writing = false
                progress = nil
            case .reread(let objects, let report):
                door?.reread(objects, report: report)
            case .finished(let notice, let undo):
                done = true
                door?.series = nil
                door?.announce(notice, undo: undo)
            case .paused(let text, let resume, let overwrite, let undo):
                paused = (text, resume, overwrite, undo)
            case .proposeUndo(let proposal):
                done = true
                door?.series = nil
                door?.propose(proposal)
            }
        }
    }

    private func followProgress() {
        Task { [self] in
            while writing, !done {
                if let now = series.progress(), canStop { progress = now }
                try? await Task.sleep(for: .milliseconds(200))
            }
        }
    }
}

extension WriteDoor {
    /// The undo of a whole series, which `Domain.propose` answered `notYet` for.
    func openSeries(_ proposal: Proposal) {
        Task { [self] in show(await domain.openSeries(proposal: proposal)) }
    }

    /// A series opened: its dialog, or what goes instead.
    func show(_ opened: SeriesOpened) {
        switch opened {
        case .series(let window):
            let model = SeriesModel(window, door: self)
            series = model
            model.start()
        case .notice(let text):
            announce(text, undo: nil)
        case .failed(let message):
            alert = .message(message)
        case .nothing:
            break
        }
    }
}

struct SeriesSheet: View {
    let model: SeriesModel

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text(model.shown.title).font(.title2.bold())
            if let banner = model.shown.banner {
                Label(banner, systemImage: "lock")
                    .padding(8)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(.yellow.opacity(0.2), in: RoundedRectangle(cornerRadius: 6))
            }
            Text(model.shown.summary)
            let columns = model.shown.columns ?? [t("Attribute"), t("Before"), t("After")]
            PlainTable(
                columns: [
                    .init(title: t("Object"), width: 240), .init(title: columns[0], width: 140),
                    .init(title: columns[1], width: 160), .init(title: columns[2], width: 160),
                ],
                lines: model.shown.rows.enumerated().map { index, row in
                    PlainTable.Line(
                        key: "\(index)", cells: [row.object, row.attribute, row.before, row.after])
                },
                selection: .constant([]),
                accessibilityLabel: t("Objects of the change"))
            .frame(minHeight: 180)
            Text(model.batches).font(.callout).foregroundStyle(.secondary)
            HStack(spacing: 8) {
                if model.checking {
                    ProgressView().controlSize(.small)
                    Text(t("Checking beforehand…"))
                } else {
                    Text(model.state)
                }
            }
            if let problems = model.problems {
                Text(problems).foregroundStyle(.red).textSelection(.enabled)
            }
            if model.writing {
                VStack(alignment: .leading, spacing: 4) {
                    ProgressView(value: model.progress?.fraction ?? 0)
                    HStack {
                        Text(model.progress?.text ?? "").font(.callout)
                        Spacer()
                        Button(t("Stop"), action: model.stop)
                            .disabled(!model.canStop)
                            .help(t("Stops after the batch being written; what is written stays written, and can be resumed or undone"))
                    }
                }
                .accessibilityElement(children: .contain)
                .accessibilityLabel(t("Progress of the batches"))
            }
            if let paused = model.paused {
                Text(paused.text).textSelection(.enabled)
                HStack {
                    if let resume = paused.resume {
                        Button(resume, action: model.resume)
                    }
                    if paused.overwrite {
                        Button(t("Write over Their Changes"), action: model.overwrite)
                            .help(t("Reads again the objects changed since they were read, and writes the batch over these changes"))
                    }
                    if paused.undo {
                        Button(t("Undo What Is Written"), action: model.undo)
                    }
                }
            }
            HStack {
                Spacer()
                Button(t("Close"), role: .cancel, action: model.close)
                    .keyboardShortcut(.cancelAction)
                    .disabled(model.writing)
                Button(t("Apply"), action: model.apply)
                    .keyboardShortcut(.defaultAction)
                    .disabled(!model.ready || model.writing)
            }
        }
        .padding(20)
        .frame(minWidth: 760, idealWidth: 860, minHeight: 440)
        .interactiveDismissDisabled(model.writing)
    }
}
