// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 René Onier

// Trials of the bulk work, as the windows play it, on the ground of `EssaiLab.swift`:
//
//   calinda-essai bulk <domain> --base <dn> [--keep yes] [--cleanup yes]
//       ea-alice exported to CSV; three users imported from a CSV with their passwords
//       generated (written by the bridge in a file of mode 600, never printed, removed with
//       the temporary directory); their description set in bulk, then the series undone by
//       its « Undo » (a series of its own); the import undone the same way. Each series goes
//       through its verification, its batches and its end; the objects are read back.

import CalindaBridge
import Foundation

struct SeriesDriven {
    var finished = false
    var undo: Proposal?
}

/// A series driven to its end: « Apply » once verified, every step printed.
func driveSeries(_ opened: SeriesOpened, label: String) async throws -> SeriesDriven {
    var driven = SeriesDriven()
    let series: SeriesWindow
    switch opened {
    case .series(let window): series = window
    case .notice(let text):
        print("  \(label): notice « \(text) »")
        return driven
    case .failed(let message): throw Failure(description: "\(label): \(message.title) — \(message.text)")
    case .nothing:
        print("  \(label): nothing")
        return driven
    }
    let shown = series.shown()
    print("  \(label): « \(shown.title) » — \(shown.summary) — \(shown.batches)")
    for row in shown.rows.prefix(6) {
        print("    | \(row.object) | \(row.attribute) | \(row.before) → \(row.after)")
    }
    var steps = series.start()
    var ready = false
    var applied = false
    while true {
        for step in steps {
            switch step {
            case .unchecked(let text): print("    unchecked: \(text)")
            case .checked(let state, let problems, _, let r, let refused):
                print("    checked: \(state)\(problems.map { " — \($0)" } ?? "")\(refused.isEmpty ? "" : " refused \(refused)")")
                ready = r
            case .writing: print("    writing")
            case .stopping(let text): print("    stopping: \(text)")
            case .ended: print("    ended")
            case .reread(let objects, _): print("    reread \(objects.count) object(s)")
            case .finished(let notice, let undo):
                print("    finished: \(notice)\(undo == nil ? "" : " [Undo]")")
                driven.finished = true
                driven.undo = undo
            case .paused(let text, let resume, let overwrite, let undo):
                print("    paused: \(text) resume \(resume ?? "—") overwrite \(overwrite) undo \(undo)")
            case .proposeUndo: print("    propose undo")
            }
        }
        if let next = await series.next() {
            steps = next
            continue
        }
        guard ready, !applied else { break }
        applied = true
        if let progress = series.progress() { print("    progress before: \(progress.text)") }
        steps = series.send(action: .apply)
    }
    return driven
}

/// The undo of a series, as the notice or Cmd+Z propose it: `propose`, then the series.
func undoSeries(_ domain: Domain, _ undo: Proposal, label: String) async throws {
    switch await domain.propose(proposal: undo) {
    case .notYet:
        _ = try await driveSeries(await domain.openSeries(proposal: undo), label: label)
    case .preview: print("  \(label): a preview, not a series?")
    case .notice(let text): print("  \(label): notice \(text)")
    case .failed(let message): print("  \(label): \(message.title) \(message.text)")
    case .nothing: print("  \(label): nothing")
    }
}

func bulk(domain name: String, options: [String: String]) async throws {
    try await onGround(name, options) { domain, ou, user in
        let folder = FileManager.default.temporaryDirectory
            .appendingPathComponent("calinda-essai-\(ProcessInfo.processInfo.processIdentifier)")
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)

        print("== export")
        let texts = exportTexts(listed: 1, selected: 1)
        print("  \(texts.listed), \(texts.selected); columns « \(texts.columns) »")
        let exportPath = folder.appendingPathComponent("export.csv").path
        let bad = await domain.exportCsv(
            objects: [user], choice: ExportChoice(columns: " , ", separator: 0, values: "", readable: true, bom: false),
            path: exportPath)
        print("  no column: \(bad)")
        let done = await domain.exportCsv(
            objects: [user],
            choice: ExportChoice(columns: texts.columns, separator: 0, values: "", readable: true, bom: true),
            path: exportPath)
        print("  \(done)")
        if let text = try? String(contentsOfFile: exportPath, encoding: .utf8) {
            for line in text.split(separator: "\n").prefix(2) { print("    \(line)") }
        }

        print("== import")
        let csv = "name;sAMAccountName;description\nea-imp1;ea-imp1;importé\nea-imp2;ea-imp2;importé\nea-imp3;ea-imp3;importé\n"
        let csvPath = folder.appendingPathComponent("import.csv").path
        try csv.write(toFile: csvPath, atomically: true, encoding: .utf8)
        let choice = ImportChoice(kind: 0, parent: ou, separator: 0, generate: true, enable: true, changeAtNextLogon: true)
        let ready: ImportReady
        switch await domain.checkImport(path: csvPath, choice: choice) {
        case .problem(let text): throw Failure(description: "import: \(text)")
        case .ready(let summary, let r):
            print("  checked: \(summary)")
            ready = r
        }
        print("  passwords generated: \(ready.generated()); series before the file: \(ready.series())")
        let passwords = folder.appendingPathComponent("mots-de-passe.csv").path
        if let error = ready.writePasswords(path: passwords) { throw Failure(description: error) }
        let mode = (try? FileManager.default.attributesOfItem(atPath: passwords)[.posixPermissions] as? Int) ?? 0
        print("  passwords file written, mode \(String(mode, radix: 8)), \(ready.generated()) left in the bridge")
        let imported = try await driveSeries(ready.series(), label: "import")
        let dns = (1...3).map { "CN=ea-imp\($0),\(ou)" }
        for dn in dns { print("  read: \(await readBack(domain, dn, ["description"]))") }

        print("== change in bulk")
        let choices = changeChoices()
        print("  choices: \(choices.map(\.label))")
        print("  \(bulkSelectionText(n: 3))")
        let typed = ChangeTyped(
            choice: 0, objects: dns, membersOf: nil, attribute: "description", values: "ea masse",
            group: "", target: "", date: "")
        switch await domain.changeInBulk(typed: typed) {
        case .problem(let text): print("  problem: \(text)")
        case .opened(let opened):
            let changed = try await driveSeries(opened, label: "set description")
            for dn in dns { print("  read: \(await readBack(domain, dn, ["description"]))") }
            if let undo = changed.undo {
                try await undoSeries(domain, undo, label: "undo of the change")
                for dn in dns { print("  read: \(await readBack(domain, dn, ["description"]))") }
            }
        }
        let empty = ChangeTyped(
            choice: 0, objects: dns, membersOf: nil, attribute: "", values: "x",
            group: "", target: "", date: "")
        if case .problem(let text) = await domain.changeInBulk(typed: empty) { print("  no attribute: \(text)") }

        if let undo = imported.undo {
            print("== undo of the import")
            try await undoSeries(domain, undo, label: "undo of the import")
            for dn in dns { print("  read: \(await readBack(domain, dn, []))") }
        }
    }
}
