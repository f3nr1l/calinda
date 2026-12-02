// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 René Onier

// The « Group Policy » window driven without a window, as `GpoModel` drives it: the readings
// pumped until no job runs, the node chosen by its key, every write prepared by the bridge,
// shown through the preview, applied, then the window read again on the node it names.
//
//   calinda-essai gpo <domain> [--dc <name>] [--steps read,build,restore,orphan,clean]
//                     [--ou <name>] [--folder <path>] [--principal <text>]
//                     [--unfilter <name>] [--orphan <{GUID}>]
//
// `read` reads only. The other steps write, on GPOs named `eg-…` and under the OU `--ou`
// (default `eg-essais`), which must exist: `build` creates, renames, links, toggles, moves,
// filters, aligns and backs up; `restore` deletes the GPO backed up and restores it in place
// then as a copy; `orphan` deletes the orphaned folder `--orphan` and shows (without
// applying) the removal of every orphan; `clean` deletes every `eg-` GPO and unblocks the
// inheritance of the OU.

import CalindaBridge
import Foundation

@MainActor
final class GpoTrial {
    let opened: Domain
    let window: GpoWindow
    private(set) var chosen: GpoChosen?

    init(opened: Domain) {
        self.opened = opened
        window = GpoWindow(domain: opened)
    }

    /// Reads everything again, as `reload(after)` once a write is done, and chooses the node
    /// the bridge says.
    @discardableResult
    func reload(_ key: String?, quiet: Bool = true) async throws -> GpoChosen {
        let start = ContinuousClock.now
        let banner = window.reload(key: key)
        if !quiet { print("  reading: banner « \(banner.title) »") }
        var choose: String?
        var trees = 0
        while let updates = await window.next() {
            for update in updates {
                switch update {
                case .failed(let message, let detail):
                    throw Failure(description: "directory: \(message) \(detail)")
                case .tree(let rows, let expand, let key, let banner):
                    trees += 1
                    choose = key
                    if !quiet {
                        print(
                            "  tree \(trees) after \(format(milliseconds(since: start))) ms:"
                                + " \(rows.count) rows, \(expand.count) unfolded,"
                                + " choose \(key ?? "nothing"); banner « \(banner.title) »"
                                + (banner.details ? " [Details]" : ""))
                    }
                case .banner(let banner):
                    if !quiet { print("  banner « \(banner.title) »") }
                }
            }
        }
        let shown = window.choose(key: choose)
        chosen = shown
        if quiet {
            print("    read again in \(format(milliseconds(since: start))) ms; chosen \(choose ?? "nothing")")
        }
        return shown
    }

    /// Chooses the node of a description (`gpo:NAME`, `conteneur:NAME`, `lien:C:G`…).
    @discardableResult
    func select(_ spec: String) throws -> GpoChosen {
        guard let key = window.find(spec: spec) else {
            throw Failure(description: "no node \(spec)")
        }
        let shown = window.choose(key: key)
        chosen = shown
        return shown
    }

    func key(_ spec: String) -> String? { window.find(spec: spec) }

    /// A gesture prepared, shown through the preview, applied (if `apply`), and the window
    /// read again on the node the bridge names.
    @discardableResult
    func write(_ label: String, _ prepared: GpoPrepared, apply: Bool = true) async throws -> Driven {
        switch prepared {
        case .proposal(let proposal, let after):
            let driven = try await drive(opened, proposal, label: label, apply: apply)
            if driven.written { try await reload(after) }
            return driven
        case .failed(let message):
            throw Failure(description: "\(label): \(message.title) — \(message.text) \(message.detail)")
        case .nothing:
            throw Failure(description: "\(label): nothing to prepare")
        }
    }

    @discardableResult
    func gesture(_ label: String, _ gesture: GpoGesture, apply: Bool = true) async throws -> Driven {
        try await write(label, await window.prepare(gesture: gesture), apply: apply)
    }
}

func printLines(_ group: String, _ lines: [GpoLine]) {
    for line in lines {
        print("      [\(group)] \(line.title): \(line.value)\(line.alert ? " (!)" : "")")
    }
}

func printDetail(_ detail: GpoDetailView) {
    switch detail {
    case .unchanged: print("    detail unchanged")
    case .empty: print("    detail empty")
    case .gpo(let title, let subtitle, let alerts, let state, let versions, let links, let filtering, let details):
        print("    GPO « \(title) » — \(subtitle)")
        printLines("alert", alerts)
        printLines("state", state)
        printLines("versions", versions)
        printLines("links", links)
        printLines("filtering", filtering)
        printLines("details", details)
    case .list(let title, let subtitle, let group, let description, let rows):
        print("    « \(title) » — \(subtitle)")
        print("      \(group): \(description)")
        printLines("row", rows)
    }
}

func printActions(_ a: GpoActions) {
    let named: [(String, Bool)] = [
        ("create", a.create), ("rename", a.rename), ("edit", a.edit), ("link", a.link),
        ("unlink", a.unlink), ("up", a.moveUp), ("down", a.moveDown),
        ("enabled", a.toggleLinkEnabled), ("enforced", a.toggleEnforced),
        ("inheritance", a.toggleInheritance), ("filtering", a.filtering), ("align", a.align),
        ("backup", a.backUp), ("restore", a.restore), ("orphans", a.removeOrphans),
        ("delete", a.delete), ("delete-orphan", a.deleteOrphan),
    ]
    print(
        "    gestures: " + named.filter(\.1).map(\.0).joined(separator: " ")
            + "; link enabled \(a.linkEnabled), enforced \(a.enforced),"
            + " inheritance blocked \(a.inheritanceBlocked), Delete → \(a.remove)")
}

@MainActor
func gpo(domain: String, options: [String: String]) async throws {
    let steps = Set((options["steps"] ?? "read").split(separator: ",").map(String.init))
    let writes = !steps.subtracting(["read"]).isEmpty
    _ = try saveProfile(
        original: nil,
        draft: ProfileDraft(domain: domain, preferredDc: options["dc"], mode: .sealed, ca: nil))
    if writes {
        let profile = try setProfileReadOnly(domain: domain, readOnly: false)
        print("profile: \(profile.summary)")
    }
    let opened = try await openDomain(domain: domain)
    print("opened on \(opened.info().dc), \(opened.info().access)")
    let trial = GpoTrial(opened: opened)

    // --- Reading ---
    print("reading:")
    try await trial.reload(nil, quiet: false)
    print("  ready: \(trial.window.ready())")
    let lines = trial.window.treeLines()
    print("  tree: \(lines.count) nodes")
    for line in lines.prefix(Int(options["lines"] ?? "40") ?? 40) { print("    \(line)") }
    if let chosen = trial.chosen {
        printDetail(chosen.detail)
        printActions(chosen.actions)
    }
    let comparison = trial.window.sysvolComparison()
    print("  \(comparison.title): \(comparison.text) (\(comparison.details.count) lines)")
    for line in comparison.details.prefix(6) { print("    \(line)") }
    if let all = trial.key("gpo:Default Domain Policy") {
        let shown = trial.window.choose(key: all)
        printDetail(shown.detail)
        printActions(shown.actions)
    }

    let ou = options["ou"] ?? "eg-essais"
    let folder = options["folder"] ?? FileManager.default.temporaryDirectory.path

    // --- Build ---
    if steps.contains("build") {
        print("build:")
        try await trial.gesture("create eg-essai-1", .create(name: " eg-essai-1 "))
        print("    chosen: « \(trial.chosen?.gpoName ?? "") »")
        try trial.select("gpo:eg-essai-1")
        try await trial.gesture("rename", .rename(name: "eg-essai-1b"))
        print("    chosen: « \(trial.chosen?.gpoName ?? "") »")
        try await trial.gesture("create eg-essai-2", .create(name: "eg-essai-2"))

        for name in ["eg-essai-1b", "eg-essai-2"] {
            try trial.select("conteneur:\(ou)")
            guard case .choice(let choice) = trial.window.linkOffer() else {
                throw Failure(description: "nothing to link to \(ou)")
            }
            let rows = choice.rows(filter: name)
            print("  link offer to \(choice.container()): \(choice.rows(filter: "").count) GPOs, \(rows.count) for « \(name) »")
            guard let row = rows.first(where: { $0.title == name }) else {
                throw Failure(description: "\(name) not offered")
            }
            try await trial.write(
                "link \(name)", await trial.window.prepareLink(choice: choice, index: row.index, enforced: false))
        }
        if let chosen = trial.chosen { printDetail(chosen.detail) }

        try trial.select("lien:\(ou):eg-essai-1b")
        let enforced = try await trial.gesture("enforced", .toggle(toggle: .enforced, wanted: true))
        print("    enforced now: \(trial.chosen?.actions.enforced ?? false)")
        if let undo = enforced.undo {
            let undone = try await drive(opened, undo, label: "undo enforced")
            if undone.written { try await trial.reload(trial.key("lien:\(ou):eg-essai-1b")) }
            print("    enforced after Undo: \(trial.chosen?.actions.enforced ?? true)")
        }
        try trial.select("lien:\(ou):eg-essai-1b")
        try await trial.gesture("enforced again", .toggle(toggle: .enforced, wanted: true))

        try trial.select("lien:\(ou):eg-essai-2")
        try await trial.gesture("link disabled", .toggle(toggle: .linkEnabled, wanted: false))
        print("    link enabled now: \(trial.chosen?.actions.linkEnabled ?? true)")
        try trial.select("conteneur:\(ou)")
        try await trial.gesture("block inheritance", .toggle(toggle: .blockInheritance, wanted: true))
        print("    inheritance blocked now: \(trial.chosen?.actions.inheritanceBlocked ?? false)")
        try trial.select("lien:\(ou):eg-essai-2")
        print("    eg-essai-2 before the move: up \(trial.chosen?.actions.moveUp ?? false), down \(trial.chosen?.actions.moveDown ?? false)")
        try await trial.gesture("move up", .moveLink(change: .up))
        if let chosen = trial.chosen {
            print("    after the move: up \(chosen.actions.moveUp), down \(chosen.actions.moveDown)")
        }
        try trial.select("conteneur:\(ou)")
        if let chosen = trial.chosen { printDetail(chosen.detail) }

        try trial.select("gpo:eg-essai-1b")
        guard let filtering = trial.window.filtering() else {
            throw Failure(description: "no filtering")
        }
        var state = filtering.state()
        print("  filtering of « \(filtering.gpoName()) »: " + state.present.map(\.name).joined(separator: ", "))
        if let text = options["principal"] {
            guard let found = await filtering.search(text: text) else {
                throw Failure(description: "search overtaken")
            }
            print("    search « \(text) »: \(found.count); " + found.results.prefix(5).map(\.title).joined(separator: ", "))
            guard let first = found.results.first else { throw Failure(description: "nobody found") }
            switch await filtering.add(dn: first.dn) {
            case .state(let s): state = s
            case .failed(let message): throw Failure(description: "\(message.title): \(message.text)")
            case .nothing: throw Failure(description: "\(first.title) not added")
            }
        }
        if let name = options["unfilter"], let present = state.present.first(where: { $0.name == name }) {
            state = filtering.setKept(index: present.index, kept: false)
        }
        print(
            "    kept: " + state.present.map { "\($0.name) (\($0.subtitle))" }.joined(separator: ", ")
                + "; added: " + state.additions.map(\.name).joined(separator: ", ")
                + "; continue \(state.canContinue)")
        try await trial.write("filtering", await trial.window.prepareFiltering(filtering: filtering))
        if let chosen = trial.chosen { printDetail(chosen.detail) }

        try trial.select("gpo:eg-essai-1b")
        try await trial.gesture("align", .align)

        try trial.select("gpo:eg-essai-1b")
        try FileManager.default.createDirectory(atPath: folder, withIntermediateDirectories: true)
        switch await trial.window.backUp(folder: folder) {
        case .done(let text): print("  backup: \(text)")
        case .failed(let message): throw Failure(description: "backup: \(message.title) — \(message.text) \(message.detail)")
        case .nothing: throw Failure(description: "backup: nothing")
        }
    }

    // --- Restore ---
    if steps.contains("restore") {
        print("restore:")
        guard let key = trial.key("gpo:eg-essai-1b") else { throw Failure(description: "no eg-essai-1b") }
        try trial.select("gpo:eg-essai-1b")
        try await trial.gesture("delete eg-essai-1b", .delete)
        print("    eg-essai-1b after deletion: \(trial.key("gpo:eg-essai-1b") ?? "gone")")
        let restore = GpoRestore()
        let archives = await restore.readFolder(folder: folder)
        print("  archives in \(folder): \(archives.state)")
        for row in archives.rows { print("    \(row.title) — \(row.subtitle)") }
        guard let index = restore.indexContaining(text: "eg-essai-1b") else {
            throw Failure(description: "no archive of eg-essai-1b")
        }
        switch await restore.choose(index: index) {
        case .read(let summary, let copyName):
            printLines("archive", summary)
            print("    copy name offered: « \(copyName) »; ready in place \(restore.ready(copy: false, name: ""))")
        case .unreadable(let message): throw Failure(description: "\(message.title): \(message.text)")
        case .none: throw Failure(description: "no archive chosen")
        }
        try await trial.write(
            "restore in place",
            await trial.window.prepareRestoration(restore: restore, copy: false, name: ""))
        print("    chosen after: \(trial.window.find(spec: "gpo:eg-essai-1b") == key ? "the same GUID" : "another node")")
        if let chosen = trial.chosen { printDetail(chosen.detail) }
        print("    ready as a copy without a name: \(restore.ready(copy: true, name: " "))")
        try await trial.write(
            "restore as a copy",
            await trial.window.prepareRestoration(restore: restore, copy: true, name: "eg-essai-copie"))
        print("    copy: \(trial.key("gpo:eg-essai-copie") ?? "absent")")
    }

    // --- Orphans ---
    if steps.contains("orphan") {
        print("orphans:")
        if let orphan = options["orphan"] {
            let shown = try trial.select("orphelin:\(orphan)")
            printDetail(shown.detail)
            printActions(shown.actions)
            try await trial.gesture("delete the orphan", .deleteOrphan)
            print("    orphan after: \(trial.key("orphelin:\(orphan)") ?? "gone")")
        }
        // Every orphan of the SYSVOL of the PDC: shown, never applied (others may be there).
        try await trial.gesture("remove the orphans (preview only)", .removeOrphans, apply: false)
    }

    // --- Clean ---
    if steps.contains("clean") {
        print("clean:")
        let names = trial.window.treeLines()
            .map { $0.trimmingCharacters(in: .whitespaces) }
            .compactMap { $0.split(separator: "|").first.map { $0.trimmingCharacters(in: .whitespaces) } }
            .filter { $0.hasPrefix("eg-") }
        for name in Set(names).sorted() {
            guard trial.key("gpo:\(name)") != nil else { continue }
            try trial.select("gpo:\(name)")
            try await trial.gesture("delete \(name)", .delete)
        }
        if trial.key("conteneur:\(ou)") != nil {
            let shown = try trial.select("conteneur:\(ou)")
            if shown.actions.inheritanceBlocked {
                try await trial.gesture("unblock inheritance", .toggle(toggle: .blockInheritance, wanted: false))
            }
            if let chosen = trial.chosen { printDetail(chosen.detail) }
        }
    }

    trial.window.close()
    let history = await opened.history()
    print("history:")
    for row in history.rows().prefix(12) {
        print("  \(row.title) — \(row.subtitle)\(row.undoable ? " [undoable]" : "")")
    }
    await opened.close()
}
