// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 René Onier

// The state of the « Group Policy » window. It lives on the main actor and holds only what is
// shown: the bridge (`GpoWindow`) holds what is read, builds the tree, words the detail and
// says which gestures the node chosen allows; every write is prepared by the bridge and goes
// through the door of the writes of the window.

import AppKit
import CalindaBridge
import Observation
import SwiftUI

/// The content editor of a GPO and its security settings (`GpoEditorModels.swift`): their
/// entries follow what the bridge allows.
enum GpoEditor {
    static let wired = true

    static func enabled(_ offered: Bool) -> Bool { wired && offered }
}

extension GpoIcon {
    var symbol: String {
        switch self {
        case .domain: "network"
        case .ou: "folder"
        case .gpo: "doc.text"
        case .link: "link"
        case .linkDisabled: "minus.circle"
        case .all: "list.bullet.rectangle"
        case .inconsistencies: "exclamationmark.triangle"
        case .orphan: "folder.badge.questionmark"
        }
    }
}

extension FocusedValues {
    /// The « Group Policy » window in front, for its menu.
    @Entry var gpoModel: GpoModel?
}

// --- The tree ------------------------------------------------------------------------------

/// A row of the tree, with its children. An object, for the identity NSOutlineView wants.
@MainActor
final class GpoItem: NSObject {
    let row: GpoRow
    var children: [GpoItem] = []

    init(_ row: GpoRow) {
        self.row = row
    }

    var key: String { row.key }
}

/// What the outline view is told when the tree is built again.
@MainActor
protocol GpoTreeObserver: AnyObject {
    /// The whole tree changed: unfold `expand`, choose `select`.
    func reload(expand: Set<String>, select: String?)
}

/// The dialog shown as a sheet of the window.
enum GpoSheet: Identifiable {
    case create
    case rename(String)
    case link(GpoLinkChoice)
    case filtering(GpoFiltering)
    case backUp(String)
    case restore
    case comparison(GpoComparison)

    var id: String {
        switch self {
        case .create: "create"
        case .rename: "rename"
        case .link: "link"
        case .filtering: "filtering"
        case .backUp: "backup"
        case .restore: "restore"
        case .comparison: "comparison"
        }
    }
}

@MainActor
@Observable
final class GpoModel {
    enum Phase {
        case loading
        case failed(message: String, detail: String)
        case ready
    }

    let domain: String
    /// « Read-only » or « Writes allowed »: always visible.
    let access: String
    let door: WriteDoor
    private(set) var phase = Phase.loading
    private(set) var roots: [GpoItem] = []
    private(set) var selectedKey: String?
    private(set) var chosen: GpoChosen?
    private(set) var banner: GpoBanner?
    /// A reading or a comparison runs.
    private(set) var reading = false
    var sheet: GpoSheet?

    /// The rows unfolded, kept from one tree to the next.
    @ObservationIgnored var expanded = Set<String>()
    @ObservationIgnored weak var observer: GpoTreeObserver?
    @ObservationIgnored let window: GpoWindow
    @ObservationIgnored private var pumping = false
    @ObservationIgnored private var again = false

    init(domain: Domain, info: DomainInfo) {
        self.domain = info.domain
        access = info.access
        window = GpoWindow(domain: domain)
        door = WriteDoor(domain: domain)
        reload(nil)
    }

    var actions: GpoActions? { chosen?.actions }

    // --- Readings ------------------------------------------------------------------------

    /// Reads everything again; `key`: the node to choose once read, else the one chosen.
    func reload(_ key: String?) {
        banner = window.reload(key: key)
        if roots.isEmpty { phase = .loading }
        awaitJobs()
    }

    func refresh() { reload(nil) }

    /// « Compare the DCs' SYSVOL » again.
    func compare() {
        guard let banner = window.compare() else { return }
        self.banner = banner
        awaitJobs()
    }

    /// Awaits `next` until no job runs. A job started while the loop is ending makes it go
    /// round once more (as `PreviewModel.awaitJobs`).
    private func awaitJobs() {
        reading = true
        if pumping {
            again = true
            return
        }
        pumping = true
        Task { [self] in
            repeat {
                again = false
                while let updates = await window.next() {
                    for update in updates { apply(update) }
                }
            } while again
            pumping = false
            reading = false
        }
    }

    private func apply(_ update: GpoUpdate) {
        switch update {
        case .failed(let message, let detail):
            phase = .failed(message: message, detail: detail)
            roots = []
            chosen = nil
        case .tree(let rows, let expand, let choose, let banner):
            roots = Self.items(rows)
            self.banner = banner
            phase = .ready
            expanded.formUnion(expand)
            selectedKey = choose
            show(window.choose(key: choose))
            observer?.reload(expand: expanded, select: choose)
        case .banner(let banner):
            self.banner = banner
        }
    }

    /// The items of the rows given depth first.
    private static func items(_ rows: [GpoRow]) -> [GpoItem] {
        var roots: [GpoItem] = []
        var parents: [GpoItem] = []
        for row in rows {
            let item = GpoItem(row)
            let depth = Int(row.depth)
            if parents.count > depth { parents.removeSubrange(depth...) }
            if let parent = parents.last {
                parent.children.append(item)
            } else {
                roots.append(item)
            }
            parents.append(item)
        }
        return roots
    }

    /// A row chosen in the tree.
    func select(_ key: String?) {
        guard key != selectedKey else { return }
        selectedKey = key
        show(window.choose(key: key))
    }

    /// The node chosen shown; a detail « unchanged » (an orphaned folder chosen while the
    /// SYSVOL is being read again) leaves the one shown.
    private func show(_ shown: GpoChosen) {
        if case .unchanged = shown.detail, let previous = chosen {
            chosen = GpoChosen(detail: previous.detail, actions: shown.actions, gpoName: shown.gpoName)
        } else {
            chosen = shown
        }
    }

    func showComparison() {
        sheet = .comparison(window.sysvolComparison())
    }

    // --- Writes --------------------------------------------------------------------------

    /// A gesture that needs no dialog: prepared by the bridge, then the preview.
    func perform(_ gesture: GpoGesture) {
        Task { [self] in handle(await window.prepare(gesture: gesture)) }
    }

    /// What the bridge prepared: the preview, then the window read again on the node it
    /// names; or the alert of a failure. After a dialog of the window, the preview waits for
    /// the end of its going (`doorSheet`).
    func handle(_ prepared: GpoPrepared) {
        switch prepared {
        case .proposal(let proposal, let after):
            door.propose(proposal) { [weak self] written in
                if written { self?.reload(after) }
            }
        case .failed(let message):
            door.alert = .message(message)
        case .nothing:
            break
        }
    }

    /// What the key Delete does on the node chosen.
    func remove() {
        switch actions?.remove ?? .nothing {
        case .unlink: perform(.moveLink(change: .unlink))
        case .delete: perform(.delete)
        case .deleteOrphan: perform(.deleteOrphan)
        case .nothing: break
        }
    }

    func toggle(_ toggle: GpoToggle, _ wanted: Bool) {
        perform(.toggle(toggle: toggle, wanted: wanted))
    }

    func create() { sheet = .create }

    func rename() {
        guard let name = chosen?.gpoName, actions?.rename == true else { return }
        sheet = .rename(name)
    }

    func link() {
        switch window.linkOffer() {
        case .choice(let choice): sheet = .link(choice)
        case .failed(let message): door.alert = .message(message)
        case .nothing: break
        }
    }

    func filtering() {
        if let filtering = window.filtering() { sheet = .filtering(filtering) }
    }

    func backUp() {
        guard let name = chosen?.gpoName, actions?.backUp == true else { return }
        sheet = .backUp(name)
    }

    func restore() { sheet = .restore }

    /// The backup done by the dialog: a notice, or the alert of the failure.
    func backedUp(_ outcome: GpoBackupOutcome) {
        switch outcome {
        case .done(let text): door.announce(text, undo: nil)
        case .failed(let message): door.alert = .message(message)
        case .nothing: break
        }
    }

    func close() {
        window.close()
        GpoEditorWindows.close(domain: domain)
    }
}
