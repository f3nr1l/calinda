// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 René Onier

// The content editor of a GPO: one window per GPO, opened from the « Group Policy » window.
// Its state lives on the main actor and holds only what is shown: the bridge
// (`GpoContentEditor`) reads the files of the GPO, builds the tree, words every page, keeps
// the draft of each section and prepares its writing, which goes through the door of the
// window. The window is an AppKit one, so that closing it with a draft can be asked first
// (`windowShouldClose`); its content is SwiftUI.

import AppKit
import CalindaBridge
import Observation
import SwiftUI

// --- The entry point of the « Group Policy » window ----------------------------------------

extension GpoEditor {
    /// « Edit Contents… »: the editor of the GPO chosen.
    @MainActor
    static func edit(_ model: GpoModel) {
        open(model, select: nil)
    }

    /// « Security Settings… »: the same editor, on its security settings.
    @MainActor
    static func security(_ model: GpoModel) {
        open(model, select: "secu:ordinateur")
    }

    @MainActor
    private static func open(_ model: GpoModel, select: String?) {
        guard let gpo = model.window.editedGpo() else { return }
        GpoEditorWindows.open(
            domain: model.door.domain, domainName: model.domain, access: model.access, gpo: gpo,
            select: select
        ) { [weak model] in
            // The versions and the extensions of the GPO changed.
            model?.refresh()
        }
    }
}

// --- The windows ---------------------------------------------------------------------------

/// The editors open, one per GPO (by its DN); they close with the « Group Policy » window of
/// their domain.
@MainActor
enum GpoEditorWindows {
    private final class Opened {
        let domain: String
        let window: NSWindow
        let model: GpoEditorModel
        let delegate: GpoEditorWindowDelegate

        init(domain: String, window: NSWindow, model: GpoEditorModel, delegate: GpoEditorWindowDelegate) {
            self.domain = domain
            self.window = window
            self.model = model
            self.delegate = delegate
        }
    }

    private static var opened: [String: Opened] = [:]

    static func open(
        domain: Domain, domainName: String, access: String, gpo: EditedGpoView, select: String?,
        afterWrite: @escaping @MainActor () -> Void
    ) {
        if let found = opened[gpo.dn] {
            if let select { found.model.reveal(select) }
            found.window.makeKeyAndOrderFront(nil)
            return
        }
        let model = GpoEditorModel(
            domain: domain, access: access, gpo: gpo, select: select, afterWrite: afterWrite)
        let hosting = NSHostingController(rootView: GpoEditorView(model: model))
        hosting.sceneBridgingOptions = [.toolbars, .title]
        let window = NSWindow(contentViewController: hosting)
        window.styleMask = [.titled, .closable, .miniaturizable, .resizable, .fullSizeContentView]
        window.title = model.title
        window.subtitle = gpo.guid
        window.isReleasedWhenClosed = false
        window.tabbingMode = .disallowed
        window.setContentSize(NSSize(width: 1120, height: 700))
        window.contentMinSize = NSSize(width: 820, height: 480)
        let dn = gpo.dn
        let delegate = GpoEditorWindowDelegate(model: model) { opened.removeValue(forKey: dn) }
        window.delegate = delegate
        model.closeWindow = { [weak window] in window?.close() }
        opened[dn] = Opened(domain: domainName, window: window, model: model, delegate: delegate)
        window.center()
        window.makeKeyAndOrderFront(nil)
    }

    /// The « Group Policy » window of `domain` closes: its editors with it, drafts dropped.
    static func close(domain: String) {
        for (_, found) in opened where found.domain == domain {
            found.model.closeAnyway()
        }
    }
}

/// Asks the model before the window closes, and lets it go once closed.
@MainActor
final class GpoEditorWindowDelegate: NSObject, NSWindowDelegate {
    private let model: GpoEditorModel
    private let closed: () -> Void

    init(model: GpoEditorModel, closed: @escaping () -> Void) {
        self.model = model
        self.closed = closed
    }

    func windowShouldClose(_ sender: NSWindow) -> Bool {
        model.shouldClose()
    }

    func windowWillClose(_ notification: Notification) {
        model.closed()
        closed()
    }
}

// --- The tree ------------------------------------------------------------------------------

/// A node of the tree, with its children. An object, for the identity NSOutlineView wants.
@MainActor
final class EditorItem: NSObject {
    let row: EditorRow
    var children: [EditorItem] = []

    init(_ row: EditorRow) {
        self.row = row
    }

    var key: String { row.key }
}

/// What the outline view is told when the tree is built again or a node is revealed.
@MainActor
protocol EditorTreeObserver: AnyObject {
    func reload(expand: Set<String>, select: String?)
}

extension EditorIcon {
    var symbol: String {
        switch self {
        case .computer: "desktopcomputer"
        case .user: "person"
        case .folder: "folder"
        case .list: "list.bullet"
        case .question: "questionmark.folder"
        case .text: "doc.plaintext"
        case .password: "key"
        case .lock: "lock"
        case .rights: "gearshape.2"
        case .groups: "person.3"
        case .shield: "lock.shield"
        case .drive: "externaldrive"
        case .printer: "printer"
        case .shortcut: "arrow.up.forward.app"
        }
    }
}

// --- The model -----------------------------------------------------------------------------

/// The dialog shown as a sheet of the editor.
enum EditorSheet: Identifiable {
    case policy(PolicySheet)
    case raw(RawEntryDialog)
    /// An account setting of the security settings.
    case setting(SecuritySettingRow)
    /// The accounts and groups of a right or of a restricted group, or the group to restrict.
    case principals(PrincipalsDialog)
    /// An item of preferences, new or to change.
    case preference(PreferenceDialog)

    var id: String {
        switch self {
        case .policy(let sheet): "policy \(ObjectIdentifier(sheet).hashValue)"
        case .raw(let dialog): "raw \(ObjectIdentifier(dialog).hashValue)"
        case .setting(let row): "setting \(row.key)"
        case .principals(let dialog): "principals \(ObjectIdentifier(dialog).hashValue)"
        case .preference(let dialog): "preference \(ObjectIdentifier(dialog).hashValue)"
        }
    }
}

/// A question asked before the draft is lost.
enum EditorAsk: Identifiable {
    case close(EditorQuestion)
    case reload(EditorQuestion)

    var id: String {
        switch self {
        case .close: "close"
        case .reload: "reload"
        }
    }

    var question: EditorQuestion {
        switch self {
        case .close(let q), .reload(let q): q
        }
    }
}

@MainActor
@Observable
final class GpoEditorModel {
    enum Phase {
        case loading
        case failed(message: String, detail: String)
        case ready
    }

    let editor: GpoContentEditor
    let door: WriteDoor
    let title: String
    let gpo: EditedGpoView
    /// « Read-only » or « Writes allowed »: always visible.
    let access: String
    private(set) var phase = Phase.loading
    private(set) var roots: [EditorItem] = []
    private(set) var selectedKey: String?
    private(set) var page = EditorPage.empty
    /// Empty: hidden.
    private(set) var banner = ""
    private(set) var draft: EditorDraft
    /// A reading runs.
    private(set) var reading = false
    private(set) var search = ""
    private(set) var configuredOnly = false
    var sheet: EditorSheet?
    var ask: EditorAsk?
    /// Cmd+F asks the search of the page to take the focus.
    var searchFocusRequest = 0

    /// The rows unfolded, kept from one tree to the next.
    @ObservationIgnored var expanded = Set<String>()
    @ObservationIgnored weak var observer: EditorTreeObserver?
    @ObservationIgnored var closeWindow: (() -> Void)?
    @ObservationIgnored private let afterWrite: @MainActor () -> Void
    /// The node to reveal once the tree is there.
    @ObservationIgnored private var pending: String?
    @ObservationIgnored private var pumping = false
    @ObservationIgnored private var again = false

    init(
        domain: Domain, access: String, gpo: EditedGpoView, select: String?,
        afterWrite: @escaping @MainActor () -> Void
    ) {
        editor = GpoContentEditor(domain: domain, gpo: gpo)
        door = WriteDoor(domain: domain)
        title = editor.title()
        self.gpo = gpo
        self.access = access
        self.afterWrite = afterWrite
        draft = editor.draft()
        pending = select
        reload()
    }

    // --- Readings ------------------------------------------------------------------------

    /// Reads every file of the GPO again; the drafts are discarded once read.
    func reload() {
        editor.reload()
        if roots.isEmpty { phase = .loading }
        awaitJobs()
    }

    /// Cmd+R: reads again, after asking if a draft would be lost.
    func askReload() {
        if let question = editor.reloadQuestion() {
            ask = .reload(question)
        } else {
            reload()
        }
    }

    /// Awaits `next` until no job runs (as `GpoModel.awaitJobs`).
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
                while let updates = await editor.next() {
                    for update in updates { apply(update) }
                }
            } while again
            pumping = false
            reading = false
        }
    }

    private func apply(_ update: EditorUpdate) {
        switch update {
        case .failed(let message, let detail):
            phase = .failed(message: message, detail: detail)
            roots = []
            page = .empty
        case .tree(let rows, let expand, let choose):
            roots = Self.items(rows)
            phase = .ready
            expanded.formUnion(expand)
            selectedKey = choose
            observer?.reload(expand: expanded, select: choose)
            if let pending {
                self.pending = nil
                reveal(pending)
            }
        case .banner(let text):
            banner = text
        case .draft(let draft):
            self.draft = draft
        case .page:
            refreshPage()
        }
    }

    /// The items of the rows given depth first.
    private static func items(_ rows: [EditorRow]) -> [EditorItem] {
        var roots: [EditorItem] = []
        var parents: [EditorItem] = []
        for row in rows {
            let item = EditorItem(row)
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

    // --- The node chosen and its page ----------------------------------------------------

    /// A row chosen in the tree.
    func select(_ key: String?) {
        guard key != selectedKey else { return }
        selectedKey = key
        _ = editor.choose(key: key)
        refreshPage()
    }

    /// The node of `key` chosen, its parents unfolded (a category opened from a list, the
    /// security settings asked from the « Group Policy » window).
    func reveal(_ key: String) {
        guard !roots.isEmpty else {
            pending = key
            return
        }
        expanded.formUnion(editor.choose(key: key))
        selectedKey = key
        observer?.reload(expand: expanded, select: key)
        refreshPage()
    }

    func refreshPage() {
        page = editor.page(search: search, configured: configuredOnly)
    }

    func setSearch(_ text: String) {
        guard text != search else { return }
        search = text
        refreshPage()
    }

    func setConfiguredOnly(_ on: Bool) {
        guard on != configuredOnly else { return }
        configuredOnly = on
        refreshPage()
    }

    /// Cmd+F: the search of the page shown, else that of the administrative templates of the
    /// part of the node chosen.
    func find() {
        if case .templates(_, _, true, _) = page {
            searchFocusRequest += 1
            return
        }
        reveal(editor.searchKey())
        searchFocusRequest += 1
    }

    // --- The draft -----------------------------------------------------------------------

    /// What a section changed: the bar of the draft, and the page.
    func changed(_ draft: EditorDraft) {
        self.draft = draft
        refreshPage()
    }

    /// Cmd+S: the changes prepared by the bridge, then the preview; once written, the GPO is
    /// read again here and in the « Group Policy » window.
    func save() {
        guard draft.canSave else { return }
        Task { [self] in
            switch await editor.prepareSave() {
            case .proposal(let proposal, _):
                door.propose(proposal) { [weak self] written in
                    guard written, let self else { return }
                    reload()
                    afterWrite()
                }
            case .failed(let message):
                door.alert = .message(message)
            case .nothing:
                break
            }
        }
    }

    func discard() {
        changed(editor.discard())
    }

    // --- Closing -------------------------------------------------------------------------

    /// The window is asked to close: true if it may, else the question is asked.
    func shouldClose() -> Bool {
        if let question = editor.closeQuestion() {
            ask = .close(question)
            return false
        }
        return true
    }

    /// The draft given up: the window closes.
    func closeAnyway() {
        editor.closeAnyway()
        closeWindow?()
    }

    /// The window closed.
    func closed() {
        sheet = nil
        observer = nil
    }

    /// The destructive answer of the question asked.
    func confirm(_ ask: EditorAsk) {
        switch ask {
        case .close: closeAnyway()
        case .reload: reload()
        }
    }

    // --- Administrative templates --------------------------------------------------------

    /// A row of the list opened (double click, Return).
    func openPolicyRow(_ index: UInt32) {
        switch editor.openPolicyRow(index: index) {
        case .category(let key): reveal(key)
        case .policy(let sheet): self.sheet = .policy(sheet)
        case .nothing: break
        }
    }

    /// « Apply » of the sheet of a policy; false if refused (the sheet stays).
    func applyPolicy(_ sheet: PolicySheet, _ state: PolicyState?, _ inputs: [FieldValue]) -> Bool {
        guard let draft = editor.applyPolicy(sheet: sheet, state: state, inputs: inputs) else {
            return false
        }
        changed(draft)
        return true
    }

    /// The dialog of a raw entry: a new one, or the row `index` of the page.
    func rawEntry(_ index: UInt32?) {
        if let dialog = editor.rawEntryDialog(index: index) { sheet = .raw(dialog) }
    }

    func putRawEntry(_ dialog: RawEntryDialog, _ input: RawEntryInput) -> Bool {
        guard let draft = editor.putRawEntry(dialog: dialog, input: input) else { return false }
        changed(draft)
        return true
    }

    func removeRawEntry(_ index: UInt32) {
        guard let removed = editor.removeRawEntry(index: index) else { return }
        changed(removed.draft)
        door.announce(removed.text, undo: nil)
    }

    // --- Security settings ---------------------------------------------------------------

    /// « Apply » of the sheet of an account setting; false if refused.
    func applySetting(_ key: String, _ input: SecuritySettingInput) -> Bool {
        guard let draft = editor.setSecuritySetting(key: key, input: input) else { return false }
        changed(draft)
        return true
    }

    func openRight(_ name: String) {
        if let dialog = editor.rightDialog(name: name) { sheet = .principals(dialog) }
    }

    func openGroup(_ group: String, members: Bool) {
        if let dialog = editor.groupDialog(group: group, members: members) { sheet = .principals(dialog) }
    }

    func addGroup() {
        if let dialog = editor.addGroupDialog() { sheet = .principals(dialog) }
    }

    /// « Confirm » of the dialog of the accounts and groups.
    func confirmPrincipals(_ dialog: PrincipalsDialog) {
        if let draft = editor.confirmPrincipals(dialog: dialog) { changed(draft) }
    }

    func removeGroup(_ group: String) {
        if let draft = editor.removeRestrictedGroup(group: group) { changed(draft) }
    }

    // --- Preferences ---------------------------------------------------------------------

    /// A gesture of the page of preferences, with the row chosen.
    func preferenceGesture(_ gesture: PreferenceGesture, _ chosen: UInt32?) {
        switch editor.preferenceGesture(gesture: gesture, chosen: chosen) {
        case .nothing: break
        case .open(let dialog): sheet = .preference(dialog)
        case .announce(let text): door.announce(text, undo: nil)
        case .changed(let draft, let announce):
            changed(draft)
            if let announce { door.announce(announce, undo: nil) }
        }
    }

    /// « Continue » of the sheet of an item.
    func preferenceContinue(_ dialog: PreferenceDialog) -> PreferenceProceed {
        let proceed = editor.preferenceContinue(dialog: dialog)
        if case .done(let draft) = proceed { changed(draft) }
        return proceed
    }
}
