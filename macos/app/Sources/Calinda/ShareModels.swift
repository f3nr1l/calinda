// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 René Onier

// The state of the « Shares » window and of its dialogs. It lives on the main actor and holds
// only what is shown: the bridge (`SharesWindow`) holds what is read, words every row and
// every message, checks the dialogs and makes what they write; every write goes through the
// door of the writes (the window's, or the dialog's, which shows the preview over it).

import CalindaBridge
import Observation
import SwiftUI

// --- Scenes --------------------------------------------------------------------------------

/// The identifiers of the scenes of the shares, which the domain window opens.
enum ShareScenes {
    static let shares = "shares"
    static let folders = "share-folders"
}

/// The folders of a share, in a window of their own: the domain by its name, the server, the
/// share.
struct FoldersTarget: Codable, Hashable {
    let domain: String
    let server: String
    let share: String
}

/// The windows of folders open, by domain: they close with the domain window.
@MainActor
enum ShareWindows {
    private static var folders: [String: Set<FoldersTarget>] = [:]

    static func opened(_ target: FoldersTarget) {
        folders[target.domain, default: []].insert(target)
    }

    static func closed(_ target: FoldersTarget) {
        folders[target.domain]?.remove(target)
    }

    /// The domain window closes: its windows of shares and folders with it.
    static func close(domain: String, _ dismiss: DismissWindowAction) {
        dismiss(id: ShareScenes.shares, value: domain)
        for target in folders.removeValue(forKey: domain) ?? [] {
            dismiss(id: ShareScenes.folders, value: target)
        }
    }
}

extension FocusedValues {
    /// The « Shares » window in front, for its menu.
    @Entry var sharesModel: SharesModel?
}

// --- The window ----------------------------------------------------------------------------

/// The dialog shown as a sheet of the « Shares » window.
enum ShareSheet: Identifiable {
    case form(ShareDialogModel)
    case permissions(ShareRightsModel)
    case access(AccessModel)

    var id: ObjectIdentifier {
        switch self {
        case .form(let model): ObjectIdentifier(model)
        case .permissions(let model): ObjectIdentifier(model)
        case .access(let model): ObjectIdentifier(model)
        }
    }
}

@MainActor
@Observable
final class SharesModel {
    enum Phase {
        /// No server opened yet.
        case empty
        case loading
        case failed(title: String, description: String)
        case ready
    }

    let domain: Domain
    let domainName: String
    /// « Read-only » or « Writes allowed »: always visible.
    let access: String
    let door: WriteDoor
    @ObservationIgnored let window: SharesWindow

    /// The field of the server, as typed.
    var serverText = ""
    private(set) var servers: [ShareServer] = []
    private(set) var phase = Phase.empty
    private(set) var list: ShareList?
    /// A reading runs.
    private(set) var reading = false
    var selection: String?
    var sheet: ShareSheet?

    @ObservationIgnored private var pumping = false
    @ObservationIgnored private var again = false

    init(domain: Domain, info: DomainInfo) {
        self.domain = domain
        domainName = info.domain
        access = info.access
        window = SharesWindow(domain: domain)
        door = WriteDoor(domain: domain)
        servers = window.servers()
        serverText = window.lastServer() ?? ""
        window.readServers()
        awaitJobs()
    }

    var readOnly: Bool { window.readOnly() }

    /// The share chosen in the table.
    var chosen: ShareItem? {
        guard let selection else { return nil }
        return list?.shares.first { $0.name == selection }
    }

    // --- Readings --------------------------------------------------------------------------

    /// Lists the shares of the server typed, or of `server` chosen in the list.
    func open(_ server: String? = nil) {
        guard let name = window.open(server: server ?? serverText) else { return }
        if list?.server != name {
            list = nil
            selection = nil
        }
        serverText = name
        phase = .loading
        awaitJobs()
    }

    func refresh() {
        if window.reload() { awaitJobs() }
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
                while let updates = await window.next() {
                    for update in updates { apply(update) }
                }
            } while again
            pumping = false
            reading = false
        }
    }

    private func apply(_ update: SharesUpdate) {
        switch update {
        case .servers(let servers):
            self.servers = servers
        case .listed(let list):
            self.list = list
            if let selection, !list.shares.contains(where: { $0.name == selection }) {
                self.selection = nil
            }
            phase = .ready
        case .failed(let title, let description):
            list = nil
            selection = nil
            phase = .failed(title: title, description: description)
        }
    }

    func close() {
        window.close()
    }

    // --- Gestures --------------------------------------------------------------------------

    func newShare() {
        guard let form = window.newShare() else { return }
        sheet = .form(ShareDialogModel(form, window: self))
    }

    func edit(_ name: String) {
        Task { [self] in opened(await window.edit(name: name)) }
    }

    func permissions(_ name: String) {
        Task { [self] in opened(await window.permissions(name: name)) }
    }

    func delete(_ name: String) {
        Task { [self] in opened(await window.delete(name: name)) }
    }

    func effectiveAccess(_ name: String) {
        guard let access = window.access(name: name) else { return }
        sheet = .access(AccessModel(access))
    }

    /// What a gesture opened, once the share is read again.
    private func opened(_ opened: ShareOpened) {
        switch opened {
        case .form(let form):
            sheet = .form(ShareDialogModel(form, window: self))
        case .permissions(let permissions):
            sheet = .permissions(ShareRightsModel(permissions, window: self))
        case .deletion(let proposal):
            door.propose(proposal) { [weak self] written in
                if written { self?.refresh() }
            }
        case .gone(let text):
            door.announce(text, undo: nil)
        case .failed(let message):
            door.alert = .message(message)
        case .nothing:
            break
        }
    }

    /// A dialog wrote: it closes, the list is read again.
    func written() {
        sheet = nil
        refresh()
    }
}

// --- The dialog of a share -------------------------------------------------------------------

@MainActor
@Observable
final class ShareDialogModel {
    let form: ShareFormModel
    let shown: ShareFormShown
    let door: WriteDoor
    private weak var window: SharesModel?

    // The fields, as typed; every change is checked by the bridge.
    var name: String { didSet { recheck() } }
    var path: String { didSet { recheck() } }
    var remark: String { didSet { recheck() } }
    /// The limit of the connections, on or off.
    var limited: Bool { didSet { recheck() } }
    var limit: Int { didSet { recheck() } }
    var caching: UInt32 { didSet { recheck() } }
    var abe: Bool { didSet { recheck() } }
    private(set) var check: ShareCheck

    init(_ form: ShareFormModel, window: SharesModel) {
        self.form = form
        self.window = window
        shown = form.shown()
        let initial = shown.initial
        name = initial.name
        path = initial.path
        remark = initial.remark
        limited = initial.limit != nil
        limit = Int(initial.limit ?? 10)
        caching = initial.caching
        abe = initial.abe
        check = form.check(fields: initial)
        door = WriteDoor(domain: window.domain, relay: window.door)
    }

    var fields: ShareFields {
        ShareFields(
            name: name, path: path, remark: remark,
            limit: limited ? UInt32(clamping: max(limit, 1)) : nil,
            caching: caching, abe: abe)
    }

    private func recheck() {
        check = form.check(fields: fields)
    }

    func cancel() {
        window?.sheet = nil
    }

    /// « Continue… »: the preview over the dialog, which closes once written.
    func submit() {
        guard check.canContinue, let proposal = form.proposal(fields: fields) else { return }
        door.propose(proposal) { [weak self] written in
            if written { self?.window?.written() }
        }
    }
}

// --- The permissions of a share ----------------------------------------------------------------

@MainActor
@Observable
final class ShareRightsModel {
    let permissions: SharePermissions
    let door: WriteDoor
    let wellKnown: [WellKnownPrincipal]
    private weak var window: SharesModel?
    private(set) var state: SharePermissionsState

    init(_ permissions: SharePermissions, window: SharesModel) {
        self.permissions = permissions
        self.window = window
        state = permissions.state()
        wellKnown = permissions.wellKnown()
        door = WriteDoor(domain: window.domain, relay: window.door)
    }

    func setLevel(_ row: Int, deny: Bool, choice: Int) {
        state = permissions.setLevel(index: UInt32(row), deny: deny, choice: UInt32(max(choice, 0)))
    }

    func remove(_ row: Int) {
        state = permissions.remove(index: UInt32(row))
    }

    func add(sid: String) {
        state = permissions.addSid(sid: sid)
    }

    func add(_ element: Element) {
        Task { [self] in
            switch await permissions.add(dn: element.dn) {
            case .state(let state): self.state = state
            case .failed(let message): door.alert = .message(message)
            case .nothing: break
            }
        }
    }

    func cancel() {
        permissions.close()
        window?.sheet = nil
    }

    func submit() {
        guard let proposal = permissions.proposal() else { return }
        door.propose(proposal) { [weak self] written in
            guard written, let self else { return }
            permissions.close()
            window?.written()
        }
    }
}

// --- Effective access ----------------------------------------------------------------------------

@MainActor
@Observable
final class AccessModel {
    let access: EffectiveAccess
    let unc: String
    /// The account or group chosen, and its DN.
    private(set) var principal: (name: String, dn: String)?
    private(set) var reading = false
    private(set) var result: AccessResult?

    init(_ access: EffectiveAccess) {
        self.access = access
        unc = access.unc()
    }

    func choose(_ element: Element) {
        principal = (element.title, element.dn)
        reading = true
        result = nil
        Task { [self] in
            let answer = await access.compute(dn: element.dn)
            if case .stale = answer { return }
            result = answer
            reading = false
        }
    }

    func close() {
        access.close()
    }
}

extension ShareItem: Identifiable {
    public var id: String { name }
}

extension FileEntry: Identifiable {
    public var id: String { path }
}
