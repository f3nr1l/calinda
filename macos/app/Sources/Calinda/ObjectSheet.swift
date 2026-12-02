// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 René Onier

// The state of the window of a sheet. The model of the sheet is in the bridge (`Sheet`): a
// gesture is sent to it and its answer shown (the problem of an input, the bar of the
// pending changes); a reading is awaited. What stays here is what the controls hold while
// they are shown.

import AppKit
import CalindaBridge
import Foundation
import Observation

/// A row of the sheet named after an attribute: an entry where the sheet lets type, a
/// value otherwise. The labels are the messages of `fiche.blp`.
struct AttributeRow: Identifiable {
    let attribute: String
    let label: String
    var id: String { attribute }
}

@MainActor
enum SheetLayout {
    static let header = [AttributeRow(attribute: "description", label: t("Description"))]
    static let identity = [
        AttributeRow(attribute: "givenName", label: t("First name")),
        AttributeRow(attribute: "initials", label: t("Initials")),
        AttributeRow(attribute: "sn", label: t("Name")),
        AttributeRow(attribute: "displayName", label: t("Display name")),
        AttributeRow(attribute: "physicalDeliveryOfficeName", label: t("Office")),
    ]
    static let contact = [
        AttributeRow(attribute: "mail", label: t("Email")),
        AttributeRow(attribute: "telephoneNumber", label: t("Telephone")),
        AttributeRow(attribute: "mobile", label: t("Mobile")),
        AttributeRow(attribute: "wWWHomePage", label: t("Web page")),
        AttributeRow(attribute: "streetAddress", label: t("Address")),
        AttributeRow(attribute: "postalCode", label: t("ZIP/Postal code")),
        AttributeRow(attribute: "l", label: t("City")),
        AttributeRow(attribute: "st", label: t("State/province")),
    ]
    static let organization = [
        AttributeRow(attribute: "title", label: t("Job title")),
        AttributeRow(attribute: "department", label: t("Department")),
        AttributeRow(attribute: "company", label: t("Company")),
    ]
    static let group = [
        AttributeRow(attribute: "sAMAccountName", label: t("Name (pre-Windows 2000)")),
        AttributeRow(attribute: "mail", label: t("Email")),
        AttributeRow(attribute: "info", label: t("Notes")),
    ]
    static let computer = [
        AttributeRow(attribute: "dNSHostName", label: t("DNS name")),
        AttributeRow(attribute: "operatingSystem", label: t("Operating system")),
        AttributeRow(attribute: "operatingSystemVersion", label: t("Version")),
        AttributeRow(attribute: "operatingSystemServicePack", label: t("Service pack")),
        AttributeRow(attribute: "location", label: t("Physical location")),
    ]
    static let logon = [
        AttributeRow(attribute: "userPrincipalName", label: t("User logon name (UPN)")),
        AttributeRow(attribute: "sAMAccountName", label: t("Logon name (pre-Windows 2000)")),
    ]
    static let restrictions = [
        AttributeRow(
            attribute: "userWorkstations",
            label: t("Log on to (computer names separated by commas, empty: all)"))
    ]
    static let profile = [
        AttributeRow(attribute: "profilePath", label: t("Profile path")),
        AttributeRow(attribute: "scriptPath", label: t("Logon script")),
        AttributeRow(attribute: "homeDrive", label: t("Home folder drive")),
        AttributeRow(attribute: "homeDirectory", label: t("Home folder")),
    ]

    /// Every attribute the sheet may show, asked from the bridge at each reading.
    static var attributes: [String] {
        var seen = Set<String>()
        return (header + identity + contact + organization + group + computer + logon
            + restrictions + profile)
            .map(\.attribute)
            .filter { seen.insert($0).inserted }
    }

    /// The label of an option of the account, by the key the bridge gives it.
    static func optionLabel(_ key: String) -> String {
        switch key {
        case "uac:ACCOUNTDISABLE": t("Account is disabled")
        case "uac:DONT_EXPIRE_PASSWD": t("Password never expires")
        case "uac:SMARTCARD_REQUIRED": t("Smart card is required for interactive logon")
        case "uac:NOT_DELEGATED": t("Account is sensitive and cannot be delegated")
        case "uac:DONT_REQUIRE_PREAUTH": t("Do not require Kerberos preauthentication")
        default: key
        }
    }
}

/// The tabs of a sheet.
enum SheetTab: Hashable {
    case general, account, delegation, members, memberOf, laps, bitlocker, attributes, security, policy
}

@MainActor
@Observable
final class ObjectSheetModel {
    let sheet: Sheet
    let door: WriteDoor
    let texts = sheetTexts()

    private(set) var shown: SheetShown?
    private(set) var failure: (title: String, detail: String)?
    private(set) var loading = false
    private(set) var bar = SheetBar(revealed: false, summary: "", canApply: false, canClose: true) {
        didSet { attributes.draftChanged() }
    }
    /// What the entries hold, by attribute.
    var entries: [String: String] = [:]
    private(set) var problems: [String: String] = [:]
    // Account.
    private(set) var options: [String: Bool] = [:]
    private(set) var mustChange = false
    private(set) var change = ChangeRequired(possible: true, subtitle: "")
    private(set) var expires = false
    var expirationDay = ""
    private(set) var expirationProblem: String?
    private(set) var country: UInt32 = 0
    private(set) var accountState = ""
    // Account tabs and protection (`sheet_account.rs`).
    private(set) var protection = ProtectionRecord(active: false, sensitive: false, subtitle: "")
    private(set) var delegation = DelegationChoice.none
    private(set) var tabs: TabsRecord?
    /// The SPN typed, and what marks it.
    var spnTyped = ""
    private(set) var spnMark: String?
    /// The grid of the logon hours, while it is shown.
    var hoursEditor: HoursEditor?
    /// « Add Services », while it is shown.
    var servicesPicker: ServicesPicker?
    /// The home folder missing on its share: « Create Home Folder » is offered.
    private(set) var missingHomeFolder: String?
    private(set) var creatingHomeFolder = false
    let expireButton = CalindaBridge.expireButton()
    // What follows the display.
    private(set) var activity: ActivityRecord?
    private(set) var groups: GroupsRecord?
    private(set) var members: MembersRecord?
    private(set) var laps: [SecretSection]?
    private(set) var bitlocker: [SecretSection]?
    /// The secrets the user asked to see, by rank; forgotten at each reading.
    private(set) var revealed: [UInt32: String] = [:]
    var tab: SheetTab = .general {
        didSet { tabShown() }
    }
    /// The question asked when the window closes with pending changes.
    var askingToDiscard = false
    var preparing = false
    var addingMembers = false
    /// The changes were discarded to close the window.
    var closing = false

    /// The « Attributes » tab (`SheetAttributes.swift`).
    let attributes: AttributesModel
    /// The « Security » tab (`SheetSecurity.swift`).
    let security: SecurityModel
    /// The « Policy » tab (`SheetPolicy.swift`).
    let policy: PolicyModel

    init(sheet: Sheet, door: WriteDoor) {
        self.sheet = sheet
        self.door = door
        attributes = AttributesModel(tab: sheet.attributeTab())
        security = SecurityModel(security: door.domain.objectSecurity(dn: sheet.dn()), door: door)
        policy = PolicyModel(policy: door.domain.objectPolicy(dn: sheet.dn()))
        attributes.kept = { [weak self] bar in self?.bar = bar }
    }

    var readOnly: Bool { shown?.readOnly ?? true }

    func editable(_ attribute: String) -> Bool {
        shown?.fields.contains(attribute) ?? false
    }

    func value(_ attribute: String) -> String {
        let text = shown?.values[attribute] ?? ""
        return text.isEmpty ? "—" : text
    }

    // --- Reading ---------------------------------------------------------------------------

    func load() {
        loading = true
        attributes.invalidate()
        security.invalidate()
        policy.invalidate()
        Task { [self] in
            let load = await sheet.load(attributes: SheetLayout.attributes)
            switch load {
            case .shown(let shown):
                show(shown)
                followUp(shown)
            case .failed(let title, let detail):
                loading = false
                failure = (title, detail)
            case .stale:
                break
            }
        }
        Task { [self] in
            if let state = await sheet.policyState() { accountState = state }
        }
    }

    private func show(_ shown: SheetShown) {
        self.shown = shown
        failure = nil
        loading = false
        entries = shown.values
        problems = [:]
        bar = shown.bar
        revealed = [:]
        laps = nil
        bitlocker = nil
        if let account = shown.account {
            options = Dictionary(uniqueKeysWithValues: account.options.map { ($0.key, $0.active) })
            mustChange = account.mustChange
            change = account.change
            expires = account.expires
            expirationDay = account.expirationDay
            expirationProblem = nil
            if accountState.isEmpty { accountState = account.state }
        }
        country = shown.countries?.selected ?? 0
        protection = shown.protection
        delegation = shown.delegation ?? .none
        tabs = sheet.tabs(constrained: constrained)
        spnMark = nil
        if !shown.sections.accountTab, tab == .account { tab = .general }
        if !shown.sections.delegationTab, tab == .delegation { tab = .general }
        if !shown.sections.policyTab, tab == .policy { tab = .general }
        tabShown()
    }

    private func followUp(_ shown: SheetShown) {
        if shown.followUp.activity {
            activity = nil
            Task { [self] in
                if let read = await sheet.activity() { activity = read }
            }
        }
        if shown.followUp.groups {
            groups = nil
            Task { [self] in
                if let read = await sheet.groups() { groups = read }
            }
        }
        if shown.followUp.members { readMembers() }
        checkHomeFolder()
        Task { [self] in
            guard let read = await sheet.readTabs(constrained: constrained) else { return }
            if let known = read.protection {
                protection = known
            } else if let note = read.protectionNote {
                protection = ProtectionRecord(
                    active: protection.active, sensitive: protection.sensitive, subtitle: note)
            }
            tabs = read.tabs
        }
    }

    /// The home folder of the sheet looked for on its share.
    private func checkHomeFolder() {
        missingHomeFolder = nil
        guard shown?.sections.profile == true else { return }
        Task { [self] in missingHomeFolder = await sheet.missingHomeFolder() }
    }

    /// « Create Home Folder »: planned again, then the preview.
    func createHomeFolder() {
        creatingHomeFolder = true
        Task { [self] in
            switch await sheet.createHomeFolder() {
            case .propose(let proposal):
                door.propose(proposal) { [weak self] written in
                    guard let self else { return }
                    creatingHomeFolder = false
                    if written { checkHomeFolder() }
                }
            case .exists(let notice):
                creatingHomeFolder = false
                missingHomeFolder = nil
                door.announce(notice, undo: nil)
            case .nothing:
                creatingHomeFolder = false
                missingHomeFolder = nil
            case .failed(let title, let message):
                creatingHomeFolder = false
                door.alert = .simple(title: title, text: message)
            }
        }
    }

    /// « Expire Now… » of a LAPS password, then the tab read again once written.
    func expireLaps(_ section: UInt32) {
        switch sheet.expireLaps(section: section) {
        case .propose(let proposal):
            door.propose(proposal) { [weak self] written in
                guard let self, written else { return }
                Task { [self] in
                    if let read = await sheet.lapsAgain() { laps = read }
                }
            }
        case .failed(let message):
            if !message.isEmpty { door.announce(message, undo: nil) }
        }
    }

    func readMembers() {
        members = nil
        Task { [self] in
            if let read = await sheet.members() { members = read }
        }
    }

    /// The secrets are read when their tab is shown, once per reading.
    private func tabShown() {
        attributes.shown(tab == .attributes)
        security.shown(tab == .security)
        policy.shown(tab == .policy)
        switch tab {
        case .laps:
            Task { [self] in
                if let read = await sheet.laps() { laps = read }
            }
        case .bitlocker:
            Task { [self] in
                if let read = await sheet.bitlocker() { bitlocker = read }
            }
        default:
            break
        }
    }

    /// Objects were written: this one is read again, unless changes are pending in it.
    func written(_ dns: [String]) {
        guard let dn = shown?.dn, bar.canClose,
            dns.contains(where: { $0.caseInsensitiveCompare(dn) == .orderedSame })
        else { return }
        load()
    }

    // --- Changes in place ------------------------------------------------------------------

    func input(_ attribute: String, _ text: String) {
        entries[attribute] = text
        let answer = sheet.input(attribute: attribute, text: text)
        problems[attribute] = answer.problem
        bar = answer.bar
    }

    func setOption(_ key: String, _ active: Bool) {
        options[key] = active
        guard let answer = sheet.setOption(key: key, active: active) else { return }
        change = answer.change
        bar = answer.bar
        // « Must change the password » is not possible if the password never expires.
        if !change.possible, mustChange { setMustChange(false) }
    }

    func setMustChange(_ required: Bool) {
        mustChange = required
        bar = sheet.setChangeRequired(required: required)
    }

    func setCountry(_ index: UInt32) {
        country = index
        bar = sheet.setCountry(index: index)
    }

    func setExpiration(expires: Bool, day: String) {
        self.expires = expires
        expirationDay = day
        let answer = sheet.setExpiration(expires: expires, day: day)
        expirationProblem = answer.problem
        bar = answer.bar
    }

    // --- Account tabs ----------------------------------------------------------------------

    /// « Trust this account for delegation to specified services only » is chosen.
    var constrained: Bool {
        if case .constrained = delegation { return true }
        return false
    }

    private func show(_ answer: TabsAnswer) {
        bar = answer.bar
        tabs = answer.tabs
        if let refusal = answer.refusal { door.announce(refusal, undo: nil) }
    }

    func setProtection(_ wanted: Bool) {
        protection = ProtectionRecord(
            active: wanted, sensitive: protection.sensitive, subtitle: protection.subtitle)
        bar = sheet.setProtection(wanted: wanted)
    }

    func chooseDelegation(_ choice: DelegationChoice) {
        delegation = choice
        show(sheet.chooseDelegation(choice: choice))
    }

    func remove(_ list: TabList, _ key: String) {
        show(sheet.removeTabValue(list: list, key: key, constrained: constrained))
    }

    func addSpn() {
        let typed = spnTyped
        Task { [self] in
            let answer = await sheet.addSpn(typed: typed, constrained: constrained)
            spnMark = answer.mark
            if answer.clear { spnTyped = "" }
            if let warning = answer.warning { door.announce(warning, undo: nil) }
            if let done = answer.answer { show(done) }
        }
    }

    func openServices() {
        servicesPicker = sheet.servicesPicker()
    }

    func addServices() {
        guard let picker = servicesPicker else { return }
        servicesPicker = nil
        show(sheet.addServices(picker: picker))
    }

    func editHours() {
        hoursEditor = sheet.hoursEditor()
    }

    func saveHours() {
        guard let editor = hoursEditor else { return }
        hoursEditor = nil
        show(sheet.setHours(editor: editor, constrained: constrained))
    }

    func discard() {
        guard let shown = sheet.discard() else { return }
        show(shown)
        if shown.followUp.members { readMembers() }
    }

    func forgetChanges() {
        sheet.forgetChanges()
        bar = sheet.bar()
    }

    /// « Apply… »: the draft read again on the DC, then the preview.
    func apply() {
        guard bar.canApply, !preparing else { return }
        preparing = true
        Task { [self] in
            defer { preparing = false }
            switch await sheet.prepare() {
            case .propose(let proposal):
                door.propose(proposal) { [weak self] written in
                    guard let self else { return }
                    if sheet.writeFinished(written: written) { load() }
                }
            case .alreadyThere(let notice):
                door.announce(notice, undo: nil)
                load()
            case .failed(let title, let message):
                door.alert = .simple(title: title, text: message)
            }
        }
    }

    // --- Members ---------------------------------------------------------------------------

    func removeMembers(_ dns: Set<String>) {
        let record = sheet.removeMembers(dns: Array(dns))
        members = record
        bar = record.bar
    }

    func addMember(_ dn: String) {
        guard let record = sheet.addMember(dn: dn) else { return }
        members = record
        bar = record.bar
    }

    // --- Secrets ---------------------------------------------------------------------------

    func toggle(secret id: UInt32) {
        if revealed[id] != nil {
            revealed[id] = nil
        } else {
            revealed[id] = sheet.reveal(id: id)
        }
    }

    /// Copies the secret; the clipboard is emptied after the delay if it still holds it.
    func copy(secret id: UInt32) {
        guard let value = sheet.reveal(id: id) else { return }
        let board = NSPasteboard.general
        board.clearContents()
        board.setString(value, forType: .string)
        door.announce(texts.copied, undo: nil)
        let seconds = Int(texts.clipboardSeconds)
        let sheet = sheet
        Task {
            try? await Task.sleep(for: .seconds(seconds))
            let now = NSPasteboard.general.string(forType: .string)
            if sheet.clipboardStillHolds(id: id, text: now) {
                NSPasteboard.general.clearContents()
            }
        }
    }

    func close() {
        revealed = [:]
        sheet.close()
    }
}
