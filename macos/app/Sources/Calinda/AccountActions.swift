// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 René Onier

// The actions on the accounts in the window of a domain: « File > New », the menu
// « Actions », the context menus of the table and of the tree, the Delete key. What a
// selection allows and what each action builds come from the bridge (`accounts.rs`); this
// side shows the forms as sheets and gives what they propose to the door of the writes.

import AppKit
import CalindaBridge
import SwiftUI

/// An object an action applies to: a row of the table or a node of the tree.
struct AccountTarget: Hashable {
    let dn: String
    let name: String
    let kindName: String

    init(_ row: Row) {
        dn = row.dn
        name = row.name
        kindName = row.kindName
    }

    init(_ node: Node) {
        dn = node.dn
        name = node.name
        kindName = node.kindName
    }
}

/// An entry of a menu of actions, for SwiftUI and for the menu of the NSTableView alike.
struct MenuEntry {
    let title: String
    var enabled = true
    var destructive = false
    let perform: @MainActor () -> Void
}

@MainActor
@Observable
final class AccountActions {
    let window: DomainModel
    /// The rows selected in the table.
    private(set) var selection: [AccountTarget] = []
    private(set) var allowed: AllowedActions

    /// The sheets of the window, one at a time.
    var form: AccountFormModel?
    var move: MoveModel?
    var deletion: DeletionModel?

    private var domain: Domain { window.domain }
    private var door: WriteDoor { window.door }

    init(window: DomainModel) {
        self.window = window
        allowed = window.domain.allowedActions(kinds: [])
    }

    func select(_ rows: [Row]) {
        selection = rows.map(AccountTarget.init)
        allowed = domain.allowedActions(kinds: selection.map(\.kindName))
    }

    func allowed(for targets: [AccountTarget]) -> AllowedActions {
        targets == selection ? allowed : domain.allowedActions(kinds: targets.map(\.kindName))
    }

    // --- Creation ------------------------------------------------------------------------

    /// The container chosen in the tree, else the domain.
    private var container: String {
        window.selection ?? window.root.id
    }

    func create(_ object: NewObject, in parent: String? = nil) {
        let form = domain.newForm(object: object, parent: parent ?? container)
        self.form = AccountFormModel(form, actions: self)
    }

    // --- Actions on objects ----------------------------------------------------------------

    func perform(_ action: AccountAction, on targets: [AccountTarget]? = nil) {
        let dns = (targets ?? selection).map(\.dn)
        guard !dns.isEmpty else { return }
        Task { carry(await domain.act(action: action, dns: dns)) }
    }

    /// What an action or a follow-up comes to: its preview, or its alert.
    func carry(_ outcome: ActionOutcome) {
        switch outcome {
        case .propose(let proposal): door.propose(proposal)
        case .alert(let message): door.alert = .message(message)
        case .nothing: break
        }
    }

    /// What follows a creation, once its form is gone: a second preview, on the window,
    /// shown at the end of the going of the form (`doorSheet`).
    func follow(_ followUp: FollowUp) {
        Task { carry(await domain.follow(followUp: followUp)) }
    }

    func resetPassword(of targets: [AccountTarget]? = nil) {
        guard let target = (targets ?? selection).first else { return }
        Task { open(await domain.passwordForm(dn: target.dn, name: target.name)) }
    }

    func rename(_ targets: [AccountTarget]? = nil) {
        guard let target = (targets ?? selection).first else { return }
        Task { open(await domain.renameForm(dn: target.dn, kindName: target.kindName)) }
    }

    private func open(_ opened: FormOpened) {
        switch opened {
        case .form(let form): self.form = AccountFormModel(form, actions: self)
        case .failed(let message): door.alert = .message(message)
        case .nothing: break
        }
    }

    func moveObjects(_ targets: [AccountTarget]? = nil) {
        let dns = (targets ?? selection).map(\.dn)
        guard !dns.isEmpty else { return }
        Task {
            switch await domain.moveDialog(dns: dns) {
            case .dialog(let dialog): move = MoveModel(dialog, actions: self)
            case .failed(let message): door.alert = .message(message)
            case .nothing: break
            }
        }
    }

    /// Delete…: the reinforced confirmation first.
    func askDeletion(_ targets: [AccountTarget]? = nil) {
        let targets = targets ?? selection
        guard !targets.isEmpty, allowed(for: targets).any else { return }
        deletion = DeletionModel(
            deletionQuestion(names: targets.map(\.name)), targets: targets, actions: self)
    }

    // --- Menus -----------------------------------------------------------------------------

    /// « File > New ».
    func newEntries(in parent: String? = nil) -> [MenuEntry] {
        [
            MenuEntry(title: t("User…")) { self.create(.user, in: parent) },
            MenuEntry(title: t("Group…")) { self.create(.group, in: parent) },
            MenuEntry(title: t("Organizational Unit…")) { self.create(.ou, in: parent) },
            MenuEntry(title: t("Computer…")) { self.create(.computer, in: parent) },
            MenuEntry(title: t("Contact…")) { self.create(.contact, in: parent) },
        ]
    }

    /// The actions on `targets`, in the sections of the menu « Actions » of the GTK
    /// application.
    func entries(for targets: [AccountTarget]) -> [[MenuEntry]] {
        let allowed = allowed(for: targets)
        return [
            [
                MenuEntry(title: t("Enable"), enabled: allowed.enable) {
                    self.perform(.enable, on: targets)
                },
                MenuEntry(title: t("Disable"), enabled: allowed.enable) {
                    self.perform(.disable, on: targets)
                },
                MenuEntry(title: t("Unlock"), enabled: allowed.unlock) {
                    self.perform(.unlock, on: targets)
                },
                MenuEntry(title: t("Reset Password…"), enabled: allowed.password) {
                    self.resetPassword(of: targets)
                },
                MenuEntry(title: t("Reset Account…"), enabled: allowed.resetComputers) {
                    self.perform(.resetComputers, on: targets)
                },
            ],
            [
                MenuEntry(title: t("Move…"), enabled: allowed.any) { self.moveObjects(targets) },
                MenuEntry(title: t("Rename…"), enabled: allowed.rename) { self.rename(targets) },
                MenuEntry(title: t("Delete…"), enabled: allowed.any, destructive: true) {
                    self.askDeletion(targets)
                },
            ],
            [
                MenuEntry(title: t("Protect from accidental deletion"), enabled: allowed.protect) {
                    self.perform(.protect, on: targets)
                },
                MenuEntry(title: t("Remove Protection from Deletion"), enabled: allowed.protect) {
                    self.perform(.unprotect, on: targets)
                },
            ],
        ]
    }

    /// The context menu of a node of the tree: the creations in it, then the actions on it.
    func nodeEntries(for node: Node) -> [[MenuEntry]] {
        [newEntries(in: node.dn)] + entries(for: [AccountTarget(node)])
    }
}

// --- SwiftUI menus -------------------------------------------------------------------------

/// The entries as the buttons of a SwiftUI menu, by sections.
struct MenuSections: View {
    let sections: [[MenuEntry]]

    var body: some View {
        ForEach(sections.indices, id: \.self) { index in
            if index > 0 { Divider() }
            ForEach(sections[index].indices, id: \.self) { rank in
                let entry = sections[index][rank]
                Button(entry.title, role: entry.destructive ? .destructive : nil) {
                    entry.perform()
                }
                .disabled(!entry.enabled)
            }
        }
    }
}

// --- AppKit menu of the table ----------------------------------------------------------------

/// The NSMenu of the entries; each item keeps its action.
@MainActor
func makeMenu(_ sections: [[MenuEntry]], into menu: NSMenu) {
    menu.removeAllItems()
    menu.autoenablesItems = false
    for (index, section) in sections.enumerated() {
        if index > 0 { menu.addItem(.separator()) }
        for entry in section {
            let action = MenuAction(entry.perform)
            let item = NSMenuItem(
                title: entry.title, action: #selector(MenuAction.run), keyEquivalent: "")
            item.target = action
            item.representedObject = action
            item.isEnabled = entry.enabled
            menu.addItem(item)
        }
    }
}

@MainActor
final class MenuAction: NSObject {
    let perform: @MainActor () -> Void

    init(_ perform: @escaping @MainActor () -> Void) {
        self.perform = perform
    }

    @objc func run() {
        perform()
    }
}

// --- Commands ------------------------------------------------------------------------------

private struct AccountActionsKey: FocusedValueKey {
    typealias Value = AccountActions
}

extension FocusedValues {
    var accountActions: AccountActions? {
        get { self[AccountActionsKey.self] }
        set { self[AccountActionsKey.self] = newValue }
    }
}

/// « File > New » and the menu « Actions », on the selection of the focused window.
struct AccountCommands: Commands {
    @FocusedValue(\.accountActions) private var actions
    @Environment(\.openWindow) private var openWindow

    var body: some Commands {
        // Cmd+N makes the main object of the window in front (a user here, a share in
        // « Shares », an item in the GPO editor, a domain on the home screen): the standard
        // « New Window » of the system, which took Cmd+N everywhere, moves to Shift+Cmd+N.
        CommandGroup(replacing: .newItem) {
            Button(t("New Window")) { openWindow(id: MainWindow.id) }
                .keyboardShortcut("n", modifiers: [.command, .shift])
            Menu(t("New")) {
                if let actions {
                    let entries = actions.newEntries()
                    Button(entries[0].title, action: entries[0].perform)
                        .keyboardShortcut("n")
                    ForEach(1..<entries.count, id: \.self) { index in
                        Button(entries[index].title, action: entries[index].perform)
                    }
                }
            }
            .disabled(actions == nil)
        }
        // A menu of a window shows only while that window is in front (the same rule for
        // « Group Policy » and « Shares »); its entries are disabled when they have no object.
        if let actions {
            CommandMenu(t("Actions")) {
                let sections = actions.entries(for: actions.selection)
                ForEach(sections.indices, id: \.self) { index in
                    if index > 0 { Divider() }
                    ForEach(sections[index].indices, id: \.self) { rank in
                        let entry = sections[index][rank]
                        let button = Button(entry.title, action: entry.perform)
                            .disabled(!entry.enabled)
                        if entry.destructive {
                            button.keyboardShortcut(.delete, modifiers: .command)
                        } else {
                            button
                        }
                    }
                }
            }
        }
    }
}

// --- What the window shows -------------------------------------------------------------------

/// The sheets of the actions on the accounts, on the view of the window of a domain.
struct AccountActionsPresentation: ViewModifier {
    @Bindable var actions: AccountActions

    func body(content: Content) -> some View {
        content
            .doorSheet(item: $actions.form, over: actions.window.door) { form in
                AccountFormSheet(model: form)
                    .onDisappear { form.close() }
            }
            .doorSheet(item: $actions.move, over: actions.window.door) { move in
                MoveSheet(model: move)
            }
            .doorSheet(item: $actions.deletion, over: actions.window.door) { deletion in
                DeletionSheet(model: deletion)
            }
            .focusedSceneValue(\.accountActions, actions)
    }
}

extension View {
    func accountActions(_ actions: AccountActions) -> some View {
        modifier(AccountActionsPresentation(actions: actions))
    }
}
