// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 René Onier

// The tree of the « Group Policy » window as an NSOutlineView, as the DNS tree: the domain,
// its OUs and their linked GPOs, « Group Policy Objects », the inconsistencies. The tree is
// built again by the bridge after each step of a reading; the rows unfolded and the node
// chosen are kept. The contextual menu offers the gestures of the node clicked; the key
// Delete does what the bridge says (unlink, delete the GPO, delete the orphaned folder).

import AppKit
import CalindaBridge
import SwiftUI

struct GpoOutline: NSViewRepresentable {
    let model: GpoModel

    func makeCoordinator() -> Coordinator {
        Coordinator(model: model)
    }

    func makeNSView(context: Context) -> NSScrollView {
        let outline = GpoOutlineView()
        outline.style = .sourceList
        outline.headerView = nil
        outline.allowsMultipleSelection = false
        outline.autoresizesOutlineColumn = true
        outline.rowSizeStyle = .default
        outline.setAccessibilityLabel(t("Domain, organizational units and linked GPOs"))
        let column = NSTableColumn(identifier: Coordinator.column)
        column.resizingMask = .autoresizingMask
        outline.addTableColumn(column)
        outline.outlineTableColumn = column
        outline.columnAutoresizingStyle = .uniformColumnAutoresizingStyle
        outline.dataSource = context.coordinator
        outline.delegate = context.coordinator
        let menu = NSMenu()
        menu.delegate = context.coordinator
        outline.menu = menu
        outline.remove = { [weak model] in model?.remove() }
        context.coordinator.outline = outline
        model.observer = context.coordinator
        let scroll = NSScrollView()
        scroll.documentView = outline
        scroll.hasVerticalScroller = true
        scroll.autohidesScrollers = true
        scroll.drawsBackground = false
        // A tree already read (the window shown again) is shown at once.
        context.coordinator.reload(expand: model.expanded, select: model.selectedKey)
        return scroll
    }

    func updateNSView(_ scroll: NSScrollView, context: Context) {
        // The model tells the coordinator what changed (`GpoTreeObserver`).
    }

    @MainActor
    final class Coordinator: NSObject, NSOutlineViewDataSource, NSOutlineViewDelegate,
        NSMenuDelegate, GpoTreeObserver
    {
        static let column = NSUserInterfaceItemIdentifier("gpo")
        let model: GpoModel
        weak var outline: NSOutlineView?
        /// The tree is being built again by the model: the selection is not the user's.
        private var applying = false

        init(model: GpoModel) {
            self.model = model
        }

        // --- GpoTreeObserver ---

        func reload(expand: Set<String>, select: String?) {
            guard let outline else { return }
            applying = true
            defer { applying = false }
            outline.reloadData()
            unfold(model.roots, expand)
            guard let select, let item = find(select, in: model.roots) else {
                outline.deselectAll(nil)
                return
            }
            let row = outline.row(forItem: item)
            if row >= 0 {
                outline.selectRowIndexes(IndexSet(integer: row), byExtendingSelection: false)
                outline.scrollRowToVisible(row)
            }
        }

        private func unfold(_ items: [GpoItem], _ keys: Set<String>) {
            for item in items where !item.children.isEmpty && keys.contains(item.key) {
                outline?.expandItem(item)
                unfold(item.children, keys)
            }
        }

        private func find(_ key: String, in items: [GpoItem]) -> GpoItem? {
            for item in items {
                if item.key == key { return item }
                if let found = find(key, in: item.children) { return found }
            }
            return nil
        }

        // --- Data source ---

        func outlineView(_ outlineView: NSOutlineView, numberOfChildrenOfItem item: Any?) -> Int {
            guard let item = item as? GpoItem else { return model.roots.count }
            return item.children.count
        }

        func outlineView(_ outlineView: NSOutlineView, child index: Int, ofItem item: Any?) -> Any {
            guard let item = item as? GpoItem else { return model.roots[index] }
            return item.children[index]
        }

        func outlineView(_ outlineView: NSOutlineView, isItemExpandable item: Any) -> Bool {
            !((item as? GpoItem)?.children.isEmpty ?? true)
        }

        // --- Delegate ---

        func outlineViewItemDidExpand(_ notification: Notification) {
            guard !applying, let item = notification.userInfo?["NSObject"] as? GpoItem else { return }
            model.expanded.insert(item.key)
        }

        func outlineViewItemDidCollapse(_ notification: Notification) {
            guard !applying, let item = notification.userInfo?["NSObject"] as? GpoItem else { return }
            model.expanded.remove(item.key)
        }

        func outlineViewSelectionDidChange(_ notification: Notification) {
            guard !applying, let outline else { return }
            let row = outline.selectedRow
            model.select(row >= 0 ? (outline.item(atRow: row) as? GpoItem)?.key : nil)
        }

        func outlineView(
            _ outlineView: NSOutlineView, viewFor tableColumn: NSTableColumn?, item: Any
        ) -> NSView? {
            guard let item = item as? GpoItem else { return nil }
            let cell =
                outlineView.makeView(withIdentifier: Self.column, owner: nil) as? GpoCell
                ?? GpoCell()
            cell.show(item.row)
            return cell
        }

        // --- Contextual menu: the gestures of the node clicked (chosen by the click) ---

        func menuNeedsUpdate(_ menu: NSMenu) {
            menu.removeAllItems()
            menu.autoenablesItems = false
            guard let actions = model.actions else { return }
            let add = { (title: String, enabled: Bool, gesture: MenuGesture, on: Bool?) in
                let item = NSMenuItem(title: title, action: #selector(self.chosen(_:)), keyEquivalent: "")
                item.target = self
                item.representedObject = GestureBox(gesture)
                item.isEnabled = enabled
                if let on { item.state = on ? .on : .off }
                menu.addItem(item)
            }
            add(t("New GPO…"), actions.create, .create, nil)
            add(t("Edit Contents…"), GpoEditor.enabled(actions.edit), .edit, nil)
            add(t("Rename…"), actions.rename, .rename, nil)
            menu.addItem(.separator())
            add(t("Link an Existing GPO…"), actions.link, .link, nil)
            add(
                t("Block Inheritance"), actions.toggleInheritance,
                .toggle(.blockInheritance, !actions.inheritanceBlocked), actions.inheritanceBlocked)
            menu.addItem(.separator())
            add(
                t("Link Enabled"), actions.toggleLinkEnabled,
                .toggle(.linkEnabled, !actions.linkEnabled), actions.linkEnabled)
            add(
                t("Enforced link"), actions.toggleEnforced,
                .toggle(.enforced, !actions.enforced), actions.enforced)
            add(t("Move Link Up"), actions.moveUp, .perform(.moveLink(change: .up)), nil)
            add(t("Move Link Down"), actions.moveDown, .perform(.moveLink(change: .down)), nil)
            add(t("Remove the Link"), actions.unlink, .perform(.moveLink(change: .unlink)), nil)
            menu.addItem(.separator())
            add(t("Security Settings…"), GpoEditor.enabled(actions.security), .security, nil)
            add(t("Security Filtering…"), actions.filtering, .filtering, nil)
            add(t("Align SYSVOL Permissions"), actions.align, .perform(.align), nil)
            menu.addItem(.separator())
            add(t("Back Up the GPO…"), actions.backUp, .backUp, nil)
            add(t("Restore a GPO…"), actions.restore, .restore, nil)
            menu.addItem(.separator())
            add(t("Delete the GPO…"), actions.delete, .perform(.delete), nil)
            add(t("Delete the Orphaned Folder…"), actions.deleteOrphan, .perform(.deleteOrphan), nil)
            add(
                t("Remove Folders Without a GPO From SYSVOL…"), actions.removeOrphans,
                .perform(.removeOrphans), nil)
        }

        @objc func chosen(_ item: NSMenuItem) {
            guard let box = item.representedObject as? GestureBox else { return }
            switch box.gesture {
            case .none: break
            case .edit: GpoEditor.edit(model)
            case .security: GpoEditor.security(model)
            case .create: model.create()
            case .rename: model.rename()
            case .link: model.link()
            case .filtering: model.filtering()
            case .backUp: model.backUp()
            case .restore: model.restore()
            case .toggle(let toggle, let wanted): model.toggle(toggle, wanted)
            case .perform(let gesture): model.perform(gesture)
            }
        }
    }
}

/// What an entry of the contextual menu does.
enum MenuGesture {
    /// Nothing to do.
    case none
    case create, rename, link, filtering, backUp, restore
    /// The content editor, on its contents or on its security settings.
    case edit, security
    case toggle(GpoToggle, Bool)
    case perform(GpoGesture)
}

/// A gesture carried by a menu item.
final class GestureBox: NSObject {
    let gesture: MenuGesture

    init(_ gesture: MenuGesture) {
        self.gesture = gesture
    }
}

/// The outline view: a right click chooses the row clicked before the menu opens, and the
/// key Delete does what the node chosen allows.
final class GpoOutlineView: NSOutlineView {
    var remove: (@MainActor () -> Void)?

    override func menu(for event: NSEvent) -> NSMenu? {
        let row = row(at: convert(event.locationInWindow, from: nil))
        if row >= 0, !selectedRowIndexes.contains(row) {
            selectRowIndexes(IndexSet(integer: row), byExtendingSelection: false)
        }
        return row >= 0 ? super.menu(for: event) : nil
    }

    override func keyDown(with event: NSEvent) {
        // Delete and Forward Delete.
        if event.keyCode == 51 || event.keyCode == 117, let remove {
            remove()
            return
        }
        super.keyDown(with: event)
    }
}

/// A row of the tree: the symbol, the name, its subtitle dimmed beside it, and the sign of an
/// alert.
final class GpoCell: NSTableCellView {
    private let subtitle = NSTextField(labelWithString: "")
    private let alert = NSImageView()

    init() {
        super.init(frame: .zero)
        identifier = GpoOutline.Coordinator.column
        let image = NSImageView()
        image.contentTintColor = .secondaryLabelColor
        let text = NSTextField(labelWithString: "")
        text.lineBreakMode = .byTruncatingTail
        subtitle.lineBreakMode = .byTruncatingTail
        subtitle.textColor = .secondaryLabelColor
        subtitle.font = .preferredFont(forTextStyle: .caption1)
        subtitle.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)
        text.setContentCompressionResistancePriority(.defaultHigh, for: .horizontal)
        alert.image = NSImage(
            systemSymbolName: "exclamationmark.triangle.fill", accessibilityDescription: nil)
        alert.contentTintColor = .systemOrange
        alert.toolTip = t("Alert: see the details")
        let stack = NSStackView(views: [image, text, subtitle, alert])
        stack.orientation = .horizontal
        stack.spacing = 5
        stack.translatesAutoresizingMaskIntoConstraints = false
        addSubview(stack)
        imageView = image
        textField = text
        NSLayoutConstraint.activate([
            image.widthAnchor.constraint(equalToConstant: 16),
            alert.widthAnchor.constraint(equalToConstant: 14),
            stack.leadingAnchor.constraint(equalTo: leadingAnchor, constant: 2),
            stack.trailingAnchor.constraint(lessThanOrEqualTo: trailingAnchor, constant: -2),
            stack.centerYAnchor.constraint(equalTo: centerYAnchor),
        ])
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) {
        fatalError("not used")
    }

    @MainActor
    func show(_ row: GpoRow) {
        // A title may hold a line break (a name read as is): one line in the tree.
        textField?.stringValue = row.title.replacingOccurrences(of: "\n", with: " ")
        imageView?.image = NSImage(systemSymbolName: row.icon.symbol, accessibilityDescription: nil)
        subtitle.stringValue = row.subtitle
        subtitle.isHidden = row.subtitle.isEmpty
        alert.isHidden = !row.alert
        setAccessibilityLabel(row.accessible)
    }
}
