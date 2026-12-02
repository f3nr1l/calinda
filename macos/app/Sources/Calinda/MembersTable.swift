// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 René Onier

// The direct members of a group as an NSTableView: a group of the lab has 5 000 members, and
// the `List` of SwiftUI compares them all at each change (see `ObjectTable.swift`).
// NSTableView only asks for the rows it draws. Double click or Return opens a member, Delete
// removes the selected ones from the draft.

import AppKit
import CalindaBridge
import SwiftUI

struct MembersTable: NSViewRepresentable {
    let rows: [MemberRecord]
    @Binding var selection: Set<String>
    let accessibilityLabel: String
    let open: (String) -> Void
    /// Delete: the selected members removed; nil under a read-only profile.
    let remove: (() -> Void)?

    private static let name = NSUserInterfaceItemIdentifier("name")
    private static let location = NSUserInterfaceItemIdentifier("location")
    private static let state = NSUserInterfaceItemIdentifier("state")

    func makeCoordinator() -> Coordinator {
        Coordinator(selection: $selection)
    }

    func makeNSView(context: Context) -> NSScrollView {
        let table = MembersTableView()
        table.target = context.coordinator
        table.doubleAction = #selector(Coordinator.opened(_:))
        table.coordinator = context.coordinator
        table.style = .inset
        table.usesAlternatingRowBackgroundColors = true
        table.allowsMultipleSelection = true
        table.columnAutoresizingStyle = .firstColumnOnlyAutoresizingStyle
        table.setAccessibilityLabel(accessibilityLabel)
        for (identifier, title, width) in [
            (Self.name, t("Name"), CGFloat(220)), (Self.location, t("Location"), 200),
            (Self.state, t("Status"), 90),
        ] {
            let column = NSTableColumn(identifier: identifier)
            column.title = title
            column.width = width
            column.minWidth = 60
            table.addTableColumn(column)
        }
        table.dataSource = context.coordinator
        table.delegate = context.coordinator
        let scroll = NSScrollView()
        scroll.documentView = table
        scroll.hasVerticalScroller = true
        scroll.autohidesScrollers = true
        scroll.drawsBackground = false
        return scroll
    }

    func updateNSView(_ scroll: NSScrollView, context: Context) {
        let coordinator = context.coordinator
        coordinator.open = open
        coordinator.remove = remove
        guard let table = scroll.documentView as? NSTableView else { return }
        if coordinator.rows != rows {
            coordinator.rows = rows
            coordinator.applying = true
            table.reloadData()
            coordinator.applying = false
        }
        // The selection the view holds, as the rows now are (emptied after a removal).
        let wanted = IndexSet(rows.indices.filter { selection.contains(rows[$0].element.dn) })
        if wanted != table.selectedRowIndexes {
            coordinator.applying = true
            table.selectRowIndexes(wanted, byExtendingSelection: false)
            coordinator.applying = false
        }
    }

    @MainActor
    final class Coordinator: NSObject, NSTableViewDataSource, NSTableViewDelegate {
        var rows: [MemberRecord] = []
        var open: (String) -> Void = { _ in }
        var remove: (() -> Void)?
        /// A change made by the view itself, not by the user.
        var applying = false
        private let selection: Binding<Set<String>>

        init(selection: Binding<Set<String>>) {
            self.selection = selection
        }

        /// Double click or Return: the row clicked, else the first selected.
        @objc func opened(_ sender: NSTableView) {
            let index = sender.clickedRow >= 0 ? sender.clickedRow : sender.selectedRow
            guard rows.indices.contains(index) else { return }
            open(rows[index].element.dn)
        }

        func numberOfRows(in tableView: NSTableView) -> Int {
            rows.count
        }

        func tableViewSelectionDidChange(_ notification: Notification) {
            guard !applying, let table = notification.object as? NSTableView else { return }
            selection.wrappedValue = Set(
                table.selectedRowIndexes.compactMap {
                    rows.indices.contains($0) ? rows[$0].element.dn : nil
                })
        }

        func tableView(
            _ tableView: NSTableView, viewFor tableColumn: NSTableColumn?, row: Int
        ) -> NSView? {
            guard let identifier = tableColumn?.identifier, rows.indices.contains(row) else {
                return nil
            }
            let member = rows[row]
            let cell =
                tableView.makeView(withIdentifier: identifier, owner: nil) as? NSTableCellView
                ?? Self.makeCell(identifier, withIcon: identifier == MembersTable.name)
            switch identifier {
            case MembersTable.name:
                cell.textField?.stringValue = member.element.title
                cell.imageView?.image = NSImage(
                    systemSymbolName: member.element.icon.symbol, accessibilityDescription: nil)
            case MembersTable.location:
                cell.textField?.stringValue = member.element.subtitle
            default:
                cell.textField?.stringValue = member.state
                cell.textField?.textColor = .systemOrange
            }
            return cell
        }

        /// A cell as Interface Builder makes them: an optional image, one line of text.
        private static func makeCell(
            _ identifier: NSUserInterfaceItemIdentifier, withIcon: Bool
        ) -> NSTableCellView {
            let cell = NSTableCellView()
            cell.identifier = identifier
            let text = NSTextField(labelWithString: "")
            text.lineBreakMode = .byTruncatingTail
            text.translatesAutoresizingMaskIntoConstraints = false
            cell.addSubview(text)
            cell.textField = text
            var leading = cell.leadingAnchor
            var gap: CGFloat = 2
            if withIcon {
                let image = NSImageView()
                image.translatesAutoresizingMaskIntoConstraints = false
                image.contentTintColor = .secondaryLabelColor
                cell.addSubview(image)
                cell.imageView = image
                NSLayoutConstraint.activate([
                    image.leadingAnchor.constraint(equalTo: cell.leadingAnchor, constant: 2),
                    image.centerYAnchor.constraint(equalTo: cell.centerYAnchor),
                    image.widthAnchor.constraint(equalToConstant: 18),
                ])
                leading = image.trailingAnchor
                gap = 5
            }
            NSLayoutConstraint.activate([
                text.leadingAnchor.constraint(equalTo: leading, constant: gap),
                text.trailingAnchor.constraint(equalTo: cell.trailingAnchor, constant: -2),
                text.centerYAnchor.constraint(equalTo: cell.centerYAnchor),
            ])
            return cell
        }
    }
}

/// Return opens the selected member, Delete removes the selected ones.
private final class MembersTableView: NSTableView {
    weak var coordinator: MembersTable.Coordinator?

    override func keyDown(with event: NSEvent) {
        switch event.keyCode {
        // Return and the Enter of the keypad.
        case 36, 76: coordinator?.opened(self)
        // Delete and Forward Delete.
        case 51, 117:
            if let remove = coordinator?.remove, !selectedRowIndexes.isEmpty { remove() }
        default: super.keyDown(with: event)
        }
    }
}
