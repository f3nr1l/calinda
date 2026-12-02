// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 René Onier

// The table of the objects as an NSTableView. The `Table` of SwiftUI looks the same but
// compares every row at each update: with 20 000 rows the main thread stays busy about
// 300 ms per page received and the process holds some 190 MiB (measured, `Trace.swift`).
// NSTableView only asks for the rows it draws. `-CalindaTable swiftui` on the command line
// shows the SwiftUI one instead, to compare.

import AppKit
import CalindaBridge
import SwiftUI

/// A column of the table: its title, its text, and the column of the bridge that orders it.
struct ObjectColumn {
    let column: Column
    let title: String
    let width: CGFloat
    let text: (Row) -> String

    var identifier: NSUserInterfaceItemIdentifier {
        NSUserInterfaceItemIdentifier(String(describing: column))
    }

    @MainActor static let all: [ObjectColumn] = [
        ObjectColumn(column: .name, title: t("Name"), width: 220) { $0.name },
        ObjectColumn(column: .kind, title: t("Type"), width: 150) { $0.kind },
        ObjectColumn(column: .location, title: t("Location"), width: 140) { $0.location },
        ObjectColumn(column: .identifier, title: t("Logon name"), width: 130) { $0.identifier },
        ObjectColumn(column: .description, title: t("Description"), width: 200) {
            $0.descriptionText
        },
        ObjectColumn(column: .mail, title: t("Email"), width: 160) { $0.mail },
        ObjectColumn(column: .state, title: t("Status"), width: 80) { $0.state },
        ObjectColumn(column: .activity, title: t("Last logon"), width: 130) { $0.activity },
        ObjectColumn(column: .modified, title: t("Modified"), width: 130) { $0.modified },
    ]
}

struct ObjectTable: NSViewRepresentable {
    /// The rows in the order shown.
    let rows: [Row]
    /// Changes each time `rows` does: comparing 20 000 rows to know it would cost what
    /// this view avoids.
    let generation: Int
    let accessibilityLabel: String
    /// The header clicked: the bridge orders the rows.
    let order: (Column, Bool) -> Void
    /// A row opened by a double click or Return: its sheet.
    var open: (Row) -> Void = { _ in }
    /// The rows selected, after each change of the selection.
    var selected: ([Row]) -> Void = { _ in }
    /// The context menu for these rows (the clicked one, or the selection that holds it).
    var menu: ([Row]) -> [[MenuEntry]] = { _ in [] }
    /// The Delete key on these rows.
    var delete: ([Row]) -> Void = { _ in }

    func makeCoordinator() -> Coordinator {
        Coordinator(order: order)
    }

    func makeNSView(context: Context) -> NSScrollView {
        let table = OpeningTableView()
        table.target = context.coordinator
        table.doubleAction = #selector(Coordinator.opened(_:))
        table.onReturn = { [weak coordinator = context.coordinator] table in
            coordinator?.opened(table)
        }
        table.onDelete = { [weak coordinator = context.coordinator] table in
            coordinator?.deleted(table)
        }
        let menu = NSMenu()
        menu.delegate = context.coordinator
        table.menu = menu
        context.coordinator.table = table
        table.style = .inset
        table.usesAlternatingRowBackgroundColors = true
        table.allowsMultipleSelection = true
        table.allowsColumnReordering = true
        table.columnAutoresizingStyle = .noColumnAutoresizing
        table.setAccessibilityLabel(accessibilityLabel)
        for column in ObjectColumn.all {
            let tableColumn = NSTableColumn(identifier: column.identifier)
            tableColumn.title = column.title
            tableColumn.width = column.width
            tableColumn.minWidth = 60
            tableColumn.sortDescriptorPrototype = NSSortDescriptor(
                key: column.identifier.rawValue, ascending: true)
            table.addTableColumn(tableColumn)
        }
        // The order the bridge starts with: the name, ascending.
        table.sortDescriptors = [
            NSSortDescriptor(key: ObjectColumn.all[0].identifier.rawValue, ascending: true)
        ]
        table.dataSource = context.coordinator
        table.delegate = context.coordinator
        let scroll = NSScrollView()
        scroll.documentView = table
        scroll.hasVerticalScroller = true
        scroll.hasHorizontalScroller = true
        scroll.autohidesScrollers = true
        scroll.drawsBackground = false
        return scroll
    }

    func updateNSView(_ scroll: NSScrollView, context: Context) {
        let coordinator = context.coordinator
        coordinator.order = order
        coordinator.open = open
        coordinator.selected = selected
        coordinator.menu = menu
        coordinator.delete = delete
        guard coordinator.generation != generation,
            let table = scroll.documentView as? NSTableView
        else { return }
        coordinator.generation = generation
        table.setAccessibilityLabel(accessibilityLabel)
        coordinator.reload(table, rows: rows)
    }

    @MainActor
    final class Coordinator: NSObject, NSTableViewDataSource, NSTableViewDelegate, NSMenuDelegate {
        var rows: [Row] = []
        var generation = -1
        var order: (Column, Bool) -> Void
        var open: (Row) -> Void = { _ in }
        var selected: ([Row]) -> Void = { _ in }
        var menu: ([Row]) -> [[MenuEntry]] = { _ in [] }
        var delete: ([Row]) -> Void = { _ in }

        init(order: @escaping (Column, Bool) -> Void) {
            self.order = order
        }

        /// Double click or Return: the row clicked, else the first selected.
        @objc func opened(_ sender: NSTableView) {
            let index = sender.clickedRow >= 0 ? sender.clickedRow : sender.selectedRow
            guard rows.indices.contains(index) else { return }
            open(rows[index])
        }

        /// The rows replaced: the objects selected stay selected where they are now, so an
        /// action never applies to a row that took the place of another.
        func reload(_ table: NSTableView, rows newRows: [Row]) {
            let kept = Set(selectedRows(table).map(\.dn))
            rows = newRows
            // Only the visible rows are asked again.
            table.reloadData()
            if kept.isEmpty {
                if table.numberOfSelectedRows > 0 { table.deselectAll(nil) }
            } else {
                let indexes = IndexSet(rows.indices.filter { kept.contains(rows[$0].dn) })
                table.selectRowIndexes(indexes, byExtendingSelection: false)
            }
            report(table)
        }

        private func selectedRows(_ table: NSTableView) -> [Row] {
            table.selectedRowIndexes.compactMap { rows.indices.contains($0) ? rows[$0] : nil }
        }

        /// Told after the update of the view, never during it.
        private func report(_ table: NSTableView) {
            let chosen = selectedRows(table)
            Task { @MainActor [weak self] in self?.selected(chosen) }
        }

        func tableViewSelectionDidChange(_ notification: Notification) {
            guard let table = notification.object as? NSTableView else { return }
            report(table)
        }

        /// The rows a context menu or a key applies to: the clicked row, with the rest of the
        /// selection if it is part of it.
        private func targets(_ table: NSTableView) -> [Row] {
            let clicked = table.clickedRow
            guard rows.indices.contains(clicked) else { return selectedRows(table) }
            return table.selectedRowIndexes.contains(clicked) ? selectedRows(table) : [rows[clicked]]
        }

        /// The table whose menu this coordinator fills.
        weak var table: NSTableView?

        func menuNeedsUpdate(_ menu: NSMenu) {
            guard let table else { return }
            makeMenu(self.menu(targets(table)), into: menu)
        }

        func deleted(_ table: NSTableView) {
            let chosen = selectedRows(table)
            if !chosen.isEmpty { delete(chosen) }
        }

        func numberOfRows(in tableView: NSTableView) -> Int {
            rows.count
        }

        func tableView(
            _ tableView: NSTableView, viewFor tableColumn: NSTableColumn?, row: Int
        ) -> NSView? {
            guard let tableColumn, rows.indices.contains(row),
                let column = ObjectColumn.all.first(where: {
                    $0.identifier == tableColumn.identifier
                })
            else { return nil }
            let object = rows[row]
            let withIcon = column.column == .name
            let cell =
                tableView.makeView(withIdentifier: tableColumn.identifier, owner: nil)
                as? NSTableCellView ?? Self.makeCell(tableColumn.identifier, withIcon: withIcon)
            cell.textField?.stringValue = column.text(object)
            if withIcon {
                cell.imageView?.image = NSImage(
                    systemSymbolName: object.icon.symbol, accessibilityDescription: object.kind)
            }
            return cell
        }

        func tableView(
            _ tableView: NSTableView, sortDescriptorsDidChange oldDescriptors: [NSSortDescriptor]
        ) {
            guard let first = tableView.sortDescriptors.first,
                let column = ObjectColumn.all.first(where: {
                    $0.identifier.rawValue == first.key
                })
            else { return }
            order(column.column, !first.ascending)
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

/// A table that opens the selected row on Return, as a double click does.
final class OpeningTableView: NSTableView {
    var onReturn: (NSTableView) -> Void = { _ in }
    var onDelete: (NSTableView) -> Void = { _ in }

    override func keyDown(with event: NSEvent) {
        let modifiers = event.modifierFlags.intersection(.deviceIndependentFlagsMask)
        // Return and the Enter of the keypad.
        if event.keyCode == 36 || event.keyCode == 76 {
            onReturn(self)
        } else if (event.keyCode == 51 || event.keyCode == 117), modifiers.subtracting([.function, .numericPad]).isEmpty {
            // Delete and Forward Delete, alone: the deletion of the selection, confirmed.
            onDelete(self)
        } else {
            super.keyDown(with: event)
        }
    }
}
