// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 René Onier

// A table of text cells as an NSTableView, for the long lists of the screens of the directory
// (attributes of an object, entries of a descriptor, deleted objects): NSTableView only asks
// for the rows it draws, where a SwiftUI `List` compares them all at each change. Each row
// has a key; double click or Return opens it, Delete removes the selection when the screen
// allows it. A row can be marked (a pending change): its text is then orange.

import AppKit
import SwiftUI

struct PlainTable: NSViewRepresentable {
    struct Column {
        let title: String
        let width: CGFloat
    }

    struct Line: Equatable {
        let key: String
        let cells: [String]
        var marked = false
        var dimmed = false
    }

    let columns: [Column]
    let lines: [Line]
    @Binding var selection: Set<String>
    var multiple = false
    let accessibilityLabel: String
    var open: ((String) -> Void)?
    var remove: (() -> Void)?

    func makeCoordinator() -> Coordinator {
        Coordinator(selection: $selection)
    }

    func makeNSView(context: Context) -> NSScrollView {
        let table = PlainTableView()
        table.target = context.coordinator
        table.doubleAction = #selector(Coordinator.opened(_:))
        table.coordinator = context.coordinator
        table.style = .inset
        table.usesAlternatingRowBackgroundColors = true
        table.allowsMultipleSelection = multiple
        table.columnAutoresizingStyle = .lastColumnOnlyAutoresizingStyle
        table.setAccessibilityLabel(accessibilityLabel)
        for (index, column) in columns.enumerated() {
            let made = NSTableColumn(identifier: NSUserInterfaceItemIdentifier("\(index)"))
            made.title = column.title
            made.width = column.width
            made.minWidth = 50
            table.addTableColumn(made)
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
        if coordinator.lines != lines {
            coordinator.lines = lines
            coordinator.applying = true
            table.reloadData()
            coordinator.applying = false
        }
        let wanted = IndexSet(lines.indices.filter { selection.contains(lines[$0].key) })
        if wanted != table.selectedRowIndexes {
            coordinator.applying = true
            table.selectRowIndexes(wanted, byExtendingSelection: false)
            if let first = wanted.first { table.scrollRowToVisible(first) }
            coordinator.applying = false
        }
    }

    @MainActor
    final class Coordinator: NSObject, NSTableViewDataSource, NSTableViewDelegate {
        var lines: [Line] = []
        var open: ((String) -> Void)?
        var remove: (() -> Void)?
        var applying = false
        private let selection: Binding<Set<String>>

        init(selection: Binding<Set<String>>) {
            self.selection = selection
        }

        @objc func opened(_ sender: NSTableView) {
            let index = sender.clickedRow >= 0 ? sender.clickedRow : sender.selectedRow
            guard lines.indices.contains(index) else { return }
            open?(lines[index].key)
        }

        func numberOfRows(in tableView: NSTableView) -> Int {
            lines.count
        }

        func tableViewSelectionDidChange(_ notification: Notification) {
            guard !applying, let table = notification.object as? NSTableView else { return }
            selection.wrappedValue = Set(
                table.selectedRowIndexes.compactMap {
                    lines.indices.contains($0) ? lines[$0].key : nil
                })
        }

        func tableView(
            _ tableView: NSTableView, viewFor tableColumn: NSTableColumn?, row: Int
        ) -> NSView? {
            guard let identifier = tableColumn?.identifier, let column = Int(identifier.rawValue),
                lines.indices.contains(row)
            else { return nil }
            let line = lines[row]
            let cell =
                tableView.makeView(withIdentifier: identifier, owner: nil) as? NSTableCellView
                ?? Self.makeCell(identifier)
            cell.textField?.stringValue = line.cells.indices.contains(column) ? line.cells[column] : ""
            cell.textField?.textColor =
                line.marked ? .systemOrange : line.dimmed ? .secondaryLabelColor : .labelColor
            return cell
        }

        private static func makeCell(_ identifier: NSUserInterfaceItemIdentifier) -> NSTableCellView {
            let cell = NSTableCellView()
            cell.identifier = identifier
            let text = NSTextField(labelWithString: "")
            text.lineBreakMode = .byTruncatingTail
            text.translatesAutoresizingMaskIntoConstraints = false
            cell.addSubview(text)
            cell.textField = text
            NSLayoutConstraint.activate([
                text.leadingAnchor.constraint(equalTo: cell.leadingAnchor, constant: 2),
                text.trailingAnchor.constraint(equalTo: cell.trailingAnchor, constant: -2),
                text.centerYAnchor.constraint(equalTo: cell.centerYAnchor),
            ])
            return cell
        }
    }
}

/// Return opens the selected row, Delete removes the selection.
private final class PlainTableView: NSTableView {
    weak var coordinator: PlainTable.Coordinator?

    override func keyDown(with event: NSEvent) {
        switch event.keyCode {
        case 36, 76: coordinator?.opened(self)
        case 51, 117:
            if let remove = coordinator?.remove, !selectedRowIndexes.isEmpty { remove() }
        default: super.keyDown(with: event)
        }
    }
}
