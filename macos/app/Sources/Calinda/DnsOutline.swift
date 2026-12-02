// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 René Onier

// The tree of the zones and their names as an NSOutlineView: a zone holds up to thousands of
// names at its first level, and NSOutlineView only asks for the rows it draws (the `List`
// of SwiftUI compares them all at each change; see `ObjectTable.swift`). The children of a
// row are asked of the bridge the first time it is unfolded. With a filter, the same view
// shows the flat list of the names found.

import AppKit
import CalindaBridge
import SwiftUI

struct DnsOutline: NSViewRepresentable {
    let model: DnsModel

    func makeCoordinator() -> Coordinator {
        Coordinator(model: model)
    }

    func makeNSView(context: Context) -> NSScrollView {
        let outline = NSOutlineView()
        outline.style = .sourceList
        outline.headerView = nil
        outline.allowsMultipleSelection = false
        outline.autoresizesOutlineColumn = true
        outline.rowSizeStyle = .default
        outline.setAccessibilityLabel(t("DNS zones and names"))
        let column = NSTableColumn(identifier: Coordinator.column)
        column.resizingMask = .autoresizingMask
        outline.addTableColumn(column)
        outline.outlineTableColumn = column
        outline.columnAutoresizingStyle = .uniformColumnAutoresizingStyle
        outline.dataSource = context.coordinator
        outline.delegate = context.coordinator
        context.coordinator.outline = outline
        model.observer = context.coordinator
        let scroll = NSScrollView()
        scroll.documentView = outline
        scroll.hasVerticalScroller = true
        scroll.autohidesScrollers = true
        scroll.drawsBackground = false
        return scroll
    }

    func updateNSView(_ scroll: NSScrollView, context: Context) {
        // The model tells the coordinator what changed (`DnsTreeObserver`).
    }

    @MainActor
    final class Coordinator: NSObject, NSOutlineViewDataSource, NSOutlineViewDelegate,
        DnsTreeObserver
    {
        static let column = NSUserInterfaceItemIdentifier("name")
        let model: DnsModel
        weak var outline: NSOutlineView?
        /// The rows unfolded by the user whose children were not there yet.
        private var waiting = Set<ObjectIdentifier>()
        /// A selection set by the model, not by the user.
        private var applying = false

        init(model: DnsModel) {
            self.model = model
        }

        private var roots: [DnsItem] { model.filtered ?? model.zones }

        // --- DnsTreeObserver ---

        func reload(_ item: DnsItem?) {
            guard let outline else { return }
            applying = true
            defer { applying = false }
            guard let item else {
                waiting.removeAll()
                outline.reloadData()
                reselect()
                return
            }
            // A row not shown (under a folded one, or out of the filter) has nothing to do.
            guard outline.row(forItem: item) >= 0 || item.isZone else { return }
            outline.reloadItem(item, reloadChildren: true)
            if waiting.contains(ObjectIdentifier(item)), item.children != nil {
                waiting.remove(ObjectIdentifier(item))
                outline.expandItem(item)
            }
        }

        func reveal(_ chain: [DnsItem]) {
            guard let outline, let last = chain.last else { return }
            applying = true
            defer { applying = false }
            for item in chain.dropLast() where item.children != nil {
                outline.reloadItem(item, reloadChildren: true)
                outline.expandItem(item)
            }
            let row = outline.row(forItem: last)
            if row >= 0 {
                outline.selectRowIndexes(IndexSet(integer: row), byExtendingSelection: false)
                outline.scrollRowToVisible(row)
            }
        }

        private func reselect() {
            guard let outline, let selected = model.selected else { return }
            let row = outline.row(forItem: selected)
            if row >= 0 {
                outline.selectRowIndexes(IndexSet(integer: row), byExtendingSelection: false)
            }
        }

        // --- Data source ---

        func outlineView(_ outlineView: NSOutlineView, numberOfChildrenOfItem item: Any?) -> Int {
            guard let item = item as? DnsItem else { return roots.count }
            return item.children?.count ?? 0
        }

        func outlineView(_ outlineView: NSOutlineView, child index: Int, ofItem item: Any?) -> Any {
            guard let item = item as? DnsItem else { return roots[index] }
            return item.children?[index] ?? item
        }

        func outlineView(_ outlineView: NSOutlineView, isItemExpandable item: Any) -> Bool {
            (item as? DnsItem)?.expandable ?? false
        }

        // --- Delegate ---

        func outlineViewItemWillExpand(_ notification: Notification) {
            guard let item = notification.userInfo?["NSObject"] as? DnsItem else { return }
            if item.children == nil {
                waiting.insert(ObjectIdentifier(item))
                model.expand(item)
            }
        }

        func outlineViewItemDidCollapse(_ notification: Notification) {
            guard let item = notification.userInfo?["NSObject"] as? DnsItem else { return }
            waiting.remove(ObjectIdentifier(item))
        }

        func outlineViewSelectionDidChange(_ notification: Notification) {
            guard !applying, let outline else { return }
            let row = outline.selectedRow
            model.select(row >= 0 ? outline.item(atRow: row) as? DnsItem : nil)
        }

        func outlineView(
            _ outlineView: NSOutlineView, viewFor tableColumn: NSTableColumn?, item: Any
        ) -> NSView? {
            guard let item = item as? DnsItem else { return nil }
            let cell =
                outlineView.makeView(withIdentifier: Self.column, owner: nil) as? DnsCell
                ?? DnsCell()
            cell.show(item)
            return cell
        }
    }
}

/// A row of the tree: the symbol, the name, and its subtitle dimmed beside it.
final class DnsCell: NSTableCellView {
    private let subtitle = NSTextField(labelWithString: "")

    init() {
        super.init(frame: .zero)
        identifier = DnsOutline.Coordinator.column
        let image = NSImageView()
        image.contentTintColor = .secondaryLabelColor
        let text = NSTextField(labelWithString: "")
        text.lineBreakMode = .byTruncatingTail
        subtitle.lineBreakMode = .byTruncatingTail
        subtitle.textColor = .secondaryLabelColor
        subtitle.font = .preferredFont(forTextStyle: .caption1)
        subtitle.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)
        text.setContentCompressionResistancePriority(.defaultHigh, for: .horizontal)
        let stack = NSStackView(views: [image, text, subtitle])
        stack.orientation = .horizontal
        stack.spacing = 5
        stack.translatesAutoresizingMaskIntoConstraints = false
        addSubview(stack)
        imageView = image
        textField = text
        NSLayoutConstraint.activate([
            image.widthAnchor.constraint(equalToConstant: 16),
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
    func show(_ item: DnsItem) {
        textField?.stringValue = item.title
        imageView?.image = NSImage(
            systemSymbolName: item.icon.symbol, accessibilityDescription: nil)
        subtitle.stringValue = item.isLoading ? t("Reading…") : item.subtitle
        subtitle.isHidden = subtitle.stringValue.isEmpty
        setAccessibilityLabel(item.accessible)
        setAccessibilityValue(item.isLoading ? t("Reading…") : nil)
    }
}
