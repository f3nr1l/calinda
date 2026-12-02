// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 René Onier

// The window of the content editor of a GPO: the tree of the GPMC in the sidebar (computer
// and user configuration; administrative templates, security settings, preferences), the
// page of the node chosen on the right, the banner of the editor above it and the bar of
// the draft below. Cmd+S previews the changes, then writes them through the door of the
// window; Cmd+R reads the GPO again; closing with a draft asks first.

import AppKit
import CalindaBridge
import SwiftUI

struct GpoEditorView: View {
    @Bindable var model: GpoEditorModel

    var body: some View {
        NavigationSplitView {
            sidebar
                .navigationSplitViewColumnWidth(min: 240, ideal: 300)
        } detail: {
            EditorPagePane(model: model)
                .safeAreaInset(edge: .top, spacing: 0) { banner }
                .safeAreaInset(edge: .bottom, spacing: 0) { draftBar }
        }
        .navigationTitle(model.title)
        .navigationSubtitle(model.gpo.guid)
        .toolbar { toolbar }
        .doorSheet(item: $model.sheet, over: model.door) { sheet in
            EditorSheetView(model: model, sheet: sheet)
        }
        .alert(
            model.ask?.question.title ?? "",
            isPresented: Binding(
                get: { model.ask != nil },
                set: { if !$0 { model.ask = nil } }),
            presenting: model.ask
        ) { ask in
            Button(ask.question.cancel, role: .cancel) {}
            Button(ask.question.confirm, role: .destructive) { model.confirm(ask) }
        } message: { ask in
            Text(ask.question.body)
        }
        .writeDoor(model.door)
        .frame(minWidth: 820, minHeight: 480)
    }

    // --- Sidebar -------------------------------------------------------------------------

    @ViewBuilder private var sidebar: some View {
        switch model.phase {
        case .loading:
            VStack(spacing: 8) {
                ProgressView()
                Text(t("Reading…")).foregroundStyle(.secondary)
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
        case .failed(let message, let detail):
            ContentUnavailableView {
                Label(message, systemImage: "exclamationmark.triangle")
            } description: {
                Text(detail)
            } actions: {
                Button(t("Try Again"), action: model.reload)
            }
        case .ready:
            EditorOutline(model: model)
        }
    }

    // --- Banner and draft ----------------------------------------------------------------

    @ViewBuilder private var banner: some View {
        if !model.banner.isEmpty {
            HStack(spacing: 10) {
                Image(systemName: "exclamationmark.triangle.fill")
                    .foregroundStyle(.orange)
                    .accessibilityHidden(true)
                Text(model.banner)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .fixedSize(horizontal: false, vertical: true)
            }
            .padding(.horizontal, 14)
            .padding(.vertical, 8)
            .background(.orange.opacity(0.12))
            .overlay(alignment: .bottom) { Divider() }
            .accessibilityElement(children: .combine)
        }
    }

    private var draftBar: some View {
        HStack(spacing: 8) {
            if model.reading {
                ProgressView().controlSize(.small)
            }
            if model.draft.revealed {
                Image(systemName: "pencil.circle.fill")
                    .foregroundStyle(.tint)
                    .accessibilityHidden(true)
                Text(model.draft.summary)
                    .foregroundStyle(.primary)
            }
            Spacer()
            Text(model.access).foregroundStyle(.secondary)
            if model.draft.revealed {
                Button(t("Discard"), action: model.discard)
                    .disabled(!model.draft.canDiscard)
                Button(t("Save…"), action: model.save)
                    .buttonStyle(.borderedProminent)
                    .disabled(!model.draft.canSave)
                    .help(t("Preview the changes, then write them (Ctrl+S)"))
            }
        }
        .font(.callout)
        .lineLimit(1)
        .padding(.horizontal, 12)
        .padding(.vertical, 6)
        .frame(maxWidth: .infinity)
        .background(.bar)
        .overlay(alignment: .top) { Divider() }
        .accessibilityElement(children: .contain)
    }

    // --- Toolbar -------------------------------------------------------------------------

    @ToolbarContentBuilder private var toolbar: some ToolbarContent {
        ToolbarItemGroup(placement: .primaryAction) {
            Button(t("Reload the GPO"), systemImage: "arrow.clockwise", action: model.askReload)
                .help(t("Reload the GPO"))
                .keyboardShortcut("r")
            Button(t("Discard Changes"), systemImage: "arrow.uturn.backward", action: model.discard)
                .help(t("Discard Changes"))
                .disabled(!model.draft.canDiscard)
            Button(t("Save…"), systemImage: "square.and.arrow.down", action: model.save)
                .help(t("Preview the changes, then write them (Ctrl+S)"))
                .keyboardShortcut("s")
                .disabled(!model.draft.canSave)
            // Cmd+F: the search of the page, or that of the administrative templates.
            Button(t("Search the administrative templates"), systemImage: "magnifyingglass", action: model.find)
                .help(t("Search the administrative templates"))
                .keyboardShortcut("f")
        }
    }
}

// --- The page of the node chosen -----------------------------------------------------------

struct EditorPagePane: View {
    let model: GpoEditorModel

    var body: some View {
        switch model.page {
        case .empty:
            ContentUnavailableView(t("GPO Contents"), systemImage: "doc.text")
        case .folder(let title, let subtitle, let rows):
            EditorFolderPage(model: model, title: title, subtitle: subtitle, rows: rows)
        case .templates(let title, let subtitle, let searchVisible, let content):
            TemplatesPage(
                model: model, title: title, subtitle: subtitle, searchVisible: searchVisible,
                content: content)
        case .security(let title, let subtitle, let page):
            GpoSecurityPage(model: model, title: title, subtitle: subtitle, page: page)
        case .preferences(let title, let subtitle, let page):
            PreferencesPage(model: model, title: title, subtitle: subtitle, page: page)
        }
    }
}

/// The title of a page, and the path of its parents under it.
struct EditorPageHeading: View {
    let title: String
    let subtitle: String

    var body: some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(title).font(.title2.bold())
            if !subtitle.isEmpty {
                Text(subtitle).foregroundStyle(.secondary).lineLimit(1).truncationMode(.middle)
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .accessibilityElement(children: .combine)
        .accessibilityAddTraits(.isHeader)
    }
}

/// A node of the editor (a part, an anchor): its children, each opened by a double click.
private struct EditorFolderPage: View {
    let model: GpoEditorModel
    let title: String
    let subtitle: String
    let rows: [EditorFolderRow]
    @State private var selection: String?

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            EditorPageHeading(title: title, subtitle: subtitle)
                .padding([.horizontal, .top], 16)
            List(rows, id: \.key, selection: $selection) { row in
                Label(row.title, systemImage: row.icon.symbol)
                    .tag(row.key)
            }
            .contextMenu(forSelectionType: String.self) { _ in
            } primaryAction: { keys in
                if let key = keys.first { model.reveal(key) }
            }
            .accessibilityLabel(t("Folder contents"))
        }
    }
}

/// The dialog shown as a sheet of the editor.
private struct EditorSheetView: View {
    let model: GpoEditorModel
    let sheet: EditorSheet

    var body: some View {
        switch sheet {
        case .policy(let policy): PolicyDialog(model: model, sheet: policy)
        case .raw(let dialog): RawEntrySheet(model: model, dialog: dialog)
        case .setting(let row): SecuritySettingSheet(model: model, row: row)
        case .principals(let dialog): PrincipalsSheet(model: model, dialog: dialog)
        case .preference(let dialog): PreferenceSheet(model: model, dialog: dialog)
        }
    }
}

// --- The tree ------------------------------------------------------------------------------

/// The tree of the editor as an NSOutlineView, as the tree of the « Group Policy » window.
struct EditorOutline: NSViewRepresentable {
    let model: GpoEditorModel

    func makeCoordinator() -> Coordinator {
        Coordinator(model: model)
    }

    func makeNSView(context: Context) -> NSScrollView {
        let outline = NSOutlineView()
        outline.style = .sourceList
        outline.headerView = nil
        outline.allowsMultipleSelection = false
        outline.autoresizesOutlineColumn = true
        outline.setAccessibilityLabel(t("GPO contents: computer and user configuration"))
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
        context.coordinator.reload(expand: model.expanded, select: model.selectedKey)
        return scroll
    }

    func updateNSView(_ scroll: NSScrollView, context: Context) {
        // The model tells the coordinator what changed (`EditorTreeObserver`).
    }

    @MainActor
    final class Coordinator: NSObject, NSOutlineViewDataSource, NSOutlineViewDelegate,
        EditorTreeObserver
    {
        static let column = NSUserInterfaceItemIdentifier("editor")
        let model: GpoEditorModel
        weak var outline: NSOutlineView?
        /// The tree is being built again by the model: the selection is not the user's.
        private var applying = false

        init(model: GpoEditorModel) {
            self.model = model
        }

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

        private func unfold(_ items: [EditorItem], _ keys: Set<String>) {
            for item in items where !item.children.isEmpty && keys.contains(item.key) {
                outline?.expandItem(item)
                unfold(item.children, keys)
            }
        }

        private func find(_ key: String, in items: [EditorItem]) -> EditorItem? {
            for item in items {
                if item.key == key { return item }
                if let found = find(key, in: item.children) { return found }
            }
            return nil
        }

        func outlineView(_ outlineView: NSOutlineView, numberOfChildrenOfItem item: Any?) -> Int {
            guard let item = item as? EditorItem else { return model.roots.count }
            return item.children.count
        }

        func outlineView(_ outlineView: NSOutlineView, child index: Int, ofItem item: Any?) -> Any {
            guard let item = item as? EditorItem else { return model.roots[index] }
            return item.children[index]
        }

        func outlineView(_ outlineView: NSOutlineView, isItemExpandable item: Any) -> Bool {
            !((item as? EditorItem)?.children.isEmpty ?? true)
        }

        func outlineViewItemDidExpand(_ notification: Notification) {
            guard !applying, let item = notification.userInfo?["NSObject"] as? EditorItem else { return }
            model.expanded.insert(item.key)
        }

        func outlineViewItemDidCollapse(_ notification: Notification) {
            guard !applying, let item = notification.userInfo?["NSObject"] as? EditorItem else { return }
            model.expanded.remove(item.key)
        }

        func outlineViewSelectionDidChange(_ notification: Notification) {
            guard !applying, let outline else { return }
            let row = outline.selectedRow
            model.select(row >= 0 ? (outline.item(atRow: row) as? EditorItem)?.key : nil)
        }

        func outlineView(
            _ outlineView: NSOutlineView, viewFor tableColumn: NSTableColumn?, item: Any
        ) -> NSView? {
            guard let item = item as? EditorItem else { return nil }
            let cell =
                outlineView.makeView(withIdentifier: Self.column, owner: nil) as? EditorCell
                ?? EditorCell()
            cell.show(item.row)
            return cell
        }
    }
}

/// A row of the tree: the symbol and the title.
final class EditorCell: NSTableCellView {
    init() {
        super.init(frame: .zero)
        identifier = EditorOutline.Coordinator.column
        let image = NSImageView()
        image.contentTintColor = .secondaryLabelColor
        let text = NSTextField(labelWithString: "")
        text.lineBreakMode = .byTruncatingTail
        let stack = NSStackView(views: [image, text])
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
    func show(_ row: EditorRow) {
        textField?.stringValue = row.title
        imageView?.image = NSImage(systemSymbolName: row.icon.symbol, accessibilityDescription: nil)
        setAccessibilityLabel(row.accessible)
    }
}
