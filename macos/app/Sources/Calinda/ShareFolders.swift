// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 René Onier

// « Folders and NTFS Permissions » of a share, in a window of its own: the tree of the folders
// read on demand (an NSOutlineView: a folder is read when it is unfolded), the folder chosen
// with its « Security… » and « Effective Access… », and its files, read when asked. The SMB
// session of the share is held by the bridge (`ShareFolders`) and closed with the window;
// the security dialogs open as sheets of the window, on the same session.

import AppKit
import CalindaBridge
import SwiftUI

// --- State ---------------------------------------------------------------------------------

/// A folder of the tree. An object, for the identity NSOutlineView wants.
@MainActor
final class FolderNode: NSObject {
    let name: String
    let path: String
    /// None while its folders are not read.
    var children: [FolderNode]?
    var reading = false

    init(name: String, path: String) {
        self.name = name
        self.path = path
    }
}

/// What the outline view is told when folders are read.
@MainActor
protocol FoldersObserver: AnyObject {
    /// The root is read: the whole tree, the root unfolded and chosen.
    func reloadAll()
    /// The folders of `node` are read.
    func reload(_ node: FolderNode)
}

/// The dialog shown as a sheet of the window.
enum FoldersSheet: Identifiable {
    case security(NtfsDialogModel)
    case access(AccessModel)

    var id: ObjectIdentifier {
        switch self {
        case .security(let model): ObjectIdentifier(model)
        case .access(let model): ObjectIdentifier(model)
        }
    }
}

@MainActor
@Observable
final class FoldersModel {
    enum Phase {
        case loading
        case failed(title: String, description: String)
        case ready
    }

    let target: FoldersTarget
    let domain: Domain
    let door: WriteDoor
    @ObservationIgnored let folders: ShareFolders
    @ObservationIgnored let root: FolderNode
    @ObservationIgnored weak var observer: FoldersObserver?

    private(set) var phase = Phase.loading
    /// The folder chosen.
    private(set) var current: FolderNode?
    private(set) var files: [FileEntry]?
    private(set) var filesText = ""
    private(set) var filesReading = false
    var fileSelection: String?
    var sheet: FoldersSheet?

    init(domain: Domain, target: FoldersTarget) {
        self.target = target
        self.domain = domain
        folders = ShareFolders(domain: domain, server: target.server, share: target.share)
        door = WriteDoor(domain: domain)
        root = FolderNode(name: target.share, path: "")
        reload()
    }

    private static func nodes(_ entries: [FolderEntry]) -> [FolderNode] {
        entries.map { FolderNode(name: $0.name, path: $0.path) }
    }

    /// The root read again (the session opens), then the tree from it.
    func reload() {
        phase = .loading
        Task { [self] in
            switch await folders.folders(path: "") {
            case .folders(let entries):
                root.children = Self.nodes(entries)
                phase = .ready
                select(root)
                observer?.reloadAll()
            case .failed(let title, let description, _):
                phase = .failed(title: title, description: description)
            }
        }
    }

    /// A folder unfolded: its folders read, once.
    func expand(_ node: FolderNode) {
        guard node.children == nil, !node.reading else { return }
        node.reading = true
        Task { [self] in
            let read = await folders.folders(path: node.path)
            node.reading = false
            switch read {
            case .folders(let entries):
                node.children = Self.nodes(entries)
            case .failed(_, _, let message):
                door.announce(message, undo: nil)
            }
            observer?.reload(node)
        }
    }

    func select(_ node: FolderNode?) {
        guard node !== current else { return }
        current = node
        files = nil
        fileSelection = nil
        filesReading = false
        filesText = t("The files are read when asked: a folder may hold thousands.")
    }

    var currentUnc: String {
        folders.unc(path: current?.path ?? "")
    }

    /// The files of the folder chosen, read now.
    func showFiles() {
        guard let node = current, !filesReading else { return }
        filesReading = true
        filesText = t("Reading…")
        Task { [self] in
            let read = await folders.files(path: node.path)
            guard current === node else { return }
            filesReading = false
            switch read {
            case .files(let files, let text):
                self.files = files
                filesText = text
            case .failed(let message):
                filesText = message
            }
        }
    }

    func security(path: String, folder: Bool) {
        sheet = .security(NtfsDialogModel(folders.security(path: path, folder: folder), window: self))
    }

    func access(path: String, folder: Bool) {
        sheet = .access(AccessModel(folders.access(path: path, folder: folder)))
    }

    func close() {
        folders.close()
    }
}

// --- The window ----------------------------------------------------------------------------

/// The window, found by its domain; empty if the domain window is gone.
struct FoldersWindowView: View {
    let target: FoldersTarget
    @State private var model: FoldersModel?

    var body: some View {
        Group {
            if let model {
                FoldersView(model: model)
            } else {
                ContentUnavailableView(t("No domain open"), systemImage: "folder")
            }
        }
        .frame(minWidth: 720, minHeight: 440)
        .onAppear {
            guard model == nil, let opened = OpenDomains.model(of: target.domain) else { return }
            model = FoldersModel(domain: opened.domain, target: target)
            ShareWindows.opened(target)
        }
        .onDisappear {
            model?.close()
            ShareWindows.closed(target)
        }
    }
}

struct FoldersView: View {
    @Bindable var model: FoldersModel

    var body: some View {
        NavigationSplitView {
            sidebar
                .navigationSplitViewColumnWidth(min: 220, ideal: 300)
        } detail: {
            FolderPane(model: model)
        }
        .navigationTitle(t("Folders and NTFS Permissions"))
        .navigationSubtitle(model.folders.unc(path: ""))
        .toolbar {
            ToolbarItem(placement: .primaryAction) {
                Button(t("Read Again"), systemImage: "arrow.clockwise", action: model.reload)
                    .help(t("Read Again (F5)"))
                    .keyboardShortcut("r")
            }
        }
        .doorSheet(item: $model.sheet, over: model.door) { sheet in
            switch sheet {
            case .security(let dialog): NtfsSecuritySheet(model: dialog)
            case .access(let access): AccessSheet(model: access) { model.sheet = nil }
            }
        }
        .writeDoor(model.door)
    }

    @ViewBuilder private var sidebar: some View {
        switch model.phase {
        case .loading:
            VStack(spacing: 8) {
                ProgressView()
                Text(t("Reading…")).foregroundStyle(.secondary)
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
        case .failed(let title, let description):
            ContentUnavailableView {
                Label(title, systemImage: "exclamationmark.triangle")
            } description: {
                Text(description).textSelection(.enabled)
            } actions: {
                Button(t("Try Again"), action: model.reload)
            }
        case .ready:
            FoldersOutline(model: model)
        }
    }
}

/// The folder chosen, its buttons, and its files.
private struct FolderPane: View {
    @Bindable var model: FoldersModel

    var body: some View {
        if let node = model.current {
            VStack(alignment: .leading, spacing: 0) {
                VStack(alignment: .leading, spacing: 8) {
                    VStack(alignment: .leading, spacing: 2) {
                        Text(model.currentUnc)
                            .font(.title3.weight(.semibold))
                            .textSelection(.enabled)
                        if node.path.isEmpty {
                            Text(t("Root of the share")).foregroundStyle(.secondary)
                        }
                    }
                    .accessibilityElement(children: .combine)
                    .accessibilityAddTraits(.isHeader)
                    HStack {
                        Button(t("Security…")) { model.security(path: node.path, folder: true) }
                            .help(t("Owner, permissions and inheritance of this folder"))
                        Button(t("Effective Access…")) { model.access(path: node.path, folder: true) }
                            .help(
                                t(
                                    "What an account or a group may do in this folder, through the share and the NTFS permissions"
                                ))
                    }
                }
                .padding(16)
                Divider()
                HStack {
                    Text(t("Files of the folder")).font(.headline)
                    Spacer()
                    if model.filesReading { ProgressView().controlSize(.small) }
                    Button(t("Show the Files"), action: model.showFiles)
                        .disabled(model.filesReading)
                }
                .padding(.horizontal, 16)
                .padding(.vertical, 8)
                Text(model.filesText)
                    .font(.callout)
                    .foregroundStyle(.secondary)
                    .padding(.horizontal, 16)
                    .padding(.bottom, 8)
                if let files = model.files, !files.isEmpty {
                    FilesTable(model: model, files: files)
                } else {
                    Spacer()
                }
            }
        } else {
            ContentUnavailableView(t("Folders of the share"), systemImage: "folder")
        }
    }
}

private struct FilesTable: View {
    @Bindable var model: FoldersModel
    let files: [FileEntry]

    var body: some View {
        Table(files, selection: $model.fileSelection) {
            TableColumn(t("Files")) { file in
                HStack {
                    Label(file.name, systemImage: "doc")
                    Spacer()
                    Text(ByteCountFormatter.string(fromByteCount: Int64(clamping: file.size), countStyle: .file))
                        .foregroundStyle(.secondary)
                        .monospacedDigit()
                }
                .accessibilityElement(children: .combine)
            }
        }
        .accessibilityLabel(t("Files of the folder"))
        .contextMenu(forSelectionType: String.self) { paths in
            if let file = files.first(where: { $0.path == paths.first }) {
                Button(t("Security…")) { model.security(path: file.path, folder: false) }
                    .accessibilityLabel(file.securityLabel)
                Button(t("Effective Access…")) { model.access(path: file.path, folder: false) }
                    .accessibilityLabel(file.accessLabel)
            }
        } primaryAction: { paths in
            if let path = paths.first { model.security(path: path, folder: false) }
        }
    }
}

// --- The tree ------------------------------------------------------------------------------

struct FoldersOutline: NSViewRepresentable {
    let model: FoldersModel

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
        outline.setAccessibilityLabel(t("Folders of the share"))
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
        context.coordinator.reloadAll()
        return scroll
    }

    func updateNSView(_ scroll: NSScrollView, context: Context) {
        // The model tells the coordinator what changed (`FoldersObserver`).
    }

    @MainActor
    final class Coordinator: NSObject, NSOutlineViewDataSource, NSOutlineViewDelegate, FoldersObserver {
        static let column = NSUserInterfaceItemIdentifier("folder")
        let model: FoldersModel
        weak var outline: NSOutlineView?
        private var applying = false

        init(model: FoldersModel) {
            self.model = model
        }

        // --- FoldersObserver ---

        func reloadAll() {
            guard let outline else { return }
            applying = true
            defer { applying = false }
            outline.reloadData()
            outline.expandItem(model.root)
            let row = outline.row(forItem: model.root)
            if row >= 0 {
                outline.selectRowIndexes(IndexSet(integer: row), byExtendingSelection: false)
            }
        }

        func reload(_ node: FolderNode) {
            guard let outline else { return }
            applying = true
            defer { applying = false }
            outline.reloadItem(node, reloadChildren: true)
        }

        // --- Data source ---

        func outlineView(_ outlineView: NSOutlineView, numberOfChildrenOfItem item: Any?) -> Int {
            guard let node = item as? FolderNode else { return model.root.children == nil ? 0 : 1 }
            return node.children?.count ?? 0
        }

        func outlineView(_ outlineView: NSOutlineView, child index: Int, ofItem item: Any?) -> Any {
            guard let node = item as? FolderNode else { return model.root }
            return node.children?[index] ?? model.root
        }

        func outlineView(_ outlineView: NSOutlineView, isItemExpandable item: Any) -> Bool {
            guard let node = item as? FolderNode else { return false }
            // Not read yet: it may hold folders.
            return node.children.map { !$0.isEmpty } ?? true
        }

        // --- Delegate ---

        func outlineViewItemWillExpand(_ notification: Notification) {
            guard let node = notification.userInfo?["NSObject"] as? FolderNode else { return }
            model.expand(node)
        }

        func outlineViewSelectionDidChange(_ notification: Notification) {
            guard !applying, let outline else { return }
            let row = outline.selectedRow
            model.select(row >= 0 ? outline.item(atRow: row) as? FolderNode : nil)
        }

        func outlineView(
            _ outlineView: NSOutlineView, viewFor tableColumn: NSTableColumn?, item: Any
        ) -> NSView? {
            guard let node = item as? FolderNode else { return nil }
            let cell =
                outlineView.makeView(withIdentifier: Self.column, owner: nil) as? NSTableCellView
                ?? Self.cell()
            cell.textField?.stringValue = node.name
            cell.imageView?.image = NSImage(
                systemSymbolName: node.path.isEmpty ? "externaldrive.connected.to.line.below" : "folder",
                accessibilityDescription: nil)
            cell.setAccessibilityLabel(node.name)
            return cell
        }

        private static func cell() -> NSTableCellView {
            let cell = NSTableCellView()
            cell.identifier = column
            let image = NSImageView()
            image.contentTintColor = .secondaryLabelColor
            let text = NSTextField(labelWithString: "")
            text.lineBreakMode = .byTruncatingTail
            let stack = NSStackView(views: [image, text])
            stack.orientation = .horizontal
            stack.spacing = 5
            stack.translatesAutoresizingMaskIntoConstraints = false
            cell.addSubview(stack)
            cell.imageView = image
            cell.textField = text
            NSLayoutConstraint.activate([
                image.widthAnchor.constraint(equalToConstant: 16),
                stack.leadingAnchor.constraint(equalTo: cell.leadingAnchor, constant: 2),
                stack.trailingAnchor.constraint(lessThanOrEqualTo: cell.trailingAnchor, constant: -2),
                stack.centerYAnchor.constraint(equalTo: cell.centerYAnchor),
            ])
            return cell
        }
    }
}
