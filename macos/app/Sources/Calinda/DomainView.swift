// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 René Onier

// An open domain: the tree of the containers in the sidebar, the objects of the container
// chosen in a table, the status bar, the search of the toolbar.

import CalindaBridge
import SwiftUI

struct DomainView: View {
    @Bindable var model: DomainModel
    let leave: () -> Void

    @State private var selectedRows = Set<Row.ID>()
    /// The actions on the accounts (`AccountActions.swift`).
    @State private var accounts: AccountActions
    @Environment(\.openWindow) private var openWindow
    @Environment(\.dismissWindow) private var dismissWindow

    init(model: DomainModel, leave: @escaping () -> Void) {
        _model = Bindable(model)
        self.leave = leave
        _accounts = State(initialValue: AccountActions(window: model))
    }

    var body: some View {
        NavigationSplitView {
            List(selection: $model.selection) {
                ForEach([model.root]) { node in
                    TreeRow(node: node, model: model, accounts: accounts)
                }
            }
            .navigationSplitViewColumnWidth(min: 200, ideal: 260)
            .accessibilityLabel(t("Domain tree"))
        } detail: {
            table
                .overlay { emptiness }
                .safeAreaInset(edge: .bottom, spacing: 0) { statusBar }
        }
        .navigationTitle(model.info.domain)
        .navigationSubtitle(model.info.access)
        .toolbar {
            ToolbarItem(placement: .navigation) {
                Button(action: leave) {
                    Label(t("Change domain"), systemImage: "chevron.backward")
                }
                .help(t("Change domain"))
            }
            ToolbarItem(placement: .primaryAction) {
                Button {
                    openWindow(id: DnsScenes.dns, value: model.info.domain)
                } label: {
                    Label(t("DNS"), systemImage: "globe")
                }
                .help(t("DNS window"))
                Menu {
                    MenuSections(sections: [accounts.newEntries()])
                } label: {
                    Label(t("New"), systemImage: "plus")
                }
                .help(t("New"))
            }
            ToolbarItem(placement: .primaryAction) {
                Button {
                    openWindow(id: GpoScenes.gpo, value: model.info.domain)
                } label: {
                    Label(t("Group Policy"), systemImage: "doc.text")
                }
                .help(t("Group Policy"))
            }
            ToolbarItem(placement: .primaryAction) {
                Button {
                    openWindow(id: ShareScenes.shares, value: model.info.domain)
                } label: {
                    Label(t("Shares"), systemImage: "folder.badge.person.crop")
                }
                .help(t("Shares"))
            }
            ToolbarItem(placement: .primaryAction) {
                Button(action: model.refresh) {
                    Label(t("Refresh"), systemImage: "arrow.clockwise")
                }
                .help(t("Refresh"))
                .keyboardShortcut("r")
            }
        }
        // The DNS windows find the domain here, and close with it.
        .focusedSceneValue(\.openDomain, model.info.domain)
        .onAppear { OpenDomains.register(model) }
        .onDisappear {
            dismissWindow(id: DnsScenes.dns, value: model.info.domain)
            dismissWindow(id: DnsScenes.health, value: model.info.domain)
            dismissWindow(id: GpoScenes.gpo, value: model.info.domain)
            ShareWindows.close(domain: model.info.domain, dismissWindow)
            dismissWindow(id: DeletedScenes.deleted, value: model.info.domain)
            BulkWindows.close(domain: model.info.domain, dismissWindow)
        }
        .searchable(text: $model.searchText, prompt: t("Search the domain"))
        .onSubmit(of: .search, model.search)
        .onChange(of: model.searchText) { _, text in
            // The field emptied: back to the container.
            if text.isEmpty { model.leaveSearch() }
        }
        .alert(
            model.problem?.title ?? "",
            isPresented: Binding(
                // A sheet over the window would hide it: it waits for the sheet to go.
                get: { model.problem != nil && model.door.uncovered },
                set: { if !$0 { model.problem = nil } }),
            presenting: model.problem
        ) { _ in
            Button(t("Close"), role: .cancel) {}
        } message: { problem in
            Text(problem.body)
        }
        .writeDoor(model.door)
        .accountActions(accounts)
        .task { await model.door.checkSettlement() }
        .onReceive(NotificationCenter.default.publisher(for: .calindaObjectsWritten)) { note in
            if note.object as? String == model.door.key { model.refresh() }
        }
    }

    /// `-CalindaTable swiftui` on the command line: the `Table` of SwiftUI, to compare.
    private static let usesSwiftUITable =
        UserDefaults.standard.string(forKey: "CalindaTable") == "swiftui"

    @ViewBuilder private var table: some View {
        if Self.usesSwiftUITable {
            swiftUITable
        } else {
            ObjectTable(
                rows: model.rows,
                generation: model.generation,
                accessibilityLabel: tableLabel,
                order: { column, descending in model.setOrder(column, descending: descending) },
                open: { row in
                    openWindow(id: "object", value: ObjectTarget(domain: model.door.key, dn: row.dn))
                },
                selected: { rows in accounts.select(rows) },
                menu: { rows in accounts.entries(for: rows.map(AccountTarget.init)) },
                delete: { rows in accounts.askDeletion(rows.map(AccountTarget.init)) })
        }
    }

    private var tableLabel: String {
        model.isSearching ? t("Search results") : t("Objects in the container")
    }

    private var swiftUITable: some View {
        Table(model.rows, selection: $selectedRows, sortOrder: $model.sortOrder) {
            TableColumn(t("Name"), value: \.name) { row in
                Label(row.name, systemImage: row.icon.symbol)
            }
            .width(min: 140, ideal: 220)
            TableColumn(t("Type"), value: \.kind)
                .width(min: 80, ideal: 150)
            TableColumn(t("Location"), value: \.location)
                .width(min: 80, ideal: 140)
            TableColumn(t("Logon name"), value: \.identifier)
                .width(min: 80, ideal: 130)
            TableColumn(t("Description"), value: \.descriptionText)
                .width(min: 80, ideal: 200)
            TableColumn(t("Email"), value: \.mail)
                .width(min: 80, ideal: 160)
            TableColumn(t("Status"), value: \.state)
                .width(min: 60, ideal: 80)
            TableColumn(t("Last logon"), value: \.activity)
                .width(min: 80, ideal: 130)
            TableColumn(t("Modified"), value: \.modified)
                .width(min: 80, ideal: 130)
        }
        .accessibilityLabel(tableLabel)
        .onChange(of: selectedRows) { _, ids in
            accounts.select(model.rows.filter { ids.contains($0.id) })
        }
        .contextMenu(forSelectionType: Row.ID.self) { ids in
            MenuSections(
                sections: accounts.entries(
                    for: model.rows.filter { ids.contains($0.id) }.map(AccountTarget.init)))
        }
    }

    @ViewBuilder private var emptiness: some View {
        if model.rows.isEmpty, !model.isLoading {
            if model.isSearching {
                ContentUnavailableView(t("No results"), systemImage: "magnifyingglass")
            } else {
                ContentUnavailableView(t("Empty container"), systemImage: "tray")
            }
        }
    }

    private var statusBar: some View {
        HStack(spacing: 8) {
            if model.isLoading {
                ProgressView().controlSize(.small)
            }
            Text(model.status)
            Spacer()
            if !model.info.dc.isEmpty {
                Label(model.info.dc, systemImage: "server.rack")
            }
            if !model.info.protection.isEmpty {
                Label(model.info.protection, systemImage: "lock.fill")
            }
        }
        .font(.callout)
        .foregroundStyle(.secondary)
        .lineLimit(1)
        .padding(.horizontal, 12)
        .frame(height: 26)
        .frame(maxWidth: .infinity)
        .background(.bar)
        .overlay(alignment: .top) { Divider() }
    }
}

/// A container of the tree; its children are read the first time it is opened.
private struct TreeRow: View {
    @Bindable var node: TreeNode
    let model: DomainModel
    let accounts: AccountActions

    var body: some View {
        if let children = node.children, children.isEmpty {
            label
        } else {
            DisclosureGroup(isExpanded: $node.isExpanded) {
                if let children = node.children {
                    ForEach(children) { child in
                        TreeRow(node: child, model: model, accounts: accounts)
                    }
                } else {
                    ProgressView().controlSize(.small)
                }
            } label: {
                label
            }
            .onChange(of: node.isExpanded) { _, expanded in
                if expanded { model.loadChildren(of: node) }
            }
        }
    }

    private var label: some View {
        Label(node.node.name, systemImage: node.node.icon.symbol)
            .tag(node.id)
            .contextMenu { MenuSections(sections: accounts.nodeEntries(for: node.node)) }
    }
}
