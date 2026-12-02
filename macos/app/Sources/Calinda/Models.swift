// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 René Onier

// The state of a window. Everything here lives on the main actor and only holds what is
// shown; what talks to the directory is awaited from the bridge, which never runs it on
// the thread of the caller.

import CalindaBridge
import Foundation
import Observation

/// A sheet that asks for a ticket, and what to do once it is there.
struct TicketRequest: Identifiable {
    let id = UUID()
    let domain: String
    /// Open the domain as soon as the ticket is obtained.
    let thenOpen: Bool
}

/// A sheet that edits a profile; `original` nil for a new one.
struct ProfileEdition: Identifiable {
    let id = UUID()
    let original: ProfileRecord?
}

@MainActor
@Observable
final class AppModel {
    var profiles: [ProfileRecord] = []
    /// Ticket of the realm of each profile, by domain; absent while it is being read.
    var tickets: [String: TicketState] = [:]
    /// Domain being opened.
    var opening: String?
    var domain: DomainModel?
    var problem: Problem?
    var ticketRequest: TicketRequest?
    var edition: ProfileEdition?
    var deletion: ProfileRecord?

    func reload() {
        do {
            profiles = try CalindaBridge.profiles()
        } catch {
            problem = Problem(error, title: t("Domains"))
        }
        refreshTickets()
    }

    func refreshTickets() {
        for profile in profiles {
            let domain = profile.domain
            Task { [self] in
                tickets[domain] = await ticketState(domain: domain)
            }
        }
    }

    func open(_ domain: String) {
        guard opening == nil else { return }
        // Known to be without a ticket: ask for it first rather than fail on the DC.
        if let state = tickets[domain], !state.valid {
            ticketRequest = TicketRequest(domain: domain, thenOpen: true)
            return
        }
        opening = domain
        Task { [self] in
            defer { opening = nil }
            do {
                let opened = try await openDomain(domain: domain)
                self.domain = DomainModel(opened)
            } catch {
                let problem = Problem(
                    error, title: t("Cannot connect to {domaine}", ["domaine": domain]))
                if problem.needsTicket {
                    // No valid ticket: ask for one, then try again.
                    ticketRequest = TicketRequest(domain: domain, thenOpen: true)
                } else {
                    self.problem = problem
                    if problem.kerberos { refreshTickets() }
                }
            }
        }
    }

    /// Back to the home screen: the reading in progress stops, the connection closes.
    func closeDomain() {
        guard let domain else { return }
        self.domain = nil
        domain.close()
        refreshTickets()
    }

    func delete(_ profile: ProfileRecord) {
        do {
            try deleteProfile(domain: profile.domain)
        } catch {
            problem = Problem(error, title: profile.domain)
        }
        reload()
    }
}

/// A node of the tree, with its children once they are read.
@MainActor
@Observable
final class TreeNode: Identifiable {
    let node: Node
    /// Nil until the children are read; empty for a container without containers.
    var children: [TreeNode]?
    var isExpanded = false
    var isLoading = false

    let id: String

    init(_ node: Node) {
        self.node = node
        id = node.dn
    }
}

@MainActor
@Observable
final class DomainModel {
    let root: TreeNode
    private(set) var info: DomainInfo
    /// DN of the container shown.
    var selection: String? {
        didSet {
            if selection != oldValue, !isSearching, let selection { showContents(of: selection) }
        }
    }
    /// The rows in the order shown.
    private(set) var rows: [Row] = [] {
        didSet { generation += 1 }
    }
    /// Counts the changes of `rows`, for a view that cannot afford to compare them.
    private(set) var generation = 0
    private(set) var status = ""
    private(set) var isLoading = false
    /// The table shows the result of a search rather than a container.
    private(set) var isSearching = false
    var searchText = ""
    var problem: Problem?
    /// The order of the SwiftUI table: the header clicked. The rows are ordered by the
    /// bridge, never by these comparators.
    var sortOrder = [KeyPathComparator(\Row.name)] {
        didSet {
            guard let first = sortOrder.first,
                let column = Self.columns.first(where: { $0.0 == first.keyPath })?.1
            else { return }
            setOrder(column, descending: first.order == .reverse)
        }
    }
    /// The order asked for, kept from one listing to the next.
    private var order: (column: Column, descending: Bool) = (.name, false)

    /// Shared with the windows that read the same domain (DNS).
    let domain: Domain
    /// The door of the writes of the window (`Writes.swift`).
    let door: WriteDoor
    /// The rows by rank of arrival, which the orders of the bridge refer to.
    private var arrival: [Row] = []
    private var listing: Listing?
    private var feed: Task<Void, Never>?

    init(_ domain: Domain) {
        self.domain = domain
        door = WriteDoor(domain: domain)
        info = domain.info()
        root = TreeNode(domain.root())
        root.isExpanded = true
        loadChildren(of: root)
        selection = root.id
        showContents(of: root.id)
    }

    // --- Tree ------------------------------------------------------------------------------

    func loadChildren(of node: TreeNode) {
        guard node.children == nil, !node.isLoading else { return }
        node.isLoading = true
        Task { [self] in
            defer { node.isLoading = false }
            do {
                node.children = try await domain.children(dn: node.id).map(TreeNode.init)
            } catch {
                node.isExpanded = false
                problem = Problem(error, title: node.node.name)
            }
        }
    }

    // --- Table -----------------------------------------------------------------------------

    func showContents(of dn: String) {
        isSearching = false
        show(domain.contents(dn: dn, batch: 0))
    }

    func search() {
        let text = searchText.trimmingCharacters(in: .whitespaces)
        guard !text.isEmpty else {
            leaveSearch()
            return
        }
        isSearching = true
        show(domain.search(text: text, batch: 0))
    }

    /// Back from the result of a search to the container selected in the tree.
    func leaveSearch() {
        guard isSearching else { return }
        isSearching = false
        showContents(of: selection ?? root.id)
    }

    func refresh() {
        if isSearching {
            search()
        } else {
            showContents(of: selection ?? root.id)
        }
    }

    /// Replaces what the table reads: the previous reading is cancelled first.
    private func show(_ listing: Listing) {
        stopReading()
        self.listing = listing
        arrival = []
        rows = []
        status = ""
        isLoading = true
        if order.column != .name || order.descending {
            listing.setOrder(column: order.column, descending: order.descending)
        }
        let started = ContinuousClock.now
        var firstUpdate: Duration?
        _ = Trace.shared?.takeLongestWait()
        feed = Task { [self] in
            do {
                // One update per page of the core, then one per change of order: the loop
                // ends when the listing is cancelled.
                while let update = try await listing.next() {
                    guard self.listing === listing else { return }
                    if firstUpdate == nil { firstUpdate = ContinuousClock.now - started }
                    let applying = ContinuousClock.now
                    arrival.append(contentsOf: update.rows)
                    rows = update.order.map { arrival[Int($0)] }
                    status = update.status
                    if let trace = Trace.shared {
                        // The wait covers the display of the previous update.
                        trace.log(
                            "update to \(arrival.count) rows applied in"
                                + " \(ContinuousClock.now - applying); main thread waited up to"
                                + " \(String(format: "%.0f", trace.takeLongestWait())) ms before")
                    }
                    if isLoading, !update.loading {
                        isLoading = false
                        info = domain.info()
                        Trace.shared?.log(
                            "\(update.status): first update after \(firstUpdate ?? .zero),"
                                + " end after \(ContinuousClock.now - started)")
                    }
                }
            } catch {
                guard self.listing === listing else { return }
                isLoading = false
                problem = Problem(error, title: info.domain)
                Trace.shared?.log("reading failed: \(problem?.body ?? "")")
            }
        }
    }

    private func stopReading() {
        listing?.cancel()
        listing = nil
        feed?.cancel()
        feed = nil
    }

    private static let columns: [(PartialKeyPath<Row>, Column)] = [
        (\Row.name, .name),
        (\Row.kind, .kind),
        (\Row.location, .location),
        (\Row.identifier, .identifier),
        (\Row.descriptionText, .description),
        (\Row.mail, .mail),
        (\Row.state, .state),
        (\Row.activity, .activity),
        (\Row.modified, .modified),
    ]

    /// Asks the bridge for another order of the rows shown.
    func setOrder(_ column: Column, descending: Bool) {
        order = (column, descending)
        listing?.setOrder(column: column, descending: descending)
    }

    // --- End -------------------------------------------------------------------------------

    func close() {
        stopReading()
        let domain = domain
        DomainRegistry.shared.remove(domain)
        Task { await domain.close() }
    }
}
