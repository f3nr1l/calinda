// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 René Onier

import CalindaBridge
import SwiftUI

@main
struct CalindaApp: App {
    init() {
        // Language of the interface and resolver of the system, before any text is shown.
        let language = initialize(languages: Locale.preferredLanguages)
        Trace.shared?.log("started, language \(language)")
    }

    var body: some Scene {
        WindowGroup(id: MainWindow.id) {
            RootView()
        }
        .defaultSize(width: 1100, height: 680)
        .commands {
            DirectoryCommands()
            DnsCommands()
            AccountCommands()
            GpoCommands()
            SharesCommands()
            DeletedCommands()
            BulkCommands()
        }
        // The sheet of an object, and the history of a domain, in windows of their own.
        WindowGroup(id: "object", for: ObjectTarget.self) { $target in
            if let target { ObjectSheetScene(target: target) }
        }
        .defaultSize(width: 620, height: 700)
        WindowGroup(id: "history", for: String.self) { $key in
            if let key { HistoryScene(key: key) }
        }
        .defaultSize(width: 640, height: 520)

        // The DNS windows of a domain open, by its name (DnsView.swift).
        WindowGroup(id: DnsScenes.dns, for: String.self) { $domain in
            if let domain { DnsWindow(domain: domain) }
        }
        .defaultSize(width: 1000, height: 640)
        WindowGroup(id: DnsScenes.health, for: String.self) { $domain in
            if let domain { DnsHealthWindow(domain: domain) }
        }
        .defaultSize(width: 980, height: 620)
        // The « Group Policy » window of a domain open (GpoView.swift).
        WindowGroup(id: GpoScenes.gpo, for: String.self) { $domain in
            if let domain { GpoWindowView(domain: domain) }
        }
        .defaultSize(width: 1080, height: 680)
        // The « Shares » window of a domain open, and the folders of a share (Share*.swift).
        WindowGroup(id: ShareScenes.shares, for: String.self) { $domain in
            if let domain { SharesWindowView(domain: domain) }
        }
        .defaultSize(width: 900, height: 600)
        WindowGroup(id: ShareScenes.folders, for: FoldersTarget.self) { $target in
            if let target { FoldersWindowView(target: target) }
        }
        .defaultSize(width: 960, height: 620)
        // The « Deleted Objects » window of a domain open (DeletedView.swift).
        WindowGroup(id: DeletedScenes.deleted, for: String.self) { $domain in
            if let domain { DeletedWindowView(domain: domain) }
        }
        .defaultSize(width: 980, height: 600)
        // Export, import and change in bulk (BulkView.swift).
        WindowGroup(id: BulkScenes.bulk, for: BulkTarget.self) { $target in
            if let target { BulkWindowView(target: target) }
        }
        .defaultSize(width: 620, height: 560)
    }
}

/// A window: the home screen, or the domain it opened. Each window has its own state, so
/// two domains can be open side by side.
struct RootView: View {
    @State private var model = AppModel()

    /// The trial asked on the command line (`Trace.swift`), in the first window only.
    private func followLaunchRequest() async {
        Trace.shared?.log("window shown")
        guard let request = LaunchRequest.current, !Self.requestFollowed else { return }
        Self.requestFollowed = true
        model.open(request.domain)
        while model.domain == nil {
            if model.opening == nil {
                Trace.shared?.log(
                    "not opened: \(model.problem?.body ?? "a ticket is asked for")")
                return
            }
            try? await Task.sleep(for: .milliseconds(20))
        }
        guard let domain = model.domain else { return }
        Trace.shared?.log("\(request.domain) open on \(domain.info.dc)")
        if let container = request.container {
            domain.selection = container
        } else if let text = request.search {
            domain.searchText = text
            domain.search()
        }
        guard let trace = Trace.shared else { return }
        // What the main thread endured during the reading, then the process at rest.
        while domain.isLoading { try? await Task.sleep(for: .milliseconds(50)) }
        try? await Task.sleep(for: .seconds(1))
        trace.log(
            "\(domain.rows.count) rows shown; longest wait of the main thread"
                + " \(String(format: "%.0f", trace.takeLongestWait())) ms;"
                + " memory \(String(format: "%.1f", Trace.footprint())) MiB")
        try? await Task.sleep(for: .seconds(10))
        trace.log(
            "at rest: longest wait \(String(format: "%.0f", trace.takeLongestWait())) ms,"
                + " memory \(String(format: "%.1f", Trace.footprint())) MiB")
    }

    @MainActor private static var requestFollowed = false

    var body: some View {
        Group {
            if let domain = model.domain {
                DomainView(model: domain, leave: model.closeDomain)
            } else {
                HomeView(model: model)
            }
        }
        .frame(minWidth: 720, minHeight: 420)
        .onAppear(perform: model.reload)
        .task { await followLaunchRequest() }
        // Closing the window ends the reading in progress and the connection.
        .onDisappear(perform: model.closeDomain)
        .alert(
            model.problem?.title ?? "",
            isPresented: Binding(
                get: { model.problem != nil },
                set: { if !$0 { model.problem = nil } }),
            presenting: model.problem
        ) { _ in
            Button(t("Close"), role: .cancel) {}
        } message: { problem in
            Text(problem.body)
        }
    }
}

/// The main window: the home screen, then the domain it opens. Another one is opened by
/// « New Window » (`AccountCommands`), to work on two domains at once.
enum MainWindow {
    static let id = "main"
}
