// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 René Onier

// The door of the writes on the Swift side: every window of a domain (the domain, a sheet,
// the history) has a `WriteDoor`. It proposes what the bridge made (`Proposal`), shows the
// preview as a sheet of its window, then the notice with « Undo » or the alert that follows,
// and tells the other windows what was written. Nothing is decided here: the effects of the
// bridge are carried out in the order given.

import AppKit
import CalindaBridge
import SwiftUI

// --- Open domains --------------------------------------------------------------------------

/// The domains open in the windows, by a key that a window of a sheet or of the history can
/// carry (a window value must be Codable).
@MainActor
@Observable
final class DomainRegistry {
    static let shared = DomainRegistry()

    private var domains: [String: Domain] = [:]

    func key(for domain: Domain) -> String {
        if let found = domains.first(where: { $0.value === domain }) { return found.key }
        let key = UUID().uuidString
        domains[key] = domain
        return key
    }

    func domain(_ key: String) -> Domain? {
        domains[key]
    }

    /// The domain closes: its other windows close with it.
    func remove(_ domain: Domain) {
        domains = domains.filter { $0.value !== domain }
    }
}

/// The window of a sheet: the domain and the object.
struct ObjectTarget: Codable, Hashable {
    let domain: String
    let dn: String
}

extension Notification.Name {
    /// Objects were written in a domain: `object` is the key of the domain, `userInfo["dns"]`
    /// the objects to read again, `userInfo["report"]` the `WrittenReport` (for the DNS
    /// windows).
    static let calindaObjectsWritten = Notification.Name("CalindaObjectsWritten")
}

// --- Alerts and notices --------------------------------------------------------------------

/// A short notice at the bottom of a window, with « Undo » when the change can be undone.
struct Notice: Identifiable {
    let id = UUID()
    let text: String
    let undo: Proposal?
}

/// What the door asks or tells in an alert.
enum DoorAlert: Identifiable {
    case message(WriteMessage)
    /// The technical detail of a message, asked from its alert.
    case detail(WriteMessage)
    case propagation(PropagationOutcome)
    case settlement(PendingSettlement, SettlementQuestion)
    case ignore(PendingSettlement, IgnoreConfirmation)
    case simple(title: String, text: String)

    var id: String {
        switch self {
        case .message(let m): "message \(m.title) \(m.text)"
        case .detail(let m): "detail \(m.title) \(m.detail)"
        case .propagation(let o): "propagation \(o)"
        case .settlement(_, let q): "settlement \(q.title)"
        case .ignore(_, let q): "ignore \(q.title)"
        case .simple(let title, let text): "simple \(title) \(text)"
        }
    }

    var title: String {
        switch self {
        case .message(let m), .detail(let m): m.title
        case .propagation(.written): ""
        case .propagation(.partial(let title, _, _, _, _, _, _)): title
        case .settlement(_, let q): q.title
        case .ignore(_, let q): q.title
        case .simple(let title, _): title
        }
    }
}

@MainActor
@Observable
final class WriteDoor {
    let domain: Domain
    let key: String
    /// The preview shown as a sheet of the window.
    var preview: PreviewModel?
    /// The dialog of a series (a change in bulk or its undo, `SeriesSheet.swift`).
    var series: SeriesModel?
    var notice: Notice?
    /// The alert to show. Set on a door whose view is gone (a closed form), it goes to the
    /// door under it (`relay`); see `WriteDoorPresentation` for when it shows.
    var alert: DoorAlert? {
        get { pendingAlert }
        set {
            if let newValue, presentations == 0, let relay {
                relay.alert = newValue
            } else {
                pendingAlert = newValue
            }
        }
    }
    private var pendingAlert: DoorAlert?
    /// The sheets presented over the window of the door (`doorSheet`), the last on top: the
    /// preview waits for them to go, and the alerts show on the top one.
    private(set) var covers: [UUID] = []
    /// The preview sheet is on screen, from its appearance to the end of its going.
    fileprivate(set) var previewShown = false
    /// The views that present the door now (`writeDoor`).
    @ObservationIgnored fileprivate var presentations = 0
    let labels = writeLabels()
    /// The door of the window under a form (`Account*.swift`): the form shows the preview
    /// and the alerts over itself, but its notices go to the window, which outlives it.
    private weak var relay: WriteDoor?
    /// The title of « Undo » in the Edit menu, from the bridge (`Domain.lastUndo`): the change
    /// that Cmd+Z would undo; nil until read, or when there is none.
    private(set) var lastUndoTitle: String?

    private var noticeTask: Task<Void, Never>?

    init(domain: Domain, relay: WriteDoor? = nil) {
        self.domain = domain
        self.relay = relay
        key = DomainRegistry.shared.key(for: domain)
    }

    /// Proposes what the bridge made; `finished` learns whether something was written
    /// (false also when nothing was tried).
    func propose(_ proposal: Proposal, finished: ((Bool) -> Void)? = nil) {
        Task { [self] in
            switch await domain.propose(proposal: proposal) {
            case .preview(let preview):
                let model = PreviewModel(preview, door: self, finished: finished)
                self.preview = model
                model.start()
            case .notice(let text):
                announce(text, undo: nil)
                finished?(false)
            case .failed(let message):
                alert = .message(message)
                finished?(false)
            case .notYet:
                // The undo of a whole series: a series of its own.
                openSeries(proposal)
                finished?(false)
            case .nothing:
                finished?(false)
            }
        }
    }

    /// Cmd+Z: the notice, then the preview of the undo of the last change.
    func undoLast() {
        Task { [self] in
            let last = await domain.lastUndo()
            announce(last.notice, undo: nil)
            if let proposal = last.proposal { propose(proposal) }
        }
    }

    /// Reads again what Cmd+Z would undo, for the title of the menu entry.
    func refreshLastUndo() async {
        let last = await domain.lastUndo()
        let title = last.proposal == nil ? nil : last.notice
        if title != lastUndoTitle { lastUndoTitle = title }
    }

    /// At the opening of the domain: an application interrupted to settle, if any.
    func checkSettlement() async {
        switch await domain.toSettle() {
        case .question(let settlement):
            alert = .settlement(settlement, settlement.question())
        case .failed(let message):
            alert = .message(message)
        case nil:
            break
        }
    }

    func settle(_ settlement: PendingSettlement, _ choice: SettlementChoice) {
        if let proposal = settlement.choose(choice: choice) { propose(proposal) }
    }

    func ignore(_ settlement: PendingSettlement) {
        Task { [self] in
            switch await settlement.ignore() {
            case .notice(let text): announce(text, undo: nil)
            case .failed(let message): alert = .message(message)
            }
        }
    }

    func announce(_ text: String, undo: Proposal?) {
        Task { await refreshLastUndo() }
        if let relay {
            relay.announce(text, undo: undo)
            return
        }
        notice = Notice(text: text, undo: undo)
        AccessibilityNotification.Announcement(text).post()
        noticeTask?.cancel()
        let seconds = undo == nil ? 4 : 8
        noticeTask = Task { [self] in
            try? await Task.sleep(for: .seconds(seconds))
            if !Task.isCancelled { notice = nil }
        }
    }

    // --- Effects that outlive the preview --------------------------------------------------

    func tell(_ announcement: WriteAnnouncement) {
        switch announcement {
        case .applied(let text, let undo): announce(text, undo: undo)
        case .failed(let message): alert = .message(message)
        }
    }

    func tell(_ outcome: PropagationOutcome) {
        switch outcome {
        case .written(let text): announce(text, undo: nil)
        case .partial: alert = .propagation(outcome)
        }
    }

    // --- Presentation ------------------------------------------------------------------------

    /// Nothing covers the window of the door: no preview, no sheet. Another alert of the
    /// window waits for it.
    var uncovered: Bool {
        preview == nil && !previewShown && covers.isEmpty
    }

    func cover(_ token: UUID) {
        if !covers.contains(token) { covers.append(token) }
    }

    func uncover(_ token: UUID) {
        covers.removeAll { $0 == token }
    }

    /// Where an alert can show now: nowhere while the preview is up or comes and goes, else
    /// on the top sheet over the window, else on the window.
    fileprivate func alertShows(on level: AlertLevel) -> Bool {
        guard pendingAlert != nil, preview == nil, !previewShown else { return false }
        switch level {
        case .window: return covers.isEmpty
        case .cover(let token): return covers.last == token
        }
    }

    fileprivate func presentationGone() {
        presentations -= 1
        // The view of a relayed door went away (its form closed): a pending alert follows.
        if presentations == 0, let relay, let pending = pendingAlert {
            pendingAlert = nil
            relay.alert = pending
        }
    }

    func reread(_ objects: [String], report: WrittenReport) {
        NotificationCenter.default.post(
            name: .calindaObjectsWritten, object: key,
            userInfo: ["dns": objects, "report": report])
    }
}

// --- What a window of a domain shows of its door -------------------------------------------

/// The preview sheet, the notice and the alerts of a door, on the view of a window.
struct WriteDoorPresentation: ViewModifier {
    @Bindable var door: WriteDoor

    func body(content: Content) -> some View {
        content
            .sheet(
                // The preview waits for the sheets over the window to be gone.
                item: Binding(
                    get: { door.covers.isEmpty ? door.preview : nil },
                    set: { door.preview = $0 }),
                onDismiss: { door.previewShown = false }
            ) { preview in
                PreviewSheet(model: preview)
                    .onAppear { door.previewShown = true }
                    // Gone before the flow ended it (Escape, « Cancel »): the flow learns it.
                    .onDisappear { preview.dismissed() }
            }
            // A series is a sheet over the window like the others: the alerts of the door show
            // on it, and the preview of its undo waits for it to be gone.
            .modifier(DoorSheet(door: door, item: $door.series) { series in
                SeriesSheet(model: series)
            })
            .overlay(alignment: .bottom) {
                if let notice = door.notice {
                    NoticeBanner(notice: notice, undoLabel: door.labels.undo) {
                        door.notice = nil
                        if let undo = notice.undo { door.propose(undo) }
                    }
                    .padding(.bottom, 36)
                    .transition(.move(edge: .bottom).combined(with: .opacity))
                }
            }
            .animation(.default, value: door.notice?.id)
            .modifier(DoorAlertPresentation(door: door, level: .window))
            .focusedSceneValue(\.writeDoor, door)
            .task { await door.refreshLastUndo() }
            .onAppear { door.presentations += 1 }
            .onDisappear { door.presentationGone() }
            .onReceive(NotificationCenter.default.publisher(for: .calindaObjectsWritten)) { note in
                if note.object as? String == door.key {
                    Task { await door.refreshLastUndo() }
                }
            }
    }
}

/// Where the alerts of a door show: on its window, or on a sheet over it (`doorSheet`).
enum AlertLevel {
    case window
    case cover(UUID)
}

/// The alerts of a door, on the window or on the top sheet over it: an alert set while a
/// sheet covers the window would not show on the window.
struct DoorAlertPresentation: ViewModifier {
    @Bindable var door: WriteDoor
    let level: AlertLevel

    func body(content: Content) -> some View {
        content
            .alert(
                door.alert?.title ?? "",
                isPresented: Binding(
                    get: { door.alertShows(on: level) },
                    set: { if !$0 { door.alert = nil } }),
                presenting: door.alert,
                actions: actions,
                message: message)
    }

    @ViewBuilder private func actions(_ alert: DoorAlert) -> some View {
        switch alert {
        case .message(let message):
            if !message.detail.isEmpty {
                Button(door.labels.details) {
                    Task { @MainActor in door.alert = .detail(message) }
                }
            }
            Button(door.labels.close, role: .cancel) {}
        case .detail, .simple, .propagation(.written):
            Button(door.labels.close, role: .cancel) {}
        case .propagation(.partial(_, _, _, _, let close, let resumeLabel, let resume)):
            if let resumeLabel, let resume {
                Button(resumeLabel) { door.propose(resume) }
                    .keyboardShortcut(.defaultAction)
            }
            Button(close, role: .cancel) {}
        case .settlement(let settlement, let question):
            if let complete = question.completeLabel {
                Button(complete) { door.settle(settlement, .complete) }
                    .keyboardShortcut(.defaultAction)
            }
            Button(question.undoLabel, role: .destructive) { door.settle(settlement, .undo) }
            Button(question.ignoreLabel) {
                Task { @MainActor in
                    door.alert = .ignore(settlement, settlement.ignoreConfirmation())
                }
            }
            Button(question.laterLabel, role: .cancel) {}
        case .ignore(let settlement, let question):
            Button(question.ignoreLabel, role: .destructive) { door.ignore(settlement) }
            Button(question.cancelLabel, role: .cancel) {}
        }
    }

    @ViewBuilder private func message(_ alert: DoorAlert) -> some View {
        switch alert {
        case .message(let message): Text(message.text)
        case .detail(let message): Text(message.detail).monospaced()
        case .propagation(.written(let text)): Text(text)
        case .propagation(.partial(_, let text, let refusedLabel, let refused, _, _, _)):
            Text(refused.isEmpty ? text : "\(text)\n\n\(refusedLabel)\n" + refused.joined(separator: "\n"))
        case .settlement(_, let question): Text(question.text)
        case .ignore(_, let question): Text(question.text)
        case .simple(_, let text): Text(text)
        }
    }
}

/// A sheet over the window of a door: the preview of the door waits for it to be gone, and
/// the alerts of the door show on it while it is up.
struct DoorSheet<Item: Identifiable, Sheet: View>: ViewModifier {
    let door: WriteDoor
    @Binding var item: Item?
    let sheet: (Item) -> Sheet
    @State private var token = UUID()

    func body(content: Content) -> some View {
        content.sheet(item: $item, onDismiss: { door.uncover(token) }) { item in
            sheet(item)
                .onAppear { door.cover(token) }
                .modifier(DoorAlertPresentation(door: door, level: .cover(token)))
        }
    }
}

/// `DoorSheet` for a sheet shown by a flag.
private struct Shown: Identifiable {
    let id = 0
}

extension View {
    func writeDoor(_ door: WriteDoor) -> some View {
        modifier(WriteDoorPresentation(door: door))
    }

    func doorSheet<Item: Identifiable, Sheet: View>(
        item: Binding<Item?>, over door: WriteDoor, @ViewBuilder content: @escaping (Item) -> Sheet
    ) -> some View {
        modifier(DoorSheet(door: door, item: item, sheet: content))
    }

    func doorSheet<Sheet: View>(
        isPresented: Binding<Bool>, over door: WriteDoor, @ViewBuilder content: @escaping () -> Sheet
    ) -> some View {
        let item = Binding<Shown?>(
            get: { isPresented.wrappedValue ? Shown() : nil },
            set: { isPresented.wrappedValue = $0 != nil })
        return modifier(DoorSheet(door: door, item: item, sheet: { _ in content() }))
    }
}

private struct NoticeBanner: View {
    let notice: Notice
    let undoLabel: String
    let undo: () -> Void

    var body: some View {
        HStack(spacing: 12) {
            Text(notice.text)
            if notice.undo != nil {
                Button(undoLabel, action: undo)
            }
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 8)
        .background(.regularMaterial, in: Capsule())
        .shadow(radius: 3, y: 1)
        .accessibilityElement(children: .combine)
    }
}

// --- Menu commands -------------------------------------------------------------------------

private struct WriteDoorKey: FocusedValueKey {
    typealias Value = WriteDoor
}

extension FocusedValues {
    var writeDoor: WriteDoor? {
        get { self[WriteDoorKey.self] }
        set { self[WriteDoorKey.self] = newValue }
    }
}

/// The undo of the text being typed, when the first responder is a text view (the field
/// editor of a text field) that has something to undo or redo: Cmd+Z and Shift+Cmd+Z then go
/// to it, as everywhere on macOS.
@MainActor
@Observable
final class TextUndo {
    static let shared = TextUndo()

    /// The titles of the system (« Undo Typing »), nil when there is nothing to undo or redo.
    private(set) var undoTitle: String?
    private(set) var redoTitle: String?

    private init() {
        // After each event: cheap, and the titles only change when they differ.
        NotificationCenter.default.addObserver(
            forName: NSApplication.didUpdateNotification, object: nil, queue: .main
        ) { _ in
            MainActor.assumeIsolated { TextUndo.shared.refresh() }
        }
    }

    private static var manager: UndoManager? {
        guard let text = NSApp.keyWindow?.firstResponder as? NSTextView, text.allowsUndo
        else { return nil }
        return text.undoManager
    }

    private func refresh() {
        let manager = Self.manager
        let undo = manager?.canUndo == true ? manager?.undoMenuItemTitle : nil
        let redo = manager?.canRedo == true ? manager?.redoMenuItemTitle : nil
        if undo != undoTitle { undoTitle = undo }
        if redo != redoTitle { redoTitle = redo }
    }

    /// Undoes the typing if there is some to undo; false otherwise. Decided at the moment of
    /// the gesture, whatever the menu showed.
    func undo() -> Bool {
        guard let manager = Self.manager, manager.canUndo else { return false }
        manager.undo()
        return true
    }

    func redo() {
        if let manager = Self.manager, manager.canRedo { manager.redo() }
    }
}

/// « Edit » menu: Cmd+Z undoes the typing in a text field, or else the last change of the
/// domain of the window, through the preview; « Change History » opens the history of that
/// domain.
struct DirectoryCommands: Commands {
    @FocusedValue(\.writeDoor) private var door
    @Environment(\.openWindow) private var openWindow
    private let text = TextUndo.shared

    var body: some Commands {
        CommandGroup(replacing: .undoRedo) {
            Button(text.undoTitle ?? door?.lastUndoTitle ?? t("Undo the Last Change…")) {
                if !text.undo() { door?.undoLast() }
            }
            .keyboardShortcut("z")
            .disabled(text.undoTitle == nil && door == nil)
            Button(text.redoTitle ?? UndoManager().redoMenuItemTitle) { text.redo() }
                .keyboardShortcut("z", modifiers: [.command, .shift])
                .disabled(text.redoTitle == nil)
        }
        CommandGroup(after: .undoRedo) {
            Button(t("Change History")) {
                if let door { openWindow(id: "history", value: door.key) }
            }
            .keyboardShortcut("y")
            .disabled(door == nil)
        }
    }
}
