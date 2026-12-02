// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 René Onier

// The state of the DNS window and of the DNS health window. Both live on the main actor and
// hold only what is shown; the bridge owns the state of the DNS (on a thread of its own for
// the DNS window) and answers with plain records, already worded.

import AppKit
import CalindaBridge
import Observation
import SwiftUI

extension WriteDoor {
    /// Carries out what a DNS write gave: the preview, or the alert of why nothing could be
    /// prepared. `invalid` takes the refusal of an input (the banner of the dialog).
    func carry(
        _ proposed: DnsProposed, invalid: ((String) -> Void)? = nil,
        finished: ((Bool) -> Void)? = nil
    ) {
        switch proposed {
        case .propose(let proposal):
            propose(proposal, finished: finished)
        case .invalid(let text):
            if let invalid { invalid(text) } else { alert = .simple(title: text, text: "") }
            finished?(false)
        case .failed(let title, let message, let detail):
            alert = .message(WriteMessage(title: title, text: message, detail: detail))
            finished?(false)
        case .nothing:
            finished?(false)
        }
    }
}

// --- The domains open, for the windows that read them -------------------------------------

/// The domain windows open, by domain: the DNS windows find there the connection of the
/// domain window that opened them, and share it.
@MainActor
enum OpenDomains {
    private final class Entry {
        weak var model: DomainModel?
        init(_ model: DomainModel) { self.model = model }
    }

    private static var entries: [String: Entry] = [:]

    static func register(_ model: DomainModel) {
        entries[model.info.domain] = Entry(model)
    }

    static func model(of domain: String) -> DomainModel? {
        entries[domain]?.model
    }
}

extension FocusedValues {
    /// The domain of the window in front, for the commands that open its DNS windows.
    @Entry var openDomain: String?
}

extension DnsIcon {
    var symbol: String {
        switch self {
        case .zone: "globe"
        case .name: "network"
        case .folder: "folder"
        case .tombstone: "trash"
        case .unreadable: "exclamationmark.triangle"
        }
    }
}

extension HealthSeverity {
    var symbol: String {
        switch self {
        case .critical: "xmark.octagon.fill"
        case .warning: "exclamationmark.triangle.fill"
        case .information: "info.circle"
        }
    }

    var color: Color {
        switch self {
        case .critical: .red
        case .warning: .orange
        case .information: .secondary
        }
    }
}

extension DnsRecord: Identifiable {
    public var id: UInt32 { index }
}

extension AnomalyRow: Identifiable {
    public var id: UInt32 { index }
}

extension DnsSetting: Identifiable {
    public var id: String { name }
}

// --- The tree ------------------------------------------------------------------------------

/// A row of the tree: a zone (`name` nil) or a name of a zone, with its children once they
/// are asked. An object, for the identity NSOutlineView wants.
@MainActor
final class DnsItem: NSObject {
    let zone: DnsZone
    let name: DnsName?
    /// A row of the list of the filter: shown by its full name, never unfolded.
    let flat: Bool
    /// Nil until asked; for a zone, the first names may come before the whole level.
    var children: [DnsItem]?
    var isLoading = false

    init(zone: DnsZone, name: DnsName? = nil, flat: Bool = false) {
        self.zone = zone
        self.name = name
        self.flat = flat
    }

    var path: [String] { name?.path ?? [] }
    var isZone: Bool { name == nil }
    var title: String {
        guard let name else { return zone.name }
        return flat ? name.fqdn : name.name
    }
    var subtitle: String { name?.subtitle ?? zone.subtitle }
    var accessible: String { name?.accessible ?? zone.accessible }
    var icon: DnsIcon { name?.icon ?? .zone }
    var expandable: Bool {
        if flat { return false }
        guard let name else { return children.map { !$0.isEmpty } ?? true }
        return name.expandable
    }
}

/// What the outline view is told when the tree changes under it.
@MainActor
protocol DnsTreeObserver: AnyObject {
    /// The children of `item` changed; nil: the whole tree.
    func reload(_ item: DnsItem?)
    /// Unfolds the rows of `chain` but the last, whose children are there, and selects the
    /// last one (the name chosen after a write).
    func reveal(_ chain: [DnsItem])
}

@MainActor
@Observable
final class DnsModel {
    enum Phase {
        case loading
        case failed(Problem)
        /// No DNS zone in the directory.
        case empty
        case ready
    }

    let domain: String
    /// « Read-only » or « Writes allowed »: always visible.
    let access: String
    private(set) var phase = Phase.loading
    private(set) var zones: [DnsItem] = []
    /// The rows of the list of the filter; nil without a filter.
    private(set) var filtered: [DnsItem]?
    private(set) var selected: DnsItem?
    private(set) var view: DnsNameView?
    private(set) var readingName = false
    var recordSelection: UInt32?
    var filterText = "" {
        didSet { if filterText != oldValue { scheduleFilter() } }
    }
    var showTombstones = false {
        didSet { if showTombstones != oldValue { applyTombstones() } }
    }
    var inspectorShown = false
    var problem: Problem?
    /// The dialog of a record, while it is open.
    var recordForm: RecordFormModel?
    /// The gate of the writes of the window.
    let door: WriteDoor

    @ObservationIgnored weak var observer: DnsTreeObserver?
    @ObservationIgnored private let browser: DnsBrowser
    /// The record to choose once the view of the name chosen comes (after a write).
    @ObservationIgnored private var pendingRecord: UInt32?
    /// The reading of each zone being read, followed once.
    @ObservationIgnored private var zoneTasks: [String: Task<Void, Never>] = [:]
    @ObservationIgnored private var readings: [String: ZoneReading] = [:]
    @ObservationIgnored private var filterTask: Task<Void, Never>?

    init(domain: Domain, info: DomainInfo) {
        self.domain = info.domain
        access = info.access
        browser = DnsBrowser(domain: domain)
        door = WriteDoor(domain: domain)
        load(refresh: false)
    }

    /// The gestures for the record chosen, or for the name while none is.
    var actions: DnsActions? {
        if let index = recordSelection, let record = view?.records.first(where: { $0.index == index }) {
            return record.actions
        }
        return view?.actions
    }

    /// The zone the inspector describes: the one of the name chosen.
    var inspectedZone: DnsZone? { selected?.zone }

    // --- Zones ---------------------------------------------------------------------------

    func load(refresh: Bool) {
        stopReadings()
        phase = .loading
        selected = nil
        view = nil
        filtered = nil
        Task { [self] in
            do {
                let list = refresh ? try await browser.refresh() : try await browser.zones()
                zones = list.map { DnsItem(zone: $0) }
                phase = zones.isEmpty ? .empty : .ready
            } catch {
                phase = .failed(Problem(error, title: domain))
            }
            observer?.reload(nil)
            if !filterText.isEmpty { scheduleFilter() }
        }
    }

    func refresh() { load(refresh: true) }

    private func stopReadings() {
        for reading in readings.values { reading.cancel() }
        readings = [:]
        zoneTasks = [:]
        filterTask?.cancel()
    }

    /// The zone item of a zone.
    private func zoneItem(_ zone: DnsZone) -> DnsItem? {
        zones.first { $0.zone.dn == zone.dn }
    }

    /// Reads the zone of `item` once; the first names as they come, the whole level at the
    /// end. Awaiting the returned task waits for the end of the reading.
    @discardableResult
    private func readZone(_ item: DnsItem) -> Task<Void, Never> {
        if let task = zoneTasks[item.zone.dn] { return task }
        let reading = browser.readZone(zoneDn: item.zone.dn)
        readings[item.zone.dn] = reading
        item.isLoading = true
        observer?.reload(item)
        let task = Task { [self] in
            defer {
                item.isLoading = false
                observer?.reload(item)
            }
            do {
                while let step = try await reading.next() {
                    item.children = step.names.map { DnsItem(zone: item.zone, name: $0) }
                    observer?.reload(item)
                }
            } catch {
                zoneTasks[item.zone.dn] = nil
                problem = Problem(error, title: item.zone.name)
            }
            // A refresh may have started another reading of the zone meanwhile.
            if readings[item.zone.dn] === reading { readings[item.zone.dn] = nil }
        }
        zoneTasks[item.zone.dn] = task
        return task
    }

    /// A row is unfolded: its children are asked the first time.
    func expand(_ item: DnsItem) {
        guard item.children == nil, !item.isLoading else { return }
        if item.isZone {
            readZone(item)
            return
        }
        item.isLoading = true
        Task { [self] in
            let children = await browser.children(zoneDn: item.zone.dn, path: item.path)
            item.isLoading = false
            item.children = (children ?? []).map { DnsItem(zone: item.zone, name: $0) }
            observer?.reload(item)
        }
    }

    // --- Name chosen ---------------------------------------------------------------------

    func select(_ item: DnsItem?) {
        guard item !== selected else { return }
        selected = item
        recordSelection = nil
        view = nil
        guard let item else { return }
        readingName = true
        Task { [self] in
            if let zone = zoneItem(item.zone) {
                await readZone(zone).value
            }
            guard selected === item else { return }
            // Nil if the zone could not be read: the error is in the alert.
            let shown = await browser.nameView(zoneDn: item.zone.dn, path: item.path)
            guard selected === item else { return }
            readingName = false
            view = shown
            if let pending = pendingRecord {
                pendingRecord = nil
                if shown?.records.contains(where: { $0.index == pending }) == true {
                    recordSelection = pending
                }
            }
        }
    }

    // --- Writes --------------------------------------------------------------------------

    /// « New record » at the name chosen.
    func newRecord() {
        guard let item = selected, actions?.add == true else { return }
        openForm(item, line: nil)
    }

    /// « Edit » of the record chosen (Return, double click).
    func editRecord() {
        guard let item = selected, let line = recordSelection, actions?.modify == true else {
            return
        }
        openForm(item, line: line)
    }

    private func openForm(_ item: DnsItem, line: UInt32?) {
        Task { [self] in
            guard
                let form = await browser.recordForm(
                    zoneDn: item.zone.dn, path: item.path, line: line)
            else { return }
            recordForm = RecordFormModel(form: form, door: door) { [weak self] in
                self?.recordForm = nil
            }
        }
    }

    /// « Delete » of the record chosen: the preview is the confirmation.
    func deleteRecord() {
        guard let item = selected, let line = recordSelection, actions?.delete == true else {
            return
        }
        Task { [self] in
            door.carry(await browser.deletion(zoneDn: item.zone.dn, path: item.path, line: line))
        }
    }

    /// A write in the domain: the nodes it touched read again, their zones asked again from
    /// their first level, the name written chosen with its line.
    func afterWrite(_ report: WrittenReport) {
        Task { [self] in
            let written: DnsWritten?
            do {
                written = try await browser.afterWrite(report: report)
            } catch {
                problem = Problem(error, title: t("Cannot read again after writing"))
                return
            }
            guard let written else { return }
            for dn in written.zones {
                guard let item = zones.first(where: { $0.zone.dn == dn }), item.children != nil
                else { continue }
                item.children = nil
                zoneTasks[dn] = nil
                await readZone(item).value
            }
            if !filterText.isEmpty { scheduleFilter() }
            if let choice = written.choice {
                await reveal(choice)
            } else if let item = selected, written.zones.contains(item.zone.dn) {
                // The name shown was rebuilt: shown again as it is now.
                await reveal(DnsChoice(zoneDn: item.zone.dn, path: item.path, line: nil))
            }
        }
    }

    /// Unfolds the tree down to the name of `choice` (as far as it still is) and chooses it,
    /// then its line once its records are shown.
    private func reveal(_ choice: DnsChoice) async {
        guard let zone = zones.first(where: { $0.zone.dn == choice.zoneDn }) else { return }
        if zone.children == nil { await readZone(zone).value }
        var chain = [zone]
        var current = zone
        for (depth, label) in choice.path.enumerated() {
            if current.children == nil {
                let children = await browser.children(zoneDn: zone.zone.dn, path: current.path)
                current.children = (children ?? []).map { DnsItem(zone: zone.zone, name: $0) }
                observer?.reload(current)
            }
            guard
                let next = current.children?.first(where: {
                    $0.path.count == depth + 1 && $0.path.last?.lowercased() == label
                })
            else { break }
            chain.append(next)
            current = next
        }
        pendingRecord = choice.line
        selected = nil
        select(current)
        if filtered == nil { observer?.reveal(chain) }
    }

    // --- Filter --------------------------------------------------------------------------

    /// The filter applies to the zone of the name chosen, else to the first zone; it reads
    /// the zone if needed.
    private func scheduleFilter() {
        filterTask?.cancel()
        let text = filterText.trimmingCharacters(in: .whitespaces)
        guard !text.isEmpty else {
            filtered = nil
            observer?.reload(nil)
            return
        }
        guard let zone = selected.flatMap({ zoneItem($0.zone) }) ?? zones.first(where: { !$0.zone.rootHints })
        else { return }
        filterTask = Task { [self] in
            try? await Task.sleep(for: .milliseconds(150))
            guard !Task.isCancelled else { return }
            await readZone(zone).value
            guard !Task.isCancelled else { return }
            let found = await browser.filter(zoneDn: zone.zone.dn, text: text) ?? []
            guard !Task.isCancelled else { return }
            filtered = found.map { DnsItem(zone: zone.zone, name: $0, flat: true) }
            observer?.reload(nil)
        }
    }

    // --- Tombstones ----------------------------------------------------------------------

    /// The trees are built again: the zones read give their first level again.
    private func applyTombstones() {
        let shown = showTombstones
        let read = zones.filter { $0.children != nil }
        Task { [self] in
            await browser.setTombstones(shown: shown)
            selected = nil
            view = nil
            for item in read {
                item.children = nil
                zoneTasks[item.zone.dn] = nil
            }
            observer?.reload(nil)
            for item in read { readZone(item) }
            if !filterText.isEmpty { scheduleFilter() }
        }
    }

    func close() {
        stopReadings()
    }
}

// --- DNS health ----------------------------------------------------------------------------

@MainActor
@Observable
final class HealthModel {
    enum Phase {
        case reading
        case failed(Problem)
        case ready(HealthReport)
        /// Stopped before a first report.
        case stopped
    }

    let domain: String
    private(set) var phase = Phase.reading
    var selection = Set<UInt32>() {
        didSet { if selection != oldValue { chosen() } }
    }
    private(set) var details = ""
    private(set) var gestures: HealthGestures?
    /// The gate of the writes of the window.
    let door: WriteDoor
    var days: Int {
        didSet { if days != oldValue, !showing { scheduleDiagnosis() } }
    }
    var tombstoneDays: Int {
        didSet { if tombstoneDays != oldValue, !showing { scheduleDiagnosis() } }
    }
    var statics: Bool {
        didSet { if statics != oldValue, !showing { scheduleDiagnosis() } }
    }
    /// The fields take the settings of a report: no diagnosis for that.
    @ObservationIgnored private var showing = false

    @ObservationIgnored private let checker: DnsHealth
    @ObservationIgnored private var diagnosis: Task<Void, Never>?
    @ObservationIgnored private var lastReport: HealthReport?

    init(domain: Domain, info: DomainInfo) {
        self.domain = info.domain
        checker = DnsHealth(domain: domain)
        door = WriteDoor(domain: domain)
        let defaults = defaultHealthSettings()
        days = Int(defaults.days)
        tombstoneDays = Int(defaults.tombstoneDays)
        statics = defaults.statics
        check()
    }

    var isReading: Bool {
        if case .reading = phase { return true }
        return false
    }

    var report: HealthReport? {
        if case let .ready(report) = phase { return report }
        return nil
    }

    private var settings: HealthSettings {
        HealthSettings(days: Int64(days), tombstoneDays: Int64(tombstoneDays), statics: statics)
    }

    /// Reads the state of the DNS again on the DC, then diagnoses.
    func check() {
        diagnosis?.cancel()
        phase = .reading
        let settings = settings
        Task { [self] in
            do {
                guard let report = try await checker.check(settings: settings) else { return }
                show(report)
            } catch {
                phase = .failed(Problem(error, title: t("DNS Health")))
            }
        }
    }

    /// The check in progress is left; its result will not be shown.
    func stop() {
        checker.cancel()
        guard isReading else { return }
        if let lastReport {
            show(lastReport)
        } else {
            phase = .stopped
        }
    }

    /// A setting changed: the diagnosis again, without reading the directory.
    private func scheduleDiagnosis() {
        guard report != nil else { return }
        diagnosis?.cancel()
        let settings = settings
        diagnosis = Task { [self] in
            try? await Task.sleep(for: .milliseconds(200))
            guard !Task.isCancelled else { return }
            if let report = await checker.diagnose(settings: settings) { show(report) }
        }
    }

    private func show(_ report: HealthReport) {
        lastReport = report
        phase = .ready(report)
        // The settings within their bounds, as the bridge used them.
        showing = true
        days = Int(report.settings.days)
        tombstoneDays = Int(report.settings.tombstoneDays)
        statics = report.settings.statics
        showing = false
        selection = []
        details = report.details ?? ""
        gestures = report.gestures
    }

    /// « Fix… » for the anomalies chosen; once written, read again and diagnose.
    func fix() {
        guard gestures?.fix == true else { return }
        let chosen = selection.sorted()
        Task { [self] in
            door.carry(
                await checker.fix(indexes: chosen),
                finished: { [weak self] written in
                    if written { self?.check() }
                })
        }
    }

    private func chosen() {
        let choice = checker.chosen(indexes: selection.sorted())
        if let text = choice.details { details = text }
        gestures = choice.gestures
    }

    func close() {
        checker.cancel()
        diagnosis?.cancel()
    }
}

// --- The dialog of a record ----------------------------------------------------------------

/// The dialog of a DNS record: what the fields hold, checked by the bridge at each change.
/// It has its own gate, so that the preview comes over it; once the write is applied, its
/// notice goes to the window and the dialog closes.
@MainActor
@Observable
final class RecordFormModel: Identifiable {
    let layout: DnsFormLayout
    private(set) var fields: DnsFormFields
    private(set) var check: DnsFormCheck
    /// Why the directory refused the input (record already there…).
    var banner: String?
    private(set) var busy = false
    let door: WriteDoor

    var name: String { didSet { recheck() } }
    var rtype: UInt32 {
        didSet {
            fields = form.fields(rtype: rtype)
            recheck()
        }
    }
    var address: String { didSet { recheck() } }
    var priority: Int64 { didSet { recheck() } }
    var weight: Int64 { didSet { recheck() } }
    var port: Int64 { didSet { recheck() } }
    var target: String { didSet { recheck() } }
    var text: String { didSet { recheck() } }
    var ttl: Int64 { didSet { recheck() } }
    var ptr: Bool { didSet { recheck() } }

    @ObservationIgnored private let form: DnsRecordForm
    @ObservationIgnored private let close: () -> Void

    init(form: DnsRecordForm, door windowDoor: WriteDoor, close: @escaping () -> Void) {
        self.form = form
        self.close = close
        // Its notices, and an alert that comes once it is closed, go to the window.
        door = WriteDoor(domain: windowDoor.domain, relay: windowDoor)
        let layout = form.layout()
        self.layout = layout
        name = layout.name
        rtype = layout.rtype
        address = layout.address
        priority = layout.priority
        weight = layout.weight
        port = layout.port
        target = layout.target
        text = layout.text
        ttl = layout.ttl
        ptr = false
        fields = form.fields(rtype: layout.rtype)
        check = DnsFormCheck(text: "", valid: false, ptrAvailable: false, ptrSubtitle: "")
        recheck()
    }

    var input: DnsRecordInput {
        DnsRecordInput(
            name: name, rtype: rtype, address: address, priority: priority, weight: weight,
            port: port, target: target, text: text, ttl: ttl, ptr: ptr)
    }

    private func recheck() {
        banner = nil
        check = form.check(input: input)
        if !check.ptrAvailable, ptr { ptr = false }
    }

    func cancel() { close() }

    /// « Continue »: the changeset built on the DC of the writes, then the preview.
    func proceed() {
        guard check.valid, !busy else { return }
        busy = true
        let input = input
        Task { [self] in
            let proposed = await form.propose(input: input)
            busy = false
            door.carry(
                proposed, invalid: { [weak self] text in self?.banner = text },
                finished: { [weak self] written in
                    if written { self?.close() }
                })
        }
    }
}
