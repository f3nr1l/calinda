// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 René Onier

// Trials of the whole chain without a window: Swift, the bridge, the core, a real domain.
//
//   calinda-essai resolve <domain>
//       what the resolver of the system finds, next to the resolver of the core
//   calinda-essai ticket <domain> <account>
//       a ticket by password, read on the standard input
//   calinda-essai run <domain> [--dc <name>] [--container <dn>] [--search <text>]
//                     [--batch <n>] [--largest] [--under <dn>]
//       opens the domain, reads the first level of the tree, then a container (the root by
//       default, `--largest` for the biggest container under the root or under `--under`) and
//       a search,
//       with the measures
//   calinda-essai edit <domain> --dn <dn> --attribute <name> --value <text>
//                      [--group <dn> --member <text>]
//       the door of the writes: reads the sheet of <dn>, types <text> in <attribute>, goes
//       through the preview, applies, reads again, undoes by « Undo », reads again; with
//       --group, adds the first object found for <text> to the members of the group, applies,
//       then undoes by Cmd+Z. The profile is made writable (in the temporary directory).
//   calinda-essai sheet <domain> --dn <dn>
//       reads the sheet of <dn> without writing: its sections, its groups or members, and
//       for a computer its LAPS and BitLocker tabs (a secret is told by its length only)
//   calinda-essai dns <domain> [--dc <name>] [--zone <name>] [--name <relative>]
//                     [--filter <text>] [--health]
//       opens the DNS window of the domain: its zones, the reading of a zone (the domain's
//       by default) with its measures, the records of a name, a filter, the tombstones,
//       and the DNS health with `--health`
//   calinda-essai accounts <domain> --base <dn> [--cleanup yes]
//       the actions on the accounts, as the window plays them, in an OU `ec-essais` created
//       under <dn> and removed at the end (`Accounts.swift`); the profile is made writable
//   calinda-essai gpo <domain> [--steps read,build,restore,orphan,clean] …
//       the « Group Policy » window: its readings, the detail of its nodes, and with steps
//       other than `read`, every write on `eg-` GPOs (see the head of Gpo.swift)
//   calinda-essai gpo-edit <domain> [--steps read,templates,raw,security,preferences,clean]
//       the content editor of a GPO `ee-editeur`: its tree, its pages, each section's
//       gestures and the draft written through the preview (see the head of GpoEdit.swift)
//   calinda-essai dns-write <domain> --address <ip> --address2 <ip> --reverse <zone>
//       the writes of the DNS window and of the DNS health, each read again by dig on the
//       DC of the writes (`--verify`, dc1.<domain> by default): see `EssaiDns.swift`
//   calinda-essai tabs <domain> --dn <account> --spn <service/host> [--clean]
//       the account tabs and the protection of the sheet: see `EssaiTabs.swift`
//   calinda-essai sheet-more <domain> --laps <computer> --dn <account> --home <unc>
//       « Expire Now… » of LAPS, applied; « Create Home Folder » up to its preview only
//   calinda-essai profile <domain>
//       the form of a profile: new (read-only), then edited (writes, DC of the writes, SMB 2)
//   calinda-essai shares <domain> [--server <name>] [--steps read,create,…,clean] …
//       the « Shares » window, the folders of a share, their NTFS permissions with a
//       propagation stopped then resumed, and the effective access, on an `ep-` share (see
//       the head of Shares.swift)
//   calinda-essai attributes <domain> --base <dn> [--keep yes] [--cleanup yes]
//       the « Attributes » tab of the sheet, on an OU `ea-essais` (see EssaiAttributes.swift)
//   calinda-essai security <domain> --base <dn> [--keep yes] [--cleanup yes]
//       the « Security » tab: an entry in SDDL, a delegation (see EssaiSecurity.swift)
//   calinda-essai policy <domain> --dn <account> [--computer <name>]
//       the « Policy » tab, read only (see EssaiPolicy.swift)
//   calinda-essai deleted <domain> --base <dn> [--keep yes] [--cleanup yes]
//       « Deleted Objects »: an object deleted, listed, restored (see EssaiDeleted.swift)
//   calinda-essai bulk <domain> --base <dn> [--keep yes] [--cleanup yes]
//       export, import, change in bulk and the undo of a series (see EssaiBulk.swift)
//
// The profiles of a trial live in a temporary directory, never in those of the application.

import CalindaBridge
import Foundation

// --- Measures ------------------------------------------------------------------------------

func milliseconds(since start: ContinuousClock.Instant) -> Double {
    let elapsed = ContinuousClock.now - start
    return Double(elapsed.components.seconds) * 1000
        + Double(elapsed.components.attoseconds) / 1e15
}

func format(_ value: Double) -> String {
    String(format: "%.1f", value)
}

/// Names of the threads of this process that have one; the thread of a connection of the
/// core is named `ldap <domain>`, those of the bridge `calinda …`.
func threadNames() -> [String] {
    var threads: thread_act_array_t?
    var count: mach_msg_type_number_t = 0
    guard task_threads(mach_task_self_, &threads, &count) == KERN_SUCCESS, let threads else {
        return []
    }
    defer {
        let size = vm_size_t(MemoryLayout<thread_act_t>.stride * Int(count))
        vm_deallocate(mach_task_self_, vm_address_t(UInt(bitPattern: threads)), size)
    }
    var names: [String] = []
    for index in 0..<Int(count) {
        guard let thread = pthread_from_mach_thread_np(threads[index]) else { continue }
        var name = [CChar](repeating: 0, count: 64)
        if pthread_getname_np(thread, &name, name.count) == 0 {
            let text = String(decoding: name.prefix { $0 != 0 }.map(UInt8.init(bitPattern:)), as: UTF8.self)
            if !text.isEmpty { names.append(text) }
        }
    }
    return names
}

/// Threads of the core and of the bridge alive now.
func ownThreads() -> String {
    let own = threadNames().filter { $0.hasPrefix("ldap ") || $0.hasPrefix("calinda ") }
    return own.isEmpty ? "none" : own.joined(separator: ", ")
}

/// Memory of this process as Activity Monitor counts it, in MiB.
func footprint() -> Double {
    var info = task_vm_info_data_t()
    var count = mach_msg_type_number_t(
        MemoryLayout<task_vm_info_data_t>.size / MemoryLayout<natural_t>.size)
    let status = withUnsafeMutablePointer(to: &info) { pointer in
        pointer.withMemoryRebound(to: integer_t.self, capacity: Int(count)) {
            task_info(mach_task_self_, task_flavor_t(TASK_VM_INFO), $0, &count)
        }
    }
    return status == KERN_SUCCESS ? Double(info.phys_footprint) / 1_048_576 : -1
}

/// Processor time used by this process so far, in milliseconds.
func processorTime() -> Double {
    var usage = rusage()
    getrusage(RUSAGE_SELF, &usage)
    let seconds = Double(usage.ru_utime.tv_sec + usage.ru_stime.tv_sec)
    let micro = Double(usage.ru_utime.tv_usec + usage.ru_stime.tv_usec)
    return seconds * 1000 + micro / 1000
}

struct Failure: Error, CustomStringConvertible {
    let description: String
}

func describe(_ error: Error) -> String {
    if case let BridgeError.Problem(message, detail, needsTicket, kerberos) = error {
        var text = message
        if !detail.isEmpty { text += "\n    detail: \(detail)" }
        if needsTicket { text += "\n    (a ticket is needed)" }
        if kerberos { text += "\n    (Kerberos failure)" }
        return text
    }
    return String(describing: error)
}

// --- Trials --------------------------------------------------------------------------------

func show(_ label: String, _ discovery: Discovery) {
    print("  \(label) (\(discovery.milliseconds) ms)")
    if discovery.failure.isEmpty {
        print("    DCs: \(discovery.dcs.joined(separator: ", "))")
        print("    PDC: \(discovery.pdc ?? "none")")
    } else {
        print("    failure: \(discovery.failure)")
    }
}

func resolve(domain: String) async {
    let comparison = await compareDiscovery(domain: domain)
    print("discovery of \(domain)")
    show("resolver of the system (DNS-SD)", comparison.system)
    show("resolver of the core (/etc/resolv.conf)", comparison.resolvConf)
}

func ticket(domain: String, account: String) async throws {
    var password = FileHandle.standardInput.readDataToEndOfFile()
    while let last = password.last, last == 0x0A || last == 0x0D {
        password.removeLast()
    }
    defer { password.resetBytes(in: 0..<password.count) }
    let state = try await obtainTicket(domain: domain, account: account, password: password)
    print("ticket: \(state.description)")
}

struct Reading {
    var rows: [Row] = []
    var order: [UInt32] = []
    var status = ""
    var updates = 0
    var first = 0.0
    var total = 0.0
    var largestUpdate: Update?
}

/// Reads a listing to its end, as the window does.
func read(_ listing: Listing) async throws -> Reading {
    var reading = Reading()
    let start = ContinuousClock.now
    while let update = try await listing.next() {
        if reading.updates == 0 { reading.first = milliseconds(since: start) }
        reading.updates += 1
        reading.rows.append(contentsOf: update.rows)
        reading.order = update.order
        reading.status = update.status
        if update.rows.count > (reading.largestUpdate?.rows.count ?? 0) {
            reading.largestUpdate = update
        }
        if !update.loading { break }
    }
    reading.total = milliseconds(since: start)
    return reading
}

func report(_ what: String, _ reading: Reading) {
    print("  \(what): \(reading.status)")
    print(
        "    first update after \(format(reading.first)) ms, end after \(format(reading.total)) ms,"
            + " \(reading.updates) updates")
    let shown = reading.order.prefix(3).map { reading.rows[Int($0)] }
    for row in shown {
        let fields = [row.name, row.kind, row.identifier, row.state, row.activity, row.modified]
        print("    | " + fields.joined(separator: " | "))
    }
}

/// What one update costs on the Swift side of the bridge: the record written to and read
/// from the buffer that crosses the FFI.
func crossing(of update: Update) {
    let rounds = 20
    var lower = 0.0
    var lift = 0.0
    for _ in 0..<rounds {
        var start = ContinuousClock.now
        let buffer = FfiConverterTypeUpdate_lower(update)
        lower += milliseconds(since: start)
        start = ContinuousClock.now
        _ = try? FfiConverterTypeUpdate_lift(buffer)
        lift += milliseconds(since: start)
    }
    let rows = Double(max(update.rows.count, 1))
    print(
        "    crossing of an update of \(update.rows.count) rows and \(update.order.count) ranks:"
            + " read \(format(lift / Double(rounds))) ms"
            + " (\(format(lift / Double(rounds) / rows * 1000)) µs per row),"
            + " written \(format(lower / Double(rounds))) ms")
}

/// Reads a listing as the window does and says what it cost; then the order asked to the
/// bridge on the rows read, and a reading left halfway.
func measure(_ what: String, _ open: () -> Listing) async throws {
    let before = footprint()
    let processorBefore = processorTime()
    let listing = open()
    var reading = try await read(listing)
    let processor = processorTime() - processorBefore
    report(what, reading)
    print("    processor time of the reading: \(format(processor)) ms")
    print(
        "    memory: \(format(footprint())) MiB with the rows held on both sides"
            + " (\(format(before)) MiB before)")
    if let update = reading.largestUpdate { crossing(of: update) }
    guard reading.rows.count > 1 else {
        listing.cancel()
        return
    }
    for (column, descending) in [(Column.modified, true), (Column.name, false)] {
        let start = ContinuousClock.now
        listing.setOrder(column: column, descending: descending)
        if let update = try await listing.next() {
            reading.order = update.order
            let first = reading.rows[Int(update.order[0])]
            print(
                "    order by \(column)\(descending ? ", descending" : ""):"
                    + " \(format(milliseconds(since: start))) ms, first row \(first.name)"
                    + " (\(first.modified))")
        }
    }
    listing.cancel()
    // A listing left while it reads: cancelled, its wait ends.
    let abandoned = open()
    let first = try await abandoned.next()
    abandoned.cancel()
    let after = try await abandoned.next()
    print(
        "    left after \(first?.rows.count ?? 0) rows: next gives"
            + " \(after == nil ? "nothing" : "an update")")
}

func run(domain: String, options: [String: String], largest: Bool) async throws {
    _ = try saveProfile(
        original: nil,
        draft: ProfileDraft(
            domain: domain, preferredDc: options["dc"], mode: .sealed, ca: nil))
    guard let profile = try profiles().first(where: { $0.domain == domain }) else {
        throw Failure(description: "the profile was not saved")
    }
    print("profile: \(profile.domain) — \(profile.summary)")
    let state = await ticketState(domain: domain)
    print("ticket: \(state.description)")

    var start = ContinuousClock.now
    let opened = try await openDomain(domain: domain)
    let info = opened.info()
    print(
        "opened in \(format(milliseconds(since: start))) ms: \(info.rootDn) on \(info.dc),"
            + " \(info.protection), \(info.access)")

    start = ContinuousClock.now
    let root = opened.root()
    let parent = options["under"] ?? root.dn
    let children = try await opened.children(dn: parent)
    print(
        "tree: \(children.count) containers under \(parent)"
            + " in \(format(milliseconds(since: start))) ms")
    print("    " + children.map(\.name).joined(separator: ", "))

    let batch = UInt32(options["batch"] ?? "0") ?? 0
    var container = options["container"] ?? root.dn
    if largest {
        var most = 0
        for child in children {
            let reading = try await read(opened.contents(dn: child.dn, batch: 0))
            if reading.rows.count > most {
                most = reading.rows.count
                container = child.dn
            }
        }
        print("largest container: \(container) (\(most) objects)")
    }

    try await measure("contents of \(container), batch \(batch)") {
        opened.contents(dn: container, batch: batch)
    }
    if let text = options["search"] {
        try await measure("search of “\(text)”, batch \(batch)") {
            opened.search(text: text, batch: batch)
        }
    }

    let threadsOpen = ownThreads()
    await opened.close()
    // The listings of a closed domain say so, in the language of the interface.
    do {
        _ = try await read(opened.contents(dn: container, batch: 0))
        print("after close: a listing still reads (unexpected)")
    } catch {
        print("after close: \(describe(error))")
    }
    try await Task.sleep(for: .milliseconds(200))
    print(
        "threads of the core and of the bridge: \(threadsOpen) with the domain open,"
            + " \(ownThreads()) after close")
}

// --- Writes --------------------------------------------------------------------------------

/// What a preview came to, once driven to its end as the window does.
struct Driven {
    var written = false
    var undo: Proposal?
    var reread: [String] = []
    var report: WrittenReport?
}

/// Shows a proposal through the preview, presses « Apply » once the verification passed
/// (unless `apply` is false: the preview is then closed), and prints every effect.
func drive(_ domain: Domain, _ proposal: Proposal, label: String, apply: Bool = true) async throws -> Driven {
    var driven = Driven()
    let preview: WritePreview
    switch await domain.propose(proposal: proposal) {
    case .preview(let p): preview = p
    case .notice(let text):
        print("  \(label): notice « \(text) »")
        return driven
    case .failed(let message):
        throw Failure(description: "\(label): \(message.title) — \(message.text) \(message.detail)")
    case .nothing:
        print("  \(label): nothing to propose")
        return driven
    case .notYet:
        print("  \(label): the undo of a series (see EssaiBulk.swift)")
        return driven
    }
    let shown = preview.shown()
    print("  \(label): preview — \(shown.summary)")
    for row in shown.rows {
        print("    | \(row.object) | \(row.action) | \(row.attribute) | \(row.before) → \(row.after)")
    }
    if let banner = shown.banner { print("    banner: \(banner)") }
    var effects = preview.start()
    var ready = false
    var applied = false
    while true {
        for effect in effects {
            switch effect {
            case .rows(let rows): print("    rows named again (\(rows.count))")
            case .checked(let state, let problems, let r):
                print("    checked: \(state)\(problems.map { " — \($0)" } ?? "")")
                ready = r
            case .applying(let progress): print("    applying\(progress.map { ": \($0)" } ?? "")")
            case .stopping(let text): print("    stopping: \(text)")
            case .close: print("    close")
            case .announce(let announcement):
                switch announcement {
                case .applied(let text, let undo):
                    print("    announced: \(text)\(undo == nil ? "" : " [Undo]")")
                    driven.undo = undo
                case .failed(let message):
                    print("    alert: \(message.title) — \(message.text) (\(message.detail))")
                }
            case .propagation(let outcome): print("    propagation: \(outcome)")
            case .reread(let objects, let report):
                driven.reread = objects
                driven.report = report
            case .finished(let written):
                print("    finished, written: \(written)")
                driven.written = written
            }
        }
        if let next = await preview.next() {
            effects = next
            continue
        }
        // No job runs: apply once the verification allowed it, else stop.
        guard ready, !applied, apply else { break }
        applied = true
        effects = preview.send(event: .apply)
    }
    if !applied {
        _ = preview.send(event: .closed)
    }
    return driven
}

func value(_ load: SheetLoad, _ attribute: String) throws -> SheetShown {
    switch load {
    case .shown(let shown): return shown
    case .failed(let title, let detail): throw Failure(description: "sheet: \(title) (\(detail))")
    case .stale: throw Failure(description: "sheet: stale reading")
    }
}

func edit(domain: String, options: [String: String]) async throws {
    guard let dn = options["dn"], let attribute = options["attribute"],
        let text = options["value"]
    else { throw Failure(description: "--dn, --attribute and --value are needed") }
    _ = try saveProfile(
        original: nil,
        draft: ProfileDraft(domain: domain, preferredDc: options["dc"], mode: .sealed, ca: nil))
    let profile = try setProfileReadOnly(domain: domain, readOnly: false)
    print("profile: \(profile.summary)")
    let opened = try await openDomain(domain: domain)
    print("opened on \(opened.info().dc), \(opened.info().access)")
    if let settle = await opened.toSettle() {
        print("to settle at the opening: \(settle)")
    } else {
        print("nothing to settle at the opening")
    }
    let attributes = [attribute, "description", "givenName", "sn", "displayName", "mail",
                      "sAMAccountName", "userPrincipalName"]
    let sheet = opened.sheet(dn: dn)
    var shown = try value(await sheet.load(attributes: attributes), attribute)
    print("sheet: \(shown.heading) — \(shown.kind), in \(shown.location)")
    print("  \(attribute) = « \(shown.values[attribute] ?? "") », typed in place: \(shown.fields.contains(attribute))")
    if let account = shown.account {
        print("  account: \(account.state); options " +
              account.options.map { "\($0.key)=\($0.active)" }.joined(separator: " "))
    }
    print("  policy state: \(await sheet.policyState() ?? "none")")
    if let groups = await sheet.groups() {
        print("  member of: \(groups.direct.map(\.title).joined(separator: ", ")); primary \(groups.primaryTitle)")
    }
    let answer = sheet.input(attribute: attribute, text: text)
    print("  typed « \(text) »: problem \(answer.problem ?? "none"); bar « \(answer.bar.summary) », apply \(answer.bar.canApply)")
    switch await sheet.prepare() {
    case .propose(let proposal):
        let driven = try await drive(opened, proposal, label: "apply")
        print("  reread: \(driven.reread.joined(separator: "; "))")
        if sheet.writeFinished(written: driven.written) {
            shown = try value(await sheet.load(attributes: attributes), attribute)
            print("  read again: \(attribute) = « \(shown.values[attribute] ?? "") », bar shown \(shown.bar.revealed)")
        }
        if let undo = driven.undo {
            let undone = try await drive(opened, undo, label: "undo")
            if undone.written {
                shown = try value(await sheet.load(attributes: attributes), attribute)
                print("  read after undo: \(attribute) = « \(shown.values[attribute] ?? "") »")
            }
        }
    case .alreadyThere(let notice): print("  already there: \(notice)")
    case .failed(let title, let message): throw Failure(description: "\(title): \(message)")
    }
    sheet.close()

    if let group = options["group"], let member = options["member"] {
        let groupSheet = opened.sheet(dn: group)
        let groupShown = try value(await groupSheet.load(attributes: ["description"]), "description")
        print("group: \(groupShown.heading) — \(groupShown.groupCategory ?? "") \(groupShown.groupScope ?? "")")
        if let members = await groupSheet.members() {
            print("  members: \(members.count): " + members.rows.map(\.element.title).joined(separator: ", "))
        }
        guard let found = await groupSheet.findCandidates(text: member) else {
            throw Failure(description: "search overtaken")
        }
        print("  candidates for « \(member) »: \(found.count)")
        guard let first = found.results.first else { throw Failure(description: "no candidate") }
        if let members = groupSheet.addMember(dn: first.dn) {
            print("  added \(first.title): " + members.rows.map { "\($0.element.title) \($0.state)" }
                .joined(separator: ", ") + "; bar « \(members.bar.summary) »")
        }
        if case .propose(let proposal) = await groupSheet.prepare() {
            let driven = try await drive(opened, proposal, label: "members")
            if groupSheet.writeFinished(written: driven.written),
                case .shown = await groupSheet.load(attributes: ["description"]),
                let members = await groupSheet.members()
            {
                print("  members after: " + members.rows.map(\.element.title).joined(separator: ", "))
            }
        }
        let last = await opened.lastUndo()
        print("  Cmd+Z: \(last.notice)")
        if let proposal = last.proposal {
            let driven = try await drive(opened, proposal, label: "Cmd+Z")
            if driven.written, case .shown = await groupSheet.load(attributes: ["description"]),
                let members = await groupSheet.members()
            {
                print("  members after Cmd+Z: " + members.rows.map(\.element.title).joined(separator: ", "))
            }
        }
        groupSheet.close()
    }

    let history = await opened.history()
    print("history:")
    for row in history.rows().prefix(6) {
        print("  \(row.title) — \(row.subtitle)\(row.undoable ? " [undoable]" : "")")
    }
    await opened.close()
}

func readSheet(domain: String, options: [String: String]) async throws {
    guard let dn = options["dn"] else { throw Failure(description: "--dn is needed") }
    _ = try saveProfile(
        original: nil,
        draft: ProfileDraft(domain: domain, preferredDc: options["dc"], mode: .sealed, ca: nil))
    let opened = try await openDomain(domain: domain)
    let sheet = opened.sheet(dn: dn)
    let shown = try value(await sheet.load(attributes: ["description", "dNSHostName",
                                                        "operatingSystem", "location"]), "")
    print("sheet: \(shown.heading) — \(shown.kind), read-only \(shown.readOnly), fields \(shown.fields)")
    print("  sections: \(shown.sections)")
    if shown.followUp.groups, let groups = await sheet.groups() {
        print("  member of: \(groups.direct.count) direct, \(groups.recursive.count) in all")
    }
    if shown.followUp.members, let members = await sheet.members() { print("  \(members.count)") }
    if shown.followUp.activity, let activity = await sheet.activity() {
        print("  last activity: \(activity.summary) (\(activity.sources.count) sources)")
    }
    for (name, read) in [("LAPS", shown.sections.lapsTab), ("BitLocker", shown.sections.bitlockerTab)] where read {
        let sections = name == "LAPS" ? await sheet.laps() : await sheet.bitlocker()
        print("  \(name):")
        for section in sections ?? [] {
            print("    [\(section.title ?? "")] \(section.description ?? "")")
            for row in section.rows {
                switch row {
                case .value(let title, let value): print("      \(title): \(value)")
                case .secret(let title, let id):
                    let length = sheet.reveal(id: id)?.count ?? 0
                    print("      \(title): secret of \(length) characters (rank \(id))")
                }
            }
        }
    }
    sheet.close()
    print("  after close, a secret asked: \(sheet.reveal(id: 0) == nil ? "none" : "still there")")
    await opened.close()
}

// --- DNS -----------------------------------------------------------------------------------

func printView(_ view: DnsNameView) {
    print("    \(view.title) — \(view.subtitle)")
    print("    \(view.summary)")
    if let settings = view.settingsSummary { print("    settings: \(settings)") }
    for record in view.records {
        print(
            "    | \(record.rtype) | \(record.data) | \(record.ttl) | \(record.timestamp)"
                + (record.remark.isEmpty ? "" : " | \(record.remark)"))
    }
    if let empty = view.empty { print("    (\(empty.title)) \(empty.description)") }
    print("    \(view.freshness)")
    let a = view.actions
    print(
        "    gestures: add \(a.add), modify \(a.modify), delete \(a.delete), undo \(a.undo)"
            + (a.notice.isEmpty ? "" : " — \(a.notice)"))
}

/// Reads a zone as the window does: the steps, then the whole first level.
func readZone(_ browser: DnsBrowser, _ zone: DnsZone) async throws -> [DnsName] {
    let before = footprint()
    let processorBefore = processorTime()
    let start = ContinuousClock.now
    let reading = browser.readZone(zoneDn: zone.dn)
    var names: [DnsName] = []
    while let step = try await reading.next() {
        print(
            "  step after \(format(milliseconds(since: start))) ms: \(step.received) nodes,"
                + " \(step.names.count) names at the first level"
                + (step.complete ? ", complete" : ", first names"))
        names = step.names
    }
    print(
        "  zone \(zone.name) read in \(format(milliseconds(since: start))) ms, processor"
            + " \(format(processorTime() - processorBefore)) ms, memory \(format(footprint())) MiB"
            + " (\(format(before)) MiB before)")
    return names
}

func dns(domain: String, options: [String: String], health: Bool) async throws {
    _ = try saveProfile(
        original: nil,
        draft: ProfileDraft(
            domain: domain, preferredDc: options["dc"], mode: .sealed, ca: nil))
    let start = ContinuousClock.now
    let opened = try await openDomain(domain: domain)
    print("opened in \(format(milliseconds(since: start))) ms on \(opened.info().dc)")

    try await browse(domain: domain, opened: opened, options: options)
    try await Task.sleep(for: .milliseconds(100))
    print("threads: \(ownThreads()) once the DNS window is gone")
    if health { try await checkHealth(opened) }
    await opened.close()
    try await Task.sleep(for: .milliseconds(200))
    print("threads after close: \(ownThreads())")
}

func browse(domain: String, opened: Domain, options: [String: String]) async throws {
    let browser = DnsBrowser(domain: opened)
    var start = ContinuousClock.now
    let zones = try await browser.zones()
    print("zones: \(zones.count) in \(format(milliseconds(since: start))) ms")
    for zone in zones {
        print("  \(zone.name) — \(zone.subtitle)\(zone.reverse ? " (reverse)" : "")")
    }
    let wanted = options["zone"] ?? domain
    guard let zone = zones.first(where: { $0.name.lowercased() == wanted.lowercased() }) else {
        throw Failure(description: "no zone \(wanted)")
    }
    print("zone \(zone.name): \(zone.settingsSummary)")
    for setting in zone.settings { print("    \(setting.name): \(setting.value)") }
    if !zone.modified.isEmpty { print("    modified: \(zone.modified)") }

    let names = try await readZone(browser, zone)
    print("  first level: " + names.prefix(12).map(\.name).joined(separator: ", "))
    // A second reading of the same zone: already read, one step.
    start = ContinuousClock.now
    _ = try await readZone(browser, zone)

    print("root of the zone:")
    if let view = await browser.nameView(zoneDn: zone.dn, path: []) { printView(view) }
    // The first folder, and its children.
    if let folder = names.first(where: \.expandable) {
        start = ContinuousClock.now
        let children = await browser.children(zoneDn: zone.dn, path: folder.path) ?? []
        print(
            "children of \(folder.fqdn): \(children.count) in"
                + " \(format(milliseconds(since: start))) ms: "
                + children.prefix(8).map { "\($0.name)\($0.subtitle.isEmpty ? "" : " (\($0.subtitle))")" }
                .joined(separator: ", "))
    }
    if let relative = options["name"] {
        // The path of a relative name: its labels from the zone down (trial only).
        let path = relative == "@" ? [] : relative.split(separator: ".").reversed().map(String.init)
        print("name \(relative):")
        if let view = await browser.nameView(zoneDn: zone.dn, path: path) {
            printView(view)
        } else {
            print("    not in the tree")
        }
    }
    if let text = options["filter"] {
        start = ContinuousClock.now
        let found = await browser.filter(zoneDn: zone.dn, text: text) ?? []
        print(
            "filter “\(text)”: \(found.count) names in \(format(milliseconds(since: start))) ms: "
                + found.prefix(10).map(\.fqdn).joined(separator: ", "))
    }
    // The tombstones shown, then hidden again.
    for shown in [true, false] {
        await browser.setTombstones(shown: shown)
        let level = await browser.children(zoneDn: zone.dn, path: []) ?? []
        let gone = level.filter { $0.icon == .tombstone }.count
        print("tombstones \(shown ? "shown" : "hidden"): \(level.count) names, \(gone) in tombstone")
    }
    start = ContinuousClock.now
    let again = try await browser.refresh()
    print("refresh: \(again.count) zones in \(format(milliseconds(since: start))) ms")
    print("  root after refresh: \(await browser.nameView(zoneDn: zone.dn, path: []) == nil ? "forgotten" : "kept")")
    print("threads: \(ownThreads()) with the DNS window open")
}

func checkHealth(_ opened: Domain) async throws {
    do {
        var start = ContinuousClock.now
        let checker = DnsHealth(domain: opened)
        let before = footprint()
        start = ContinuousClock.now
        guard let report = try await checker.check(settings: defaultHealthSettings()) else {
            throw Failure(description: "check cancelled")
        }
        print(
            "health in \(format(milliseconds(since: start))) ms, memory \(format(footprint())) MiB"
                + " (\(format(before)) MiB before)")
        print("  \(report.summary)")
        print("  \(report.reading)")
        for row in report.rows.prefix(8) {
            print("  | \(row.severity) | \(row.rule) | \(row.title) | \(row.fix)")
        }
        let g = report.gestures
        print("  gestures: fix \(g.fix), select all \(g.selectAll), \(g.button) — \(g.notice)")
        if let first = report.rows.first {
            let choice = checker.chosen(indexes: [first.index])
            print("  details of the first:\n" + (choice.details ?? "").split(separator: "\n").map { "    " + $0 }.joined(separator: "\n"))
        }
        let defaults = defaultHealthSettings()
        let settings = HealthSettings(
            days: defaults.days, tombstoneDays: defaults.tombstoneDays, statics: true)
        start = ContinuousClock.now
        if let statics = await checker.diagnose(settings: settings) {
            print(
                "  with the static A: \(statics.rows.count) rows, diagnosed again in"
                    + " \(format(milliseconds(since: start))) ms")
        }
        // A check cancelled at once answers nothing.
        let cancelled = Task { try await checker.check(settings: defaultHealthSettings()) }
        try await Task.sleep(for: .milliseconds(10))
        checker.cancel()
        print("  check cancelled: \(try await cancelled.value == nil ? "nothing shown" : "shown (unexpected)")")
    }
}

// --- Command line --------------------------------------------------------------------------

let arguments = Array(CommandLine.arguments.dropFirst())
var options: [String: String] = [:]
var positional: [String] = []
var largest = false
var health = false
var index = 0
while index < arguments.count {
    let argument = arguments[index]
    if argument == "--largest" {
        largest = true
    } else if argument == "--health" {
        health = true
    } else if argument == "--clean" {
        options["clean"] = "yes"
    } else if argument.hasPrefix("--"), index + 1 < arguments.count {
        options[String(argument.dropFirst(2))] = arguments[index + 1]
        index += 1
    } else {
        positional.append(argument)
    }
    index += 1
}

// The profiles of the trials stay out of ~/Library/Application Support/Calinda.
let scratch = FileManager.default.temporaryDirectory
    .appendingPathComponent("calinda-essai-\(ProcessInfo.processInfo.processIdentifier)")
setenv("XDG_DATA_HOME", scratch.path, 1)
// The journal of the writes of a trial too.
setenv("XDG_STATE_HOME", scratch.path, 1)
defer { try? FileManager.default.removeItem(at: scratch) }

let language = initialize(
    languages: options["language"].map { [$0] } ?? Locale.preferredLanguages)
print("language of the interface: \(language) — \(tr(msgid: "Domains"))")

var status: Int32 = 0
do {
    switch (positional.first, positional.count) {
    case ("resolve", 2):
        await resolve(domain: positional[1])
    case ("ticket", 3):
        try await ticket(domain: positional[1], account: positional[2])
    case ("run", 2):
        try await run(domain: positional[1], options: options, largest: largest)
    case ("sheet", 2):
        try await readSheet(domain: positional[1], options: options)
    case ("edit", 2):
        try await edit(domain: positional[1], options: options)
    case ("dns", 2):
        try await dns(domain: positional[1], options: options, health: health)
    case ("accounts", 2):
        try await accounts(domain: positional[1], options: options)
    case ("gpo", 2):
        try await gpo(domain: positional[1], options: options)
    case ("gpo-edit", 2):
        try await gpoEdit(domain: positional[1], options: options)
    case ("dns-write", 2):
        try await dnsWrite(domain: positional[1], options: options)
    case ("tabs", 2):
        try await accountTabs(domain: positional[1], options: options)
    case ("sheet-more", 2):
        try await sheetMore(domain: positional[1], options: options)
    case ("profile", 2):
        try profileForm(domain: positional[1])
    case ("shares", 2):
        try await shares(domain: positional[1], options: options)
    case ("attributes", 2):
        try await attributes(domain: positional[1], options: options)
    case ("security", 2):
        try await security(domain: positional[1], options: options)
    case ("policy", 2):
        try await policy(domain: positional[1], options: options)
    case ("deleted", 2):
        try await deleted(domain: positional[1], options: options)
    case ("bulk", 2):
        try await bulk(domain: positional[1], options: options)
    default:
        print("usage: calinda-essai resolve|ticket|run|edit|sheet|dns|accounts|gpo|gpo-edit|dns-write|tabs|sheet-more|profile|shares|attributes|security|policy|deleted|bulk <domain> … (see the head of main.swift)")
        status = 2
    }
} catch {
    print("failure: \(describe(error))")
    status = 1
}
try? FileManager.default.removeItem(at: scratch)
exit(status)
