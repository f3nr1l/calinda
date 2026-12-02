// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 René Onier

// Trials of the writes of the DNS window and of the DNS health, as the windows do them,
// each read again by `dig` on the DC of the writes (an independent reading), and of the
// form of a profile.
//
//   1. « New record »: an A `ex-essai-a` at the root of the zone of the domain (the reverse
//      pointer only asked, not written: its name would not start with `ex-`); after the
//      write, the name and the line to choose.
//   2. « Edit » of that line: another address; then « Undo » of the notice (a DNS changeset
//      from the journal: its SOA read first).
//   3. A CNAME `ex-essai-c` added, deleted, brought back by Cmd+Z, deleted again.
//   4. A PTR `ex-essai-p` to a name that does not exist in the reverse zone `--reverse`:
//      the DNS health reports it, « Fix… » deletes it.
//   5. The « Undo » of the addition, kept from step 1, refused (the record was changed
//      since); the A removed by « Delete ».
//
// A record `ex-essai-a` left by an interrupted trial is deleted first.
// Every record written starts with `ex-`; at the end, none is left.

import CalindaBridge
import Foundation

/// `dig +short` on `server`: what the DNS server of the DC answers, outside the bridge.
func dig(_ server: String, _ name: String, _ type: String) -> String {
    let process = Process()
    process.executableURL = URL(fileURLWithPath: "/usr/bin/dig")
    process.arguments = ["+short", "+norecurse", "@\(server)", name, type]
    let pipe = Pipe()
    process.standardOutput = pipe
    do {
        try process.run()
    } catch {
        return "dig failed: \(error)"
    }
    process.waitUntilExit()
    let text = String(decoding: pipe.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
        .trimmingCharacters(in: .whitespacesAndNewlines)
        .replacingOccurrences(of: "\n", with: ", ")
    return text.isEmpty ? "(nothing)" : text
}

/// What a DNS write came to: the preview driven, and what the DNS window chose after it.
struct DnsDriven {
    var driven = Driven()
    var written: DnsWritten?
}

/// A proposal through the preview, then what the DNS window reads again after it.
func writeDns(_ opened: Domain, _ browser: DnsBrowser, _ proposal: Proposal, label: String)
    async throws -> DnsDriven
{
    var result = DnsDriven()
    result.driven = try await drive(opened, proposal, label: label)
    guard let report = result.driven.report else { return result }
    result.written = try await browser.afterWrite(report: report)
    if let written = result.written {
        let choice = written.choice.map {
            "\($0.path.reversed().joined(separator: ".")) in \($0.zoneDn.prefix(30))…, line"
                + " \($0.line.map(String.init) ?? "none")"
        }
        print("    after the write: \(written.zones.count) zone(s) rebuilt; choose \(choice ?? "nothing")")
    } else {
        print("    after the write: no DNS node touched")
    }
    return result
}

/// What a gesture gave: the proposal, or why there is none.
func proposal(_ proposed: DnsProposed, label: String) throws -> Proposal? {
    switch proposed {
    case .propose(let proposal): return proposal
    case .invalid(let text):
        print("  \(label): refused — \(text)")
        return nil
    case .failed(let title, let message, let detail):
        throw Failure(description: "\(label): \(title) — \(message) \(detail)")
    case .nothing:
        print("  \(label): nothing to write")
        return nil
    }
}

/// What the fields of the dialog hold once opened, with what the trial types over them.
func input(
    _ layout: DnsFormLayout, name: String? = nil, rtype: UInt32? = nil, address: String? = nil,
    target: String? = nil, ptr: Bool = false
) -> DnsRecordInput {
    DnsRecordInput(
        name: name ?? layout.name, rtype: rtype ?? layout.rtype,
        address: address ?? layout.address, priority: layout.priority, weight: layout.weight,
        port: layout.port, target: target ?? layout.target, text: layout.text, ttl: layout.ttl,
        ptr: ptr)
}

func dnsWrite(domain: String, options: [String: String]) async throws {
    guard let address = options["address"], let other = options["address2"],
        let reverseName = options["reverse"]
    else { throw Failure(description: "--address, --address2 and --reverse are needed") }
    let verify = options["verify"] ?? "dc1.\(domain)"
    _ = try saveProfile(
        original: nil,
        draft: ProfileDraft(domain: domain, preferredDc: options["dc"], mode: .sealed, ca: nil))
    print("profile: \(try setProfileReadOnly(domain: domain, readOnly: false).summary)")
    let opened = try await openDomain(domain: domain)
    print("opened on \(opened.info().dc), \(opened.info().access); dig on \(verify)")
    let browser = DnsBrowser(domain: opened)
    let zones = try await browser.zones()
    guard let zone = zones.first(where: { $0.name.lowercased() == domain.lowercased() }),
        let reverse = zones.first(where: { $0.name.lowercased() == reverseName.lowercased() })
    else { throw Failure(description: "zone \(domain) or \(reverseName) not found") }
    _ = try await readZone(browser, zone)
    let name = "ex-essai-a"
    let fqdn = "\(name).\(domain)"
    print("before: \(fqdn) A → \(dig(verify, fqdn, "A"))")
    try await deleteAll(opened, browser, zone, [name], label: "left by a previous trial")

    // 1. « New record » at the root of the zone.
    guard let form = await browser.recordForm(zoneDn: zone.dn, path: [], line: nil) else {
        throw Failure(description: "« New record » not offered at the root")
    }
    var layout = form.layout()
    print("1. \(layout.title) — \(layout.zoneText); name « \(layout.name) », TTL \(layout.ttl)")
    var typed = input(layout, name: name)
    var check = form.check(input: typed)
    print("  empty address: \(check.text) (valid \(check.valid))")
    typed = input(layout, name: name, address: address, ptr: true)
    check = form.check(input: typed)
    print("  with the pointer: \(check.text) (valid \(check.valid)); PTR: \(check.ptrSubtitle)")
    typed = input(layout, name: name, address: address)
    check = form.check(input: typed)
    print("  without it: \(check.text)")
    guard let added = try proposal(await form.propose(input: typed), label: "addition") else {
        throw Failure(description: "no addition")
    }
    let addition = try await writeDns(opened, browser, added, label: "addition")
    print("  dig: \(fqdn) A → \(dig(verify, fqdn, "A"))")
    // The same addition again: the directory refuses it, in the banner of the dialog.
    _ = try proposal(await form.propose(input: typed), label: "same addition again")

    // 2. « Edit » of the line chosen after the write, then « Undo » of the notice.
    guard let choice = addition.written?.choice, let line = choice.line,
        let edit = await browser.recordForm(zoneDn: choice.zoneDn, path: choice.path, line: line)
    else { throw Failure(description: "the line written is not chosen") }
    layout = edit.layout()
    print(
        "2. \(layout.title): name « \(layout.name) » editable \(layout.nameEditable), type"
            + " \(layout.types[Int(layout.rtype)]) editable \(layout.typeEditable),"
            + " address \(layout.address), focus \(layout.focus)")
    typed = input(layout, address: other)
    print("  \(edit.check(input: typed).text)")
    guard let modification = try proposal(await edit.propose(input: typed), label: "modification")
    else { throw Failure(description: "no modification") }
    let modified = try await writeDns(opened, browser, modification, label: "modification")
    print("  dig: \(fqdn) A → \(dig(verify, fqdn, "A"))")
    if let undo = modified.driven.undo {
        _ = try await writeDns(opened, browser, undo, label: "undo of the modification")
        print("  dig: \(fqdn) A → \(dig(verify, fqdn, "A"))")
    }

    // 3. A CNAME added, deleted, brought back by Cmd+Z, deleted again.
    let alias = "ex-essai-c"
    let aliasFqdn = "\(alias).\(domain)"
    guard let cnameForm = await browser.recordForm(zoneDn: zone.dn, path: [], line: nil) else {
        throw Failure(description: "no form")
    }
    typed = input(cnameForm.layout(), name: alias, rtype: 2, target: fqdn)
    let fields = cnameForm.fields(rtype: typed.rtype)
    print("3. CNAME: target field « \(fields.targetTitle) », address shown \(fields.address)")
    if let cname = try proposal(await cnameForm.propose(input: typed), label: "CNAME") {
        _ = try await writeDns(opened, browser, cname, label: "CNAME")
        print("  dig: \(aliasFqdn) CNAME → \(dig(verify, aliasFqdn, "CNAME"))")
    }
    for round in ["deletion", "deletion after Cmd+Z"] {
        if let deletion = try proposal(
            await browser.deletion(zoneDn: zone.dn, path: [alias], line: 0), label: round)
        {
            _ = try await writeDns(opened, browser, deletion, label: round)
            print("  dig: \(aliasFqdn) CNAME → \(dig(verify, aliasFqdn, "CNAME"))")
        }
        guard round == "deletion" else { break }
        let last = await opened.lastUndo()
        print("  Cmd+Z: \(last.notice)")
        if let undo = last.proposal {
            _ = try await writeDns(opened, browser, undo, label: "Cmd+Z")
            print("  dig: \(aliasFqdn) CNAME → \(dig(verify, aliasFqdn, "CNAME"))")
        }
    }

    // 4. A PTR to nothing, reported by the DNS health and fixed by it.
    let pointer = "ex-essai-p"
    let pointerFqdn = "\(pointer).\(reverse.name)"
    _ = try await readZone(browser, reverse)
    guard let ptrForm = await browser.recordForm(zoneDn: reverse.dn, path: [], line: nil) else {
        throw Failure(description: "no form in \(reverse.name)")
    }
    typed = input(ptrForm.layout(), name: pointer, rtype: 3, target: "ex-essai-rien.\(domain)")
    if let ptr = try proposal(await ptrForm.propose(input: typed), label: "PTR to nothing") {
        _ = try await writeDns(opened, browser, ptr, label: "PTR to nothing")
        print("  dig: \(pointerFqdn) PTR → \(dig(verify, pointerFqdn, "PTR"))")
    }
    let checker = DnsHealth(domain: opened)
    guard let report = try await checker.check(settings: defaultHealthSettings()) else {
        throw Failure(description: "check cancelled")
    }
    print("4. health: \(report.reading); \(report.rows.count) rows")
    let mine = report.rows.filter { $0.title.contains(pointer) }
    for row in mine { print("  | \(row.severity) | \(row.rule) | \(row.title) | \(row.fix)") }
    let chosen = mine.map(\.index)
    let gestures = checker.chosen(indexes: chosen).gestures
    print("  gestures: fix \(gestures.fix), « \(gestures.button) »")
    if let fix = try proposal(await checker.fix(indexes: chosen), label: "fix") {
        _ = try await writeDns(opened, browser, fix, label: "fix")
        print("  dig: \(pointerFqdn) PTR → \(dig(verify, pointerFqdn, "PTR"))")
        if let again = try await checker.check(settings: defaultHealthSettings()) {
            print("  read again: \(again.rows.filter { $0.title.contains(pointer) }.count) rows for \(pointer)")
        }
    }

    // 5. The stale « Undo » of the addition, then « Delete ».
    if let undo = addition.driven.undo {
        _ = try await writeDns(opened, browser, undo, label: "undo of the addition (stale)")
    }
    try await deleteAll(opened, browser, zone, [name], label: "deletion of the A")
    print("after: \(fqdn) A → \(dig(verify, fqdn, "A")); \(aliasFqdn) → \(dig(verify, aliasFqdn, "CNAME"));"
        + " \(pointerFqdn) → \(dig(verify, pointerFqdn, "PTR"))")
    let history = await opened.history()
    print("history:")
    for row in history.rows().prefix(10) {
        print("  \(row.title) — \(row.subtitle)\(row.undoable ? " [undoable]" : "")")
    }
    await opened.close()
}

/// Deletes, one by one, the records of the name at `path`.
func deleteAll(
    _ opened: Domain, _ browser: DnsBrowser, _ zone: DnsZone, _ path: [String], label: String
) async throws {
    while let view = await browser.nameView(zoneDn: zone.dn, path: path), !view.records.isEmpty {
        guard
            let deletion = try proposal(
                await browser.deletion(zoneDn: zone.dn, path: path, line: 0), label: label)
        else { return }
        let done = try await writeDns(opened, browser, deletion, label: label)
        if !done.driven.written { return }
    }
}

// --- Profile -------------------------------------------------------------------------------

func profileForm(domain: String) throws {
    let new = newProfileDraft()
    print("new profile: read-only \(new.readOnly), SMB 2 \(new.smb2Signing), mode \(new.mode)")
    var saved = try saveProfile(
        original: nil,
        draft: ProfileDraft(
            domain: domain, preferredDc: nil, mode: new.mode, ca: nil, readOnly: new.readOnly,
            writeDc: nil, smb2Signing: new.smb2Signing))
    print("  saved: \(saved.summary); write DC \(saved.writeDc ?? "PDC emulator")")
    saved = try saveProfile(
        original: domain,
        draft: ProfileDraft(
            domain: domain, preferredDc: nil, mode: new.mode, ca: "/tmp/ca.pem",
            readOnly: false, writeDc: " DC1.\(domain) ", smb2Signing: true))
    print(
        "  edited: \(saved.summary); write DC \(saved.writeDc ?? "PDC emulator"), SMB 2"
            + " \(saved.smb2Signing), CA \(saved.ca ?? "none") (sealed mode)")
}
