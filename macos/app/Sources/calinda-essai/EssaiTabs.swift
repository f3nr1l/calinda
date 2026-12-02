// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 René Onier

// Trials of the account tabs of the sheet and of its protection against accidental deletion,
// as the window does them: each gesture changes the draft, « Apply… » goes through the
// preview, the sheet is read again.
//
//   calinda-essai tabs <domain> --dn <account> --spn <service/host>
//       protection on, logon hours (Monday 08:00 to 18:00 local time), constrained delegation
//       with any protocol, an SPN added (a malformed one refused first)
//   calinda-essai tabs <domain> --dn <account> --spn <service/host> --clean
//       everything back: protection off, every hour allowed, no delegation, SPN removed

import CalindaBridge
import Foundation

/// « Apply… » of the sheet, through the preview, then the sheet read again.
func applySheet(_ opened: Domain, _ sheet: Sheet, label: String) async throws {
    switch await sheet.prepare() {
    case .propose(let proposal):
        let driven = try await drive(opened, proposal, label: label)
        if sheet.writeFinished(written: driven.written) {
            _ = try value(await sheet.load(attributes: ["description"]), "description")
        }
    case .alreadyThere(let notice): print("  \(label): already there — \(notice)")
    case .failed(let title, let message): throw Failure(description: "\(label): \(title) — \(message)")
    }
}

func printTabs(_ tabs: TabsRecord) {
    print("    hours: \(tabs.hoursSummary) [\(tabs.hoursButton)]")
    print("    services: \(tabs.services.map(\.title)); SPN: \(tabs.spns.map(\.title))")
    print("    RBCD: \(tabs.rbcd.map(\.title)) editable \(tabs.rbcdEditable)\(tabs.rbcdDescription.map { " — \($0)" } ?? "")")
}

func accountTabs(domain: String, options: [String: String]) async throws {
    guard let dn = options["dn"], let spn = options["spn"] else {
        throw Failure(description: "--dn and --spn are needed")
    }
    let clean = options["clean"] != nil
    _ = try saveProfile(
        original: nil,
        draft: ProfileDraft(domain: domain, preferredDc: options["dc"], mode: .sealed, ca: nil))
    _ = try setProfileReadOnly(domain: domain, readOnly: false)
    let opened = try await openDomain(domain: domain)
    print("opened on \(opened.info().dc)")
    let sheet = opened.sheet(dn: dn)
    var shown = try value(await sheet.load(attributes: ["description"]), "description")
    print("sheet: \(shown.heading) — delegation tab \(shown.sections.delegationTab), delegation \(String(describing: shown.delegation))")
    print("  protection before reading: \(shown.protection)")
    guard let read = await sheet.readTabs(constrained: false) else { throw Failure(description: "stale") }
    print("  protection read: \(String(describing: read.protection))\(read.protectionNote.map { " — \($0)" } ?? "")")
    printTabs(read.tabs)

    // Protection.
    print("protection \(clean ? "off" : "on"): bar « \(sheet.setProtection(wanted: !clean).summary) »")
    try await applySheet(opened, sheet, label: "protection")
    if let again = await sheet.readTabs(constrained: false) {
        print("  read again: \(String(describing: again.protection))")
    }

    // Logon hours.
    let editor = sheet.hoursEditor()
    print("hours: \(editor.explanation())")
    let days = editor.days()
    print("  rows: \(days.map(\.name).joined(separator: ", ")); first cell « \(days.first?.cells.first?.label ?? "") »")
    editor.setAll(allowed: clean)
    if !clean {
        for hour in UInt32(8)..<18 { editor.set(day: 1, hour: hour, allowed: true) }
    }
    let hours = sheet.setHours(editor: editor, constrained: false)
    print("  bar « \(hours.bar.summary) »; \(hours.tabs.hoursSummary)\(hours.refusal.map { " — refused: \($0)" } ?? "")")
    try await applySheet(opened, sheet, label: "hours")
    printTabs(sheet.tabs(constrained: false))

    // Delegation.
    let choice: DelegationChoice = clean ? .none : .constrained(anyProtocol: true)
    let delegation = sheet.chooseDelegation(choice: choice)
    print("delegation \(choice): bar « \(delegation.bar.summary) », add services visible \(delegation.tabs.addServicesVisible)")
    try await applySheet(opened, sheet, label: "delegation")
    shown = try value(await sheet.load(attributes: ["description"]), "description")
    print("  read again: \(String(describing: shown.delegation))")
    if !clean {
        // « Add Services… »: the first SPN of the accounts named dc1.
        let picker = sheet.servicesPicker()
        print("services: \(picker.invitation())")
        if let found = await picker.search(typed: "dc1") {
            print("  \(found.status) \(found.rows.count) rows; first \(found.rows.first.map { "\($0.spn) (\($0.account))" } ?? "none")")
            if !found.rows.isEmpty, picker.tick(row: 0, ticked: true) {
                let added = sheet.addServices(picker: picker)
                print("  bar « \(added.bar.summary) »; services \(added.tabs.services.map(\.title))")
                try await applySheet(opened, sheet, label: "services")
            }
        }
    }

    // SPN.
    if clean {
        let removed = sheet.removeTabValue(list: .spns, key: spn, constrained: false)
        print("SPN removed: bar « \(removed.bar.summary) »")
    } else {
        let malformed = await sheet.addSpn(typed: "pas un spn", constrained: false)
        print("SPN malformed: mark « \(malformed.mark ?? "") »")
        let added = await sheet.addSpn(typed: spn, constrained: false)
        print("SPN \(spn): mark \(added.mark ?? "none"), cleared \(added.clear), warning \(added.warning ?? "none")")
        if let answer = added.answer { print("  bar « \(answer.bar.summary) »") }
    }
    try await applySheet(opened, sheet, label: "SPN")
    printTabs(sheet.tabs(constrained: false))
    sheet.close()
    await opened.close()
}

// --- LAPS and home folder ------------------------------------------------------------------

func sheetMore(domain: String, options: [String: String]) async throws {
    guard let computer = options["laps"], let dn = options["dn"], let home = options["home"] else {
        throw Failure(description: "--laps, --dn and --home are needed")
    }
    _ = try saveProfile(
        original: nil,
        draft: ProfileDraft(domain: domain, preferredDc: options["dc"], mode: .sealed, ca: nil))
    _ = try setProfileReadOnly(domain: domain, readOnly: false)
    let opened = try await openDomain(domain: domain)
    print("opened on \(opened.info().dc); « \(expireButton().label) » — \(expireButton().help)")

    // « Expire Now… », applied, then the tab read again.
    let lapsSheet = opened.sheet(dn: computer)
    let shown = try value(await lapsSheet.load(attributes: ["description"]), "description")
    print("LAPS of \(shown.heading): tab \(shown.sections.lapsTab)")
    func printSections(_ sections: [SecretSection]) {
        for section in sections {
            print("  [\(section.title ?? "")] \(section.description ?? "") expire \(section.expire)")
            for row in section.rows {
                if case let .value(title, value) = row { print("    \(title): \(value)") }
            }
        }
    }
    let sections = await lapsSheet.laps() ?? []
    printSections(sections)
    if let index = sections.firstIndex(where: \.expire) {
        switch lapsSheet.expireLaps(section: UInt32(index)) {
        case .propose(let proposal):
            let driven = try await drive(opened, proposal, label: "expire now")
            if driven.written { printSections(await lapsSheet.lapsAgain() ?? []) }
        case .failed(let message): print("  expire refused: \(message)")
        }
    }
    lapsSheet.close()

    // « Create Home Folder », typed in the draft and never applied: up to the preview.
    let sheet = opened.sheet(dn: dn)
    _ = try value(await sheet.load(attributes: ["homeDirectory"]), "homeDirectory")
    print("home folder « \(home) »: \(sheet.input(attribute: "homeDirectory", text: home).problem ?? "accepted")")
    let missing = await sheet.missingHomeFolder()
    print("  missing: \(missing ?? "no")")
    if missing != nil {
        switch await sheet.createHomeFolder() {
        case .propose(let proposal):
            _ = try await drive(opened, proposal, label: "create home folder", apply: false)
        case .exists(let notice): print("  exists: \(notice)")
        case .nothing: print("  nothing to create")
        case .failed(let title, let message): print("  failed: \(title) — \(message)")
        }
    }
    sheet.forgetChanges()
    sheet.close()
    await opened.close()
}
