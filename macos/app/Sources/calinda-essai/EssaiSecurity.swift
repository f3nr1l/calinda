// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 René Onier

// Trials of the « Security » tab of the sheet, as the window plays them, on the OU of
// `EssaiLab.swift`:
//
//   calinda-essai security <domain> --base <dn> [--keep yes] [--leave yes] [--cleanup yes]
//       the descriptor of ea-essais read and said; an entry typed in SDDL (a malformed one
//       refused first) added through the preview, then removed by its row; ea-alice
//       delegated « Reset passwords » by the wizard (searched by the common search), then the
//       delegation removed by its row. Each write is read again by the tab. With `--leave yes`
//       (and `--keep yes`) the entry and the delegation stay, to be read by another tool.

import CalindaBridge
import Foundation

func page(_ load: SecurityLoad) throws -> SecurityPage? {
    switch load {
    case .shown(let page): return page
    case .failed(let title, let detail): throw Failure(description: "security: \(title) (\(detail))")
    case .unchanged: return nil
    }
}

func carry(_ domain: Domain, _ write: SecurityWrite, label: String) async throws -> Bool {
    switch write {
    case .propose(let proposal):
        return try await drive(domain, proposal, label: label).written
    case .failed(let message):
        print("  \(label): alert « \(message.title) — \(message.text) »\(message.detail.isEmpty ? "" : " (\(message.detail))")")
    case .nothing:
        print("  \(label): nothing")
    }
    return false
}

func describePage(_ page: SecurityPage) {
    print("  owner: \(page.owner); audit: \(page.audit); delegable \(page.delegable), writable \(page.writable)")
    if let note = page.withoutEffect { print("  \(note)") }
    for section in page.sections {
        print("  [\(section.kind)] \(section.rows.count) row(s)")
        for row in section.rows.prefix(3) {
            print("    \(row.title)\(row.removal == nil ? "" : " [removable]")")
        }
    }
    print("  \(page.entries.count) entries; SDDL \(page.sddl.count) characters")
}

func security(domain name: String, options: [String: String]) async throws {
    try await onGround(name, options) { domain, ou, _ in
        let security = domain.objectSecurity(dn: ou)
        guard var shown = try page(await security.load()) else {
            throw Failure(description: "security: nothing read")
        }
        print("== descriptor of ea-essais")
        describePage(shown)
        print("  read again without a write: \(try page(await security.load()) == nil ? "unchanged" : "read")")

        // An entry typed in SDDL.
        print("== entry typed in SDDL")
        guard let entry = security.aceEntry() else { throw Failure(description: "no entry dialog") }
        print("  dialog on \(entry.subtitle()); empty: \(entry.input(text: "").plain)")
        let bad = entry.input(text: "(A;;ZZ;;;BG)")
        print("  « (A;;ZZ;;;BG) »: refused \(bad.refused) — \(bad.plain)")
        let typed = "(A;;LC;;;BG)"
        var good = entry.input(text: typed)
        if let named = await entry.nameSids(text: typed) { good = named }
        print("  « \(typed) »: ready \(good.ready) — \(good.plain) — \(good.sddl)\(good.remarks.isEmpty ? "" : " — \(good.remarks)")")
        if try await carry(domain, await entry.proposal(), label: "add the entry") {
            guard let again = try page(await security.reload()) else { throw Failure(description: "not read again") }
            shown = again
            let row = shown.entries.first { $0.title.contains("S-1-5-32-546") || $0.title.hasSuffix(";BG)") }
            print("  entry read again: \(row.map { "\($0.title) — \($0.subtitle)" } ?? "absent")")
            print("  added again: ")
            _ = try await carry(domain, await entry.proposal(), label: "add the same entry")
            if options["leave"] == nil, let removal = row?.removal {
                _ = try await carry(domain, await security.remove(removal: removal), label: "remove the entry")
                if let after = try page(await security.reload()) {
                    shown = after
                    let left = after.entries.contains { $0.title.contains("S-1-5-32-546") || $0.title.hasSuffix(";BG)") }
                    print("  entry after removal: \(left ? "still there" : "gone")")
                }
            }
        }

        // The delegation wizard.
        print("== delegation wizard")
        guard let wizard = security.delegation() else { throw Failure(description: "no wizard") }
        print("  on \(wizard.subtitle()); delegate « \(wizard.noDelegate()) »")
        print("  tasks: \(wizard.tasks().map(\.title))")
        print("  preview without delegate: \(wizard.preview(ticked: [0]) == nil ? "none" : "some")")
        guard let found = await wizard.search(text: "ea-ali") else { throw Failure(description: "search overtaken") }
        print("  search « ea-ali »: \(found.results.map(\.title)) \(found.count)")
        guard let alice = found.results.first else { throw Failure(description: "ea-alice not found") }
        switch await wizard.choose(dn: alice.dn) {
        case .chosen(let label): print("  delegate: \(label)")
        case .failed(let message): throw Failure(description: "choose: \(message.title) \(message.text)")
        case .nothing: throw Failure(description: "choose: nothing")
        }
        if let preview = wizard.preview(ticked: [0]) {
            print("  preview:\n    \(preview.plain.replacingOccurrences(of: "\n", with: "\n    "))")
            print("    \(preview.sddl.replacingOccurrences(of: "\n", with: "\n    "))")
        }
        let delegated = try await carry(domain, await wizard.proposal(ticked: [0]), label: "delegate")
        wizard.close()
        if delegated, let after = try page(await security.reload()) {
            let rows = after.sections.first { $0.kind == .delegations }?.rows ?? []
            print("  delegations read again: \(rows.map(\.title))")
            if options["leave"] == nil, let removal = rows.first(where: { $0.removal != nil })?.removal {
                _ = try await carry(domain, await security.remove(removal: removal), label: "remove the delegation")
                if let last = try page(await security.reload()) {
                    let left = last.sections.first { $0.kind == .delegations }?.rows.map(\.title) ?? []
                    print("  delegations after removal: \(left)")
                }
            }
        }
        for line in security.trialLines().prefix(3) { print("  \(line)") }
    }
}
