// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 René Onier

// Trials of the « Policy » tab of the sheet, read only:
//
//   calinda-essai policy <domain> --dn <account> [--computer <name>]
//       the resultant policy of the account, its loopback row (the mode of a computer read
//       after), read again without change, then for a user the policy computed on --computer.

import CalindaBridge
import Foundation

func printPolicy(_ view: PolicyShown) {
    print("  « \(view.title) » — \(view.summary)")
    for row in view.remarks { print("    note: \(row.title) — \(row.subtitle)") }
    for row in view.applied { print("    applied: \(row.title) — \(row.subtitle)\(row.alert ? " [!]" : "")") }
    if view.deniedVisible {
        for row in view.denied { print("    not applied: \(row.title) — \(row.subtitle)") }
    }
}

func policy(domain name: String, options: [String: String]) async throws {
    guard let dn = options["dn"] else { throw Failure(description: "--dn is needed") }
    // A profile of its own, read-only: nothing is written.
    _ = try saveProfile(
        original: nil,
        draft: ProfileDraft(domain: name, preferredDc: options["dc"], mode: .sealed, ca: nil))
    let domain = try await openDomain(domain: name)
    print("opened on \(domain.info().dc), \(domain.info().access)")
    let policy = domain.objectPolicy(dn: dn)
    switch await policy.load() {
    case .shown(let view, let computerEntry, let loopback, let modePending):
        printPolicy(view)
        print("  computer entry \(computerEntry); loopback « \(loopback) »")
        if modePending { print("  mode read: \(await policy.mode() ?? "overtaken")") }
    case .failed(let title, let detail): throw Failure(description: "policy: \(title) \(detail)")
    case .unchanged: print("  unchanged?")
    }
    if case .unchanged = await policy.load() { print("  read again without change: unchanged") }
    if let computer = options["computer"] {
        print("== on \(computer): \(policy.computing(typed: computer) ?? "")")
        if let answer = await policy.loopback(typed: computer) {
            if let view = answer.view { printPolicy(view) }
            print("  loopback « \(answer.loopback) »")
        }
        if let back = await policy.loopback(typed: "") {
            print("  back to the own list: « \(back.loopback) »")
        }
    }
    await domain.close()
}
