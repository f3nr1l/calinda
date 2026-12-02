// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 René Onier

// Trials of the « Deleted Objects » window, as it plays them, on the ground of
// `EssaiLab.swift`:
//
//   calinda-essai deleted <domain> --base <dn> [--keep yes] [--cleanup yes]
//       ea-alice deleted; the deleted objects read, filtered by text and kind, what the row
//       kept; a new ea-alice created in its place, so that the restoration is refused for
//       its name, then done under the free name proposed, through the preview; the list and
//       the restored object read again.

import CalindaBridge
import Foundation

func deleted(domain name: String, options: [String: String]) async throws {
    try await onGround(name, options) { domain, ou, user in
        print("== delete ea-alice")
        _ = try await act(domain, .delete, [user], label: "delete ea-alice")
        let objects = domain.deletedObjects()
        switch await objects.read() {
        case .read(let banner): print("  banner: \(banner)")
        case .failed(let title, let description): throw Failure(description: "deleted: \(title) — \(description)")
        case .stale: throw Failure(description: "deleted: stale")
        }
        let filters = deletedFilters()
        print("  kinds \(filters.kinds); periods \(filters.periods)")
        let all = objects.listing(text: "", kind: 0, period: 0)
        print("  all: \(all.count)")
        let users = objects.listing(text: "ea-alice", kind: 1, period: 1)
        print("  « ea-alice », users, last 24 hours: \(users.count)")
        for row in users.rows.prefix(3) {
            print("    \(row.name) — \(row.subtitle)\(row.unrestorable.map { " — \($0)" } ?? "")")
        }
        guard let row = users.rows.first else { throw Failure(description: "ea-alice not listed") }
        let chosen = objects.selection(keys: [row.key])
        print("  selected: restorable \(chosen.restorable)\n    \(chosen.detail.replacingOccurrences(of: "\n", with: "\n    "))")
        print("  nothing selected: \(objects.selection(keys: []).detail)")

        print("== a new ea-alice in its place")
        try await createUser(domain, ou: ou, name: "ea-alice", identifier: "ea-alice2")
        guard let dialog = objects.restore(keys: [row.key]) else { throw Failure(description: "no dialog") }
        let shown = dialog.shown()
        print("  dialog « \(shown.title) », name \(shown.name ?? "—"), children \(shown.childrenOffered)")
        let places = await dialog.destinations(text: "ea-") ?? []
        print("  destinations « ea- »: \(places.map(\.label))")
        print("  elsewhere without destination: ", terminator: "")
        if case .failed(let message) = await dialog.proceed(elsewhere: true, destination: nil, name: "ea-alice", children: false) {
            print(message)
        }
        var name = shown.name ?? "ea-alice"
        for attempt in 1...2 {
            switch await dialog.proceed(elsewhere: false, destination: nil, name: name, children: false) {
            case .propose(let proposal):
                let driven = try await drive(domain, proposal, label: "restore as « \(name) »")
                print("  written \(driven.written); reread \(driven.reread)")
                if driven.written {
                    print("  read: \(await readBack(domain, "CN=\(name),\(ou)", ["sAMAccountName"]))")
                }
                switch await objects.read() {
                case .read: print("  list again: \(objects.listing(text: "ea-alice", kind: 1, period: 1).count)")
                default: break
                }
                return
            case .refused(let message, let free):
                print("  attempt \(attempt) refused: \(message) — free name \(free ?? "none")")
                guard let free else { return }
                name = free
            case .failed(let message):
                print("  attempt \(attempt) failed: \(message)")
                return
            }
        }
    }
}
