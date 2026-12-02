// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 René Onier

// Trials of the « Attributes » tab of the sheet, as the window plays them, on the ground of
// `EssaiLab.swift`:
//
//   calinda-essai attributes <domain> --base <dn> [--keep yes] [--cleanup yes]
//       the attributes of ea-alice read and filtered; a single value set (a refused input
//       first), a multi-valued attribute given two values, then one removed; an attribute
//       typed in the General tab refused by the editor; an auxiliary class without mandatory
//       attribute ticked then unticked. Each change goes into the draft of the sheet, then
//       « Apply… » through the preview, then the sheet and the tab read again.

import CalindaBridge
import Foundation

func listing(_ tab: AttributeTab, _ filter: AttributeFilter) async throws -> AttributeRows {
    switch await tab.refresh(filter: filter) {
    case .rows(let rows): return rows
    case .failed(let message): throw Failure(description: "attributes: \(message)")
    case .unchanged: return tab.filter(filter: filter)
    }
}

func filterOf(_ search: String, filled: Bool = false, editable: Bool = false) -> AttributeFilter {
    AttributeFilter(search: search, filled: filled, editable: editable, chosen: nil)
}

func say(_ kept: AttributeKept?, _ label: String) {
    switch kept {
    case .kept(let bar): print("  \(label): kept, bar « \(bar.summary) »")
    case .refused(let message): print("  \(label): refused « \(message) »")
    case nil: print("  \(label): nothing to confirm")
    }
}

/// The row of `name`, as the table shows it now.
func rowText(_ tab: AttributeTab, _ name: String) async throws -> String {
    let rows = try await listing(tab, filterOf(name))
    guard let row = rows.rows.first(where: { $0.name.caseInsensitiveCompare(name) == .orderedSame })
    else { return "\(name): absent" }
    return "\(row.name) = « \(row.summary) » [\(row.kind)] \(row.state)"
}

func attributes(domain name: String, options: [String: String]) async throws {
    try await onGround(name, options) { domain, _, user in
        let sheet = domain.sheet(dn: user)
        defer { sheet.close() }
        _ = try value(await sheet.load(attributes: ["description"]), "description")
        let tab = sheet.attributeTab()
        let all = try await listing(tab, filterOf(""))
        print("== attributes of ea-alice: \(all.count); auxiliary classes \(all.classesEditable)")
        let set = tab.filter(filter: filterOf("", filled: true))
        print("  set: \(set.count); editable: \(tab.filter(filter: filterOf("", editable: true)).count)")
        for line in tab.trialLines().prefix(6) { print("    \(line)") }
        let reasons = all.rows.compactMap { row in row.reason.map { "\(row.name): \($0)" } }
        print("  read-only, a few: \(reasons.prefix(4))")

        // A single value, a refused input first.
        print("== single value: employeeID")
        guard let single = tab.openValues(name: "employeeID") else {
            throw Failure(description: "employeeID absent")
        }
        print("  dialog « \(single.title) » \(single.description), single \(single.single), help « \(single.help) »")
        let integer = all.rows.first { $0.kind.hasPrefix("Integer") && $0.reason == nil }
        tab.closeValues()
        if let integer, tab.openValues(name: integer.name) != nil {
            print("  \(integer.name), « abc »: \(tab.checkValue(text: "abc") ?? "accepted")")
            tab.closeValues()
        }
        _ = tab.openValues(name: "employeeID")
        print("  confirmable empty: \(tab.valuesConfirmable(value: "", addition: ""))")
        print("  confirmable « EA-42 »: \(tab.valuesConfirmable(value: "EA-42", addition: ""))")
        say(tab.confirmValues(value: "EA-42"), "employeeID")
        print("  row: \(try await rowText(tab, "employeeID"))")
        try await applySheet(domain, sheet, label: "employeeID")
        tab.invalidate()
        print("  read again: \(try await rowText(tab, "employeeID"))")

        // A multi-valued attribute.
        print("== several values: otherTelephone")
        guard let multi = tab.openValues(name: "otherTelephone") else {
            throw Failure(description: "otherTelephone absent")
        }
        print("  dialog \(multi.description), addable \(multi.addable)")
        for text in ["+33 1 00 00 00 01", "+33 1 00 00 00 02", "+33 1 00 00 00 02"] {
            let added = tab.addValue(text: text)
            print("  add « \(text) »: \(added?.problem ?? "added") — \(added?.values.count ?? "")")
        }
        say(tab.confirmValues(value: ""), "otherTelephone")
        try await applySheet(domain, sheet, label: "otherTelephone, two values")
        tab.invalidate()
        print("  read again: \(try await rowText(tab, "otherTelephone"))")
        if let again = tab.openValues(name: "otherTelephone") {
            print("  values: \(again.values.rows.map(\.text))")
            let removed = tab.removeValue(index: 0)
            print("  first removed: \(removed?.count ?? "") \(removed?.rows.map(\.text) ?? [])")
            say(tab.confirmValues(value: ""), "otherTelephone")
            try await applySheet(domain, sheet, label: "otherTelephone, one removed")
            tab.invalidate()
            print("  read again: \(try await rowText(tab, "otherTelephone"))")
        }

        // An attribute typed in another tab.
        print("== typed elsewhere: description")
        print("  General tab: \(sheet.input(attribute: "description", text: "ea typed").bar.summary)")
        tab.draftChanged()
        print("  row: \(try await rowText(tab, "description"))")
        _ = tab.openValues(name: "description")
        let other = tab.addValue(text: "ea editor")
        print("  editor adds « ea editor »: \(other?.problem ?? "added")")
        say(tab.confirmValues(value: "ea editor"), "description from the editor")
        tab.closeValues()
        sheet.forgetChanges()
        tab.draftChanged()

        // An auxiliary class.
        print("== auxiliary classes")
        guard let classes = tab.openClasses() else { throw Failure(description: "no classes") }
        print("  offered: \(classes.rows.count)\(classes.rows.isEmpty ? " — \(classes.empty)" : "")")
        for row in classes.rows.prefix(5) {
            print("    \(row.name) ticked \(row.ticked) changeable \(row.changeable): \(row.details.replacingOccurrences(of: "\n", with: " / "))")
        }
        let ticked = Set(classes.rows.filter(\.ticked).map(\.name))
        guard let chosen = classes.rows.first(where: {
            $0.changeable && !$0.ticked && !$0.details.contains("\n")
        }) else {
            print("  no class without mandatory attribute to tick")
            return
        }
        let change = tab.classesChange(chosen: Array(ticked.union([chosen.name])))
        print("  tick \(chosen.name): \(change?.message ?? "") confirmable \(change?.confirmable ?? false)")
        say(tab.confirmClasses(chosen: Array(ticked.union([chosen.name]))), "classes")
        try await applySheet(domain, sheet, label: "auxiliary class added")
        tab.invalidate()
        print("  read again: \(try await rowText(tab, "objectClass"))")
        if let again = tab.openClasses() {
            let now = Set(again.rows.filter(\.ticked).map(\.name))
            print("  ticked now: \(now.sorted())")
            say(tab.confirmClasses(chosen: Array(now.subtracting([chosen.name]))), "classes")
            try await applySheet(domain, sheet, label: "auxiliary class removed")
            tab.invalidate()
            print("  read again: \(try await rowText(tab, "objectClass"))")
        }
    }
}
