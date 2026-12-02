// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 René Onier

// The actions on the accounts played through the bridge as the window plays them: each form
// is filled field by field (the values proposed are printed), refused once, then accepted;
// its proposal goes through the preview and is applied; the object is read again on the
// directory by a sheet, which reads through the reading connection, not the one that wrote.
// Everything happens under `--base` in an OU `ec-essais`, removed at the end, also after a
// failure (`--cleanup yes` removes it alone).
//
// The passwords of the accounts created are drawn at random here and never printed.

import CalindaBridge
import Foundation
import Security

/// A random password, as bytes: never printed, overwritten by the caller.
func randomPassword() -> Data {
    var bytes = [UInt8](repeating: 0, count: 18)
    _ = SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes)
    var password = Data(bytes).base64EncodedData()
    password.append(contentsOf: Array("aA1!".utf8))
    for index in bytes.indices { bytes[index] = 0 }
    return password
}

/// The sheet of `dn`, read again: the attributes asked for, the state of an account.
func readBack(_ domain: Domain, _ dn: String, _ attributes: [String]) async -> String {
    let sheet = domain.sheet(dn: dn)
    defer { sheet.close() }
    switch await sheet.load(attributes: attributes) {
    case .shown(let shown):
        var parts = ["« \(shown.heading) » (\(shown.kind))"]
        for attribute in attributes {
            parts.append("\(attribute)=\(shown.values[attribute] ?? "")")
        }
        if let account = shown.account { parts.append("state=\(account.state)") }
        if let scope = shown.groupScope {
            parts.append("group=\(shown.groupCategory ?? "") \(scope)")
        }
        return parts.joined(separator: " ")
    case .failed(let title, let detail):
        return "not read: \(title)\(detail.isEmpty ? "" : " (\(detail))")"
    case .stale:
        return "stale"
    }
}

func say(_ label: String, _ answer: FormAnswer) {
    let changed = answer.changed.map { "\($0.field)=« \($0.text) »" }.joined(separator: ", ")
    print("    typed \(label): follows [\(changed)], problem \(answer.problem ?? "none")")
}

/// « Continue », then the preview driven to its end.
func submit(
    _ domain: Domain, _ form: AccountForm, label: String,
    password: Data? = nil, confirmation: Data? = nil
) async throws -> (Driven, FollowUp?) {
    switch await form.submit(password: password, confirmation: confirmation) {
    case .problem(let text):
        print("  \(label): refused « \(text) »")
        return (Driven(), nil)
    case .propose(let proposal, let followUp):
        let driven = try await drive(domain, proposal, label: label)
        return (driven, followUp)
    case .nothing:
        print("  \(label): nothing to propose")
        return (Driven(), nil)
    }
}

func act(
    _ domain: Domain, _ action: AccountAction, _ dns: [String], label: String
) async throws -> Driven {
    try await carry(domain, await domain.act(action: action, dns: dns), label: label)
}

func carry(_ domain: Domain, _ outcome: ActionOutcome, label: String) async throws -> Driven {
    switch outcome {
    case .propose(let proposal):
        return try await drive(domain, proposal, label: label)
    case .alert(let message):
        print("  \(label): alert « \(message.title) — \(message.text) »"
              + (message.detail.isEmpty ? "" : " (\(message.detail))"))
        return Driven()
    case .nothing:
        print("  \(label): nothing")
        return Driven()
    }
}

func opened(_ form: FormOpened, label: String) throws -> AccountForm? {
    switch form {
    case .form(let form): return form
    case .failed(let message):
        print("  \(label): alert « \(message.title) — \(message.text) »")
        return nil
    case .nothing:
        print("  \(label): nothing to open")
        return nil
    }
}

/// The objects under `dn`, as the table lists them.
func children(_ domain: Domain, _ dn: String) async throws -> [Row] {
    try await read(domain.contents(dn: dn, batch: 0)).rows
}

/// Whether a row is an OU: the one kind that can be protected.
func isOu(_ domain: Domain, _ row: Row) -> Bool {
    domain.allowedActions(kinds: [row.kindName]).protect
}

/// What the cleanup undoes first.
final class Trial {
    /// The « Undo » of the protection of the OU: it gives back both descriptors, the OU's and
    /// its parent's, where « Remove Protection » only clears the OU's (as in the console,
    /// the parent keeps its « Deny Delete Child »).
    var protection: Proposal?
}

/// Removes the OU of the trials and everything under it, through the actions of the window.
func cleanUp(_ domain: Domain, _ ou: String, _ trial: Trial = Trial()) async {
    do {
        if let undo = trial.protection {
            _ = try await drive(domain, undo, label: "cleanup: « Undo » of the protection")
        }
        _ = try await act(domain, .unprotect, [ou], label: "cleanup: unprotect")
        for child in try await children(domain, ou) where isOu(domain, child) {
            _ = try await act(domain, .unprotect, [child.dn], label: "cleanup: unprotect")
            let leaves = try await children(domain, child.dn).map(\.dn)
            if !leaves.isEmpty { _ = try await act(domain, .delete, leaves, label: "cleanup: leaves") }
        }
        let rows = try await children(domain, ou)
        let leaves = rows.filter { !isOu(domain, $0) }.map(\.dn)
        if !leaves.isEmpty { _ = try await act(domain, .delete, leaves, label: "cleanup: objects") }
        let ous = rows.filter { isOu(domain, $0) }.map(\.dn)
        if !ous.isEmpty { _ = try await act(domain, .delete, ous, label: "cleanup: OUs") }
        _ = try await act(domain, .delete, [ou], label: "cleanup: \(ou)")
        print("after the cleanup: \(await readBack(domain, ou, []))")
    } catch {
        print("cleanup failed: \(describe(error))")
    }
}

func accounts(domain name: String, options: [String: String]) async throws {
    guard let base = options["base"] else { throw Failure(description: "--base is needed") }
    _ = try saveProfile(
        original: nil,
        draft: ProfileDraft(domain: name, preferredDc: options["dc"], mode: .sealed, ca: nil))
    _ = try setProfileReadOnly(domain: name, readOnly: false)
    let domain = try await openDomain(domain: name)
    print("opened on \(domain.info().dc), \(domain.info().access)")
    let ou = "OU=ec-essais,\(base)"
    if options["cleanup"] != nil {
        await cleanUp(domain, ou)
        await domain.close()
        return
    }
    let trial = Trial()
    do {
        try await play(domain, base: base, ou: ou, trial: trial)
    } catch {
        print("failure: \(describe(error))")
    }
    await cleanUp(domain, ou, trial)
    await domain.close()
}

func play(_ domain: Domain, base: String, ou: String, trial: Trial) async throws {
    // --- OU, protected by a second preview --------------------------------------------
    print("== new OU")
    let ouForm = domain.newForm(object: .ou, parent: base)
    let shownOu = ouForm.shown()
    print("  form « \(shownOu.title) » in \(shownOu.subject); switches \(shownOu.toggles.map { "\($0.toggle)=\($0.on)" })")
    _ = try await submit(domain, ouForm, label: "empty name")
    say("ec-essais", ouForm.edit(field: .name, text: "ec-essais"))
    let (ouDriven, protect) = try await submit(domain, ouForm, label: "create OU")
    guard ouDriven.written else { throw Failure(description: "the OU was not created") }
    print("  reread: \(ouDriven.reread)")
    if let protect {
        let protected = try await carry(
            domain, await domain.follow(followUp: protect), label: "protect (follow-up)")
        trial.protection = protected.undo
    }
    print("  read: \(await readBack(domain, ou, ["description"]))")
    _ = try await act(domain, .protect, [ou], label: "protect again")

    // --- User ---------------------------------------------------------------------------
    print("== new user")
    let user = domain.newForm(object: .user, parent: ou)
    say("Élodie", user.edit(field: .givenName, text: "Élodie"))
    say("Essai", user.edit(field: .surname, text: "Essai"))
    say("full name by hand", user.edit(field: .fullName, text: "Élodie Essai (ec)"))
    say("surname again", user.edit(field: .surname, text: "Essais"))
    say("logon name", user.edit(field: .identifier, text: "ec elodie"))
    print("    problem now: \(user.problem() ?? "none")")
    say("logon name", user.edit(field: .identifier, text: "ec-elodie"))
    var password = randomPassword()
    var other = randomPassword()
    _ = try await submit(domain, user, label: "passwords that differ", password: password, confirmation: other)
    other.resetBytes(in: 0..<other.count)
    say("home drive", user.edit(field: .homeDrive, text: "H:"))
    say("home folder", user.edit(field: .homeDirectory, text: "\\\\ec-absent.invalid\\homes\\%username%"))
    _ = try await submit(domain, user, label: "home folder on a share that does not answer",
                         password: password, confirmation: password)
    _ = user.edit(field: .homeDrive, text: "")
    _ = user.edit(field: .homeDirectory, text: "")
    let (userDriven, _) = try await submit(domain, user, label: "create user",
                                           password: password, confirmation: password)
    password.resetBytes(in: 0..<password.count)
    guard userDriven.written else { throw Failure(description: "the user was not created") }
    let userDn = "CN=Élodie Essai (ec),\(ou)"
    let userAttributes = ["sAMAccountName", "userPrincipalName", "givenName", "sn", "displayName", "pwdLastSet"]
    print("  read: \(await readBack(domain, userDn, userAttributes))")

    // --- States -------------------------------------------------------------------------
    print("== disable, enable, unlock")
    let disabled = try await act(domain, .disable, [userDn], label: "disable")
    print("  read: \(await readBack(domain, userDn, []))")
    _ = try await act(domain, .disable, [userDn], label: "disable again")
    if let undo = disabled.undo {
        _ = try await drive(domain, undo, label: "« Undo » of the disabling")
        print("  read: \(await readBack(domain, userDn, []))")
    }
    _ = try await act(domain, .enable, [userDn], label: "enable (already enabled)")
    _ = try await act(domain, .unlock, [userDn], label: "unlock")

    // --- Password -------------------------------------------------------------------------
    print("== reset password")
    if let reset = try opened(await domain.passwordForm(dn: userDn, name: "Élodie Essai (ec)"),
                              label: "password form") {
        let shown = reset.shown()
        print("  form « \(shown.title) » for \(shown.subject)")
        _ = try await submit(domain, reset, label: "no password")
        password = randomPassword()
        _ = reset.setToggle(toggle: .changeAtNextLogon, on: false)
        let (driven, _) = try await submit(domain, reset, label: "reset", password: password, confirmation: password)
        password.resetBytes(in: 0..<password.count)
        print("  written \(driven.written); read: \(await readBack(domain, userDn, ["pwdLastSet"]))")
    }

    // --- Group --------------------------------------------------------------------------
    print("== new group")
    let group = domain.newForm(object: .group, parent: ou)
    print("  scopes: \(group.shown().scopes)")
    say("ec-groupe", group.edit(field: .name, text: "ec-groupe"))
    say("identifier with a slash", group.edit(field: .identifier, text: "ec/groupe"))
    _ = try await submit(domain, group, label: "slash in the name")
    say("identifier", group.edit(field: .identifier, text: "ec-groupe"))
    group.setScope(index: 2)
    let (groupDriven, _) = try await submit(domain, group, label: "create group")
    let groupDn = "CN=ec-groupe,\(ou)"
    print("  written \(groupDriven.written); read: \(await readBack(domain, groupDn, ["sAMAccountName"]))")

    // --- Computer, with a joiner ----------------------------------------------------------
    print("== new computer")
    let computer = domain.newForm(object: .computer, parent: ou)
    print("  joiner: \(computer.shown().joiner)")
    say("ec-poste01", computer.edit(field: .name, text: "ec-poste01"))
    if let found = await computer.findJoiners(text: "ec-elodie") {
        print("  joiners for « ec-elodie »: \(found.count) \(found.results.map(\.title))")
        if let first = found.results.first {
            let answer = await computer.chooseJoiner(dn: first.dn)
            print("  joiner chosen: \(answer.joiner ?? "none"), problem \(answer.problem ?? "none")")
        }
    }
    say("identifier too long", computer.edit(field: .identifier, text: "EC-POSTE-TROP-LONG-01"))
    _ = try await submit(domain, computer, label: "identifier too long")
    say("identifier", computer.edit(field: .identifier, text: "EC-POSTE01"))
    let (computerDriven, join) = try await submit(domain, computer, label: "create computer")
    let computerDn = "CN=ec-poste01,\(ou)"
    if computerDriven.written, let join {
        _ = try await carry(domain, await domain.follow(followUp: join), label: "allow join (follow-up)")
    }
    print("  read: \(await readBack(domain, computerDn, ["sAMAccountName", "description"]))")
    _ = try await act(domain, .resetComputers, [computerDn], label: "reset account")

    // --- Contact --------------------------------------------------------------------------
    print("== new contact")
    let contact = domain.newForm(object: .contact, parent: ou)
    _ = try await submit(domain, contact, label: "empty")
    say("given name", contact.edit(field: .givenName, text: "Côme"))
    say("surname", contact.edit(field: .surname, text: "Contact"))
    _ = contact.edit(field: .mail, text: "come.contact@example.invalid")
    let (contactDriven, _) = try await submit(domain, contact, label: "create contact")
    let contactDn = "CN=Côme Contact,\(ou)"
    print("  written \(contactDriven.written); read: \(await readBack(domain, contactDn, ["displayName", "mail"]))")

    // --- Rename ---------------------------------------------------------------------------
    print("== rename the user")
    var renamedDn = userDn
    // The kind as the table gives it.
    let userKind = try await children(domain, ou).first { $0.dn == userDn }?.kindName ?? ""
    if let rename = try opened(await domain.renameForm(dn: userDn, kindName: userKind), label: "rename form") {
        let shown = rename.shown()
        print("  form « \(shown.title) »: \(shown.texts.map { "\($0.field)=« \($0.text) »" }); \(shown.toggles.map { "\($0.toggle)=\($0.on)" })")
        say("empty name", rename.edit(field: .name, text: " "))
        _ = try await submit(domain, rename, label: "empty name")
        say("new name", rename.edit(field: .name, text: "Élodie Renommée (ec)"))
        _ = rename.setToggle(toggle: .withIdentifier, on: true)
        say("logon name", rename.edit(field: .identifier, text: "ec-elodie2"))
        let (driven, _) = try await submit(domain, rename, label: "rename")
        if driven.written { renamedDn = "CN=Élodie Renommée (ec),\(ou)" }
        print("  read: \(await readBack(domain, renamedDn, ["sAMAccountName", "displayName"]))")
        print("  old DN: \(await readBack(domain, userDn, []))")
    }

    // --- Move -----------------------------------------------------------------------------
    print("== move the contact")
    let sub = domain.newForm(object: .ou, parent: ou)
    _ = sub.edit(field: .name, text: "ec-sous")
    _ = sub.setToggle(toggle: .protect, on: false)
    _ = try await submit(domain, sub, label: "create sub-OU")
    let subDn = "OU=ec-sous,\(ou)"
    if case .dialog(let move) = await domain.moveDialog(dns: [contactDn]) {
        print("  dialog « \(move.title()) »")
        if let found = await move.search(text: "ec-") {
            print("  destinations for « ec- »: \(found.destinations.map(\.label))\(found.error.map { " — \($0)" } ?? "")")
        }
        switch move.choose(target: contactDn) {
        case .problem(let text): print("  under itself: refused « \(text) »")
        default: print("  under itself: not refused")
        }
        if case .propose(let proposal, _) = move.choose(target: subDn) {
            let driven = try await drive(domain, proposal, label: "move")
            let movedDn = "CN=Côme Contact,\(subDn)"
            print("  read: \(await readBack(domain, movedDn, ["mail"]))")
            if let undo = driven.undo {
                _ = try await drive(domain, undo, label: "« Undo » of the move")
                print("  read back in place: \(await readBack(domain, contactDn, ["mail"]))")
            }
        }
    }

    // --- Delete, then Cmd+Z -----------------------------------------------------------------
    print("== delete the group and the contact")
    let question = deletionQuestion(names: ["ec-groupe", "Côme Contact"])
    let texts = question.texts()
    print("  « \(texts.title) »: \(texts.body.replacingOccurrences(of: "\n\n", with: " / "))")
    print("  typed « ec-groupe »: \(question.confirmed(typed: "ec-groupe")); typed « 2 »: \(question.confirmed(typed: "2"))")
    let deleted = try await act(domain, .delete, [groupDn, contactDn], label: "delete")
    print("  read: \(await readBack(domain, groupDn, []))")
    if deleted.written {
        let last = await domain.lastUndo()
        print("  Cmd+Z: \(last.notice)")
        if let proposal = last.proposal {
            _ = try await drive(domain, proposal, label: "Cmd+Z (restore)")
            print("  read: \(await readBack(domain, groupDn, ["sAMAccountName"]))")
            print("  read: \(await readBack(domain, contactDn, ["mail"]))")
        }
    }

    print("== objects under \(ou) before the cleanup")
    for row in try await children(domain, ou) {
        print("  \(row.name) — \(row.kind) [\(row.kindName)] \(row.state)")
    }
}
