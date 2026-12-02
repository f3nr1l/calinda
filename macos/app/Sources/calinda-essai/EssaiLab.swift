// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 René Onier

// The ground of the trials of the attributes, the security, the deleted objects and the bulk
// work: an OU `ea-essais` under `--base`, created unprotected (so that no « Deny Delete
// Child » lands on its parent), with a user `ea-alice` in it, both removed at the end by the
// cleanup of `Accounts.swift`.

import CalindaBridge
import Foundation

/// Opens the domain with a writable profile in the temporary directory of the trial.
func openWritable(_ name: String, _ options: [String: String]) async throws -> Domain {
    _ = try saveProfile(
        original: nil,
        draft: ProfileDraft(domain: name, preferredDc: options["dc"], mode: .sealed, ca: nil))
    _ = try setProfileReadOnly(domain: name, readOnly: false)
    let domain = try await openDomain(domain: name)
    print("opened on \(domain.info().dc), \(domain.info().access)")
    return domain
}

/// The OU of the trial and the user in it; the OU is created without its protection.
func groundOu(_ domain: Domain, base: String) async throws -> (ou: String, user: String) {
    let ou = "OU=ea-essais,\(base)"
    let form = domain.newForm(object: .ou, parent: base)
    _ = form.edit(field: .name, text: "ea-essais")
    let (driven, _) = try await submit(domain, form, label: "create OU ea-essais")
    guard driven.written else { throw Failure(description: "the OU was not created") }
    try await createUser(domain, ou: ou, name: "ea-alice")
    return (ou, "CN=ea-alice,\(ou)")
}

/// A user `name` under `ou`, with a random password never printed.
func createUser(_ domain: Domain, ou: String, name: String, identifier: String? = nil) async throws {
    let user = domain.newForm(object: .user, parent: ou)
    _ = user.edit(field: .givenName, text: "Alice")
    _ = user.edit(field: .surname, text: "Essai")
    _ = user.edit(field: .fullName, text: name)
    _ = user.edit(field: .identifier, text: identifier ?? name)
    var password = randomPassword()
    let (made, _) = try await submit(
        domain, user, label: "create user \(name)", password: password, confirmation: password)
    password.resetBytes(in: 0..<password.count)
    guard made.written else { throw Failure(description: "the user \(name) was not created") }
}

/// Runs `play` on the ground, then removes it, also after a failure.
func onGround(
    _ name: String, _ options: [String: String],
    _ play: (Domain, String, String) async throws -> Void
) async throws {
    guard let base = options["base"] else { throw Failure(description: "--base is needed") }
    let domain = try await openWritable(name, options)
    let ou = "OU=ea-essais,\(base)"
    if options["cleanup"] != nil {
        await cleanUp(domain, ou)
        await domain.close()
        return
    }
    do {
        let ground = try await groundOu(domain, base: base)
        try await play(domain, ground.ou, ground.user)
    } catch {
        print("failure: \(describe(error))")
    }
    if options["keep"] == nil { await cleanUp(domain, ou) }
    await domain.close()
}
