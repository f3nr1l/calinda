// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 René Onier

import CalindaBridge
import Foundation

/// A text of the interface, from the catalogue of the application (`po/fr.po`, embedded in
/// the bridge): the message is the English text, as in the Blueprint files of the GTK
/// application. A unit test of the bridge checks that every literal message given here is
/// in the catalogue.
func t(_ msgid: String) -> String {
    tr(msgid: msgid)
}

/// The same, with its `{name}` fields filled by the bridge.
func t(_ msgid: String, _ fields: [String: String]) -> String {
    trFill(msgid: msgid, fields: fields)
}

extension Icon {
    /// The SF Symbol of a kind of object.
    var symbol: String {
        switch self {
        case .user: "person"
        case .computer: "desktopcomputer"
        case .group: "person.2"
        case .folder: "folder"
        case .contact: "person.crop.rectangle"
        case .domain: "network"
        case .domainController: "server.rack"
        case .unreadable: "exclamationmark.triangle"
        case .other: "gearshape"
        }
    }
}

/// An error as the interface shows it: the message of the bridge, its detail under it.
struct Problem: Identifiable {
    let id = UUID()
    let title: String
    let message: String
    let detail: String
    let needsTicket: Bool
    let kerberos: Bool

    init(_ error: Error, title: String) {
        self.title = title
        if case let BridgeError.Problem(message, detail, needsTicket, kerberos) = error {
            self.message = message
            self.detail = detail
            self.needsTicket = needsTicket
            self.kerberos = kerberos
        } else {
            message = error.localizedDescription
            detail = ""
            needsTicket = false
            kerberos = false
        }
    }

    var body: String {
        detail.isEmpty ? message : "\(message)\n\n\(detail)"
    }
}
