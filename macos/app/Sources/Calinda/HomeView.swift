// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 René Onier

// Home screen: the domain profiles, the Kerberos ticket of the realm of each, and the way
// into a domain.

import CalindaBridge
import SwiftUI
import UniformTypeIdentifiers

struct HomeView: View {
    @Bindable var model: AppModel

    var body: some View {
        Form {
            Section {
                if model.profiles.isEmpty {
                    ContentUnavailableView {
                        Label(t("No domain"), systemImage: "network")
                    } description: {
                        Text(
                            t(
                                "Add the domain to manage: its DNS name is enough, the controllers are found in DNS."
                            ))
                    } actions: {
                        Button(t("Add a domain…")) { model.edition = ProfileEdition(original: nil) }
                    }
                } else {
                    ForEach(model.profiles) { profile in
                        ProfileRow(profile: profile, model: model)
                    }
                }
            } header: {
                Text(t("Domains"))
            } footer: {
                Text(
                    t(
                        "Choose the domain to manage. A profile is read-only until it has been edited."
                    ))
            }
            Section {
                Text(
                    t(
                        "The connection uses the session's Kerberos ticket; no password is stored."
                    )
                )
                .foregroundStyle(.secondary)
            } header: {
                Text(t("Kerberos"))
            }
        }
        .formStyle(.grouped)
        .navigationTitle(t("Calinda"))
        .toolbar {
            ToolbarItem(placement: .primaryAction) {
                Button {
                    model.edition = ProfileEdition(original: nil)
                } label: {
                    Label(t("Add a domain"), systemImage: "plus")
                }
                .keyboardShortcut("n")
            }
        }
        .sheet(item: $model.edition) { edition in
            ProfileSheet(original: edition.original, saved: model.reload)
        }
        .sheet(item: $model.ticketRequest) { request in
            TicketSheet(domain: request.domain) { state in
                model.tickets[request.domain] = state
                if request.thenOpen { model.open(request.domain) }
            }
        }
        .confirmationDialog(
            t("Delete the profile {domaine}?", ["domaine": model.deletion?.domain ?? ""]),
            isPresented: Binding(
                get: { model.deletion != nil },
                set: { if !$0 { model.deletion = nil } }),
            presenting: model.deletion
        ) { profile in
            Button(t("Delete"), role: .destructive) { model.delete(profile) }
            Button(t("Cancel"), role: .cancel) {}
        } message: { _ in
            Text(
                t(
                    "Only the profile and its local copy are deleted from this computer; the directory is not modified."
                ))
        }
    }
}

private struct ProfileRow: View {
    let profile: ProfileRecord
    let model: AppModel

    var body: some View {
        HStack(spacing: 12) {
            Image(systemName: "network")
                .font(.title2)
                .foregroundStyle(.tint)
                .frame(width: 28)
            VStack(alignment: .leading, spacing: 3) {
                Text(profile.domain).font(.headline)
                Text(profile.summary).foregroundStyle(.secondary)
                ticket
            }
            Spacer()
            if model.opening == profile.domain {
                ProgressView().controlSize(.small)
            }
            Menu {
                Button(t("Edit…")) { model.edition = ProfileEdition(original: profile) }
                Button(t("Get a Ticket…")) {
                    model.ticketRequest = TicketRequest(domain: profile.domain, thenOpen: false)
                }
                Divider()
                Button(t("Delete"), role: .destructive) { model.deletion = profile }
            } label: {
                Label(t("Actions on this profile"), systemImage: "ellipsis.circle")
                    .labelStyle(.iconOnly)
            }
            .menuStyle(.borderlessButton)
            .fixedSize()
            Button(t("Open")) { model.open(profile.domain) }
                .disabled(model.opening != nil)
        }
        .padding(.vertical, 4)
    }

    @ViewBuilder private var ticket: some View {
        if let state = model.tickets[profile.domain] {
            Label(
                state.description,
                systemImage: state.valid ? "checkmark.seal" : "exclamationmark.triangle"
            )
            .font(.callout)
            .foregroundStyle(state.valid ? Color.secondary : Color.orange)
        } else {
            Text(t("Reading the cache…")).font(.callout).foregroundStyle(.tertiary)
        }
    }
}

/// Adds or edits a profile. The bridge checks it and words what is wrong.
private struct ProfileSheet: View {
    let original: ProfileRecord?
    let saved: () -> Void

    @Environment(\.dismiss) private var dismiss
    @State private var domain: String
    @State private var preferredDc: String
    @State private var mode: BindMode
    @State private var ca: String
    @State private var readOnly: Bool
    @State private var writeDc: String
    @State private var smb2Signing: Bool
    @State private var message = ""
    @State private var choosingCa = false
    private let modes = bindModes()

    init(original: ProfileRecord?, saved: @escaping () -> Void) {
        self.original = original
        self.saved = saved
        let new = newProfileDraft()
        _domain = State(initialValue: original?.domain ?? new.domain)
        _preferredDc = State(initialValue: original?.preferredDc ?? "")
        _mode = State(initialValue: original?.mode ?? new.mode)
        _ca = State(initialValue: original?.ca ?? "")
        _readOnly = State(initialValue: original?.readOnly ?? new.readOnly)
        _writeDc = State(initialValue: original?.writeDc ?? "")
        _smb2Signing = State(initialValue: original?.smb2Signing ?? new.smb2Signing)
    }

    var body: some View {
        Form {
            Section(original == nil ? t("Add a domain") : t("Edit the Profile")) {
                TextField(t("DNS name of the domain (lab.test)"), text: $domain)
                TextField(
                    t("Preferred controller"), text: $preferredDc,
                    prompt: Text(t("Automatic (DNS)")))
                TextField(
                    t("Write controller"), text: $writeDc,
                    prompt: Text(t("PDC emulator (DNS)")))
            }
            Section(t("Security")) {
                Picker(t("Encryption"), selection: $mode) {
                    ForEach(modes) { choice in
                        Text(choice.label).tag(choice.mode)
                    }
                }
                if mode != .sealed {
                    LabeledContent(t("Certificate of the domain CA")) {
                        Text(ca).lineLimit(1).truncationMode(.middle)
                        Button(t("Choose…")) { choosingCa = true }
                    }
                }
                Toggle(isOn: $readOnly) {
                    Text(t("Read-only"))
                    Text(t("No change can be sent to the directory."))
                }
                Toggle(isOn: $smb2Signing) {
                    Text(t("Allow SMB 2 with signing only (older controllers)"))
                    Text(
                        t(
                            "For domain controllers that know SMB 2 only (Windows Server 2008 R2 and earlier). The SYSVOL content then travels unencrypted, but authenticated and protected against modification. SMB 3 stays encrypted."
                        ))
                }
            }
            if !message.isEmpty {
                Label(message, systemImage: "exclamationmark.triangle")
                    .foregroundStyle(.red)
            }
        }
        .formStyle(.grouped)
        .autocorrectionDisabled()
        .frame(width: 480)
        .fixedSize(horizontal: false, vertical: true)
        .toolbar {
            ToolbarItem(placement: .cancellationAction) {
                Button(t("Cancel")) { dismiss() }
            }
            ToolbarItem(placement: .confirmationAction) {
                Button(original == nil ? t("Add") : t("Save"), action: save)
            }
        }
        .fileImporter(
            isPresented: $choosingCa,
            allowedContentTypes: [.x509Certificate, .data]
        ) { result in
            if case let .success(url) = result { ca = url.path }
        }
    }

    private func save() {
        let draft = ProfileDraft(
            domain: domain,
            preferredDc: preferredDc.isEmpty ? nil : preferredDc,
            mode: mode,
            ca: ca.isEmpty ? nil : ca,
            readOnly: readOnly,
            writeDc: writeDc.isEmpty ? nil : writeDc,
            smb2Signing: smb2Signing)
        do {
            _ = try saveProfile(original: original?.domain, draft: draft)
            saved()
            dismiss()
        } catch {
            message = Problem(error, title: "").message
        }
    }
}

/// Asks the KDC for a ticket of the realm of a domain, by password.
private struct TicketSheet: View {
    let domain: String
    let obtained: (TicketState) -> Void

    @Environment(\.dismiss) private var dismiss
    @State private var account = ""
    @State private var password = ""
    @State private var message = ""
    @State private var isAsking = false

    var body: some View {
        Form {
            Section {
                TextField(t("Account"), text: $account)
                    .textContentType(.username)
                SecureField(t("Password"), text: $password)
                    .onSubmit(ask)
            } header: {
                Text(t("Kerberos Ticket")) + Text(verbatim: " — \(domain)")
            } footer: {
                Text(
                    t(
                        "Logon name alone, or user@REALM. The password is used to request the ticket from the domain controller, then erased: it is neither stored nor logged."
                    ))
            }
            if !message.isEmpty {
                Label(message, systemImage: "exclamationmark.triangle")
                    .foregroundStyle(.red)
            }
        }
        .formStyle(.grouped)
        .autocorrectionDisabled()
        .frame(width: 460)
        .fixedSize(horizontal: false, vertical: true)
        .toolbar {
            ToolbarItem(placement: .cancellationAction) {
                Button(t("Cancel")) { dismiss() }
            }
            ToolbarItem(placement: .confirmationAction) {
                if isAsking {
                    ProgressView().controlSize(.small)
                } else {
                    Button(t("Get"), action: ask)
                        .disabled(account.isEmpty || password.isEmpty)
                }
            }
        }
    }

    private func ask() {
        guard !isAsking, !account.isEmpty, !password.isEmpty else { return }
        // The password leaves the field at once; its bytes cross the bridge one time and
        // are erased on both sides. The String of the field itself cannot be: SwiftUI holds
        // it as it sees fit.
        var secret = Data(password.utf8)
        password = ""
        message = ""
        isAsking = true
        Task {
            defer { isAsking = false }
            do {
                let result = try await obtainTicket(
                    domain: domain, account: account, password: secret)
                secret.resetBytes(in: 0..<secret.count)
                obtained(result)
                dismiss()
            } catch {
                secret.resetBytes(in: 0..<secret.count)
                message = Problem(error, title: "").message
            }
        }
    }
}
