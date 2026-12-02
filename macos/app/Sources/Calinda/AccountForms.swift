// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 René Onier

// The forms of the actions on the accounts, as sheets of the window: new user, group,
// computer, contact, OU; reset of a password; renaming. The form is held by the bridge
// (`AccountForm`): each keystroke goes there, which answers the fields that follow it and
// what refuses the input. Those answers are set here directly, never through the binding
// of the field, so a value proposed is never typed back into the bridge.
//
// A form keeps its own door of the writes: the preview opens over the form, which stays
// open, its input kept, until the change is written; the notice that follows goes to the
// window.

import CalindaBridge
import SwiftUI

@MainActor
@Observable
final class AccountFormModel: Identifiable {
    let id = UUID()
    let form: AccountForm
    let shown: FormShown
    let door: WriteDoor
    private weak var actions: AccountActions?

    private(set) var texts: [FormField: String]
    private(set) var toggles: [FormToggle: Bool]
    private(set) var scope: Int
    private(set) var joiner: String
    /// The fields of the passwords: emptied as soon as « Continue » sent them.
    var password = ""
    var confirmation = ""
    /// What refuses the input now, as typed.
    private(set) var problem: String?
    /// What « Continue » answered; gone at the next keystroke.
    private(set) var banner: String?
    private(set) var touched = false
    private(set) var busy = false
    var choosingJoiner = false

    init(_ form: AccountForm, actions: AccountActions) {
        self.form = form
        self.actions = actions
        shown = form.shown()
        door = WriteDoor(domain: actions.window.domain, relay: actions.window.door)
        texts = Dictionary(shown.texts.map { ($0.field, $0.text) }, uniquingKeysWith: { $1 })
        toggles = Dictionary(shown.toggles.map { ($0.toggle, $0.on) }, uniquingKeysWith: { $1 })
        scope = Int(shown.scope)
        joiner = shown.joiner
        problem = form.problem()
    }

    var withPasswords: Bool {
        shown.kind == .user || shown.kind == .password
    }

    /// The message shown over the fields: the answer of « Continue », else what refuses the
    /// input once something was typed.
    var message: String? {
        banner ?? (touched ? problem : nil)
    }

    func text(_ field: FormField) -> Binding<String> {
        Binding(get: { self.texts[field] ?? "" }, set: { self.edit(field, $0) })
    }

    func isOn(_ toggle: FormToggle) -> Bool {
        toggles[toggle] ?? false
    }

    func toggle(_ toggle: FormToggle) -> Binding<Bool> {
        Binding(
            get: { self.isOn(toggle) },
            set: { on in
                self.toggles[toggle] = on
                self.answered(self.form.setToggle(toggle: toggle, on: on))
            })
    }

    var scopeChoice: Binding<Int> {
        Binding(
            get: { self.scope },
            set: { index in
                self.scope = index
                self.form.setScope(index: UInt32(max(index, 0)))
            })
    }

    private func edit(_ field: FormField, _ text: String) {
        guard texts[field] != text else { return }
        texts[field] = text
        answered(form.edit(field: field, text: text))
    }

    private func answered(_ answer: FormAnswer) {
        for change in answer.changed {
            texts[change.field] = change.text
        }
        touched = true
        banner = nil
        problem = answer.problem
    }

    private func show(_ text: String) {
        banner = text
        AccessibilityNotification.Announcement(text).post()
    }

    func cancel() {
        actions?.form = nil
    }

    func close() {
        password = ""
        confirmation = ""
        form.close()
    }

    /// « Continue ». The passwords cross the bridge once, only when the rest of the input is
    /// accepted, and their fields are emptied whatever the answer.
    func submit() {
        guard !busy else { return }
        if let problem = form.problem() {
            touched = true
            show(problem)
            return
        }
        busy = true
        Task { [self] in
            var secret = withPasswords ? Data(password.utf8) : nil
            var again = withPasswords ? Data(confirmation.utf8) : nil
            password = ""
            confirmation = ""
            let outcome = await form.submit(password: secret, confirmation: again)
            if let count = secret?.count { secret?.resetBytes(in: 0..<count) }
            if let count = again?.count { again?.resetBytes(in: 0..<count) }
            busy = false
            switch outcome {
            case .problem(let text):
                show(text)
            case .propose(let proposal, let followUp):
                banner = nil
                door.propose(proposal) { [weak self] written in
                    guard written, let self, let actions = self.actions else { return }
                    actions.form = nil
                    if let followUp { actions.follow(followUp) }
                }
            case .nothing:
                break
            }
        }
    }

    /// A result of the search of the joiner chosen.
    func chooseJoiner(_ dn: String) {
        Task { [self] in
            let answer = await form.chooseJoiner(dn: dn)
            if let name = answer.joiner {
                joiner = name
                banner = nil
            }
            if let problem = answer.problem { show(problem) }
        }
    }
}

// --- The sheet -------------------------------------------------------------------------------

struct AccountFormSheet: View {
    @Bindable var model: AccountFormModel

    var body: some View {
        VStack(spacing: 0) {
            Text(model.shown.title)
                .font(.headline)
                .padding(.top, 14)
                .accessibilityAddTraits(.isHeader)
            if let message = model.message {
                FormMessage(text: message)
                    .padding(.horizontal, 20)
                    .padding(.top, 10)
            }
            Form { fields }
                .formStyle(.grouped)
                .sheet(isPresented: $model.choosingJoiner) { JoinerSheet(model: model) }
            Divider()
            HStack {
                if model.busy { ProgressView().controlSize(.small) }
                Spacer()
                Button(t("Cancel"), role: .cancel, action: model.cancel)
                    .keyboardShortcut(.cancelAction)
                Button(t("Continue"), action: model.submit)
                    .keyboardShortcut(.defaultAction)
                    .disabled(model.busy)
            }
            .padding(16)
        }
        .frame(width: 540)
        .frame(minHeight: 300, idealHeight: idealHeight)
        .writeDoor(model.door)
    }

    private var idealHeight: CGFloat {
        switch model.shown.kind {
        case .user, .contact: 640
        case .computer, .group: 460
        default: 340
        }
    }

    @ViewBuilder private var fields: some View {
        switch model.shown.kind {
        case .user: userFields
        case .group: groupFields
        case .computer: computerFields
        case .contact: contactFields
        case .ou: ouFields
        case .password: passwordFields
        case .rename: renameFields
        }
    }

    // --- Rows ----------------------------------------------------------------------------

    private func field(_ label: String, _ field: FormField) -> some View {
        TextField(label, text: model.text(field))
    }

    /// A name typed as it is written in the directory: no correction, no spelling.
    private func code(_ label: String, _ field: FormField) -> some View {
        TextField(label, text: model.text(field))
            .autocorrectionDisabled()
    }

    private var location: some View {
        LabeledContent(t("Location")) {
            Text(model.shown.subject)
                .textSelection(.enabled)
                .help(model.shown.subjectDn)
        }
    }

    private func toggle(_ title: String, _ toggle: FormToggle, detail: String? = nil) -> some View {
        Toggle(isOn: model.toggle(toggle)) {
            Text(title)
            if let detail { Text(detail) }
        }
    }

    private func secure(_ label: String, _ text: Binding<String>) -> some View {
        SecureField(label, text: text)
            .onSubmit(model.submit)
    }

    // --- Layouts (those of the dialogs of the GTK application) ------------------------------

    @ViewBuilder private var userFields: some View {
        Section {
            field(t("First name"), .givenName)
            field(t("Name"), .surname)
            field(t("Full name (CN)"), .fullName)
        }
        Section(t("Account")) {
            code(t("Account name (sAMAccountName)"), .identifier)
            code(t("User logon name (UPN)"), .upn)
            location
        }
        Section {
            code(t("Profile path"), .profilePath)
            code(t("Home folder drive"), .homeDrive)
            code(t("Home folder"), .homeDirectory)
        } header: {
            Text(t("Profile"))
        } footer: {
            Footnote(
                text: t(
                    "%username% is replaced by the account name. A home folder on a share is created if it does not exist, with full control for the account and the administrators."
                ))
        }
        Section {
            secure(t("Password"), $model.password)
            secure(t("Confirm password"), $model.confirmation)
            toggle(t("User must change password at next logon"), .changeAtNextLogon)
            toggle(t("Enable the account"), .enable)
        } header: {
            Text(t("Initial password"))
        } footer: {
            Footnote(
                text: t(
                    "Sent to the domain controller over the encrypted connection, then forgotten: it is neither stored nor logged, and the preview hides it."
                ))
        }
    }

    @ViewBuilder private var groupFields: some View {
        Section {
            field(t("Name"), .name)
            code(t("Account name (sAMAccountName)"), .identifier)
            field(t("Description"), .descriptionText)
            location
        }
        Section {
            Picker(t("Scope"), selection: model.scopeChoice) {
                ForEach(model.shown.scopes.indices, id: \.self) { index in
                    Text(model.shown.scopes[index]).tag(index)
                }
            }
            toggle(
                t("Security group"), .security,
                detail: t("Otherwise a distribution group (mailing lists)"))
        }
    }

    @ViewBuilder private var computerFields: some View {
        Section {
            field(t("Computer name"), .name)
            code(t("Computer name (pre-Windows 2000)"), .identifier)
            field(t("Description"), .descriptionText)
            location
        }
        Section(t("Joining the domain")) {
            LabeledContent(t("User or group allowed to join this computer")) {
                HStack {
                    Text(model.joiner)
                    Button(t("Change…")) { model.choosingJoiner = true }
                }
            }
            toggle(
                t("Assign this computer account as a pre-Windows 2000 computer"), .preWindows2000,
                detail: t(
                    "The initial password is then the name in lower case (14 characters at most), if the password policy of the domain accepts it. Unchecked, it is random and nobody knows it."
                ))
        }
    }

    @ViewBuilder private var contactFields: some View {
        Section {
            field(t("First name"), .givenName)
            field(t("Initials"), .initials)
            field(t("Name"), .surname)
            field(t("Full name (CN)"), .fullName)
            field(t("Display name"), .displayName)
            location
        }
        Section(t("Contact")) {
            code(t("Email"), .mail)
            field(t("Telephone"), .telephone)
            field(t("Address"), .street)
            field(t("ZIP/Postal code"), .postalCode)
            field(t("City"), .city)
            field(t("Description"), .descriptionText)
        }
    }

    @ViewBuilder private var ouFields: some View {
        Section {
            field(t("Name"), .name)
            field(t("Description"), .descriptionText)
            location
        }
        Section {
            toggle(
                t("Protect from accidental deletion"), .protect,
                detail: t(
                    "Like the Windows console: Deny Delete for Everyone, set after creation (second preview)"
                ))
        }
    }

    @ViewBuilder private var passwordFields: some View {
        Section {
            secure(t("New password"), $model.password)
            secure(t("Confirm password"), $model.confirmation)
            toggle(t("User must change password at next logon"), .changeAtNextLogon)
        } header: {
            Text(model.shown.subject).help(model.shown.subjectDn)
        } footer: {
            Footnote(
                text: t(
                    "Sent to the domain controller over the encrypted connection, then forgotten: it is neither stored nor logged, and the preview hides it."
                ))
        }
    }

    @ViewBuilder private var renameFields: some View {
        Section {
            field(t("New name"), .name)
        }
        if model.texts[.displayName] != nil {
            Section(t("Also update")) {
                toggle(t("Display name (displayName)"), .withDisplayName)
                field(t("Display name"), .displayName)
                    .disabled(!model.isOn(.withDisplayName))
                toggle(t("Account name (sAMAccountName)"), .withIdentifier)
                code(t("Logon name"), .identifier)
                    .disabled(!model.isOn(.withIdentifier))
            }
        }
    }
}

/// What refuses the input, over the fields.
struct FormMessage: View {
    let text: String

    var body: some View {
        Label(text, systemImage: "exclamationmark.circle.fill")
            .foregroundStyle(.red)
            .padding(8)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(.red.opacity(0.1), in: RoundedRectangle(cornerRadius: 6))
            .textSelection(.enabled)
    }
}

private struct Footnote: View {
    let text: String

    var body: some View {
        Text(text)
            .font(.callout)
            .foregroundStyle(.secondary)
            .fixedSize(horizontal: false, vertical: true)
    }
}

// --- The joiner of a new computer ------------------------------------------------------------

/// « Change… »: an account or a group searched by its name.
private struct JoinerSheet: View {
    let model: AccountFormModel

    @State private var query = ""
    @State private var found: Candidates?
    @State private var chosen: String?
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text(t("User or group allowed to join this computer"))
                .font(.headline)
                .accessibilityAddTraits(.isHeader)
            TextField(t("Search"), text: $query)
                .autocorrectionDisabled()
            List(found?.results ?? [], id: \.dn, selection: $chosen) { element in
                VStack(alignment: .leading, spacing: 2) {
                    Label(element.title, systemImage: element.icon.symbol)
                    if !element.subtitle.isEmpty {
                        Text(element.subtitle)
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                }
                .accessibilityElement(children: .combine)
            }
            .overlay {
                if let empty = found?.empty {
                    ContentUnavailableView(empty, systemImage: "magnifyingglass")
                }
            }
            if let error = found?.error {
                FormMessage(text: error)
            }
            HStack {
                Text(found?.count ?? "")
                    .font(.callout)
                    .foregroundStyle(.secondary)
                Spacer()
                Button(t("Cancel"), role: .cancel) { dismiss() }
                    .keyboardShortcut(.cancelAction)
                Button(t("Continue")) {
                    if let chosen { model.chooseJoiner(chosen) }
                    dismiss()
                }
                .keyboardShortcut(.defaultAction)
                .disabled(chosen == nil)
            }
        }
        .padding(16)
        .frame(width: 480, height: 440)
        .task(id: query) {
            try? await Task.sleep(for: .milliseconds(250))
            guard !Task.isCancelled else { return }
            if let answer = await model.form.findJoiners(text: query) {
                found = answer
                if let chosen, !answer.results.contains(where: { $0.dn == chosen }) {
                    self.chosen = nil
                }
            }
        }
    }
}

// --- Move --------------------------------------------------------------------------------------

@MainActor
@Observable
final class MoveModel: Identifiable {
    let id = UUID()
    let dialog: MoveDialog
    let title: String
    let door: WriteDoor
    private weak var actions: AccountActions?

    var query = ""
    var chosen: String?
    private(set) var destinations: [Destination] = []
    private(set) var error: String?
    private(set) var banner: String?

    init(_ dialog: MoveDialog, actions: AccountActions) {
        self.dialog = dialog
        self.actions = actions
        title = dialog.title()
        door = WriteDoor(domain: actions.window.domain, relay: actions.window.door)
    }

    func search() async {
        guard let found = await dialog.search(text: query) else { return }
        destinations = found.destinations
        error = found.error
        if let chosen, !destinations.contains(where: { $0.dn == chosen }) {
            self.chosen = nil
        }
    }

    func cancel() {
        actions?.move = nil
    }

    func submit() {
        guard let chosen else { return }
        switch dialog.choose(target: chosen) {
        case .problem(let text):
            banner = text
            AccessibilityNotification.Announcement(text).post()
        case .propose(let proposal, _):
            banner = nil
            door.propose(proposal) { [weak self] written in
                if written { self?.actions?.move = nil }
            }
        case .nothing:
            break
        }
    }
}

struct MoveSheet: View {
    @Bindable var model: MoveModel

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text(model.title)
                .font(.headline)
                .accessibilityAddTraits(.isHeader)
            Text(t("Choose the destination organizational unit or container; search by name."))
                .foregroundStyle(.secondary)
            TextField(t("Search for a destination"), text: $model.query)
                .autocorrectionDisabled()
            if let banner = model.banner { FormMessage(text: banner) }
            List(model.destinations, id: \.dn, selection: $model.chosen) { destination in
                VStack(alignment: .leading, spacing: 2) {
                    Text(destination.label)
                    Text(destination.dn)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                        .truncationMode(.middle)
                }
                .accessibilityElement(children: .combine)
            }
            if let error = model.error { FormMessage(text: error) }
            HStack {
                Spacer()
                Button(t("Cancel"), role: .cancel, action: model.cancel)
                    .keyboardShortcut(.cancelAction)
                Button(t("Continue"), action: model.submit)
                    .keyboardShortcut(.defaultAction)
                    .disabled(model.chosen == nil)
            }
        }
        .padding(16)
        .frame(width: 520, height: 480)
        .task(id: model.query) {
            if !model.query.isEmpty {
                try? await Task.sleep(for: .milliseconds(250))
                guard !Task.isCancelled else { return }
            }
            await model.search()
        }
        .writeDoor(model.door)
    }
}

// --- Deletion ----------------------------------------------------------------------------------

/// The reinforced confirmation of a deletion: « Delete » is enabled once the name of the
/// object, or the number of objects, is typed.
@MainActor
@Observable
final class DeletionModel: Identifiable {
    let id = UUID()
    let question: DeletionQuestion
    let texts: DeletionTexts
    let targets: [AccountTarget]
    private weak var actions: AccountActions?
    var typed = ""

    init(_ question: DeletionQuestion, targets: [AccountTarget], actions: AccountActions) {
        self.question = question
        self.targets = targets
        self.actions = actions
        texts = question.texts()
    }

    var confirmed: Bool {
        question.confirmed(typed: typed)
    }

    func cancel() {
        actions?.deletion = nil
    }

    func delete() {
        guard confirmed, let actions else { return }
        actions.deletion = nil
        // The preview opens on the window once the sheet is gone (`doorSheet`).
        actions.perform(.delete, on: targets)
    }
}

struct DeletionSheet: View {
    @Bindable var model: DeletionModel
    @FocusState private var focused: Bool

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack(alignment: .top, spacing: 14) {
                Image(systemName: "exclamationmark.triangle.fill")
                    .font(.system(size: 34))
                    .foregroundStyle(.yellow)
                    .accessibilityHidden(true)
                VStack(alignment: .leading, spacing: 8) {
                    Text(model.texts.title)
                        .font(.headline)
                        .accessibilityAddTraits(.isHeader)
                    Text(model.texts.body)
                        .fixedSize(horizontal: false, vertical: true)
                        .textSelection(.enabled)
                }
            }
            TextField(model.texts.title, text: $model.typed)
                .labelsHidden()
                .autocorrectionDisabled()
                .focused($focused)
                .accessibilityLabel(model.texts.title)
            HStack {
                Spacer()
                Button(t("Cancel"), role: .cancel, action: model.cancel)
                    .keyboardShortcut(.cancelAction)
                Button(t("Delete"), role: .destructive, action: model.delete)
                    .disabled(!model.confirmed)
            }
        }
        .padding(20)
        .frame(width: 460)
        .onAppear { focused = true }
    }
}
