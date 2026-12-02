// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 René Onier

// The « Security » of a folder or file of a share, as a sheet of the folders window: the
// owner, the permission entries (explicit ones first, then those inherited with where they
// come from), their inheritance, the propagation to the subfolders and files, the auditing
// entries when the account may read them, and the groups and accounts to add. The dialog of
// one entry and the choice of the owner are sheets over it. The draft is held by the bridge
// (`NtfsSecurity`): every gesture goes there, which answers what to show again. A write that
// propagates is counted and confirmed before its preview, which shows its progress and
// « Stop »; the preview opens over the dialog, which closes once written.

import CalindaBridge
import SwiftUI

// --- State ---------------------------------------------------------------------------------

@MainActor
@Observable
final class NtfsDialogModel {
    enum Phase {
        case loading
        case failed(title: String, description: String)
        case ready
    }

    /// The question before the inheritance is disabled.
    struct Question: Identifiable {
        let id = UUID()
        let audit: Bool
        let title: String
        let text: String
        let cancel: String
        let remove: String
        let convert: String
    }

    /// The confirmation of a propagation, with its count.
    struct Confirmation: Identifiable {
        let id = UUID()
        let heading: String
        let text: String
        let cancel: String
        let confirm: String
    }

    let security: NtfsSecurity
    let door: WriteDoor
    let unc: String
    let wellKnown: [WellKnownPrincipal]
    private weak var window: FoldersModel?

    private(set) var phase = Phase.loading
    private(set) var shown: NtfsShown?
    /// « Kind of Entry »: an auditing entry is added, not a permission.
    var auditKind = false
    var entry: NtfsEntryModel?
    var choosingOwner = false
    var question: Question?
    var confirmation: Confirmation?
    /// The descendants are being counted.
    private(set) var counting = false

    init(_ security: NtfsSecurity, window: FoldersModel) {
        self.security = security
        self.window = window
        unc = security.unc()
        wellKnown = security.wellKnown()
        door = WriteDoor(domain: window.domain, relay: window.door)
        Task { [self] in await load() }
    }

    func load() async {
        phase = .loading
        switch await security.load() {
        case .ready(let shown):
            self.shown = shown
            phase = .ready
        case .failed(let title, let description):
            phase = .failed(title: title, description: description)
        }
    }

    private func show(_ shown: NtfsShown?) {
        if let shown { self.shown = shown }
    }

    func remove(_ entry: NtfsEntry, audit: Bool) {
        guard let index = entry.explicit else { return }
        show(security.remove(index: index, audit: audit))
    }

    func edit(_ entry: NtfsEntry, audit: Bool) {
        guard let index = entry.explicit, let form = security.edit(index: index, audit: audit) else { return }
        self.entry = NtfsEntryModel(form, dialog: self)
    }

    func inheritance(audit: Bool) {
        switch security.inheritance(audit: audit) {
        case .shown(let shown):
            self.shown = shown
        case .ask(let title, let text, let cancel, let remove, let convert):
            question = Question(
                audit: audit, title: title, text: text, cancel: cancel, remove: remove, convert: convert)
        case nil:
            break
        }
    }

    func disableInheritance(audit: Bool, convert: Bool) {
        show(security.disableInheritance(audit: audit, convert: convert))
    }

    func replace(_ which: NtfsReplace) -> Binding<Bool> {
        Binding(
            get: {
                switch which {
                case .permissions: self.shown?.replace ?? false
                case .owner: self.shown?.replaceOwner ?? false
                case .auditing: self.shown?.replaceAudit ?? false
                }
            },
            set: { self.show(self.security.setReplace(which: which, on: $0)) })
    }

    func add(sid: String) {
        guard let form = security.addSid(sid: sid, audit: auditKind) else { return }
        entry = NtfsEntryModel(form, dialog: self)
    }

    func add(_ element: Element) {
        let audit = auditKind
        Task { [self] in
            switch await security.add(dn: element.dn, audit: audit) {
            case .form(let form): entry = NtfsEntryModel(form, dialog: self)
            case .failed(let message): door.alert = .message(message)
            case .nothing: break
            }
        }
    }

    /// The dialog of an entry answered « OK ».
    func accepted(_ shown: NtfsShown) {
        self.shown = shown
        entry = nil
    }

    func setOwner(sid: String) {
        show(security.setOwner(sid: sid))
    }

    func setOwner(_ element: Element) {
        Task { [self] in
            switch await security.setOwnerFrom(dn: element.dn) {
            case .shown(let shown): self.shown = shown
            case .failed(let message): door.alert = .message(message)
            case .nothing: break
            }
        }
    }

    func cancel() {
        security.close()
        window?.sheet = nil
    }

    /// « Continue… »: the preview, or the count and the confirmation of a propagation first.
    func submit() {
        guard !counting else { return }
        counting = true
        Task { [self] in
            let next = await security.proceed()
            counting = false
            switch next {
            case .proposal(let proposal):
                propose(proposal)
            case .confirm(let heading, let text, _, let cancel, let confirm):
                confirmation = Confirmation(heading: heading, text: text, cancel: cancel, confirm: confirm)
            case .failed(let message):
                door.alert = .message(message)
            case .nothing:
                break
            }
        }
    }

    /// The propagation confirmed: its preview.
    func confirmed() {
        if let proposal = security.confirmed() { propose(proposal) }
    }

    private func propose(_ proposal: Proposal) {
        door.propose(proposal) { [weak self] written in
            guard written, let self else { return }
            security.close()
            window?.sheet = nil
        }
    }
}

@MainActor
@Observable
final class NtfsEntryModel: Identifiable {
    let form: NtfsEntryForm
    private(set) var shown: NtfsEntryShown
    private weak var dialog: NtfsDialogModel?

    init(_ form: NtfsEntryForm, dialog: NtfsDialogModel) {
        self.form = form
        self.dialog = dialog
        shown = form.shown()
    }

    var kind: Binding<UInt32> {
        Binding(get: { self.shown.kind }, set: { self.shown = self.form.setKind(kind: $0) })
    }

    var scope: Binding<UInt32> {
        Binding(get: { self.shown.scope }, set: { self.shown = self.form.setScope(scope: $0) })
    }

    var level: Binding<UInt32> {
        Binding(get: { self.shown.level }, set: { self.shown = self.form.setLevel(level: $0) })
    }

    var oneLevel: Binding<Bool> {
        Binding(get: { self.shown.oneLevel }, set: { self.shown = self.form.setOneLevel(on: $0) })
    }

    func right(_ bit: UInt32) -> Binding<Bool> {
        Binding(
            get: { self.shown.rights.first { $0.bit == bit }?.on ?? false },
            set: { self.shown = self.form.setRight(bit: bit, on: $0) })
    }

    func accept() {
        if let shown = form.accept() { dialog?.accepted(shown) }
    }

    func cancel() {
        dialog?.entry = nil
    }
}

// --- The dialog ----------------------------------------------------------------------------

struct NtfsSecuritySheet: View {
    @Bindable var model: NtfsDialogModel

    var body: some View {
        VStack(spacing: 0) {
            VStack(spacing: 2) {
                Text(t("Security")).font(.headline).accessibilityAddTraits(.isHeader)
                Text(model.unc).foregroundStyle(.secondary).textSelection(.enabled)
            }
            .padding(.top, 14)
            content
                .alert(
                    model.question?.title ?? "",
                    isPresented: Binding(
                        get: { model.question != nil },
                        set: { if !$0 { model.question = nil } }),
                    presenting: model.question
                ) { question in
                    Button(question.convert) {
                        model.disableInheritance(audit: question.audit, convert: true)
                    }
                    .keyboardShortcut(.defaultAction)
                    Button(question.remove, role: .destructive) {
                        model.disableInheritance(audit: question.audit, convert: false)
                    }
                    Button(question.cancel, role: .cancel) {}
                } message: { question in
                    Text(question.text)
                }
            Divider()
            DialogButtons(
                busy: model.counting,
                enabled: model.shown?.canContinue ?? false,
                confirm: model.counting ? t("Counting…") : t("Continue…"),
                cancel: model.cancel,
                submit: model.submit
            )
            .alert(
                model.confirmation?.heading ?? "",
                isPresented: Binding(
                    get: { model.confirmation != nil },
                    set: { if !$0 { model.confirmation = nil } }),
                presenting: model.confirmation
            ) { confirmation in
                Button(confirmation.confirm, action: model.confirmed)
                    .keyboardShortcut(.defaultAction)
                Button(confirmation.cancel, role: .cancel) {}
            } message: { confirmation in
                Text(confirmation.text)
            }
        }
        .frame(width: 720)
        .frame(minHeight: 560, idealHeight: 760)
        .doorSheet(item: $model.entry, over: model.door) { entry in NtfsEntrySheet(model: entry) }
        .doorSheet(isPresented: $model.choosingOwner, over: model.door) {
            NtfsOwnerSheet(model: model)
        }
        .writeDoor(model.door)
    }

    @ViewBuilder private var content: some View {
        switch model.phase {
        case .loading:
            VStack(spacing: 8) {
                ProgressView()
                Text(t("Reading…")).foregroundStyle(.secondary)
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
        case .failed(let title, let description):
            ContentUnavailableView {
                Label(title, systemImage: "exclamationmark.triangle")
            } description: {
                Text(description).textSelection(.enabled)
            } actions: {
                Button(t("Try Again")) { Task { await model.load() } }
            }
        case .ready:
            if let shown = model.shown { form(shown) }
        }
    }

    private func form(_ shown: NtfsShown) -> some View {
        Form {
            Section(t("Owner")) {
                LabeledContent(t("Owner")) {
                    HStack {
                        Text(shown.owner).textSelection(.enabled)
                        Button(t("Change…")) { model.choosingOwner = true }
                            .help(t("Change the owner"))
                            .disabled(!shown.editable)
                    }
                }
            }
            Section {
                NtfsEntries(entries: shown.entries, audit: false, model: model)
                if shown.entries.isEmpty || shown.nobody {
                    Label(t("No entry: nobody but the owner can open this element."), systemImage: "exclamationmark.triangle")
                        .foregroundStyle(.orange)
                }
                inheritanceRow(t("Inheritance"), shown.inheritance, shown.inheritanceButton, audit: false, shown)
            } header: {
                Text(t("Permission entries"))
            } footer: {
                Text(
                    t(
                        "A denial wins over an allowance. The explicit entries come first, then those inherited; an inherited entry is changed on the folder it comes from."
                    )
                )
                .font(.callout).foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
            }
            if shown.folder {
                Section(t("Subfolders and Files")) {
                    Toggle(
                        t("Replace all child object permission entries with inheritable permission entries from this object"),
                        isOn: model.replace(.permissions))
                    Toggle(t("Replace owner on subcontainers and objects"), isOn: model.replace(.owner))
                    if shown.audit != nil {
                        Toggle(
                            t("Replace all child object auditing entries with inheritable auditing entries from this object"),
                            isOn: model.replace(.auditing))
                    }
                }
                .disabled(!shown.editable)
            }
            Section {
                if let audit = shown.audit {
                    if audit.entries.isEmpty {
                        Text(t("No auditing entry.")).foregroundStyle(.secondary)
                    } else {
                        NtfsEntries(entries: audit.entries, audit: true, model: model)
                    }
                    inheritanceRow(
                        t("Inheritance of the Auditing Entries"), audit.inheritance, audit.inheritanceButton,
                        audit: true, shown)
                } else if let notice = shown.auditNotice {
                    Text(notice).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                }
            } header: {
                Text(t("Auditing entries"))
            } footer: {
                Text(
                    t(
                        "Each entry has the server write an event in its Security log when the access it names succeeds or fails."
                    )
                )
                .font(.callout).foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
            }
            if shown.editable {
                Section(t("Add an Entry")) {
                    if shown.audit != nil {
                        Picker(t("Kind of Entry"), selection: $model.auditKind) {
                            Text(t("Permission")).tag(false)
                            Text(t("Auditing")).tag(true)
                        }
                        .pickerStyle(.segmented)
                    }
                    HStack {
                        ForEach(model.wellKnown, id: \.sid) { known in
                            Button(known.label) { model.add(sid: known.sid) }
                                .help(t("Add"))
                        }
                    }
                    PrincipalPicker(
                        prompt: t("Name or logon name of the group or account to add"),
                        hint: t("Search for the group or account to add"),
                        action: t("Add"),
                        search: { await model.security.search(text: $0) },
                        chosen: { model.add($0) })
                }
                .accessibilityLabel(t("Groups and accounts found"))
            }
            if let problem = shown.problem {
                Section { FormMessage(text: problem) }
            }
        }
        .formStyle(.grouped)
    }

    private func inheritanceRow(
        _ title: String, _ text: String, _ button: String, audit: Bool, _ shown: NtfsShown
    ) -> some View {
        HStack {
            VStack(alignment: .leading, spacing: 2) {
                Text(title)
                Text(text).font(.callout).foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
            .accessibilityElement(children: .combine)
            Spacer()
            Button(button) { model.inheritance(audit: audit) }
                .disabled(!shown.editable)
        }
    }
}

/// The rows of the permission or auditing entries; an explicit one has « Edit » and
/// « Remove ».
private struct NtfsEntries: View {
    let entries: [NtfsEntry]
    let audit: Bool
    let model: NtfsDialogModel

    var body: some View {
        ForEach(Array(entries.enumerated()), id: \.offset) { _, entry in
            HStack(alignment: .firstTextBaseline, spacing: 8) {
                Image(systemName: symbol(entry))
                    .foregroundStyle(entry.deny ? .red : (audit ? .secondary : .green))
                    .accessibilityLabel(entry.mark)
                VStack(alignment: .leading, spacing: 2) {
                    Text(entry.who)
                    Text(entry.subtitle).font(.caption).foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                if entry.explicit != nil {
                    Button {
                        model.edit(entry, audit: audit)
                    } label: {
                        Image(systemName: "pencil")
                    }
                    .buttonStyle(.borderless)
                    .help(t("Edit"))
                    .accessibilityLabel(entry.editLabel)
                    Button {
                        model.remove(entry, audit: audit)
                    } label: {
                        Image(systemName: "minus.circle")
                    }
                    .buttonStyle(.borderless)
                    .help(t("Remove"))
                    .accessibilityLabel(entry.removeLabel)
                }
            }
        }
    }

    private func symbol(_ entry: NtfsEntry) -> String {
        if audit { return "magnifyingglass" }
        return entry.deny ? "nosign" : "checkmark.circle"
    }
}

// --- One entry -------------------------------------------------------------------------------

struct NtfsEntrySheet: View {
    let model: NtfsEntryModel

    var body: some View {
        let shown = model.shown
        VStack(spacing: 0) {
            VStack(spacing: 2) {
                Text(shown.title).font(.headline).accessibilityAddTraits(.isHeader)
                Text(shown.principal).foregroundStyle(.secondary)
            }
            .padding(.top, 14)
            Form {
                Section {
                    Picker(t("Type"), selection: model.kind) {
                        ForEach(Array(shown.kinds.enumerated()), id: \.offset) { index, text in
                            Text(text).tag(UInt32(index))
                        }
                    }
                    if shown.folder {
                        Picker(t("Applies to"), selection: model.scope) {
                            ForEach(Array(shown.scopes.enumerated()), id: \.offset) { index, text in
                                Text(text).tag(UInt32(index))
                            }
                        }
                    }
                    Picker(t("Permissions"), selection: model.level) {
                        ForEach(Array(shown.levels.enumerated()), id: \.offset) { index, text in
                            Text(text).tag(UInt32(index))
                        }
                    }
                    if shown.folder {
                        Toggle(
                            t("Only apply these permissions to objects and/or containers within this container"),
                            isOn: model.oneLevel)
                    }
                }
                Section {
                    ForEach(shown.rights, id: \.bit) { right in
                        Toggle(right.title, isOn: model.right(right.bit))
                    }
                } header: {
                    Text(t("Advanced Permissions"))
                } footer: {
                    Text(
                        t(
                            "Checking or unchecking a right sets the permissions to the level it matches, or to “Special permissions”."
                        )
                    )
                    .font(.callout).foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
                }
            }
            .formStyle(.grouped)
            Divider()
            DialogButtons(enabled: true, confirm: t("OK"), cancel: model.cancel, submit: model.accept)
        }
        .frame(width: 560)
        .frame(minHeight: 520, idealHeight: 680)
    }
}

// --- The owner -------------------------------------------------------------------------------

struct NtfsOwnerSheet: View {
    let model: NtfsDialogModel
    @State private var myself: NtfsOwnerChoice?
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        VStack(spacing: 0) {
            VStack(spacing: 2) {
                Text(t("Owner")).font(.headline).accessibilityAddTraits(.isHeader)
                Text(t("Select a User or Group")).foregroundStyle(.secondary)
            }
            .padding(.top, 14)
            Form {
                Section {
                    choice(myself ?? NtfsOwnerChoice(label: t("Myself"), subtitle: t("Searching…"), sid: nil))
                    choice(model.security.administrators())
                }
                Section(t("Another Account or Group")) {
                    PrincipalPicker(
                        prompt: t("Name or logon name of the account or group"),
                        hint: t("Search for the account or group that becomes the owner"),
                        action: t("Choose"),
                        search: { await model.security.search(text: $0) },
                        chosen: { element in
                            model.setOwner(element)
                            dismiss()
                        })
                }
                .accessibilityLabel(t("Groups and accounts found"))
            }
            .formStyle(.grouped)
            Divider()
            HStack {
                Spacer()
                Button(t("Cancel"), role: .cancel) { dismiss() }
                    .keyboardShortcut(.cancelAction)
            }
            .padding(16)
        }
        .frame(width: 520)
        .frame(minHeight: 420, idealHeight: 520)
        .task { myself = await model.security.myself() }
    }

    private func choice(_ choice: NtfsOwnerChoice) -> some View {
        HStack {
            VStack(alignment: .leading, spacing: 2) {
                Text(choice.label)
                Text(choice.subtitle).font(.caption).foregroundStyle(.secondary)
            }
            .accessibilityElement(children: .combine)
            Spacer()
            Button(t("Choose")) {
                guard let sid = choice.sid else { return }
                model.setOwner(sid: sid)
                dismiss()
            }
            .disabled(choice.sid == nil)
        }
    }
}
