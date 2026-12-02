// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 René Onier

// The « Shares » window of a domain: the file server chosen (from the servers of the
// directory and of the profile, or typed), the table of its shared folders, the
// administrative and special shares apart. A share opens its folders and their NTFS
// permissions in a window of its own; its effective access, its permissions, its dialog and
// its deletion open as sheets or go to the preview. Opened from the domain window (Window
// menu, toolbar); it shares its connection and closes with it.

import CalindaBridge
import SwiftUI

/// The window, found by the name of its domain; empty if the domain window is gone.
struct SharesWindowView: View {
    let domain: String
    @State private var model: SharesModel?

    var body: some View {
        Group {
            if let model {
                SharesView(model: model)
            } else {
                ContentUnavailableView(t("No domain open"), systemImage: "folder")
            }
        }
        .frame(minWidth: 720, minHeight: 440)
        .onAppear {
            guard model == nil, let opened = OpenDomains.model(of: domain) else { return }
            model = SharesModel(domain: opened.domain, info: opened.info)
        }
        .onDisappear { model?.close() }
    }
}

struct SharesView: View {
    @Bindable var model: SharesModel
    @Environment(\.openWindow) private var openWindow

    var body: some View {
        content
            .safeAreaInset(edge: .top, spacing: 0) { serverBar }
            .safeAreaInset(edge: .bottom, spacing: 0) { statusBar }
            .navigationTitle(t("Shares"))
            .navigationSubtitle(model.list?.server ?? model.domainName)
            .toolbar { toolbar }
            .doorSheet(item: $model.sheet, over: model.door) { sheet in
                switch sheet {
                case .form(let dialog): ShareFormSheet(model: dialog)
                case .permissions(let rights): ShareRightsSheet(model: rights)
                case .access(let access): AccessSheet(model: access) { model.sheet = nil }
                }
            }
            .writeDoor(model.door)
            .focusedSceneValue(\.sharesModel, model)
            // A write of the domain (an « Undo » included) may have changed the shares.
            .onReceive(NotificationCenter.default.publisher(for: .calindaObjectsWritten)) { note in
                if note.object as? String == model.door.key { model.refresh() }
            }
    }

    // --- The server ------------------------------------------------------------------------

    private var serverBar: some View {
        HStack(spacing: 8) {
            Text(t("File server")).foregroundStyle(.secondary)
            TextField(t("File server (fs1.example.com)"), text: $model.serverText)
                .textFieldStyle(.roundedBorder)
                .autocorrectionDisabled()
                .onSubmit { model.open() }
                .help(
                    t(
                        "A server of the domain, from the list or typed by its DNS name. Its shares are read through the Server service, over the encrypted SMB session of your ticket."
                    ))
                .frame(maxWidth: 360)
            Menu {
                if model.servers.isEmpty {
                    Text(t("No file server known yet: type its name."))
                }
                ForEach(model.servers, id: \.name) { server in
                    Button {
                        model.open(server.name)
                    } label: {
                        Text(server.name)
                        if !server.about.isEmpty { Text(server.about) }
                    }
                }
            } label: {
                Label(t("Known file servers"), systemImage: "server.rack")
            }
            .fixedSize()
            .help(t("Known file servers"))
            Button(t("Open")) { model.open() }
                .help(t("Lists the shares of this server"))
                .disabled(model.serverText.trimmingCharacters(in: .whitespaces).isEmpty)
            Spacer()
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 8)
        .background(.bar)
        .overlay(alignment: .bottom) { Divider() }
        .accessibilityElement(children: .contain)
        .accessibilityLabel(t("Choose a File Server"))
    }

    // --- The shares ------------------------------------------------------------------------

    @ViewBuilder private var content: some View {
        switch model.phase {
        case .empty:
            ContentUnavailableView {
                Label(t("Choose a File Server"), systemImage: "server.rack")
            } description: {
                Text(
                    t(
                        "A server of the domain, from the list or typed by its DNS name. Its shares are read through the Server service, over the encrypted SMB session of your ticket."
                    ))
            }
        case .loading where model.list == nil:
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
                Button(t("Try Again"), action: model.refresh)
            }
        case .loading, .ready:
            if let list = model.list { shares(list) }
        }
    }

    private func shares(_ list: ShareList) -> some View {
        VStack(alignment: .leading, spacing: 0) {
            if !list.note.isEmpty {
                Label(list.note, systemImage: "info.circle")
                    .foregroundStyle(.secondary)
                    .padding(.horizontal, 12)
                    .padding(.vertical, 6)
            }
            Table(list.shares, selection: $model.selection) {
                TableColumn(t("Share name")) { share in
                    Label(share.name, systemImage: "folder")
                        .accessibilityLabel(share.name)
                }
                .width(min: 120, ideal: 180, max: 320)
                TableColumn(t("Description")) { share in
                    Text(share.subtitle)
                        .foregroundStyle(.secondary)
                        .lineLimit(nil)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
            .accessibilityLabel(t("Shared folders"))
            .contextMenu(forSelectionType: String.self) { names in
                if let name = names.first, let share = list.shares.first(where: { $0.name == name }) {
                    ShareButtons(model: model, share: share)
                }
            } primaryAction: { names in
                guard let name = names.first,
                    let share = list.shares.first(where: { $0.name == name })
                else { return }
                if share.modifiable {
                    model.edit(share.name)
                } else {
                    openFolders(share.name)
                }
            }
            .overlay {
                if list.shares.isEmpty {
                    ContentUnavailableView(t("No shared folder on this server."), systemImage: "folder")
                }
            }
            if !list.special.isEmpty {
                DisclosureGroup {
                    VStack(alignment: .leading, spacing: 6) {
                        ForEach(list.special, id: \.name) { share in
                            VStack(alignment: .leading, spacing: 1) {
                                Text(share.name)
                                Text(share.subtitle).font(.caption).foregroundStyle(.secondary)
                            }
                            .accessibilityElement(children: .combine)
                        }
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(.top, 4)
                } label: {
                    VStack(alignment: .leading, spacing: 1) {
                        Text(t("Administrative and special shares"))
                        Text(t("Created by the server itself (C$, ADMIN$, IPC$, printers…)"))
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                }
                .padding(12)
            }
        }
    }

    private func openFolders(_ name: String) {
        guard let server = model.list?.server else { return }
        openWindow(
            id: ShareScenes.folders,
            value: FoldersTarget(domain: model.domainName, server: server, share: name))
    }

    private var statusBar: some View {
        HStack(spacing: 8) {
            if model.reading { ProgressView().controlSize(.small) }
            Spacer()
            Text(model.access)
        }
        .font(.callout)
        .foregroundStyle(.secondary)
        .lineLimit(1)
        .padding(.horizontal, 12)
        .frame(height: 26)
        .frame(maxWidth: .infinity)
        .background(.bar)
        .overlay(alignment: .top) { Divider() }
    }

    // --- Toolbar ---------------------------------------------------------------------------

    @ToolbarContentBuilder private var toolbar: some ToolbarContent {
        ToolbarItemGroup(placement: .primaryAction) {
            Button(t("New Share"), systemImage: "plus", action: model.newShare)
                .help(t("New Share"))
                .disabled(!(model.list?.canCreate ?? false))
            Button(t("Folders and NTFS Permissions"), systemImage: "folder") {
                if let share = model.chosen { openFolders(share.name) }
            }
            .help(t("Folders and NTFS Permissions"))
            .disabled(model.chosen == nil)
            Button(t("Refresh"), systemImage: "arrow.clockwise", action: model.refresh)
                .help(t("Refresh"))
                .disabled(model.list == nil && !isFailed)
        }
    }

    private var isFailed: Bool {
        if case .failed = model.phase { return true }
        return false
    }
}

/// The gestures of a share, as menu entries: the contextual menu of the table and the menu
/// « Shares » of the menu bar.
struct ShareButtons: View {
    let model: SharesModel
    let share: ShareItem
    @Environment(\.openWindow) private var openWindow

    var body: some View {
        Button(t("Folders and NTFS Permissions")) {
            guard let server = model.list?.server else { return }
            openWindow(
                id: ShareScenes.folders,
                value: FoldersTarget(domain: model.domainName, server: server, share: share.name))
        }
        .accessibilityLabel(share.foldersLabel)
        Button(t("Effective Access…")) { model.effectiveAccess(share.name) }
            .accessibilityLabel(share.accessLabel)
        Divider()
        Button(t("Permissions")) { model.permissions(share.name) }
            .accessibilityLabel(share.permissionsLabel)
            .disabled(!share.modifiable)
        Button(t("Edit…")) { model.edit(share.name) }
            .accessibilityLabel(share.editLabel)
            .disabled(!share.modifiable)
        Button(t("Delete…"), role: .destructive) { model.delete(share.name) }
            .accessibilityLabel(share.deleteLabel)
            .disabled(!share.modifiable)
    }
}

// --- Search of a group or an account ---------------------------------------------------------

/// A group or an account searched by its name, as rows of a section: the field, the results,
/// what the search counted. The search is the bridge's (`PrincipalSearch`).
struct PrincipalPicker: View {
    let prompt: String
    /// The accessible hint of the field.
    let hint: String
    /// What choosing a result does (« Add », « Choose »).
    let action: String
    let search: @MainActor (String) async -> Candidates?
    let chosen: @MainActor (Element) -> Void

    @State private var query = ""
    @State private var found: Candidates?

    var body: some View {
        TextField(prompt, text: $query)
            .autocorrectionDisabled()
            .accessibilityHint(hint)
            .help(hint)
            .task(id: query) {
                try? await Task.sleep(for: .milliseconds(250))
                guard !Task.isCancelled else { return }
                let typed = query
                guard let answer = await search(typed) else { return }
                found = typed.trimmingCharacters(in: .whitespaces).isEmpty ? nil : answer
            }
        if let found {
            ForEach(found.results, id: \.dn) { element in
                Button {
                    query = ""
                    self.found = nil
                    chosen(element)
                } label: {
                    HStack {
                        Label(element.title, systemImage: element.icon.symbol)
                        Text(element.subtitle)
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                            .truncationMode(.middle)
                        Spacer()
                        Image(systemName: "plus.circle").accessibilityHidden(true)
                    }
                    .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .help(action)
                .accessibilityLabel("\(element.title), \(element.subtitle)")
                .accessibilityHint(action)
            }
            if let empty = found.empty {
                Text(empty).foregroundStyle(.secondary)
            }
            if let error = found.error {
                FormMessage(text: error)
            }
            if !found.count.isEmpty {
                Text(found.count).font(.callout).foregroundStyle(.secondary)
            }
        }
    }
}

/// The buttons at the bottom of a dialog that writes: « Cancel », and « Continue… ».
struct DialogButtons: View {
    var busy = false
    let enabled: Bool
    var confirm = t("Continue…")
    let cancel: () -> Void
    let submit: () -> Void

    var body: some View {
        HStack {
            if busy { ProgressView().controlSize(.small) }
            Spacer()
            Button(t("Cancel"), role: .cancel, action: cancel)
                .keyboardShortcut(.cancelAction)
            Button(confirm, action: submit)
                .keyboardShortcut(.defaultAction)
                .disabled(!enabled || busy)
        }
        .padding(16)
    }
}

// --- The dialog of a share -------------------------------------------------------------------

struct ShareFormSheet: View {
    @Bindable var model: ShareDialogModel

    var body: some View {
        VStack(spacing: 0) {
            VStack(spacing: 2) {
                Text(t("Share")).font(.headline).accessibilityAddTraits(.isHeader)
                Text(model.shown.subtitle).foregroundStyle(.secondary).textSelection(.enabled)
            }
            .padding(.top, 14)
            Form {
                Section {
                    TextField(t("Share name"), text: $model.name)
                        .autocorrectionDisabled()
                        .disabled(!model.shown.new)
                        .help(model.shown.renameNote ?? "")
                    TextField(t("Folder on the server"), text: $model.path)
                        .autocorrectionDisabled()
                        .help(
                            t(
                                "The local path of the folder on the server (C:\\Shares\\Common, or the one Samba gives, C:\\srv\\shares\\Common). The folder must exist: Calinda does not create it."
                            ))
                    TextField(t("Comment"), text: $model.remark)
                }
                Section {
                    Toggle(t("Limit the number of connections"), isOn: $model.limited)
                    if model.limited {
                        Stepper(value: $model.limit, in: 1...16_777_216) {
                            LabeledContent(t("Simultaneous connections")) {
                                TextField(
                                    t("Simultaneous connections"), value: $model.limit, format: .number
                                )
                                .labelsHidden()
                                .frame(width: 90)
                                .multilineTextAlignment(.trailing)
                            }
                        }
                    }
                    Picker(t("Offline availability"), selection: $model.caching) {
                        ForEach(Array(model.shown.cachingChoices.enumerated()), id: \.offset) { index, text in
                            Text(text).tag(UInt32(index))
                        }
                    }
                    Toggle(isOn: $model.abe) {
                        Text(t("Access-based enumeration"))
                        Text(model.shown.enumerationNote ?? t("A user sees only the files and folders they may read."))
                    }
                } header: {
                    Text(t("Options"))
                } footer: {
                    if let note = model.shown.optionsNote {
                        Text(note).font(.callout).foregroundStyle(.secondary)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                }
                Section(t("Permissions of the share")) {
                    VStack(alignment: .leading, spacing: 2) {
                        Text(model.shown.permissionsTitle)
                        Text(model.shown.permissionsSubtitle)
                            .font(.callout).foregroundStyle(.secondary)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                    .accessibilityElement(children: .combine)
                }
                if !model.check.problems.isEmpty {
                    Section { FormMessage(text: model.check.problems) }
                }
            }
            .formStyle(.grouped)
            Divider()
            DialogButtons(enabled: model.check.canContinue, cancel: model.cancel, submit: model.submit)
        }
        .frame(width: 560)
        .frame(minHeight: 520, idealHeight: 640)
        .writeDoor(model.door)
    }
}

// --- The permissions of a share ----------------------------------------------------------------

struct ShareRightsSheet: View {
    let model: ShareRightsModel

    var body: some View {
        VStack(spacing: 0) {
            VStack(spacing: 2) {
                Text(t("Share Permissions")).font(.headline).accessibilityAddTraits(.isHeader)
                Text(model.state.unc).foregroundStyle(.secondary).textSelection(.enabled)
            }
            .padding(.top, 14)
            Form {
                Section {
                    ForEach(Array(model.state.rows.enumerated()), id: \.offset) { row, entry in
                        HStack(alignment: .firstTextBaseline) {
                            VStack(alignment: .leading, spacing: 2) {
                                Text(entry.name)
                                Text(entry.sid).font(.caption).foregroundStyle(.secondary)
                            }
                            .frame(maxWidth: .infinity, alignment: .leading)
                            ForEach(entry.levels, id: \.deny) { level in
                                Picker(level.label, selection: Binding(
                                    get: { Int(level.selected) },
                                    set: { model.setLevel(row, deny: level.deny, choice: $0) })
                                ) {
                                    ForEach(Array(level.choices.enumerated()), id: \.offset) { index, text in
                                        Text(text).tag(index)
                                    }
                                }
                                .fixedSize()
                                .accessibilityLabel(level.accessible)
                            }
                            Button {
                                model.remove(row)
                            } label: {
                                Image(systemName: "minus.circle")
                            }
                            .buttonStyle(.borderless)
                            .help(t("Remove"))
                            .accessibilityLabel(entry.removeLabel)
                        }
                    }
                    if model.state.nobody {
                        Label(t("Nobody: the share refuses every access."), systemImage: "exclamationmark.triangle")
                            .foregroundStyle(.orange)
                    }
                } header: {
                    Text(t("Groups and accounts of the share"))
                } footer: {
                    Text(
                        t(
                            "A permission denied wins over one allowed. The NTFS permissions of the folder apply too: the access granted is the most restrictive of both."
                        )
                    )
                    .font(.callout).foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
                }
                Section(t("Groups and accounts")) {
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
                        search: { await model.permissions.search(text: $0) },
                        chosen: { model.add($0) })
                }
                .accessibilityLabel(t("Groups and accounts found"))
                if let problem = model.state.problem {
                    Section { Text(problem).foregroundStyle(.secondary) }
                }
            }
            .formStyle(.grouped)
            Divider()
            DialogButtons(enabled: model.state.canContinue, cancel: model.cancel, submit: model.submit)
        }
        .frame(width: 640)
        .frame(minHeight: 480, idealHeight: 600)
        .writeDoor(model.door)
    }
}

// --- Effective access ----------------------------------------------------------------------------

struct AccessSheet: View {
    let model: AccessModel
    let close: () -> Void

    var body: some View {
        VStack(spacing: 0) {
            VStack(spacing: 2) {
                Text(t("Effective Access")).font(.headline).accessibilityAddTraits(.isHeader)
                Text(model.unc).foregroundStyle(.secondary).textSelection(.enabled)
            }
            .padding(.top, 14)
            Form {
                Section {
                    if let principal = model.principal {
                        VStack(alignment: .leading, spacing: 2) {
                            Text(principal.name)
                            Text(principal.dn).font(.caption).foregroundStyle(.secondary)
                                .textSelection(.enabled)
                        }
                        .accessibilityElement(children: .combine)
                    } else {
                        Text(t("No account or group chosen")).foregroundStyle(.secondary)
                    }
                    PrincipalPicker(
                        prompt: t("Name or logon name of the account or group"),
                        hint: t("Search for the account or group"),
                        action: t("Choose"),
                        search: { await model.access.search(text: $0) },
                        chosen: { model.choose($0) })
                } header: {
                    Text(t("Account or Group"))
                } footer: {
                    Text(
                        t(
                            "The access is computed as the server would: the share permissions, the NTFS permissions, the groups of the directory and the local groups of the server."
                        )
                    )
                    .font(.callout).foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
                }
                .accessibilityLabel(t("Accounts and groups found"))
                result
            }
            .formStyle(.grouped)
            Divider()
            HStack {
                Spacer()
                Button(t("Close")) {
                    model.close()
                    close()
                }
                .keyboardShortcut(.defaultAction)
            }
            .padding(16)
        }
        .frame(width: 640)
        .frame(minHeight: 520, idealHeight: 680)
    }

    @ViewBuilder private var result: some View {
        if model.reading {
            Section {
                HStack {
                    ProgressView().controlSize(.small)
                    Text(model.access.readingText())
                }
            }
        } else if let result = model.result {
            switch result {
            case .shown(_, _, let summary, let groupNote, let rights, let notes, let identities, _):
                Section {
                    Text(summary).font(.headline).textSelection(.enabled)
                    if !groupNote.isEmpty { Text(groupNote).foregroundStyle(.secondary) }
                    if !notes.isEmpty {
                        Label(notes, systemImage: "info.circle")
                            .foregroundStyle(.secondary)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                }
                Section(t("Rights of the account")) {
                    ForEach(Array(rights.enumerated()), id: \.offset) { _, right in
                        HStack(alignment: .firstTextBaseline, spacing: 8) {
                            Image(systemName: right.granted ? "checkmark.circle.fill" : "xmark.circle")
                                .foregroundStyle(right.granted ? .green : .red)
                                .accessibilityLabel(right.mark)
                            VStack(alignment: .leading, spacing: 2) {
                                Text(right.name)
                                Text(right.subtitle).font(.caption).foregroundStyle(.secondary)
                                    .fixedSize(horizontal: false, vertical: true)
                            }
                        }
                        .accessibilityElement(children: .combine)
                    }
                }
                Section(t("Identities taken into account")) {
                    Text(identities).font(.callout).textSelection(.enabled)
                }
            case .failed(_, _, let text):
                Section { FormMessage(text: text) }
            case .stale:
                EmptyView()
            }
        }
    }
}

// --- Commands --------------------------------------------------------------------------------

/// The command that opens the « Shares » window of the domain in front, and the menu of the
/// gestures of the share chosen in the « Shares » window in front.
struct SharesCommands: Commands {
    @FocusedValue(\.openDomain) private var domain
    @FocusedValue(\.sharesModel) private var model
    @Environment(\.openWindow) private var openWindow

    var body: some Commands {
        CommandGroup(before: .windowList) {
            Button(t("Shares")) {
                if let domain { openWindow(id: ShareScenes.shares, value: domain) }
            }
            .keyboardShortcut("s", modifiers: [.command, .option])
            .disabled(domain == nil)
        }
        // Only while a « Shares » window is in front (rule in `AccountCommands`).
        if let model {
            CommandMenu(t("Shares")) {
                Button(t("New Share")) { model.newShare() }
                    .keyboardShortcut("n")
                    .disabled(!(model.list?.canCreate ?? false))
                Button(t("Read Again")) { model.refresh() }
                    .keyboardShortcut("r")
                Divider()
                if let share = model.chosen {
                    ShareButtons(model: model, share: share)
                }
            }
        }
    }
}
