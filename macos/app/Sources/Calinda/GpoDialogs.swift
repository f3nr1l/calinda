// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 René Onier

// The dialogs of the « Group Policy » window, as sheets: the name of a GPO (new, renamed),
// the GPO to link, the security filtering, the backup and the restoration, and the details
// of the comparison of the SYSVOL. Each one only gathers a choice; what it accepts and what
// it means is said by the bridge, which then prepares the write for the preview.

import CalindaBridge
import SwiftUI
import UniformTypeIdentifiers

struct GpoSheetView: View {
    let model: GpoModel
    let sheet: GpoSheet

    var body: some View {
        switch sheet {
        case .create:
            GpoNameSheet(
                title: t("New GPO"),
                explanation: t(
                    "An empty GPO, as the GPMC creates it: the directory object, its folder in the SYSVOL of the PDC emulator (Machine, User, GPT.INI) and their permissions. It is not linked anywhere."
                ),
                initial: "",
                confirm: t("Continue")
            ) { name in
                model.perform(.create(name: name))
            }
        case .rename(let name):
            GpoNameSheet(title: t("Rename"), explanation: nil, initial: name, confirm: t("Rename")) {
                model.perform(.rename(name: $0))
            }
        case .link(let choice):
            GpoLinkSheet(model: model, choice: choice)
        case .filtering(let filtering):
            GpoFilteringSheet(model: model, filtering: filtering)
        case .backUp(let name):
            GpoBackupSheet(model: model, gpoName: name)
        case .restore:
            GpoRestoreSheet(model: model)
        case .comparison(let comparison):
            GpoComparisonSheet(comparison: comparison)
        }
    }
}

/// The buttons at the bottom of a dialog: « Cancel », and the one that continues.
private struct SheetButtons: View {
    let confirm: String
    let enabled: Bool
    let action: () -> Void
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        HStack {
            Spacer()
            Button(t("Cancel"), role: .cancel) { dismiss() }
                .keyboardShortcut(.cancelAction)
            Button(confirm) {
                dismiss()
                action()
            }
            .keyboardShortcut(.defaultAction)
            .disabled(!enabled)
        }
    }
}

// --- Name of a GPO -------------------------------------------------------------------------

private struct GpoNameSheet: View {
    let title: String
    let explanation: String?
    let initial: String
    let confirm: String
    let chosen: (String) -> Void
    @State private var name = ""
    @FocusState private var focused: Bool

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text(title).font(.title2.bold())
            if let explanation {
                Text(explanation).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            }
            TextField(t("GPO name"), text: $name)
                .textFieldStyle(.roundedBorder)
                .focused($focused)
                .onSubmit { if gpoNameAccepted(text: name) { submit() } }
            SheetButtons(confirm: confirm, enabled: gpoNameAccepted(text: name) && name != initial) {
                chosen(name)
            }
        }
        .padding(20)
        .frame(width: 440)
        .onAppear {
            name = initial
            focused = true
        }
    }

    @Environment(\.dismiss) private var dismiss

    private func submit() {
        guard name != initial else { return }
        dismiss()
        chosen(name)
    }
}

// --- Link a GPO ----------------------------------------------------------------------------

private struct GpoLinkSheet: View {
    let model: GpoModel
    let choice: GpoLinkChoice
    @State private var filter = ""
    @State private var selection: UInt32?
    @State private var enforced = false

    var body: some View {
        let rows = choice.rows(filter: filter)
        VStack(alignment: .leading, spacing: 10) {
            Text(t("Link a GPO")).font(.title2.bold())
            Text(choice.container()).foregroundStyle(.secondary).textSelection(.enabled)
            Text(t("GPO to link")).font(.headline)
            Text(t("The new link takes the last position (the lowest precedence); move it up afterwards if needed."))
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
            TextField(t("Filter by name"), text: $filter)
                .textFieldStyle(.roundedBorder)
                .accessibilityLabel(t("Filter GPOs by name"))
            List(rows, id: \.index, selection: $selection) { row in
                VStack(alignment: .leading, spacing: 2) {
                    Text(row.title)
                    Text(row.subtitle).font(.caption).foregroundStyle(.secondary)
                }
                .accessibilityElement(children: .combine)
            }
            .frame(minHeight: 200)
            .accessibilityLabel(t("GPOs of the domain"))
            Toggle(isOn: $enforced) {
                VStack(alignment: .leading, spacing: 2) {
                    Text(t("Enforced link"))
                    Text(t("“Enforced”: overrides blocked inheritance and takes precedence over the GPOs of lower containers"))
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }
            SheetButtons(confirm: t("Continue"), enabled: selection.map { s in rows.contains { $0.index == s } } ?? false) {
                guard let index = selection else { return }
                let enforced = enforced
                Task {
                    model.handle(
                        await model.window.prepareLink(choice: choice, index: index, enforced: enforced))
                }
            }
        }
        .padding(20)
        .frame(width: 520, height: 520)
        .onAppear { selection = choice.rows(filter: "").first?.index }
        .onChange(of: filter) {
            // The first row kept is chosen, as the GTK dialog does.
            let kept = choice.rows(filter: filter)
            if !kept.contains(where: { $0.index == selection }) { selection = kept.first?.index }
        }
    }
}

// --- Security filtering --------------------------------------------------------------------

private struct GpoFilteringSheet: View {
    let model: GpoModel
    let filtering: GpoFiltering
    @State private var state: GpoFilteringState?
    @State private var text = ""
    @State private var candidates: GpoCandidates?
    @State private var searching = false

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text(t("Security Filtering")).font(.title2.bold())
            Text(filtering.gpoName()).foregroundStyle(.secondary)
            Form {
                Section {
                    if let state {
                        ForEach(state.present, id: \.index) { principal in
                            Toggle(
                                isOn: Binding(
                                    get: { principal.kept },
                                    set: { self.state = filtering.setKept(index: principal.index, kept: $0) })
                            ) {
                                VStack(alignment: .leading, spacing: 2) {
                                    Text(principal.name)
                                    Text(principal.subtitle).font(.caption).foregroundStyle(.secondary)
                                }
                            }
                        }
                        if let nobody = state.nobody {
                            GpoLines(lines: [nobody])
                        }
                    }
                } header: {
                    Text(t("The GPO applies to"))
                } footer: {
                    Text(t("Uncheck to remove. Like the GPMC: Read and the “Apply group policy” right, on the object and on each item of its SYSVOL folder."))
                        .foregroundStyle(.secondary)
                }
                .accessibilityLabel(t("Accounts and groups the GPO applies to"))

                Section(t("Add a group or an account")) {
                    HStack {
                        TextField(t("Name or logon name of the group or account"), text: $text)
                            .onSubmit(search)
                        Button(action: search) {
                            Image(systemName: "magnifyingglass")
                        }
                        .accessibilityLabel(t("Search for the group or account to add"))
                        .help(t("Search for the group or account to add"))
                    }
                    if searching {
                        HStack { ProgressView().controlSize(.small); Text(t("Searching…")) }
                    } else if let candidates {
                        ForEach(candidates.results, id: \.dn) { found in
                            Button {
                                add(found.dn)
                            } label: {
                                HStack {
                                    Label(found.title, systemImage: found.icon.symbol)
                                    Text(found.subtitle).foregroundStyle(.secondary)
                                    Spacer()
                                    Image(systemName: "plus.circle")
                                }
                                .contentShape(Rectangle())
                            }
                            .buttonStyle(.plain)
                            .help(t("Add to the filtering"))
                            .accessibilityLabel("\(found.title), \(found.subtitle)")
                        }
                        if !candidates.count.isEmpty {
                            Text(candidates.count).font(.callout).foregroundStyle(.secondary)
                        }
                    }
                }
                .accessibilityLabel(t("Groups and accounts found"))

                if let additions = state?.additions, !additions.isEmpty {
                    Section(t("Will be added")) {
                        ForEach(additions, id: \.index) { addition in
                            HStack {
                                Text(addition.name)
                                Spacer()
                                Button {
                                    state = filtering.removeAddition(index: addition.index)
                                } label: {
                                    Image(systemName: "minus.circle")
                                }
                                .buttonStyle(.borderless)
                                .help(t("Do not add"))
                                .accessibilityLabel(addition.removeLabel)
                            }
                        }
                    }
                    .accessibilityLabel(t("Groups and accounts to add"))
                }
            }
            .formStyle(.grouped)
            SheetButtons(confirm: t("Continue"), enabled: state?.canContinue ?? false) {
                Task { model.handle(await model.window.prepareFiltering(filtering: filtering)) }
            }
        }
        .padding(20)
        .frame(width: 560, height: 600)
        .onAppear { state = filtering.state() }
    }

    private func search() {
        let typed = text
        searching = true
        Task {
            // None: a later search overtook this one; it will answer.
            guard let found = await filtering.search(text: typed) else { return }
            candidates = found
            searching = false
        }
    }

    private func add(_ dn: String) {
        Task {
            switch await filtering.add(dn: dn) {
            case .state(let shown):
                state = shown
                text = ""
                candidates = nil
            case .failed(let message):
                model.door.alert = .message(message)
            case .nothing:
                break
            }
        }
    }
}

// --- Backup --------------------------------------------------------------------------------

/// A folder typed, with « Choose the folder » (the panel of the system).
private struct FolderField: View {
    @Binding var folder: String
    @State private var choosing = false

    var body: some View {
        HStack {
            TextField(t("Backup folder"), text: $folder)
                .textFieldStyle(.roundedBorder)
            Button(t("Choose the folder")) { choosing = true }
        }
        .fileImporter(isPresented: $choosing, allowedContentTypes: [.folder]) { result in
            if case .success(let url) = result { folder = url.path }
        }
    }
}

private struct GpoBackupSheet: View {
    let model: GpoModel
    let gpoName: String
    @State private var folder = gpoDefaultBackupFolder()
    @State private var running = false
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text(t("Back Up the GPO")).font(.title2.bold())
            Text(gpoName).foregroundStyle(.secondary)
            Text(t("A dated archive: the directory object (attributes, permissions, child objects) and its whole SYSVOL folder, files and permissions included, read on the PDC emulator. The format is described in ADR 0012."))
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
            FolderField(folder: $folder)
                .disabled(running)
            HStack {
                if running {
                    ProgressView().controlSize(.small)
                    Text(t("Backup in progress"))
                }
                Spacer()
                Button(t("Cancel"), role: .cancel) { dismiss() }
                    .keyboardShortcut(.cancelAction)
                    .disabled(running)
                Button(t("Back Up")) {
                    running = true
                    let folder = folder
                    Task {
                        // The archive is written in the folder, created if needed by the core.
                        let outcome = await model.window.backUp(folder: folder)
                        running = false
                        dismiss()
                        model.backedUp(outcome)
                    }
                }
                .keyboardShortcut(.defaultAction)
                .disabled(running || !gpoBackupFolderAccepted(text: folder))
            }
        }
        .padding(20)
        .frame(width: 520)
        .interactiveDismissDisabled(running)
    }
}

// --- Restoration ---------------------------------------------------------------------------

private struct GpoRestoreSheet: View {
    let model: GpoModel
    @State private var restore = GpoRestore()
    @State private var folder = gpoDefaultBackupFolder()
    @State private var archives: GpoArchives?
    @State private var selection: UInt32?
    @State private var archive: GpoArchive = .none
    @State private var copy = false
    @State private var copyName = ""

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text(t("Restore a GPO")).font(.title2.bold())
            Form {
                Section(t("Backup")) {
                    FolderField(folder: $folder)
                    List(archives?.rows ?? [], id: \.index, selection: $selection) { row in
                        VStack(alignment: .leading, spacing: 2) {
                            Text(row.title)
                            Text(row.subtitle).font(.caption).foregroundStyle(.secondary)
                        }
                        .accessibilityElement(children: .combine)
                    }
                    .frame(minHeight: 120)
                    .accessibilityLabel(t("Backup archives"))
                    if let archives {
                        Text(archives.state).font(.callout).foregroundStyle(.secondary)
                    }
                }
                if case .read(let summary, _) = archive {
                    Section(t("Contents")) {
                        GpoLines(lines: summary)
                    }
                    .accessibilityLabel(t("Backup contents"))
                    Section(t("Restore")) {
                        Picker(t("Restore"), selection: $copy) {
                            VStack(alignment: .leading) {
                                Text(t("As is, under its GUID"))
                                Text(t("Recreates the GPO if it was deleted, otherwise brings it back to this state (files, permissions, attributes); its version is raised above the current one so that computers apply it again"))
                                    .font(.caption).foregroundStyle(.secondary)
                            }
                            .tag(false)
                            VStack(alignment: .leading) {
                                Text(t("As a copy, under a new GUID"))
                                Text(t("A new GPO, not linked, with the contents and the filtering of the backup"))
                                    .font(.caption).foregroundStyle(.secondary)
                            }
                            .tag(true)
                        }
                        .pickerStyle(.radioGroup)
                        .labelsHidden()
                        if copy {
                            TextField(t("Name of the copy"), text: $copyName)
                        }
                    }
                }
            }
            .formStyle(.grouped)
            SheetButtons(confirm: t("Continue"), enabled: restore.ready(copy: copy, name: copyName)) {
                let (copy, name) = (copy, copyName)
                Task {
                    model.handle(
                        await model.window.prepareRestoration(restore: restore, copy: copy, name: name))
                }
            }
        }
        .padding(20)
        .frame(width: 600, height: 640)
        .task(id: folder) {
            // Read again a moment after the last key typed.
            try? await Task.sleep(for: .milliseconds(250))
            guard !Task.isCancelled else { return }
            selection = nil
            archive = .none
            archives = await restore.readFolder(folder: folder)
        }
        .onChange(of: selection) {
            let index = selection
            Task {
                let read = await restore.choose(index: index)
                guard index == selection else { return }
                archive = read
                switch read {
                case .read(_, let name): copyName = name
                case .unreadable(let message): model.door.alert = .message(message)
                case .none: break
                }
            }
        }
    }
}

// --- Comparison of the SYSVOL --------------------------------------------------------------

private struct GpoComparisonSheet: View {
    let comparison: GpoComparison
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text(comparison.title).font(.title2.bold())
            Text(comparison.text).fixedSize(horizontal: false, vertical: true)
            if !comparison.details.isEmpty {
                ScrollView {
                    Text(comparison.details.joined(separator: "\n"))
                        .textSelection(.enabled)
                        .frame(maxWidth: .infinity, alignment: .leading)
                }
                .frame(minHeight: 200)
            }
            HStack {
                Spacer()
                Button(t("Close")) { dismiss() }
                    .keyboardShortcut(.defaultAction)
            }
        }
        .padding(20)
        .frame(width: 560)
    }
}
