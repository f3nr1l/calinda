// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 René Onier

// The « Group Policy » window of a domain: the tree (domain, OUs, linked GPOs, « Group Policy
// Objects », inconsistencies) in the sidebar, the detail of the node chosen on the right
// (links, order, state, security filtering, versions in the directory and in the SYSVOL,
// alerts), the banner of the comparison of the SYSVOL of the DCs. Opened from the domain
// window (Window menu, toolbar); it shares its connection and closes with it. Every write
// goes through the preview of the window (`.writeDoor`).

import CalindaBridge
import SwiftUI

/// The window, found by the name of its domain; empty if the domain window is gone.
struct GpoWindowView: View {
    let domain: String
    @State private var model: GpoModel?

    var body: some View {
        Group {
            if let model {
                GpoView(model: model)
            } else {
                ContentUnavailableView(t("No domain open"), systemImage: "doc.text")
            }
        }
        .frame(minWidth: 780, minHeight: 460)
        .onAppear {
            guard model == nil, let opened = OpenDomains.model(of: domain) else { return }
            model = GpoModel(domain: opened.domain, info: opened.info)
        }
        .onDisappear { model?.close() }
    }
}

struct GpoView: View {
    @Bindable var model: GpoModel

    var body: some View {
        NavigationSplitView {
            sidebar
                .navigationSplitViewColumnWidth(min: 240, ideal: 320)
        } detail: {
            GpoDetailPane(model: model)
                .safeAreaInset(edge: .top, spacing: 0) { banner }
                .safeAreaInset(edge: .bottom, spacing: 0) { statusBar }
        }
        .navigationTitle(t("Group Policy"))
        .navigationSubtitle(model.domain)
        .toolbar { toolbar }
        .doorSheet(item: $model.sheet, over: model.door) { sheet in
            GpoSheetView(model: model, sheet: sheet)
        }
        .writeDoor(model.door)
        .focusedSceneValue(\.gpoModel, model)
    }

    // --- Sidebar -------------------------------------------------------------------------

    @ViewBuilder private var sidebar: some View {
        switch model.phase {
        case .loading:
            VStack(spacing: 8) {
                ProgressView()
                Text(t("Reading…")).foregroundStyle(.secondary)
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
        case .failed(let message, let detail):
            ContentUnavailableView {
                Label(message, systemImage: "exclamationmark.triangle")
            } description: {
                Text(detail)
            } actions: {
                Button(t("Try Again"), action: model.refresh)
            }
        case .ready:
            GpoOutline(model: model)
        }
    }

    // --- Banner and status ---------------------------------------------------------------

    @ViewBuilder private var banner: some View {
        if let banner = model.banner, banner.revealed {
            HStack(spacing: 10) {
                Image(systemName: "exclamationmark.triangle.fill")
                    .foregroundStyle(.orange)
                    .accessibilityHidden(true)
                Text(banner.title)
                    .frame(maxWidth: .infinity, alignment: .leading)
                if banner.details {
                    Button(t("Details"), action: model.showComparison)
                }
            }
            .padding(.horizontal, 14)
            .padding(.vertical, 8)
            .background(.orange.opacity(0.12))
            .overlay(alignment: .bottom) { Divider() }
            .accessibilityElement(children: .contain)
        }
    }

    private var statusBar: some View {
        HStack(spacing: 8) {
            if model.reading {
                ProgressView().controlSize(.small)
            }
            // The state of the comparison while it is not worth a banner.
            if let banner = model.banner, !banner.revealed {
                Text(banner.title)
            }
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

    // --- Toolbar -------------------------------------------------------------------------

    @ToolbarContentBuilder private var toolbar: some ToolbarContent {
        ToolbarItemGroup(placement: .primaryAction) {
            let actions = model.actions
            Button(t("New GPO"), systemImage: "plus", action: model.create)
                .help(t("New GPO…"))
                .disabled(!(actions?.create ?? false))
            Button(t("Edit the GPO contents"), systemImage: "pencil") { GpoEditor.edit(model) }
                .help(t("Edit the GPO contents"))
                .disabled(!GpoEditor.enabled(actions?.edit ?? false))
            Button(t("Refresh"), systemImage: "arrow.clockwise", action: model.refresh)
                .help(t("Refresh"))
            Menu {
                GpoGestureButtons(model: model)
            } label: {
                Label(t("Group Policy menu"), systemImage: "ellipsis.circle")
            }
            .help(t("Group Policy menu"))
        }
    }
}

/// The gestures of the node chosen, as menu entries: the menu of the toolbar and the menu
/// « Group Policy » of the menu bar.
struct GpoGestureButtons: View {
    let model: GpoModel
    /// The shortcuts are given once, by the menu of the menu bar.
    var shortcuts = false

    private func key(_ key: KeyEquivalent, _ modifiers: EventModifiers = .command) -> KeyboardShortcut? {
        shortcuts ? KeyboardShortcut(key, modifiers: modifiers) : nil
    }

    var body: some View {
        let actions = model.actions
        Button(t("New GPO…"), action: model.create)
            .disabled(!(actions?.create ?? false))
        Button(t("Edit Contents…")) { GpoEditor.edit(model) }
            .disabled(!GpoEditor.enabled(actions?.edit ?? false))
        Button(t("Rename…"), action: model.rename)
            .disabled(!(actions?.rename ?? false))
        Divider()
        Button(t("Link an Existing GPO…"), action: model.link)
            .keyboardShortcut(key("l"))
            .disabled(!(actions?.link ?? false))
        Toggle(
            t("Block Inheritance"),
            isOn: Binding(
                get: { actions?.inheritanceBlocked ?? false },
                set: { model.toggle(.blockInheritance, $0) })
        )
        .keyboardShortcut(key("b"))
        .disabled(!(actions?.toggleInheritance ?? false))
        Divider()
        Toggle(
            t("Link Enabled"),
            isOn: Binding(
                get: { actions?.linkEnabled ?? false },
                set: { model.toggle(.linkEnabled, $0) })
        )
        .disabled(!(actions?.toggleLinkEnabled ?? false))
        Toggle(
            t("Enforced link"),
            isOn: Binding(
                get: { actions?.enforced ?? false },
                set: { model.toggle(.enforced, $0) })
        )
        .keyboardShortcut(key("e"))
        .disabled(!(actions?.toggleEnforced ?? false))
        Button(t("Move Link Up")) { model.perform(.moveLink(change: .up)) }
            .keyboardShortcut(key(.upArrow, .option))
            .disabled(!(actions?.moveUp ?? false))
        Button(t("Move Link Down")) { model.perform(.moveLink(change: .down)) }
            .keyboardShortcut(key(.downArrow, .option))
            .disabled(!(actions?.moveDown ?? false))
        Button(t("Remove the Link")) { model.perform(.moveLink(change: .unlink)) }
            .disabled(!(actions?.unlink ?? false))
        Divider()
        Button(t("Security Settings…")) { GpoEditor.security(model) }
            .disabled(!GpoEditor.enabled(actions?.security ?? false))
        Button(t("Security Filtering…"), action: model.filtering)
            .keyboardShortcut(key("i"))
            .disabled(!(actions?.filtering ?? false))
        Button(t("Align SYSVOL Permissions")) { model.perform(.align) }
            .disabled(!(actions?.align ?? false))
        Divider()
        Button(t("Back Up the GPO…"), action: model.backUp)
            .keyboardShortcut(key("s"))
            .disabled(!(actions?.backUp ?? false))
        Button(t("Restore a GPO…"), action: model.restore)
            .keyboardShortcut(key("o"))
            .disabled(!(actions?.restore ?? false))
        Button(t("Remove Folders Without a GPO From SYSVOL…")) { model.perform(.removeOrphans) }
            .disabled(!(actions?.removeOrphans ?? false))
        Divider()
        Button(t("Delete the GPO…")) { model.perform(.delete) }
            .disabled(!(actions?.delete ?? false))
        Button(t("Delete the Orphaned Folder…")) { model.perform(.deleteOrphan) }
            .disabled(!(actions?.deleteOrphan ?? false))
        Divider()
        Button(t("Compare the DCs' SYSVOL"), action: model.compare)
            .disabled(model.reading)
        Button(t("Refresh"), action: model.refresh)
            .keyboardShortcut(key("r"))
    }
}

// --- Detail --------------------------------------------------------------------------------

/// What the right side shows for the node chosen, as the bridge words it.
private struct GpoDetailPane: View {
    let model: GpoModel

    var body: some View {
        switch model.chosen?.detail {
        case .gpo(let title, let subtitle, let alerts, let state, let versions, let links, let filtering, let details):
            Form {
                header(title, subtitle)
                if !alerts.isEmpty { section(t("Alerts"), alerts) }
                section(t("Status"), state)
                section(t("Versions"), versions)
                section(t("Links"), links)
                section(t("Security Filtering"), filtering)
                section(t("Details"), details)
            }
            .formStyle(.grouped)
        case .list(let title, let subtitle, let group, let description, let rows):
            Form {
                header(title, subtitle)
                Section {
                    GpoLines(lines: rows)
                } header: {
                    Text(group)
                } footer: {
                    Text(description).foregroundStyle(.secondary)
                }
            }
            .formStyle(.grouped)
        case .empty, .unchanged, nil:
            ContentUnavailableView(t("Choose a GPO or a container"), systemImage: "doc.text")
        }
    }

    private func header(_ title: String, _ subtitle: String) -> some View {
        Section {
            VStack(alignment: .leading, spacing: 3) {
                Text(title).font(.title3.weight(.semibold)).textSelection(.enabled)
                if !subtitle.isEmpty {
                    Text(subtitle).foregroundStyle(.secondary).textSelection(.enabled)
                }
            }
            .accessibilityElement(children: .combine)
            .accessibilityAddTraits(.isHeader)
        }
    }

    private func section(_ title: String, _ lines: [GpoLine]) -> some View {
        Section(title) {
            GpoLines(lines: lines)
        }
    }
}

/// Rows of the detail: a title, its value under it, the sign of an alert.
struct GpoLines: View {
    let lines: [GpoLine]

    var body: some View {
        ForEach(Array(lines.enumerated()), id: \.offset) { _, line in
            HStack(alignment: .firstTextBaseline, spacing: 8) {
                if line.alert {
                    Image(systemName: "exclamationmark.triangle.fill")
                        .foregroundStyle(.orange)
                        .accessibilityLabel(t("Alert"))
                }
                VStack(alignment: .leading, spacing: 2) {
                    Text(line.title)
                    if !line.value.isEmpty {
                        Text(line.value)
                            .foregroundStyle(.secondary)
                            .textSelection(.enabled)
                    }
                }
                .frame(maxWidth: .infinity, alignment: .leading)
            }
            .accessibilityElement(children: .combine)
        }
    }
}

// --- Scenes and commands -------------------------------------------------------------------

/// The identifier of the scene of the « Group Policy » window, which the domain window opens.
enum GpoScenes {
    static let gpo = "gpo"
}

/// The command that opens the « Group Policy » window of the domain in front, and the menu
/// of the gestures of the « Group Policy » window in front.
struct GpoCommands: Commands {
    @FocusedValue(\.openDomain) private var domain
    @FocusedValue(\.gpoModel) private var model
    @Environment(\.openWindow) private var openWindow

    var body: some Commands {
        CommandGroup(before: .windowList) {
            Button(t("Group Policy")) {
                if let domain { openWindow(id: GpoScenes.gpo, value: domain) }
            }
            .keyboardShortcut("g", modifiers: [.command, .option])
            .disabled(domain == nil)
        }
        // Only while a « Group Policy » window is in front (rule in `AccountCommands`).
        if let model {
            CommandMenu(t("Group Policy")) {
                GpoGestureButtons(model: model, shortcuts: true)
            }
        }
    }
}
