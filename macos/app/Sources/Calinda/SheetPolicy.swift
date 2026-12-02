// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 René Onier

// The « Policy » tab of the sheet of a user or a computer: the resultant policy of the
// GPOs, applied by priority, those not applied and why, the loopback processing; for a user,
// the policy computed again on a computer typed. Read only; the model is the bridge's
// (`ObjectPolicy`).

import CalindaBridge
import SwiftUI

@MainActor
@Observable
final class PolicyModel {
    let policy: ObjectPolicy
    let alertLabel = policyAlertLabel()
    private(set) var view: PolicyShown?
    private(set) var failure: (title: String, detail: String)?
    private(set) var computerEntry = false
    private(set) var loopback = ""
    private(set) var busy = false
    var computer = ""
    private var visible = false

    init(policy: ObjectPolicy) {
        self.policy = policy
    }

    func shown(_ visible: Bool) {
        self.visible = visible
        if visible { load() }
    }

    /// The account was read again: the policy too, when the tab is shown.
    func invalidate() {
        policy.invalidate()
        if visible { load() }
    }

    func reload() {
        policy.invalidate()
        load()
    }

    private func load() {
        busy = true
        Task { [self] in
            let load = await policy.load()
            busy = false
            switch load {
            case .shown(let view, let computerEntry, let loopback, let modePending):
                self.view = view
                failure = nil
                self.computerEntry = computerEntry
                self.loopback = loopback
                if modePending, let mode = await policy.mode() { self.loopback = mode }
            case .failed(let title, let detail):
                failure = (title, detail)
            case .unchanged:
                break
            }
        }
    }

    /// The computer typed validated.
    func compute() {
        let typed = computer
        if let computing = policy.computing(typed: typed) { loopback = computing }
        busy = true
        Task { [self] in
            let answer = await policy.loopback(typed: typed)
            busy = false
            guard let answer else { return }
            if let view = answer.view { self.view = view }
            loopback = answer.loopback
        }
    }
}

struct PolicyTabView: View {
    @Bindable var model: PolicyModel

    var body: some View {
        VStack(spacing: 8) {
            HStack {
                Text(model.view?.title ?? t("Resultant Policy")).font(.headline)
                Spacer()
                if model.busy { ProgressView().controlSize(.small) }
                Button(action: model.reload) {
                    Label(t("Recalculate"), systemImage: "arrow.clockwise")
                }
                .help(t("Recalculate the policy"))
            }
            if let failure = model.failure {
                ContentUnavailableView(
                    failure.title, systemImage: "exclamationmark.triangle",
                    description: Text(failure.detail))
            } else if let view = model.view {
                Form {
                    Text(view.summary).textSelection(.enabled)
                    if !view.remarks.isEmpty {
                        Section(t("Notes on the calculation")) { rows(view.remarks) }
                    }
                    Section(t("Loopback Processing")) {
                        if model.computerEntry {
                            TextField(t("Log on to the computer"), text: $model.computer)
                                .onSubmit(model.compute)
                        }
                        LabeledContent(t("Mode")) { Text(model.loopback).textSelection(.enabled) }
                    }
                    Section(t("Applied GPOs, from highest to lowest precedence")) {
                        rows(view.applied)
                    }
                    if view.deniedVisible {
                        Section {
                            rows(view.denied)
                        } header: {
                            Text(t("GPOs not applied"))
                        } footer: {
                            Text(t("Filtered out, or whose link does not count for this account."))
                                .font(.caption).foregroundStyle(.secondary)
                        }
                    }
                }
                .formStyle(.grouped)
            } else {
                ProgressView().frame(maxWidth: .infinity, maxHeight: .infinity)
            }
        }
        .padding(8)
    }

    private func rows(_ rows: [PolicyRowRecord]) -> some View {
        ForEach(Array(rows.enumerated()), id: \.offset) { _, row in
            HStack(alignment: .firstTextBaseline) {
                if row.alert {
                    Image(systemName: "exclamationmark.triangle.fill")
                        .foregroundStyle(.orange)
                        .accessibilityLabel(model.alertLabel)
                }
                VStack(alignment: .leading, spacing: 2) {
                    Text(row.title).textSelection(.enabled)
                    if !row.subtitle.isEmpty {
                        Text(row.subtitle).font(.caption).foregroundStyle(.secondary)
                    }
                }
            }
            .accessibilityElement(children: .combine)
        }
    }
}
