// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 René Onier

// The DNS health window of a domain: the check of its DNS, the anomalies from the most
// severe to the least, the details of those chosen. The check reads the directory off the
// main thread and can be stopped; changing a threshold diagnoses again without reading.
// The fixes go to the preview by the gate of the window; once written, the DNS is read and
// diagnosed again.

import CalindaBridge
import SwiftUI

struct DnsHealthWindow: View {
    let domain: String
    @State private var model: HealthModel?

    var body: some View {
        Group {
            if let model {
                DnsHealthView(model: model)
            } else {
                ContentUnavailableView(t("No domain open"), systemImage: "stethoscope")
            }
        }
        .frame(minWidth: 720, minHeight: 440)
        .onAppear {
            guard model == nil, let opened = OpenDomains.model(of: domain) else { return }
            model = HealthModel(domain: opened.domain, info: opened.info)
        }
        .onDisappear { model?.close() }
    }
}

struct DnsHealthView: View {
    @Bindable var model: HealthModel

    var body: some View {
        VStack(spacing: 0) {
            settings
            Divider()
            content
        }
        .safeAreaInset(edge: .bottom, spacing: 0) { statusBar }
        .navigationTitle(t("DNS Health"))
        .navigationSubtitle(model.domain)
        .toolbar { toolbar }
        .writeDoor(model.door)
    }

    private var settings: some View {
        HStack(spacing: 6) {
            Text(t("Not refreshed for"))
            TextField(t("Dynamic records not refreshed for, in days"), value: $model.days, format: .number)
                .labelsHidden()
                .frame(width: 52)
                .accessibilityLabel(t("Dynamic records not refreshed for, in days"))
            Text(t("days; tombstones older than"))
            TextField(t("Old tombstones: older than, in days"), value: $model.tombstoneDays, format: .number)
                .labelsHidden()
                .frame(width: 52)
                .accessibilityLabel(t("Old tombstones: older than, in days"))
            Text(t("days"))
            Spacer(minLength: 12)
            Toggle(t("Static A records without a computer"), isOn: $model.statics)
                .help(t("Also report, as information, the hand-written A records that no computer account has (printers, devices, leftovers)"))
        }
        .textFieldStyle(.roundedBorder)
        .padding(.horizontal, 12)
        .padding(.vertical, 8)
    }

    @ViewBuilder private var content: some View {
        switch model.phase {
        case .reading:
            VStack(spacing: 8) {
                ProgressView()
                Text(t("Reading the zones on the controller…")).foregroundStyle(.secondary)
                Button(t("Stop"), action: model.stop)
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
        case .stopped:
            ContentUnavailableView {
                Label(t("DNS Health"), systemImage: "stethoscope")
            } actions: {
                Button(t("Read again and diagnose"), action: model.check)
            }
        case let .failed(problem):
            ContentUnavailableView {
                Label(problem.message, systemImage: "exclamationmark.triangle")
            } description: {
                Text(problem.detail)
            } actions: {
                Button(t("Try Again"), action: model.check)
            }
        case let .ready(report):
            if report.rows.isEmpty {
                ContentUnavailableView {
                    Label(t("No issues"), systemImage: "checkmark.seal")
                } description: {
                    Text(report.summary)
                }
            } else {
                VSplitView {
                    table(report)
                        .frame(minHeight: 160)
                    ScrollView {
                        Text(model.details)
                            .textSelection(.enabled)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .padding(12)
                    }
                    .frame(minHeight: 100, idealHeight: 180)
                    .accessibilityLabel(t("Details of the selected issue"))
                }
            }
        }
    }

    private func table(_ report: HealthReport) -> some View {
        Table(report.rows, selection: $model.selection) {
            TableColumn(t("Severity")) { row in
                Label {
                    Text(row.severity)
                } icon: {
                    Image(systemName: row.level.symbol).foregroundStyle(row.level.color)
                }
                .accessibilityLabel(row.accessible)
            }
            .width(min: 90, ideal: 120, max: 160)
            TableColumn(t("Rule"), value: \.rule)
                .width(min: 90, ideal: 150)
            TableColumn(t("Issue")) { row in
                Text(row.title).help(row.title)
            }
            .width(min: 200, ideal: 420)
            TableColumn(t("Fix")) { row in
                Text(row.fix)
                    .foregroundStyle(row.fixable ? .primary : .secondary)
                    .help(row.fix)
            }
            .width(min: 100, ideal: 200)
        }
        .contextMenu(forSelectionType: UInt32.self) { _ in
            Button(t("Fix the selected issues"), action: model.fix)
                .disabled(!(model.gestures?.fix ?? false))
        } primaryAction: { _ in
            // Return or a double click fixes what is chosen.
            model.fix()
        }
        .accessibilityLabel(t("DNS issues"))
    }

    @ToolbarContentBuilder private var toolbar: some ToolbarContent {
        ToolbarItemGroup(placement: .primaryAction) {
            // The label says how many issues the fix would take (« Fix the 3 Issues… »).
            Button(model.gestures?.button ?? t("Fix…"), action: model.fix)
                .help(t("Fix the selected issues"))
                .disabled(!(model.gestures?.fix ?? false))
            if model.isReading {
                Button(t("Stop"), systemImage: "stop.circle", action: model.stop)
                    .help(t("Stop"))
            } else {
                Button(t("Read again and diagnose"), systemImage: "arrow.clockwise", action: model.check)
                    .help(t("Read again and diagnose"))
                    .keyboardShortcut("r")
            }
            Menu {
                Button(t("Select All")) {
                    model.selection = Set(model.report?.rows.map(\.index) ?? [])
                }
                .disabled(!(model.gestures?.selectAll ?? false))
                Divider()
                Button(t("Undo the last change")) { model.door.undoLast() }
                    .disabled(!(model.gestures?.undo ?? false))
            } label: {
                Label(t("DNS health menu"), systemImage: "ellipsis.circle")
            }
            .help(t("DNS health menu"))
        }
    }

    private var statusBar: some View {
        HStack(spacing: 8) {
            Text(model.report?.summary ?? "")
                .lineLimit(2)
            Spacer()
            if let notice = model.gestures?.notice, !notice.isEmpty {
                Label(notice, systemImage: "lock").lineLimit(1)
            }
            if let reading = model.report?.reading {
                Text(reading).lineLimit(1)
            }
        }
        .font(.callout)
        .foregroundStyle(.secondary)
        .padding(.horizontal, 12)
        .padding(.vertical, 5)
        .frame(minHeight: 26)
        .frame(maxWidth: .infinity)
        .background(.bar)
        .overlay(alignment: .top) { Divider() }
    }
}
