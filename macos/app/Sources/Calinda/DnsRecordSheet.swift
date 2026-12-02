// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 René Onier

// The dialog of a DNS record: an addition at the name chosen, or the modification of the
// record chosen (its name and type then fixed). The fields a type shows, their titles, the
// state line and whether « Continue » is offered all come from the bridge, at each change.
// « Continue » builds the change on the DC of the writes and shows the preview over the
// dialog; the dialog closes once the write is applied.

import CalindaBridge
import SwiftUI

struct DnsRecordSheet: View {
    @Bindable var model: RecordFormModel
    @FocusState private var focus: DnsField?

    var body: some View {
        Form {
            if let banner = model.banner {
                Label(banner, systemImage: "exclamationmark.triangle")
                    .foregroundStyle(.red)
            }
            Section {
                TextField(t("Name, relative to the zone (@: the zone itself)"), text: $model.name)
                    .disabled(!model.layout.nameEditable)
                    .help(model.layout.nameNote)
                    .focused($focus, equals: .name)
                Picker(t("Type"), selection: $model.rtype) {
                    ForEach(Array(model.layout.types.enumerated()), id: \.offset) { index, name in
                        Text(name).tag(UInt32(index))
                    }
                }
                .disabled(!model.layout.typeEditable)
            }
            Section {
                if model.fields.address {
                    TextField(model.fields.addressTitle, text: $model.address)
                        .focused($focus, equals: .address)
                }
                if model.fields.priority {
                    number(t("Priority"), $model.priority, field: .priority)
                }
                if model.fields.weight {
                    number(t("Weight"), $model.weight)
                }
                if model.fields.port {
                    number(t("Port"), $model.port)
                }
                if model.fields.target {
                    TextField(model.fields.targetTitle, text: $model.target)
                        .focused($focus, equals: .target)
                }
                if model.fields.text {
                    TextField(t("Text (one string, or several in quotes)"), text: $model.text)
                        .focused($focus, equals: .text)
                }
                number(
                    t("Time to live (TTL, in seconds)"), $model.ttl, in: 0...Int64(Int32.max),
                    field: .ttl)
            } header: {
                Text(t("Data"))
            } footer: {
                Text(model.layout.zoneText).foregroundStyle(.secondary)
            }
            if model.fields.ptr {
                Section {
                    Toggle(isOn: $model.ptr) {
                        Text(t("Also create the reverse pointer (PTR)"))
                        Text(model.check.ptrSubtitle)
                    }
                    .disabled(!model.check.ptrAvailable)
                }
            }
            Section {
                Text(model.check.text)
                    .foregroundStyle(.secondary)
                    .textSelection(.enabled)
                    .frame(maxWidth: .infinity, alignment: .leading)
            }
        }
        .formStyle(.grouped)
        .autocorrectionDisabled()
        .frame(width: 520)
        .fixedSize(horizontal: false, vertical: true)
        .navigationTitle(model.layout.title)
        .toolbar {
            ToolbarItem(placement: .cancellationAction) {
                Button(t("Cancel"), action: model.cancel)
            }
            ToolbarItem(placement: .confirmationAction) {
                if model.busy {
                    ProgressView().controlSize(.small)
                } else {
                    Button(t("Continue"), action: model.proceed)
                        .disabled(!model.check.valid)
                }
            }
        }
        .onAppear { focus = model.layout.focus }
        .writeDoor(model.door)
    }

    /// A number field with its stepper, within the bounds of the field of the GTK dialog;
    /// the bridge says whether the value is accepted.
    @ViewBuilder private func number(
        _ title: String, _ value: Binding<Int64>, in range: ClosedRange<Int64> = 0...65535,
        field: DnsField? = nil
    ) -> some View {
        LabeledContent(title) {
            HStack(spacing: 4) {
                if let field {
                    numberField(title, value).focused($focus, equals: field)
                } else {
                    numberField(title, value)
                }
                Stepper(title, value: value, in: range)
                    .labelsHidden()
            }
        }
    }

    private func numberField(_ title: String, _ value: Binding<Int64>) -> some View {
        TextField(title, value: value, format: .number.grouping(.never))
            .labelsHidden()
            .multilineTextAlignment(.trailing)
            .frame(width: 110)
    }
}
