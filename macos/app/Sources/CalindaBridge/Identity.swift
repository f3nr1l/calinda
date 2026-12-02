// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 René Onier

// What SwiftUI asks of the records of the bridge, next to the generated bindings.

extension Row: Identifiable {
    /// The rank of arrival in its listing.
    public var id: UInt32 { index }
}

extension ProfileRecord: Identifiable {
    public var id: String { domain }
}

extension BindModeChoice: Identifiable {
    public var id: BindMode { mode }
}

extension HistoryRow: Identifiable {}
