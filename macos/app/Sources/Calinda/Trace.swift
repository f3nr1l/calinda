// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 René Onier

// Measures of the running application, for the trials driven without a hand on the mouse:
//
//   CALINDA_TRACE=1 Calinda.app/Contents/MacOS/Calinda -CalindaOpen lab.test \
//       [-CalindaContainer <dn>] [-CalindaSearch <text>]
//
// opens the domain at launch, shows the container or runs the search, and writes on the
// standard error what each reading took, the longest time the main thread stayed busy
// meanwhile, and the memory of the process. Without the variable, nothing is measured.

import Foundation

/// What the command line asks the window to do at launch.
struct LaunchRequest {
    let domain: String
    let container: String?
    let search: String?

    static var current: LaunchRequest? {
        let defaults = UserDefaults.standard
        guard let domain = defaults.string(forKey: "CalindaOpen") else { return nil }
        return LaunchRequest(
            domain: domain,
            container: defaults.string(forKey: "CalindaContainer"),
            search: defaults.string(forKey: "CalindaSearch"))
    }
}

/// Longest wait of a block sent to the main thread, asked every 20 ms from another one:
/// how long the interface could not answer.
final class Trace: @unchecked Sendable {
    static let shared: Trace? =
        ProcessInfo.processInfo.environment["CALINDA_TRACE"] == nil ? nil : Trace()

    private let lock = NSLock()
    private var longest = 0.0
    private let timer: DispatchSourceTimer

    private init() {
        timer = DispatchSource.makeTimerSource(queue: DispatchQueue(label: "calinda.trace"))
        timer.schedule(deadline: .now(), repeating: .milliseconds(20))
        timer.setEventHandler { [self] in
            let asked = DispatchTime.now()
            DispatchQueue.main.async { [self] in
                let waited =
                    Double(DispatchTime.now().uptimeNanoseconds - asked.uptimeNanoseconds) / 1e6
                lock.withLock { longest = max(longest, waited) }
            }
        }
        timer.resume()
    }

    /// The longest wait since the previous call, in milliseconds.
    func takeLongestWait() -> Double {
        lock.withLock {
            defer { longest = 0 }
            return longest
        }
    }

    /// Memory of the process as Activity Monitor counts it, in MiB.
    static func footprint() -> Double {
        var info = task_vm_info_data_t()
        var count = mach_msg_type_number_t(
            MemoryLayout<task_vm_info_data_t>.size / MemoryLayout<natural_t>.size)
        let status = withUnsafeMutablePointer(to: &info) { pointer in
            pointer.withMemoryRebound(to: integer_t.self, capacity: Int(count)) {
                task_info(mach_task_self_, task_flavor_t(TASK_VM_INFO), $0, &count)
            }
        }
        return status == KERN_SUCCESS ? Double(info.phys_footprint) / 1_048_576 : -1
    }

    func log(_ text: String) {
        FileHandle.standardError.write(Data("trace: \(text)\n".utf8))
    }
}
