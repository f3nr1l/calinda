// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 René Onier

// The « Shares » window, its folders, the « Security » of a folder or file and the effective
// access, driven without a window as their models drive them: every reading pumped until no
// job runs, every dialog filled through the bridge, every write shown through the preview and
// applied.
//
//   calinda-essai shares <domain> [--dc <name>] [--server <name>] [--share <name>]
//                        [--path <server path>] [--tree <folder>] [--file <path>|-]
//                        [--principal <text>] [--account <text>] [--pause <s>] [--resume no]
//                        [--stop early] [--sid <SID added to --tree>]
//                        [--steps read,create,edit,rights,folders,ntfs,audit,propagate,undo,access,clean]
//
// `read` lists the servers and the shares. The other steps write, on the share `--share`
// (default `ep-essai`, it must start with `ep-`) of the folder `--path` (default
// `C:\srv\ep\essai`), which must exist on the server: `create` creates the share, `edit`
// changes its comment, its limit and its options, `rights` its permissions (Everyone: Change,
// and the first group found for `--principal`); `folders` reads the tree; `ntfs` changes the
// permissions and the owner of the file `--file` and disables the inheritance of a folder;
// `audit` adds an auditing entry (success and failure, Everyone) to the file;
// `propagate` adds an entry to `--tree` with « Replace all child permission entries »,
// confirmed, stopped after the first batch, then resumed; `undo` undoes the last change
// (Cmd+Z); `access` computes the effective access of the first account found for `--account`;
// `clean` deletes the share.

import CalindaBridge
import Foundation

@MainActor
final class SharesTrial {
    let opened: Domain
    let window: SharesWindow
    private(set) var list: ShareList?

    init(opened: Domain) {
        self.opened = opened
        window = SharesWindow(domain: opened)
    }

    /// Pumps the readings until no job runs, as `SharesModel.awaitJobs`.
    func pump(quiet: Bool = false) async throws {
        while let updates = await window.next() {
            for update in updates {
                switch update {
                case .servers(let servers):
                    if !quiet {
                        print("  servers: " + servers.map { "\($0.name) (\($0.about))" }.joined(separator: ", "))
                    }
                case .listed(let list):
                    self.list = list
                    if !quiet { printList(list) }
                case .failed(let title, let description):
                    throw Failure(description: "\(title): \(description)")
                }
            }
        }
    }

    func printList(_ list: ShareList) {
        print("  shares of \(list.server)\(list.note.isEmpty ? "" : " — \(list.note)"), create: \(list.canCreate)")
        for share in list.shares {
            print("    \(share.name)\(share.modifiable ? "" : " (read only)"): "
                + share.subtitle.replacingOccurrences(of: "\n", with: " | "))
        }
        for share in list.special {
            print("    (\(share.name)) \(share.subtitle)")
        }
    }

    func share(_ name: String) -> ShareItem? {
        list?.shares.first { $0.name == name }
    }

    func reload() async throws {
        _ = window.reload()
        try await pump(quiet: true)
    }
}

/// What a gesture opened, or why nothing was.
func expectForm(_ opened: ShareOpened, _ label: String) throws -> ShareFormModel {
    switch opened {
    case .form(let form): return form
    case .failed(let message): throw Failure(description: "\(label): \(message.title) — \(message.text)")
    default: throw Failure(description: "\(label): \(opened)")
    }
}

func printNtfs(_ shown: NtfsShown) {
    print("    \(shown.unc) — owner \(shown.owner)")
    for entry in shown.entries {
        print("      [\(entry.mark)\(entry.explicit.map { " #\($0)" } ?? "")] \(entry.who): "
            + entry.subtitle.replacingOccurrences(of: "\n", with: " | "))
    }
    print("      inheritance: \(shown.inheritance) [\(shown.inheritanceButton)]")
    if let audit = shown.audit {
        print("      auditing: \(audit.entries.count) entries; \(audit.inheritance)")
        for entry in audit.entries { print("        [\(entry.mark)] \(entry.who): \(entry.subtitle)") }
    } else if let notice = shown.auditNotice {
        print("      auditing: \(notice)")
    }
    print(
        "      continue: \(shown.canContinue)\(shown.problem.map { " — \($0)" } ?? "");"
            + " replace \(shown.replace), owner \(shown.replaceOwner), auditing \(shown.replaceAudit)")
}

func loaded(_ security: NtfsSecurity) async throws -> NtfsShown {
    switch await security.load() {
    case .ready(let shown): return shown
    case .failed(let title, let description): throw Failure(description: "\(title): \(description)")
    }
}

/// The first result of a search, or a failure.
func first(_ found: Candidates?, _ text: String) throws -> Element {
    guard let found else { throw Failure(description: "search of “\(text)” overtaken") }
    print("  search “\(text)”: \(found.results.count) results — \(found.count)\(found.error.map { ", \($0)" } ?? "")")
    guard let element = found.results.first else { throw Failure(description: "nothing found for “\(text)”") }
    print("    first: \(element.title) (\(element.dn))")
    return element
}

/// A propagation through the preview, « Stop » pressed as soon as it is applied: the
/// progress read while it runs, and the end it comes to (« Resume » offered or not).
func driveStopped(_ domain: Domain, _ proposal: Proposal, early: Bool) async throws -> PropagationOutcome? {
    guard case .preview(let preview) = await domain.propose(proposal: proposal) else {
        throw Failure(description: "propagation: no preview")
    }
    let shown = preview.shown()
    print("  preview — \(shown.summary)")
    for row in shown.rows {
        print("    | \(row.object) | \(row.action) | \(row.attribute) | \(row.before) → \(row.after)")
    }
    var outcome: PropagationOutcome?
    var ready = false
    var effects = preview.start()
    var applied = false
    while true {
        for effect in effects {
            switch effect {
            case .checked(let state, let problems, let r):
                print("    checked: \(state)\(problems.map { " — \($0)" } ?? "")")
                ready = r
            case .applying(let progress): print("    applying: \(progress ?? "")")
            case .stopping(let text): print("    stopping: \(text)")
            case .announce(let announcement): print("    announced: \(announcement)")
            case .propagation(let end):
                outcome = end
                print("    propagation: \(end)")
            case .finished(let written): print("    finished, written: \(written)")
            case .close: print("    close")
            case .rows, .reread: break
            }
        }
        if !applied, ready {
            applied = true
            effects = preview.send(event: .apply)
            if early {
                // « Stop » before the first batch: the propagation stops at once.
                effects += preview.send(event: .stop)
            }
            // The progress read while it runs; « Stop » pressed once something is written.
            Task { @MainActor in
                var stopped = early
                for _ in 0..<600 {
                    guard let progress = preview.progress() else { break }
                    print("    progress: \(progress.text)\(progress.fraction.map { String(format: " (%.0f %%)", $0 * 100) } ?? "")")
                    if progress.finished { break }
                    if !stopped, (progress.fraction ?? 0) > 0 {
                        stopped = true
                        for effect in preview.send(event: .stop) { print("    « Stop »: \(effect)") }
                    }
                    try? await Task.sleep(for: .milliseconds(50))
                }
            }
            continue
        }
        guard let next = await preview.next() else { break }
        effects = next
    }
    if !applied { _ = preview.send(event: .closed) }
    return outcome
}

@MainActor
func shares(domain: String, options: [String: String]) async throws {
    let steps = Set((options["steps"] ?? "read").split(separator: ",").map(String.init))
    let server = options["server"] ?? "fs1.lab.test"
    let name = options["share"] ?? "ep-essai"
    let path = options["path"] ?? "C:\\srv\\ep\\essai"
    let tree = options["tree"] ?? "arbre"
    let file = options["file"] ?? "fichier.txt"
    let writes = !steps.subtracting(["read", "folders", "access"]).isEmpty
    guard name.hasPrefix("ep-") else { throw Failure(description: "--share must start with ep-") }
    _ = try saveProfile(
        original: nil,
        draft: ProfileDraft(domain: domain, preferredDc: options["dc"], mode: .sealed, ca: nil))
    if writes {
        let profile = try setProfileReadOnly(domain: domain, readOnly: false)
        print("profile: \(profile.summary)")
    }
    let opened = try await openDomain(domain: domain)
    print("opened on \(opened.info().dc), \(opened.info().access)")
    let trial = SharesTrial(opened: opened)

    // --- Servers and shares ---
    print("servers known: " + trial.window.servers().map(\.name).joined(separator: ", "))
    trial.window.readServers()
    try await trial.pump()
    guard let chosen = trial.window.open(server: " \\\\\(server.uppercased()) ") else {
        throw Failure(description: "no server")
    }
    print("open \(chosen):")
    try await trial.pump()
    print("  servers known after: " + trial.window.servers().map(\.name).joined(separator: ", "))

    // --- Create ---
    if steps.contains("create") {
        print("create \(name):")
        guard let form = trial.window.newShare() else { throw Failure(description: "no form") }
        let shown = form.shown()
        print("  « \(shown.subtitle) »; caching: \(shown.cachingChoices.joined(separator: " / "))")
        print("  enumeration note: \(shown.enumerationNote ?? "-"); options note: \(shown.optionsNote ?? "-")")
        print("  permissions: \(shown.permissionsTitle) — \(shown.permissionsSubtitle)")
        var fields = shown.initial
        print("  empty: \(form.check(fields: fields).problems.replacingOccurrences(of: "\n", with: " / "))")
        fields = ShareFields(name: "Commun", path: path, remark: "", limit: nil, caching: 0, abe: false)
        print("  « Commun »: \(form.check(fields: fields).problems)")
        fields = ShareFields(name: name, path: path, remark: "", limit: nil, caching: 0, abe: false)
        let check = form.check(fields: fields)
        print("  « \(name) »: can continue \(check.canContinue)")
        guard let proposal = form.proposal(fields: fields) else { throw Failure(description: "refused") }
        let driven = try await drive(opened, proposal, label: "create")
        guard driven.written else { throw Failure(description: "create: not written") }
        try await trial.reload()
        guard let row = trial.share(name) else { throw Failure(description: "\(name) not listed") }
        print("  listed: \(row.subtitle.replacingOccurrences(of: "\n", with: " | "))")
    }

    // --- Edit ---
    if steps.contains("edit") {
        print("edit \(name):")
        let form = try expectForm(await trial.window.edit(name: name), "edit")
        let shown = form.shown()
        print("  « \(shown.subtitle) », name editable: \(shown.new), note: \(shown.renameNote ?? "-")")
        print("  options note: \(shown.optionsNote ?? "-")")
        print("  unchanged: \(form.check(fields: shown.initial).problems)")
        let fields = ShareFields(
            name: shown.initial.name, path: shown.initial.path, remark: "Essai Calinda pour macOS",
            limit: 5, caching: 3, abe: true)
        guard let proposal = form.proposal(fields: fields) else {
            throw Failure(description: "edit refused: \(form.check(fields: fields).problems)")
        }
        _ = try await drive(opened, proposal, label: "edit")
        try await trial.reload()
        print("  listed: \(trial.share(name)?.subtitle.replacingOccurrences(of: "\n", with: " | ") ?? "absent")")
        // A share that no longer exists.
        print("  absent share: \(await trial.window.edit(name: "ep-absent-\(ProcessInfo.processInfo.processIdentifier)"))")
    }

    // --- Permissions of the share ---
    if steps.contains("rights") {
        print("rights of \(name):")
        guard case .permissions(let rights) = await trial.window.permissions(name: name) else {
            throw Failure(description: "no permissions")
        }
        var state = rights.state()
        print("  \(state.unc): " + rights.lines().joined(separator: "; "))
        print("  problem: \(state.problem ?? "-"), nobody: \(state.nobody)")
        if let row = state.rows.firstIndex(where: { $0.sid == "S-1-1-0" }),
            let allowed = state.rows[row].levels.first(where: { !$0.deny }),
            let change = allowed.choices.firstIndex(of: tr(msgid: "Change"))
        {
            print("  choices of “\(allowed.accessible)”: \(allowed.choices.joined(separator: " / "))")
            state = rights.setLevel(index: UInt32(row), deny: false, choice: UInt32(change))
        }
        let principal = options["principal"] ?? "Domain Adm"
        let element = try first(await rights.search(text: principal), principal)
        switch await rights.add(dn: element.dn) {
        case .state(let s): state = s
        case .failed(let message): throw Failure(description: "add: \(message.title) — \(message.text)")
        case .nothing: throw Failure(description: "add: nothing")
        }
        print("  draft: " + rights.lines().joined(separator: "; "))
        print("  can continue: \(state.canContinue)")
        guard let proposal = rights.proposal() else { throw Failure(description: "no proposal") }
        _ = try await drive(opened, proposal, label: "rights")
        rights.close()
        try await trial.reload()
        print("  listed: \(trial.share(name)?.subtitle.replacingOccurrences(of: "\n", with: " | ") ?? "absent")")
    }

    // --- Folders ---
    let folders = ShareFolders(domain: opened, server: chosen, share: name)
    if steps.contains("folders") || steps.contains("ntfs") || steps.contains("propagate")
        || steps.contains("audit")
    {
        print("folders of \(folders.unc(path: "")):")
        switch await folders.folders(path: "") {
        case .folders(let entries):
            print("  root: " + entries.map { "\($0.name) (\($0.path))" }.joined(separator: ", "))
        case .failed(let title, let description, _):
            throw Failure(description: "\(title): \(description)")
        }
        switch await folders.folders(path: tree) {
        case .folders(let entries):
            print("  \(tree): \(entries.count) folders, first \(entries.first.map(\.path) ?? "-")")
            if let sub = entries.first {
                switch await folders.files(path: sub.path) {
                case .files(let files, let text):
                    print("  files of \(sub.path): \(text); first \(files.first.map { "\($0.name) \($0.size) B — \($0.securityLabel)" } ?? "-")")
                case .failed(let message): print("  files of \(sub.path): \(message)")
                }
            }
        case .failed(_, _, let message): print("  \(tree): \(message)")
        }
        switch await folders.files(path: "") {
        case .files(_, let text): print("  files of the root: \(text)")
        case .failed(let message): print("  files of the root: \(message)")
        }
        switch await folders.folders(path: "absent") {
        case .folders(let entries): print("  absent: \(entries.count) folders (unexpected)")
        case .failed(_, _, let message): print("  absent: \(message)")
        }
    }

    // --- NTFS: a file, a folder ---
    if steps.contains("ntfs"), file != "-" {
        print("security of \(file):")
        let security = folders.security(path: file, folder: false)
        var shown = try await loaded(security)
        printNtfs(shown)
        // Everyone added: the entry Windows offers, in its dialog, made « Modify ».
        guard let form = security.addSid(sid: "S-1-1-0", audit: false) else { throw Failure(description: "no entry form") }
        var entry = form.shown()
        print("  entry « \(entry.title) » for \(entry.principal): \(entry.kinds[Int(entry.kind)]), level \(entry.levels[Int(entry.level)]), folder \(entry.folder)")
        if let modify = entry.levels.firstIndex(of: tr(msgid: "Modify")) {
            entry = form.setLevel(level: UInt32(modify))
        }
        print("  rights on: " + entry.rights.filter(\.on).map(\.title).joined(separator: ", "))
        guard let after = form.accept() else { throw Failure(description: "entry refused") }
        shown = after
        // The owner: the first group found for --principal.
        let principal = options["principal"] ?? "Domain Adm"
        let owner = try first(await security.search(text: principal), principal)
        if case .shown(let s) = await security.setOwnerFrom(dn: owner.dn) { shown = s }
        printNtfs(shown)
        switch await security.proceed() {
        case .proposal(let proposal): _ = try await drive(opened, proposal, label: "ntfs \(file)")
        case .confirm(let heading, _, _, _, _): throw Failure(description: "unexpected confirmation: \(heading)")
        case .failed(let message): throw Failure(description: "\(message.title) — \(message.text)")
        case .nothing: throw Failure(description: "nothing to write")
        }
        security.close()
        print("  read again:")
        printNtfs(try await loaded(folders.security(path: file, folder: false)))
    }
    if steps.contains("ntfs") {
        // Inheritance of a folder disabled, its inherited entries converted.
        let folder = "\(tree)\\d01"
        print("security of \(folder):")
        let onFolder = folders.security(path: folder, folder: true)
        printNtfs(try await loaded(onFolder))
        if case .ask(let title, let text, _, let remove, let convert) = onFolder.inheritance(audit: false) {
            print("  « \(title) » — \(text) [\(remove)] [\(convert)]")
        }
        if let after = onFolder.disableInheritance(audit: false, convert: true) { printNtfs(after) }
        switch await onFolder.proceed() {
        case .proposal(let proposal): _ = try await drive(opened, proposal, label: "inheritance \(folder)")
        case .confirm(let heading, let text, let total, _, _):
            print("  confirmation: \(heading) (\(total))\n    \(text.replacingOccurrences(of: "\n", with: "\n    "))")
            guard let proposal = onFolder.confirmed() else { throw Failure(description: "no proposal") }
            _ = try await drive(opened, proposal, label: "inheritance \(folder)")
        case .failed(let message): throw Failure(description: "\(message.title) — \(message.text)")
        case .nothing: throw Failure(description: "nothing to write")
        }
        print("  read again:")
        printNtfs(try await loaded(folders.security(path: folder, folder: true)))
    }

    // --- Auditing entries (SACL) of the file ---
    if steps.contains("audit") {
        print("auditing of \(file):")
        let security = folders.security(path: file, folder: false)
        let shown = try await loaded(security)
        printNtfs(shown)
        guard shown.audit != nil else { throw Failure(description: "auditing entries not read") }
        guard let form = security.addSid(sid: "S-1-1-0", audit: true) else { throw Failure(description: "no entry form") }
        var entry = form.shown()
        print("  entry « \(entry.title) »: kinds \(entry.kinds.joined(separator: " / ")), \(entry.kinds[Int(entry.kind)])")
        entry = form.setKind(kind: 2)
        print("  kind chosen: \(entry.kinds[Int(entry.kind)])")
        guard let after = form.accept() else { throw Failure(description: "entry refused") }
        printNtfs(after)
        guard case .proposal(let proposal) = await security.proceed() else { throw Failure(description: "no proposal") }
        _ = try await drive(opened, proposal, label: "auditing \(file)")
        security.close()
        print("  read again:")
        printNtfs(try await loaded(folders.security(path: file, folder: false)))
    }

    // --- Propagation, stopped then resumed ---
    if steps.contains("propagate") {
        print("propagation from \(tree):")
        let security = folders.security(path: tree, folder: true)
        printNtfs(try await loaded(security))
        guard let form = security.addSid(sid: options["sid"] ?? "S-1-5-11", audit: false) else { throw Failure(description: "no entry form") }
        print("  entry: \(form.shown().levels[Int(form.shown().level)]) for \(form.shown().principal)")
        _ = form.accept()
        if let shown = security.setReplace(which: .permissions, on: true) { printNtfs(shown) }
        guard case .confirm(let heading, let text, let total, let cancel, let confirm) = await security.proceed() else {
            throw Failure(description: "no confirmation")
        }
        print("  confirmation: \(heading) — \(total) elements [\(cancel)] [\(confirm)]")
        print("    \(text.replacingOccurrences(of: "\n", with: "\n    "))")
        guard let proposal = security.confirmed() else { throw Failure(description: "no proposal") }
        let outcome = try await driveStopped(opened, proposal, early: options["stop"] == "early")
        guard case .partial(let title, let text2, _, let refused, _, let resumeLabel, let resume) = outcome else {
            throw Failure(description: "the stop did not leave a partial propagation: \(String(describing: outcome))")
        }
        print("  stopped: « \(title) » — \(text2); refused \(refused.count); [\(resumeLabel ?? "no resume")]")
        if let seconds = options["pause"].flatMap(Int.init) {
            // Time for an independent reading of the server between the stop and the resume.
            print("  pause of \(seconds) s")
            try await Task.sleep(for: .seconds(seconds))
        }
        if options["resume"] == "no" {
            print("  not resumed (--resume no)")
        } else {
            guard let resume else { throw Failure(description: "no « Resume »") }
            let driven = try await drive(opened, resume, label: "resume")
            print("  resumed, written: \(driven.written)")
        }
        security.close()
        print("  read again:")
        printNtfs(try await loaded(folders.security(path: "\(tree)\\d02", folder: true)))
    }

    // --- Undo the last change ---
    if steps.contains("undo") {
        print("undo (Cmd+Z):")
        let last = await opened.lastUndo()
        print("  notice: \(last.notice)")
        if let proposal = last.proposal {
            let driven = try await drive(opened, proposal, label: "undo")
            print("  written: \(driven.written)")
        }
    }

    // --- Effective access ---
    if steps.contains("access") {
        let account = options["account"] ?? "gaelle"
        let targets: [(String, EffectiveAccess?)] = [
            ("root of \(name)", trial.window.access(name: name)),
            ("\(tree)\\d01\\f001.txt", folders.access(path: "\(tree)\\d01\\f001.txt", folder: false)),
        ]
        for (label, access) in targets {
            guard let access else { continue }
            print("effective access to \(access.unc()) (\(label)):")
            let element = try first(await access.search(text: account), account)
            switch await access.compute(dn: element.dn) {
            case .shown(let principal, _, let summary, let note, let rights, let notes, let identities, let lines):
                print("  \(principal): \(summary)\(note.isEmpty ? "" : " — \(note)")")
                print("  granted: " + rights.filter(\.granted).map(\.name).joined(separator: ", "))
                for line in lines.prefix(6) { print("    \(line)") }
                if !notes.isEmpty { print("  notes: \(notes.replacingOccurrences(of: "\n", with: " / "))") }
                print("  identities: \(identities.split(separator: "\n").count)")
            case .failed(let principal, _, let text):
                print("  \(principal): \(text)")
            case .stale:
                print("  stale")
            }
            access.close()
        }
    }

    folders.close()

    // --- Clean ---
    if steps.contains("clean") {
        print("delete \(name):")
        switch await trial.window.delete(name: name) {
        case .deletion(let proposal): _ = try await drive(opened, proposal, label: "delete")
        case .gone(let text): print("  \(text)")
        case .failed(let message): throw Failure(description: "\(message.title) — \(message.text)")
        default: throw Failure(description: "nothing to delete")
        }
        try await trial.reload()
        print("  listed after: \(trial.share(name) == nil ? "absent" : "still there")")
    }

    trial.window.close()
    let threadsOpen = ownThreads()
    await opened.close()
    try await Task.sleep(for: .milliseconds(500))
    print("threads of the core and of the bridge: \(threadsOpen) before closing the domain, \(ownThreads()) after")
}
