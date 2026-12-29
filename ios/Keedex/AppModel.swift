import Foundation
import Observation

/// The state of the screens. The open database itself is in Rust (`VaultSession`); here is only
/// what is on screen, and `lock()` clears all of it. No secret is ever logged or stored.
@MainActor
@Observable
final class AppModel {
    private let session = VaultSession()
    /// Counts the locks, so that the end of an unlock that a lock overtook is ignored.
    private var locks = 0

    private(set) var database: DatabaseFile?
    /// The database remembered from before, until it was seen to lead to a file.
    private var unchecked: DatabaseFile?
    /// Counts the picks, so that only the last one is kept.
    private var picks = 0
    /// A new file is being taken: the one on screen is about to be replaced.
    private(set) var isOpening = false
    private(set) var isUnlocked = false
    private(set) var isUnlocking = false
    /// What is typed into the master password field.
    var password = ""
    /// The eye of the master password field. Closed again by every lock.
    var isPasswordShown = false
    /// The line under the password field.
    private(set) var problem: String?
    /// The line is about an unlock of the database on screen, not about a file that was taken.
    private var isUnlockProblem = false

    private(set) var rows: [EntryRow] = []
    var query = "" {
        didSet { refreshRows() }
    }
    /// The ids of the opened entry screens.
    var path: [String] = []
    private(set) var details: EntryDetails?
    /// The password while its eye is open.
    private(set) var revealedPassword: String?
    private(set) var code: OneTimeCode?

    private(set) var notice: String?
    private var noticeTask: Task<Void, Never>?

    // MARK: - The database file

    init() {
        database = DatabaseFile.atLaunch()
        unchecked = database
    }

    /// A file that another app handed over, through the share sheet or "Open in". Whatever was
    /// open or being opened is dropped first, so that an unlock under way cannot end up under
    /// this file's name and what was typed for another file is not sent to it. The last file
    /// wins, also when it is the one already open.
    func receive(_ url: URL) {
        guard url.isFileURL else { return }
        lock()
        guard Inbox.isCopy(url) else {
            open(url)
            return
        }
        // Moving within the app's own container is quick, so it is done here. It also overtakes
        // a file that is still being taken.
        picks += 1
        isOpening = false
        if let file = DatabaseFile.keep(url) {
            remember(file)
        } else {
            problem = "The file cannot be read"
            isUnlockProblem = false
        }
        // Still there if it could not be moved.
        Inbox.discard(url)
    }

    func open(_ url: URL) {
        picks += 1
        let pick = picks
        isOpening = true
        Task {
            let file = await Task.detached(priority: .userInitiated) {
                try? DatabaseFile.make(url)
            }.value
            guard pick == picks else { return }
            isOpening = false
            if let file {
                remember(file)
            } else {
                problem = "The file cannot be read"
                isUnlockProblem = false
            }
        }
    }

    /// Remember this database instead of the one before, and only then delete a copy that is no
    /// longer the remembered one.
    private func remember(_ file: DatabaseFile) {
        file.save()
        Received.prune(keeping: file.copyName)
        database = file
        unchecked = nil
        password = ""
        problem = nil
    }

    /// Asks about the remembered file, off the main thread. Nil when it cannot be told.
    func databaseFacts() async -> DatabaseFile.Facts? {
        guard let file = database else { return nil }
        let facts = await Task.detached(priority: .userInitiated) { file.facts() }.value
        // Another database may have been picked meanwhile.
        guard database == file else { return nil }
        if let facts {
            unchecked = nil
            if facts.current != file {
                facts.current.save()
            }
        } else if unchecked == file {
            // What was remembered leads nowhere any more: the first screen.
            database = nil
            // What an arriving or a picked file had to say stays, for the first screen.
            if isUnlockProblem {
                problem = nil
            }
        }
        return facts
    }

    // MARK: - Lock and unlock

    func unlock() {
        guard let database, !isUnlocking, !isOpening else { return }
        isUnlocking = true
        problem = nil
        // Taken here, on the thread that locks: see `prepareUnlock` in Rust.
        let ticket = session.prepareUnlock()
        let attempt = locks
        let session = session
        // A lock cannot stop an unlock that is under way: the typed password stays in memory (this
        // task's copy and the credentials in Rust) until the key derivation ends, even if a lock
        // overtook it, and the result is then discarded.
        let typed = password
        Task {
            // Reading (which may download) and the key derivation are slow: not on the main thread.
            let failure = await Task.detached(priority: .userInitiated) { () -> String? in
                let data: Data
                do {
                    data = try database.read()
                } catch {
                    return "The file cannot be read"
                }
                do {
                    try session.unlock(ticket: ticket, data: data, password: typed)
                    return nil
                } catch let error as VaultError {
                    return Self.message(for: error)
                } catch {
                    return "The database cannot be opened"
                }
            }.value

            guard attempt == locks, self.database == database else {
                if attempt == locks {
                    isUnlocking = false
                    session.lock()
                }
                return
            }
            isUnlocking = false
            if let failure {
                // What was typed stays.
                problem = failure
                isUnlockProblem = true
            } else {
                password = ""
                isUnlocked = true
                refreshRows()
            }
        }
    }

    nonisolated private static func message(for error: VaultError) -> String {
        switch error {
        case .WrongPassword: "Wrong password"
        case .NotADatabase: "This is not a KeePass database"
        default: "The database cannot be opened"
        }
    }

    /// Drop everything that came from the database, here and in Rust.
    func lock() {
        locks += 1
        session.lock()
        isUnlocked = false
        isUnlocking = false
        password = ""
        isPasswordShown = false
        problem = nil
        query = ""
        rows = []
        path = []
        clearEntry()
        noticeTask?.cancel()
        notice = nil
    }

    // MARK: - Entries

    private func refreshRows() {
        guard isUnlocked else {
            rows = []
            return
        }
        rows = (try? session.rows(query: query)) ?? []
    }

    func showEntry(_ id: String) {
        clearEntry()
        details = try? session.entry(id: id)
        refreshCode()
    }

    /// The screen of this entry was left. The screen of another one may be up already.
    func closeEntry(_ id: String) {
        guard details?.id == id else { return }
        clearEntry()
    }

    private func clearEntry() {
        details = nil
        revealedPassword = nil
        code = nil
    }

    func togglePassword() {
        guard revealedPassword == nil, let id = details?.id else {
            revealedPassword = nil
            return
        }
        revealedPassword = try? session.revealPassword(id: id)
    }

    func refreshCode() {
        guard let details, details.hasCode else { return }
        code = (try? session.code(id: details.id)) ?? nil
    }

    // MARK: - Copying (done in Rust: nothing copied passes through here)

    func copyUsername(_ id: String) {
        copy("Username") { try session.copyUsername(id: id) }
    }

    func copyPassword(_ id: String) {
        copy("Password") { try session.copyPassword(id: id) }
    }

    func copyCode(_ id: String) {
        copy("Code") { try session.copyCode(id: id) }
    }

    func copyUrl(_ id: String) {
        copy("URL", inSentence: "URL") { try session.copyUrl(id: id) }
    }

    func copyNotes(_ id: String) {
        copy("Notes") { try session.copyNotes(id: id) }
    }

    /// `inSentence` is the name as written inside a sentence, when it is not just lowercase.
    private func copy(_ what: String, inSentence: String? = nil, _ action: () throws -> UInt32) {
        do {
            let seconds = try action()
            show("\(what) copied · cleared in \(seconds) s")
        } catch VaultError.NothingToCopy {
            show("No \(inSentence ?? what.lowercased()) to copy")
        } catch {
            show("\(what) not copied")
        }
    }

    private func show(_ text: String) {
        noticeTask?.cancel()
        notice = text
        noticeTask = Task {
            try? await Task.sleep(for: .seconds(2))
            if !Task.isCancelled {
                notice = nil
            }
        }
    }
}
