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

    private(set) var database: DatabaseFile? = DatabaseFile.remembered()
    private(set) var isUnlocked = false
    private(set) var isUnlocking = false
    /// What is typed into the master password field.
    var password = ""
    /// The line under the password field.
    private(set) var problem: String?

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

    func open(_ url: URL) {
        do {
            database = try DatabaseFile.remember(url)
            password = ""
            problem = nil
        } catch {
            problem = "The file cannot be read"
        }
    }

    // MARK: - Lock and unlock

    func unlock() {
        guard let database, !isUnlocking else { return }
        isUnlocking = true
        problem = nil
        // Taken here, on the thread that locks: see `prepareUnlock` in Rust.
        let ticket = session.prepareUnlock()
        let attempt = locks
        let session = session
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

            guard attempt == locks else { return }
            isUnlocking = false
            if let failure {
                // What was typed stays.
                problem = failure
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
        case .TooExpensive: "This database needs more than this app allows"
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
        problem = nil
        query = ""
        rows = []
        path = []
        closeEntry()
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
        closeEntry()
        details = try? session.entry(id: id)
        refreshCode()
    }

    func closeEntry() {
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

    private func copy(_ what: String, _ action: () throws -> UInt32) {
        do {
            let seconds = try action()
            show("\(what) copied · cleared in \(seconds) s")
        } catch VaultError.NothingToCopy {
            show("No \(what.lowercased()) to copy")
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
