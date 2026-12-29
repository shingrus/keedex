import Foundation
import LocalAuthentication
import Observation

/// What is pushed on the entry list.
enum Screen: Hashable {
    case entry(id: String)
    case settings
}

/// The state of the screens. The open database itself is in Rust (`VaultSession`); here is only
/// what is on screen, and `lock()` clears all of it. No secret is ever logged. The one that is
/// stored is the master password, and only when Face ID or Touch ID is on (`StoredPassword`).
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
    /// The opened entry or settings screen.
    var path: [Screen] = []
    private(set) var details: EntryDetails?
    /// The password while its eye is open.
    private(set) var revealedPassword: String?
    private(set) var code: OneTimeCode?

    private(set) var notice: String?
    private var noticeTask: Task<Void, Never>?

    /// The choice in Settings. A lock leaves it.
    var theme = Theme.saved() {
        didSet { theme.save() }
    }

    /// "Face ID" or "Touch ID"; nil when neither can be used, or before it is known.
    private(set) var biometry: String?
    /// The answer to "Use Face ID?" or the switch in Settings; nil if never answered.
    private var biometryAnswer = UserDefaults.standard.object(forKey: biometryKey) as? Bool
    private static let biometryKey = "useBiometry"
    /// The Face ID check under way. Its result counts only while this is still its context.
    private var check: LAContext?
    /// Counts the checks that ended. A flag alone could go on and off between two redraws.
    private(set) var endedChecks = 0
    /// The unlock screen is to ask by itself, the next time it is active.
    private var isCheckDue = true
    /// The unlock under way is with the stored password.
    private var isStoredUnlock = false
    /// The first time the app was active has passed.
    private var wasActive = false
    /// What "Yes" to "Use Face ID?" would store: a typed password that just opened the database.
    /// Never readable by a view.
    private var offer: (password: String, account: String)?
    /// The name in the question. Kept after the answer, for the alert as it fades out.
    private(set) var offeredName = ""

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
        // A file that cannot be taken must not be followed by a check that opens the one before
        // and wipes the line that says so.
        isCheckDue = false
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
        endCheck()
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
    /// longer the remembered one. The stored password was the one before's.
    private func remember(_ file: DatabaseFile) {
        endCheck()
        StoredPassword.delete()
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
            endCheck()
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
        if check != nil {
            // Typing wins over a check under way; an empty field leaves it be.
            guard !password.isEmpty else { return }
            endCheck()
        } else if password.isEmpty, usesBiometry {
            startCheck(isAutomatic: false)
            return
        }
        unlock(database, with: password, isStored: false)
    }

    private enum Outcome: Sendable {
        case opened, wrongPassword
        case failed(String)
    }

    /// With the typed password, or with the stored one.
    private func unlock(_ database: DatabaseFile, with secret: String, isStored: Bool) {
        isUnlocking = true
        isStoredUnlock = isStored
        problem = nil
        // Taken here, on the thread that locks: see `prepareUnlock` in Rust.
        let ticket = session.prepareUnlock()
        let attempt = locks
        let session = session
        // A lock cannot stop an unlock that is under way: the password stays in memory (this
        // task's copy and the credentials in Rust) until the key derivation ends, even if a lock
        // overtook it, and the result is then discarded.
        Task {
            // Reading (which may download) and the key derivation are slow: not on the main thread.
            let (outcome, name) = await Task.detached(priority: .userInitiated) {
                () -> (Outcome, String?) in
                // Asked here too, so that it is known when the first unlock ends.
                let name = Biometry.name()
                let data: Data
                do {
                    data = try database.read()
                } catch {
                    return (.failed("The file cannot be read"), name)
                }
                do {
                    try session.unlock(ticket: ticket, data: data, password: secret)
                    return (.opened, name)
                } catch VaultError.WrongPassword {
                    return (.wrongPassword, name)
                } catch let error as VaultError {
                    return (.failed(Self.message(for: error)), name)
                } catch {
                    return (.failed("The database cannot be opened"), name)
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
            biometry = name
            switch outcome {
            case .opened:
                password = ""
                isUnlocked = true
                if !isStored {
                    keep(secret, for: database)
                }
                refreshRows()
            case .wrongPassword:
                // The stored password is no longer the database's. Only this says so: a file
                // that cannot be read says nothing about it.
                if isStored {
                    StoredPassword.delete()
                }
                show(problem: "Wrong password")
            case .failed(let line):
                show(problem: line)
            }
        }
    }

    /// What was typed stays.
    private func show(problem line: String) {
        problem = line
        isUnlockProblem = true
    }

    nonisolated private static func message(for error: VaultError) -> String {
        switch error {
        case .NotADatabase: "This is not a KeePass database"
        default: "The database cannot be opened"
        }
    }

    /// Drop everything that came from the database, here and in Rust.
    func lock() {
        locks += 1
        session.lock()
        endCheck()
        // An unanswered question is not an answer: it comes again after the next typed unlock.
        offer = nil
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

    /// The Lock button: the unlock screen does not ask by itself, or it would open again at once.
    func lockByButton() {
        isCheckDue = false
        lock()
    }

    /// Auto-lock. Back from the background, the unlock screen asks by itself again.
    func lockForBackground() {
        lock()
        isCheckDue = true
    }

    // MARK: - Face ID and Touch ID

    var usesBiometry: Bool { biometryAnswer == true }

    /// The app is active.
    func becameActive() {
        if !wasActive {
            wasActive = true
            deleteLeftover()
        }
        // It may have been set up, locked out or refused while the app was away.
        refreshBiometry()
    }

    /// Keychain items outlive the app, and a delete may have failed. Not at init: a process that
    /// started before the iPhone was first unlocked after a restart reads empty UserDefaults,
    /// which must not be taken for "off". An answer given in this run is kept.
    private func deleteLeftover() {
        if biometryAnswer == nil {
            biometryAnswer = UserDefaults.standard.object(forKey: Self.biometryKey) as? Bool
        }
        if biometryAnswer != true {
            StoredPassword.delete()
        }
    }

    private func refreshBiometry() {
        Task {
            biometry = await Task.detached(priority: .userInitiated) { Biometry.name() }.value
        }
    }

    /// The switch in Settings. Turned on, the password is stored by the next typed unlock.
    func setUsesBiometry(_ on: Bool) {
        answer(on)
        if !on {
            StoredPassword.delete()
        }
    }

    private func answer(_ use: Bool) {
        biometryAnswer = use
        UserDefaults.standard.set(use, forKey: Self.biometryKey)
    }

    /// A typed password has just opened the database: store it, or ask whether to.
    private func keep(_ typed: String, for database: DatabaseFile) {
        guard let biometry, !typed.isEmpty else { return }
        switch biometryAnswer {
        case true?:
            StoredPassword.store(typed, account: database.id)
        case false?:
            break
        case nil:
            offeredName = biometry
            offer = (typed, database.id)
        }
    }

    var isOffering: Bool { offer != nil }

    func acceptOffer() {
        guard let offer else { return }
        self.offer = nil
        answer(true)
        StoredPassword.store(offer.password, account: offer.account)
    }

    func declineOffer() {
        offer = nil
        answer(false)
    }

    var isChecking: Bool { check != nil }

    /// The system's prompt makes the app inactive. The cover would flash over the unlock screen,
    /// which shows nothing secret unless a typed password is shown: not during the check, nor
    /// during the unlock with what it read, which may start before the app is active again.
    var isCoverOff: Bool {
        (isChecking || (isUnlocking && isStoredUnlock)) && !isUnlocked
            && (password.isEmpty || !isPasswordShown)
    }

    /// The unlock screen is active. It asks once after a launch or a return from the background,
    /// also when nothing came of it; the prompt going away makes the app active again, which must
    /// not ask again.
    func checkIfDue() {
        guard isCheckDue else { return }
        isCheckDue = false
        if usesBiometry {
            startCheck(isAutomatic: true)
        }
    }

    /// Do not ask by itself after all.
    func skipDueCheck() {
        isCheckDue = false
    }

    /// Read the stored password, which brings up Face ID, and unlock with it. When there is none,
    /// a check that was asked for goes on with the empty password, as without Face ID. Else, and
    /// for one the app started itself, just the field is left.
    private func startCheck(isAutomatic: Bool) {
        guard let database, check == nil, !isUnlocking, !isOpening else { return }
        let context = LAContext()
        check = context
        StoredPassword.read(account: database.id, context: context) { [weak self] answer in
            // A lock, another database or a typed password may have overtaken it.
            guard let self, check === context else { return }
            endCheck()
            guard self.database == database else { return }
            switch answer {
            case .password(let stored):
                unlock(database, with: stored, isStored: true)
            case .notFound:
                if !isAutomatic {
                    unlock(database, with: "", isStored: false)
                }
            case .cancelled, .failed:
                break
            }
        }
    }

    /// Drop the check under way, if any, and take its prompt away.
    func endCheck() {
        guard let context = check else { return }
        check = nil
        endedChecks += 1
        context.invalidate()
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
