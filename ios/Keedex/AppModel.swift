import Foundation
import LocalAuthentication
import Observation

/// What is pushed on the entry list.
enum Screen: Hashable {
    case entry(id: String)
    case settings
}

/// The state of the screens. The open database itself is in Rust (`VaultSession`); here is only
/// what is on screen, with what is typed into the edit form, and `lock()` clears all of it. No
/// secret is ever logged. The one that is stored as it is is the master password, and only when
/// Face ID or Touch ID is on (`StoredPassword`); typing that a lock keeps is encrypted by Rust.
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

    /// The edit form, while it is open.
    private(set) var edit: EditForm?
    private(set) var isSaving = false
    /// Writing that a lock does not stop: a save under way, typing being kept. An unlock waits
    /// for it before it reads the file.
    private var unsettled: Task<Void, Never>?
    /// The typing that a lock kept while a save was under way, to be discarded if it saves.
    private var typingOfSave: (typing: TypingToKeep, write: Task<Void, Never>)?
    /// The write of the save under way.
    private var saveWrite: SaveWrite?
    /// Entries deleted elsewhere whose kept typing waits for the notice.
    private var deletedTyping: [String] = []
    /// How long a save in the foreground waits for the file.
    private static let longestWait = Duration.seconds(30)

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
    /// Counts the key file picks that came to an end. A flag could go on and off between two
    /// redraws.
    private(set) var endedKeyFilePicks = 0
    /// The unlock screen is to ask by itself, the next time it is active.
    private var isCheckDue = true
    /// The unlock under way is with the stored password.
    private var isStoredUnlock = false
    /// The app is active now.
    private var isActive = false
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
        guard let now = database, now.id == file.id else { return nil }
        if let facts {
            unchecked = nil
            // Only where it is and its name: the key file may have changed meanwhile.
            let current = DatabaseFile(
                id: now.id, source: facts.current.source, name: facts.current.name,
                keyFile: now.keyFile)
            if current != now {
                database = current
                current.save()
            }
        } else if unchecked?.id == file.id {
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

    // MARK: - The key file

    /// Follow the key file when it was renamed or moved. Apart from `databaseFacts`, so that a
    /// slow provider of the key file does not hold up the database's line.
    func refreshKeyFile() async {
        guard let file = database, let keyFile = file.keyFile else { return }
        let fresh = await Task.detached(priority: .userInitiated) { keyFile.refreshed() }.value
        // Another database or key file may have been picked meanwhile.
        guard let fresh, var now = database, now.id == file.id, now.keyFile == keyFile,
            fresh != keyFile
        else { return }
        now.keyFile = fresh
        database = now
        now.save()
    }

    /// The key file of the database on screen. No unlock starts while it is being taken, so that
    /// none goes with the one before.
    func pickKeyFile(_ url: URL) {
        // A database that is being taken must not be overtaken by this.
        guard let id = database?.id, !isUnlocking, !isOpening else { return }
        endCheck()
        isCheckDue = false
        picks += 1
        let pick = picks
        isOpening = true
        Task {
            let keyFile = await Task.detached(priority: .userInitiated) {
                try? KeyFile.make(url)
            }.value
            guard pick == picks else { return }
            isOpening = false
            endedKeyFilePicks += 1
            guard var now = database, now.id == id else { return }
            if let keyFile {
                now.keyFile = keyFile
                database = now
                now.save()
                problem = nil
            } else {
                show(problem: "The key file cannot be read")
            }
        }
    }

    func removeKeyFile() {
        guard !isUnlocking, !isOpening, var now = database, now.keyFile != nil else { return }
        endCheck()
        now.keyFile = nil
        database = now
        now.save()
        problem = nil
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
        let folder = Editing.folder
        // A save from before the lock that still waits for the file is given up, so that this
        // unlock does not wait for it. Its typing was kept.
        saveWrite?.giveUpWaiting()
        let previous = unsettled
        // Used for the writes of a save that was cut off, which need time if the app is left.
        let coordinator = NSFileCoordinator()
        var background: BackgroundTime?
        if case .original = database.source, hasInterruptedSaves(folder: folder) {
            background = BackgroundTime { coordinator.cancel() }
        }
        // A lock cannot stop an unlock that is under way: the password stays in memory (this
        // task's copy and the credentials in Rust) until the key derivation ends, even if a lock
        // overtook it, and the result is then discarded.
        Task {
            defer { background?.end() }
            await previous?.value
            // Reading (which may download) and the key derivation are slow: not on the main thread.
            let (outcome, name, kept, deleted) = await Task.detached(priority: .userInitiated) {
                () -> (Outcome, String?, KeptEdit?, [String]) in
                // Asked here too, so that it is known when the first unlock ends.
                let name = Biometry.name()
                let data: Data
                do {
                    data = try Self.read(database, folder: folder, with: coordinator)
                } catch {
                    return (.failed("The file cannot be read"), name, nil, [])
                }
                // Read last, so that it is held for as short as can be.
                let keyData: Data?
                do {
                    keyData = try database.keyFile?.read()
                } catch {
                    return (.failed("The key file cannot be read"), name, nil, [])
                }
                do {
                    try session.unlock(
                        ticket: ticket, data: data, password: secret, keyFile: keyData)
                } catch VaultError.WrongPassword {
                    return (.wrongPassword, name, nil, [])
                } catch let error as VaultError {
                    return (.failed(Self.message(for: error)), name, nil, [])
                } catch {
                    return (.failed("The database cannot be opened"), name, nil, [])
                }
                guard case .original = database.source else { return (.opened, name, nil, []) }
                // False when a save that was cut off could not be taken in.
                var isComplete = true
                if hasInterruptedSaves(folder: folder) {
                    // Take in what a save that was cut off left. If it fails, it stays for the
                    // next time.
                    do {
                        try database.write(with: coordinator) { url in
                            _ = try session.beginFinish(path: url.path, folder: folder)?
                                .run(path: url.path, folder: folder)
                        }
                    } catch {
                        isComplete = false
                    }
                }
                do {
                    if let kept = try session.keptTyping(folder: folder) {
                        return (.opened, name, kept, [])
                    }
                } catch {
                    return (.opened, name, nil, [])
                }
                // Without what was cut off, an entry may seem to be deleted that is not.
                let deleted = isComplete ? try? session.typingOfDeleted(folder: folder) : nil
                return (.opened, name, nil, deleted ?? [])
            }.value

            guard attempt == locks, self.database?.id == database.id else {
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
                if let kept {
                    restore(kept)
                }
                deletedTyping = deleted
                showDeletedTyping()
            case .wrongPassword:
                // The stored password did not open it. It may be out of date, or the key file the
                // wrong one; this cannot be told apart, and it is deleted. A file that cannot be
                // read says nothing about it, so it does not come here.
                if isStored {
                    StoredPassword.delete()
                }
                show(problem: "Wrong password or key file")
            case .failed(let line):
                show(problem: line)
            }
        }
    }

    /// The bytes to unlock. A save that was cut off is settled first.
    nonisolated private static func read(
        _ database: DatabaseFile, folder: String, with coordinator: NSFileCoordinator
    ) throws -> Data {
        if case .original = database.source, hasInterruptedSaves(folder: folder),
            let settled = try? database.write(
                with: coordinator,
                { try settleInterruptedSave(path: $0.path, folder: folder) })
        {
            return settled
        }
        return try database.read()
    }

    /// What was typed stays.
    private func show(problem line: String) {
        problem = line
        isUnlockProblem = true
    }

    nonisolated private static func message(for error: VaultError) -> String {
        switch error {
        case .NotADatabase: "This is not a KeePass database"
        case .KeyFile: "The key file cannot be read"
        default: "The database cannot be opened"
        }
    }

    /// Drop everything that came from the database, here and in Rust.
    func lock() {
        keepTyping()
        locks += 1
        session.lock()
        endCheck()
        // An unanswered question is not an answer: it comes again after the next typed unlock.
        offer = nil
        deletedTyping = []
        isUnlocked = false
        isUnlocking = false
        password = ""
        isPasswordShown = false
        problem = nil
        query = ""
        rows = []
        path = []
        clearEntry()
        edit = nil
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
        isActive = true
        if !wasActive {
            wasActive = true
            deleteLeftover()
        }
        // It may have been set up, locked out or refused while the app was away.
        refreshBiometry()
        showDeletedTyping()
    }

    /// The app is not active: the privacy cover is up.
    func resignedActive() {
        isActive = false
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
        showDeletedTyping()
    }

    func declineOffer() {
        offer = nil
        answer(false)
        showDeletedTyping()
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
    /// a check that was asked for goes on with the empty password, as without Face ID. So does
    /// one that failed because Face ID cannot be used any more, if there is a key file, which may
    /// be all the database needs; the stored password stays. Else, and for a check the app
    /// started itself, just the field is left.
    private func startCheck(isAutomatic: Bool) {
        guard let database, check == nil, !isUnlocking, !isOpening else { return }
        let context = LAContext()
        check = context
        StoredPassword.read(account: database.id, context: context) { [weak self] answer in
            // A lock, another database or a typed password may have overtaken it.
            guard let self, check === context else { return }
            endCheck()
            // As it is now: the key file's bookmark may have been renewed during the prompt.
            guard let current = self.database, current.id == database.id else { return }
            switch answer {
            case .password(let stored):
                unlock(current, with: stored, isStored: true)
            case .notFound:
                if !isAutomatic {
                    unlock(current, with: "", isStored: false)
                }
            case .failed:
                // A lockout or a face that did not match leaves `biometry` set.
                if !isAutomatic, biometry == nil, current.keyFile != nil {
                    unlock(current, with: "", isStored: false)
                }
            case .cancelled:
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
        // A form that an unlock just restored is this entry's and stays.
        if edit?.id != id {
            edit = nil
        }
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

    // MARK: - Editing

    /// A copy that was handed over is not written: it would not reach the original.
    var canEdit: Bool {
        if case .original = database?.source { true } else { false }
    }

    func startEditing() {
        guard canEdit, let details else { return }
        revealedPassword = nil
        edit = EditForm(details)
    }

    private func restore(_ kept: KeptEdit) {
        guard let entry = try? session.entry(id: kept.id) else { return }
        details = entry
        edit = EditForm(entry, kept: kept.edit)
        path = [.entry(id: kept.id)]
        refreshCode()
    }

    func setText(_ text: String, of field: EntryField) {
        guard !isSaving, edit?[field].isLoaded == true else { return }
        edit?[field].text = text
    }

    /// Fetch a hidden value that is about to be looked at or edited. False if it cannot be had:
    /// the field then stays as it is.
    @discardableResult
    func loadField(_ field: EntryField) -> Bool {
        guard let form = edit else { return false }
        if form[field].isLoaded { return true }
        guard let value = try? session.revealField(id: form.id, field: field) else { return false }
        edit?[field].load(value)
        return true
    }

    func toggleShown(_ field: EntryField) {
        guard loadField(field) else { return }
        edit?[field].isShown.toggle()
    }

    func cancelEditing() {
        guard !isSaving, let edit else { return }
        if edit.hasChanges {
            self.edit?.isAskingDiscard = true
        } else {
            discardEditing()
        }
    }

    func stopAskingDiscard() {
        edit?.isAskingDiscard = false
    }

    /// Close the form and forget what was typed, also what a lock kept of it.
    func discardEditing() {
        guard !isSaving, let id = edit?.id else { return }
        edit = nil
        try? session.discardKeptTyping(id: id, folder: Editing.folder)
    }

    func save() {
        guard !isSaving, canEdit, let database, let form = edit else { return }
        guard form.hasChanges else {
            discardEditing()
            return
        }
        let pending: PendingSave
        do {
            pending = try session.beginSave(id: form.id, edit: form.edit)
        } catch {
            show(Self.notSaved(error))
            return
        }
        isSaving = true
        let attempt = locks
        let folder = Editing.folder
        let write = SaveWrite(pending)
        saveWrite = write
        let background = BackgroundTime {
            write.cancel()
        }
        let timeout = Task {
            try? await Task.sleep(for: Self.longestWait)
            // Not after a lock: in the background the save keeps its chance.
            if !Task.isCancelled && attempt == locks {
                write.giveUpWaiting()
            }
        }
        let previous = unsettled
        unsettled = Task {
            await previous?.value
            let result = await Task.detached(priority: .userInitiated) {
                Result {
                    try database.write(with: write.coordinator) {
                        guard write.start() else { throw CancellationError() }
                        return try pending.run(path: $0.path, folder: folder)
                    }
                }
            }.value
            // Not kept waiting: it holds on to the save, with its decrypted copy.
            timeout.cancel()
            await saveEnded(result, attempt: attempt, id: form.id)
            background.end()
        }
    }

    private func saveEnded(_ outcome: Result<SaveResult, Error>, attempt: Int, id: String) async {
        saveWrite = nil
        let kept = typingOfSave
        typingOfSave = nil
        defer { isSaving = false }
        let result: SaveResult
        switch outcome {
        case .success(let value):
            result = value
        case .failure(let error):
            if attempt == locks {
                show(Self.notSaved(error))
            }
            return
        }
        // What a lock kept during the save is in the file now.
        if let kept {
            await kept.write.value
            try? kept.typing.discard(folder: Editing.folder)
        }
        guard attempt == locks else { return }
        try? session.discardKeptTyping(id: id, folder: Editing.folder)
        edit = nil
        revealedPassword = nil
        refreshRows()
        if details?.id == id {
            details = try? session.entry(id: id)
            code = nil
            refreshCode()
        }
        if result == .saved {
            show("Saved")
        }
    }

    private static func notSaved(_ error: Error) -> String {
        if case VaultError.NotFound = error { "Entry deleted" } else { "Not saved" }
    }

    /// Say that kept typing was for an entry that is gone, and only then remove it: so not
    /// under the privacy cover or behind the Face ID question.
    private func showDeletedTyping() {
        guard !deletedTyping.isEmpty, isUnlocked, !isOffering, isActive else { return }
        var isRemoved = false
        for id in deletedTyping {
            if (try? session.discardKeptTyping(id: id, folder: Editing.folder)) != nil {
                isRemoved = true
            }
        }
        deletedTyping = []
        if isRemoved {
            show("Entry deleted")
        }
    }

    /// Before a lock: keep what was typed and is not saved. Only the taking is done here; the
    /// writing is slow and goes on after the lock.
    private func keepTyping() {
        guard let form = edit else { return }
        let folder = Editing.folder
        guard form.hasChanges else {
            // What was restored was taken back.
            if form.isRestored {
                try? session.discardKeptTyping(id: form.id, folder: folder)
            }
            return
        }
        guard let typing = try? session.keepTyping(id: form.id, edit: form.edit) else { return }
        let background = BackgroundTime()
        let write = Task.detached(priority: .userInitiated) {
            // Nothing can be said on the unlock screen if it fails.
            _ = try? typing.write(folder: folder)
        }
        Task {
            await write.value
            background.end()
        }
        if isSaving {
            typingOfSave = (typing, write)
        }
        let previous = unsettled
        unsettled = Task {
            await previous?.value
            await write.value
        }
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
