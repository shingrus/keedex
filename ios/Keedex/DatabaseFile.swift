import Foundation

/// The one database the app remembers: a file from the Files app, by a security-scoped bookmark,
/// or the app's own copy of one that was handed over (`Received`). With either goes the file's
/// name, so that the unlock screen can show it at once. The key file that goes with it, if one
/// was chosen, is remembered in the same way (`KeyFile`). None of this is a secret, so it is kept
/// in UserDefaults. The key file is only ever read. The database is written only by a save of an
/// edit, and by the finishing of one that was cut off, and only an original is.
///
/// `remembered` and `save` only touch UserDefaults, and `atLaunch` and `keep` only the app's own
/// container besides: these are quick. Everything else here asks the app that provides the file,
/// which can be slow or offline: never call it on the main thread.
struct DatabaseFile: Sendable, Equatable {
    enum Source: Sendable, Equatable {
        case original(bookmark: Data)
        case copy
    }

    /// Made anew for every file that is taken, so that it tells this database from any other,
    /// also from an earlier copy of the same name. The stored password is filed under it.
    let id: String
    let source: Source
    let name: String
    /// A file that is taken anew has none, so taking another database forgets it.
    var keyFile: KeyFile? = nil

    /// The name of the file in `Received` that this is, if it is a copy.
    var copyName: String? {
        if case .copy = source { name } else { nil }
    }

    /// One value, so that it cannot be half written.
    private static let key = "database"
    /// How versions 0.0.7 and 0.0.8 remembered a file. Read, and removed by the next `save`.
    private static let oldBookmarkKey = "databaseBookmark"
    private static let oldNameKey = "databaseName"

    static func remembered() -> DatabaseFile? {
        let defaults = UserDefaults.standard
        if let saved = defaults.dictionary(forKey: key) {
            guard let name = saved["name"] as? String else { return nil }
            // Saved without one: `atLaunch` saves the one made here.
            let id = saved["id"] as? String ?? UUID().uuidString
            var keyFile: KeyFile?
            if let key = saved["keyFile"] as? [String: Any],
                let bookmark = key["bookmark"] as? Data, let keyName = key["name"] as? String
            {
                keyFile = KeyFile(bookmark: bookmark, name: keyName)
            }
            if saved["copy"] != nil {
                return DatabaseFile(id: id, source: .copy, name: name, keyFile: keyFile)
            }
            guard let bookmark = saved["bookmark"] as? Data else { return nil }
            return DatabaseFile(
                id: id, source: .original(bookmark: bookmark), name: name, keyFile: keyFile)
        }
        guard let bookmark = defaults.data(forKey: oldBookmarkKey) else { return nil }
        let name = defaults.string(forKey: oldNameKey) ?? ""
        return DatabaseFile(
            id: UUID().uuidString, source: .original(bookmark: bookmark), name: name)
    }

    func save() {
        var saved: [String: Any] = ["id": id, "name": name]
        switch source {
        case .original(let bookmark): saved["bookmark"] = bookmark
        case .copy: saved["copy"] = true
        }
        if let keyFile {
            saved["keyFile"] = ["bookmark": keyFile.bookmark, "name": keyFile.name]
        }
        let defaults = UserDefaults.standard
        defaults.set(saved, forKey: Self.key)
        defaults.removeObject(forKey: Self.oldBookmarkKey)
        defaults.removeObject(forKey: Self.oldNameKey)
    }

    /// What is remembered, as the app starts. Copies that are not needed are deleted only when
    /// the remembered one is there: what was remembered last may not have reached the disk before
    /// the app was killed, and then a file in `Received` is the only copy of its database. If the
    /// remembered copy is gone and there is one file there, that is the one.
    static func atLaunch() -> DatabaseFile? {
        let file = remembered()
        // An id that was only just made has to be there the next time.
        file?.save()
        guard let file, let name = file.copyName else { return file }
        if Received.holds(name) {
            Received.prune(keeping: name)
            return file
        }
        guard let only = Received.onlyName() else { return file }
        // It may be another database than the one remembered: a new id.
        let found = DatabaseFile(id: UUID().uuidString, source: .copy, name: only)
        found.save()
        return found
    }

    /// For a file that was just picked. It is remembered by `save`.
    static func make(_ url: URL) throws -> DatabaseFile {
        let bookmark = try withAccess(url) { try url.bookmarkData() }
        return DatabaseFile(
            id: UUID().uuidString, source: .original(bookmark: bookmark),
            name: url.lastPathComponent)
    }

    /// For a file that was handed over as a copy, which is taken into `Received`. It is
    /// remembered by `save`. Only the app's own container is touched.
    static func keep(_ copy: URL) -> DatabaseFile? {
        guard Received.keep(copy) else { return nil }
        return DatabaseFile(id: UUID().uuidString, source: .copy, name: copy.lastPathComponent)
    }

    private func resolve() throws -> (url: URL, isStale: Bool) {
        switch source {
        case .original(let bookmark):
            var isStale = false
            let url = try URL(resolvingBookmarkData: bookmark, bookmarkDataIsStale: &isStale)
            return (url, isStale)
        case .copy:
            // A bookmark that resolves leads to a file; a name has to be looked up.
            let url = Received.url(of: name)
            guard Received.holds(name) else {
                throw CocoaError(.fileReadNoSuchFile)
            }
            return (url, false)
        }
    }

    static func withAccess<T>(_ url: URL, _ body: () throws -> T) rethrows -> T {
        let accessing = url.startAccessingSecurityScopedResource()
        defer {
            if accessing {
                url.stopAccessingSecurityScopedResource()
            }
        }
        return try body()
    }

    /// The encrypted bytes of the file.
    func read() throws -> Data {
        try Self.coordinatedRead(try resolve().url) { try Data(contentsOf: $0) }
    }

    /// Read a file from the Files app by a coordinated read, so that the app that provides it
    /// brings the current version first.
    static func coordinatedRead<T>(_ url: URL, _ body: (URL) throws -> T) throws -> T {
        try withAccess(url) {
            var coordinationError: NSError?
            var result: Result<T, Error> = .failure(CocoaError(.fileReadUnknown))
            NSFileCoordinator().coordinate(readingItemAt: url, error: &coordinationError) { current in
                result = Result { try body(current) }
            }
            if let coordinationError {
                throw coordinationError
            }
            return try result.get()
        }
    }

    /// Run `body` inside one coordinated write of the file, which `body` may read and change.
    /// Cancelling `coordinator` ends the wait for it.
    func write<T>(with coordinator: NSFileCoordinator, _ body: (URL) throws -> T) throws -> T {
        try Self.coordinatedWrite(try resolve().url, with: coordinator, body)
    }

    static func coordinatedWrite<T>(
        _ url: URL, with coordinator: NSFileCoordinator, _ body: (URL) throws -> T
    ) throws -> T {
        try withAccess(url) {
            var coordinationError: NSError?
            var result: Result<T, Error> = .failure(CocoaError(.fileWriteUnknown))
            coordinator.coordinate(
                writingItemAt: url, options: .forMerging, error: &coordinationError
            ) { current in
                result = Result { try body(current) }
            }
            if let coordinationError {
                throw coordinationError
            }
            return try result.get()
        }
    }

    /// What the file is like now.
    struct Facts: Sendable {
        /// Where the file lives and when it changed, e.g. "iCloud Drive · changed today 09:14".
        let line: String
        /// What to remember from now on: the file may have been renamed or moved.
        let current: DatabaseFile
    }

    /// Nil when what is remembered no longer leads to a file.
    func facts() -> Facts? {
        guard let (url, isStale) = try? resolve() else { return nil }
        return Self.withAccess(url) {
            // A fresh URL value, so that no cached date is shown.
            var fresh = url
            fresh.removeAllCachedResourceValues()
            let values = try? fresh.resourceValues(
                forKeys: [.contentModificationDateKey, .isUbiquitousItemKey])
            var parts = [Self.place(of: url, isInICloud: values?.isUbiquitousItem == true)]
            if let changed = values?.contentModificationDate {
                parts.append("changed \(Self.describe(changed))")
            }
            var current = source
            if isStale, let bookmark = try? url.bookmarkData() {
                current = .original(bookmark: bookmark)
            }
            return Facts(
                line: parts.joined(separator: " · "),
                current: DatabaseFile(id: id, source: current, name: url.lastPathComponent))
        }
    }

    /// The system does not say which app provides a file; iCloud Drive and Dropbox can be told
    /// apart from the rest, and the rest is "Files".
    private static func place(of url: URL, isInICloud: Bool) -> String {
        let path = url.path
        if isInICloud || path.contains("com~apple~CloudDocs") {
            return "iCloud Drive"
        }
        if path.contains("/Dropbox/") {
            return "Dropbox"
        }
        return "Files"
    }

    private static func describe(_ date: Date) -> String {
        let time = date.formatted(date: .omitted, time: .shortened)
        if Calendar.current.isDateInToday(date) {
            return "today \(time)"
        }
        if Calendar.current.isDateInYesterday(date) {
            return "yesterday \(time)"
        }
        return date.formatted(date: .abbreviated, time: .omitted)
    }
}
