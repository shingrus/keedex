import Foundation

/// The one database the app remembers: a security-scoped bookmark of a file from the Files app,
/// and the file's name, so that the unlock screen can show it at once. Neither is a secret, so
/// both are kept in UserDefaults. The file is only ever read.
///
/// `remembered` and `save` only touch UserDefaults. Everything else here asks the app that
/// provides the file, which can be slow or offline: never call it on the main thread.
struct DatabaseFile: Sendable, Equatable {
    let bookmark: Data
    let name: String

    private static let bookmarkKey = "databaseBookmark"
    private static let nameKey = "databaseName"

    static func remembered() -> DatabaseFile? {
        let defaults = UserDefaults.standard
        guard let bookmark = defaults.data(forKey: bookmarkKey) else { return nil }
        return DatabaseFile(bookmark: bookmark, name: defaults.string(forKey: nameKey) ?? "")
    }

    func save() {
        UserDefaults.standard.set(bookmark, forKey: Self.bookmarkKey)
        UserDefaults.standard.set(name, forKey: Self.nameKey)
    }

    /// For a file that was just picked. It is remembered by `save`.
    static func make(_ url: URL) throws -> DatabaseFile {
        let bookmark = try withAccess(url) { try url.bookmarkData() }
        return DatabaseFile(bookmark: bookmark, name: url.lastPathComponent)
    }

    private func resolve() throws -> (url: URL, isStale: Bool) {
        var isStale = false
        let url = try URL(resolvingBookmarkData: bookmark, bookmarkDataIsStale: &isStale)
        return (url, isStale)
    }

    private static func withAccess<T>(_ url: URL, _ body: () throws -> T) rethrows -> T {
        let accessing = url.startAccessingSecurityScopedResource()
        defer {
            if accessing {
                url.stopAccessingSecurityScopedResource()
            }
        }
        return try body()
    }

    /// The encrypted bytes of the file, by a coordinated read, so that the app that provides it
    /// brings the current version first.
    func read() throws -> Data {
        let url = try resolve().url
        return try Self.withAccess(url) {
            var coordinationError: NSError?
            var result: Result<Data, Error> = .failure(CocoaError(.fileReadUnknown))
            NSFileCoordinator().coordinate(readingItemAt: url, error: &coordinationError) { current in
                result = Result { try Data(contentsOf: current) }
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
        /// The bookmark and name to remember from now on: the file was renamed or moved.
        let current: DatabaseFile
    }

    /// Nil when the bookmark no longer leads to a file.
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
            let newBookmark = isStale ? try? url.bookmarkData() : nil
            return Facts(
                line: parts.joined(separator: " · "),
                current: DatabaseFile(
                    bookmark: newBookmark ?? bookmark, name: url.lastPathComponent))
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
