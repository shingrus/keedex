import Foundation

/// The one database the app remembers: a security-scoped bookmark of a file from the Files app.
/// A bookmark is not a secret, so it is kept in UserDefaults. The file is only ever read.
struct DatabaseFile: Sendable {
    let url: URL

    private static let key = "databaseBookmark"

    static func remembered() -> DatabaseFile? {
        guard let bookmark = UserDefaults.standard.data(forKey: key) else { return nil }
        var isStale = false
        guard
            let url = try? URL(resolvingBookmarkData: bookmark, bookmarkDataIsStale: &isStale)
        else { return nil }
        if isStale {
            _ = try? remember(url)
        }
        return DatabaseFile(url: url)
    }

    static func remember(_ url: URL) throws -> DatabaseFile {
        let file = DatabaseFile(url: url)
        let bookmark = try file.withAccess { try url.bookmarkData() }
        UserDefaults.standard.set(bookmark, forKey: key)
        return file
    }

    private func withAccess<T>(_ body: () throws -> T) rethrows -> T {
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
        try withAccess {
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

    var name: String {
        url.lastPathComponent
    }

    /// Where the file lives and when it changed, e.g. "iCloud Drive · changed today 09:14".
    var facts: String {
        withAccess {
            // A fresh URL value, so that no cached date is shown.
            var fresh = url
            fresh.removeAllCachedResourceValues()
            let values = try? fresh.resourceValues(
                forKeys: [.contentModificationDateKey, .isUbiquitousItemKey])
            var parts = [place(isInICloud: values?.isUbiquitousItem == true)]
            if let changed = values?.contentModificationDate {
                parts.append("changed \(Self.describe(changed))")
            }
            return parts.joined(separator: " · ")
        }
    }

    /// The system does not say which app provides a file; iCloud Drive and Dropbox can be told
    /// apart from the rest, and the rest is "Files".
    private func place(isInICloud: Bool) -> String {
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
