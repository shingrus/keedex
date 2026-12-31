import Foundation

/// The key file that goes with the remembered database: where it is, by a security-scoped
/// bookmark, and its name. Never what is in it: that is read for every unlock and not kept.
///
/// Everything here asks the app that provides the file: never call it on the main thread.
struct KeyFile: Sendable, Equatable {
    let bookmark: Data
    let name: String

    /// A real key file is tiny; the limit keeps a mistaken pick from filling the memory.
    private static let limit = 16 << 20

    /// For a file that was just picked.
    static func make(_ url: URL) throws -> KeyFile {
        let bookmark = try DatabaseFile.withAccess(url) { try url.bookmarkData() }
        return KeyFile(bookmark: bookmark, name: url.lastPathComponent)
    }

    private func resolve() throws -> (url: URL, isStale: Bool) {
        var isStale = false
        let url = try URL(resolvingBookmarkData: bookmark, bookmarkDataIsStale: &isStale)
        return (url, isStale)
    }

    /// The bytes of the file. Only a regular file within the limit is read.
    func read() throws -> Data {
        try DatabaseFile.coordinatedRead(try resolve().url) { current in
            // A fresh URL value, so that no cached size is trusted.
            var fresh = current
            fresh.removeAllCachedResourceValues()
            let values = try fresh.resourceValues(forKeys: [.isRegularFileKey, .fileSizeKey])
            guard values.isRegularFile == true, let size = values.fileSize, size <= Self.limit
            else { throw CocoaError(.fileReadUnknown) }
            let handle = try FileHandle(forReadingFrom: fresh)
            defer { try? handle.close() }
            var data = Data()
            // One byte past the limit at most: the file may have grown since its size was asked.
            while data.count <= Self.limit,
                let chunk = try handle.read(upToCount: Self.limit + 1 - data.count),
                !chunk.isEmpty
            {
                data.append(chunk)
            }
            guard data.count <= Self.limit else { throw CocoaError(.fileReadTooLarge) }
            return data
        }
    }

    /// What to remember from now on: the file may have been renamed or moved. Nil when the
    /// bookmark does not resolve.
    func refreshed() -> KeyFile? {
        guard let (url, isStale) = try? resolve() else { return nil }
        return DatabaseFile.withAccess(url) {
            let renewed = isStale ? try? url.bookmarkData() : nil
            return KeyFile(bookmark: renewed ?? bookmark, name: url.lastPathComponent)
        }
    }
}
