import Foundation

/// The copy of a database that was handed over, in `Application Support/Received`: the app's own
/// folder, which the Files app does not show. It is in the device's backup like the rest of the
/// app's data, so a restored phone still has it. One copy is kept, the one that is remembered.
enum Received {
    private static var folder: URL {
        FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
            .appendingPathComponent("Received", isDirectory: true)
    }

    /// Where the copy of this name is. Asked anew every time: the path of the app's container can
    /// change with an update or a restore, so only the name is remembered.
    static func url(of name: String) -> URL {
        folder.appendingPathComponent((name as NSString).lastPathComponent)
    }

    /// Take a handed-over copy in under its own name. It is moved out of an inbox folder, and
    /// copied from anywhere else. The copy that was kept before stays until `prune`, unless it
    /// has the same name: then it is replaced in one step, or not at all.
    static func keep(_ url: URL) -> Bool {
        let manager = FileManager.default
        guard isFile(url),
            (try? manager.createDirectory(at: folder, withIntermediateDirectories: true)) != nil
        else { return false }
        let staging = folder.appendingPathComponent(".incoming-\(UUID().uuidString)")
        defer { Inbox.delete(staging, directlyIn: [folder]) }
        let moved = Inbox.holds(url) && (try? manager.moveItem(at: url, to: staging)) != nil
        if !moved, (try? manager.copyItem(at: url, to: staging)) == nil {
            return false
        }
        return rename(staging.path, self.url(of: url.lastPathComponent).path) == 0
    }

    private static func isFile(_ url: URL) -> Bool {
        (try? url.resourceValues(forKeys: [.isRegularFileKey]))?.isRegularFile == true
    }

    /// Whether there is a copy of this name.
    static func holds(_ name: String) -> Bool {
        isFile(url(of: name))
    }

    private static func files(_ options: FileManager.DirectoryEnumerationOptions = []) -> [URL] {
        let found = try? FileManager.default.contentsOfDirectory(
            at: folder, includingPropertiesForKeys: nil, options: options)
        return found ?? []
    }

    /// The name of the one file in the folder, hidden ones apart; nil if there are none or more.
    static func onlyName() -> String? {
        let found = files(.skipsHiddenFiles).filter(isFile)
        return found.count == 1 ? found[0].lastPathComponent : nil
    }

    /// Which file a path leads to, whatever its spelling.
    private static func identity(_ url: URL) -> NSObject? {
        let values = try? url.resourceValues(forKeys: [.fileResourceIdentifierKey])
        return values?.fileResourceIdentifier as? NSObject
    }

    /// Delete every file in the folder but the copy of this name; all of them for nil. The copy
    /// is told by the file and not by its spelling: where case does not matter in names, a file
    /// keeps the spelling of the one it replaced. If it cannot be told, nothing is deleted.
    static func prune(keeping name: String?) {
        var kept: NSObject?
        if let name {
            guard holds(name), let found = identity(url(of: name)) else { return }
            kept = found
        }
        for file in files() {
            if let kept, identity(file)?.isEqual(kept) != false { continue }
            Inbox.delete(file, directlyIn: [folder])
        }
    }
}
