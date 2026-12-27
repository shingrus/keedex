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
        let values = try? url.resourceValues(forKeys: [.isRegularFileKey])
        guard values?.isRegularFile == true,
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

    /// Delete every file in the folder but the one of this name; all of them for nil.
    static func prune(keeping name: String?) {
        let files = try? FileManager.default.contentsOfDirectory(
            at: folder, includingPropertiesForKeys: nil)
        for file in files ?? [] where file.lastPathComponent != name {
            Inbox.delete(file, directlyIn: [folder])
        }
    }
}
