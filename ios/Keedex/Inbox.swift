import Foundation

/// Where iOS puts a copy of a file for an app that another one could not give the original to:
/// `Documents/Inbox`, or `tmp/<bundle id>-Inbox`, in the app's own container.
///
/// Such a copy is never opened: it would be remembered as the database, and go stale without a
/// word. It is deleted. Nothing here touches a file outside these two folders.
enum Inbox {
    private static var folders: [URL] {
        let home = URL(fileURLWithPath: NSHomeDirectory(), isDirectory: true)
        let id = Bundle.main.bundleIdentifier ?? ""
        return [
            home.appendingPathComponent("Documents/Inbox", isDirectory: true),
            home.appendingPathComponent("tmp/\(id)-Inbox", isDirectory: true),
        ]
    }

    /// The folder of a file, with links resolved, so that two spellings of one place compare.
    /// Of the folder and not the file: the file may be gone already.
    private static func folder(of url: URL) -> String {
        url.deletingLastPathComponent().resolvingSymlinksInPath().path
    }

    /// Whether the file is in the app's own container. The app keeps no documents there, so a
    /// file handed over from there is a copy.
    static func isCopy(_ url: URL) -> Bool {
        let home = URL(fileURLWithPath: NSHomeDirectory(), isDirectory: true)
        return folder(of: url).hasPrefix(home.resolvingSymlinksInPath().path + "/")
    }

    /// Delete the file if it lies in an inbox folder, else leave it.
    static func discard(_ url: URL) {
        let parent = folder(of: url)
        guard folders.contains(where: { $0.resolvingSymlinksInPath().path == parent }) else {
            return
        }
        try? FileManager.default.removeItem(at: url)
    }

    /// Delete what an earlier run left: a copy it never got to.
    static func empty() {
        for folder in folders {
            let files = try? FileManager.default.contentsOfDirectory(
                at: folder, includingPropertiesForKeys: nil)
            files?.forEach(discard)
        }
    }
}
