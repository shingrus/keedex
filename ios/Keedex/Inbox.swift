import Foundation

/// Where iOS puts a copy of a file for an app that another one could not give the original to,
/// as the share sheet does: `Documents/Inbox`, or `tmp/<bundle id>-Inbox`, in the app's own
/// container.
///
/// Such a copy is moved out into `Received`. This file also has the one way the app deletes a
/// file: only one that lies directly in a folder it is told, and those are the inbox folders and
/// `Received`.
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

    private static func lies(_ url: URL, directlyIn folders: [URL]) -> Bool {
        let parent = folder(of: url)
        return folders.contains { $0.resolvingSymlinksInPath().path == parent }
    }

    /// Whether the file is in the app's own container. Nothing the person keeps is there, so a
    /// file handed over from there is a copy.
    static func isCopy(_ url: URL) -> Bool {
        let home = URL(fileURLWithPath: NSHomeDirectory(), isDirectory: true)
        return folder(of: url).hasPrefix(home.resolvingSymlinksInPath().path + "/")
    }

    /// Whether the file lies in an inbox folder, so that it may be moved away or deleted.
    static func holds(_ url: URL) -> Bool {
        lies(url, directlyIn: folders)
    }

    /// Delete the file if it lies directly in one of these folders, else leave it. A folder is
    /// never deleted.
    static func delete(_ url: URL, directlyIn folders: [URL]) {
        let isFolder = (try? url.resourceValues(forKeys: [.isDirectoryKey]))?.isDirectory == true
        guard !isFolder, lies(url, directlyIn: folders) else { return }
        try? FileManager.default.removeItem(at: url)
    }

    /// Delete the file if it lies in an inbox folder.
    static func discard(_ url: URL) {
        delete(url, directlyIn: folders)
    }

    /// Delete the copies that were never taken. Not at launch: the launch may be for a copy that
    /// is about to be handed over. It is done on the way to the background, when every file that
    /// was handed over has been.
    static func empty() {
        for folder in folders {
            let files = try? FileManager.default.contentsOfDirectory(
                at: folder, includingPropertiesForKeys: nil)
            files?.forEach(discard)
        }
    }
}
