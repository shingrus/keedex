import UIKit

/// The app's own folder for what saving needs, `Application Support/Editing`: the safety copy of
/// a save under way and what was typed when the app locked. Rust writes both, encrypted. Like
/// `Received` it is in the device's backup, so a restored phone can still finish a save or bring
/// the typing back.
enum Editing {
    /// The folder, made if need be. Files in it inherit its protection: complete.
    static var folder: String {
        let manager = FileManager.default
        let support = manager.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
        let folder = support.appendingPathComponent("Editing", isDirectory: true)
        // Apart, so that the protection is not put on `Application Support` too.
        try? manager.createDirectory(at: support, withIntermediateDirectories: true)
        let protection: [FileAttributeKey: Any] = [.protectionKey: FileProtectionType.complete]
        try? manager.createDirectory(
            at: folder, withIntermediateDirectories: false, attributes: protection)
        // Also when it was there already.
        try? manager.setAttributes(protection, ofItemAtPath: folder.path)
        return folder.path
    }
}

/// Time to finish writing after the app has left the screen. Ended once: by `end`, or when the
/// system says the time is up.
@MainActor
final class BackgroundTime {
    private var task = UIBackgroundTaskIdentifier.invalid

    init(expired: @escaping @MainActor () -> Void = {}) {
        task = UIApplication.shared.beginBackgroundTask {
            expired()
            self.end()
        }
    }

    func end() {
        guard task != .invalid else { return }
        UIApplication.shared.endBackgroundTask(task)
        task = .invalid
    }
}
