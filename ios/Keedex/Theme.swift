import SwiftUI

/// The same three as `Theme` in the desktop app's settings. Not a secret.
enum Theme: String, CaseIterable {
    case system, light, dark

    private static let key = "theme"

    /// Nothing saved, or a value that is not known, reads as System.
    static func saved() -> Theme {
        UserDefaults.standard.string(forKey: key).flatMap(Theme.init) ?? .system
    }

    func save() {
        UserDefaults.standard.set(rawValue, forKey: Self.key)
    }

    var name: String {
        switch self {
        case .system: "System"
        case .light: "Light"
        case .dark: "Dark"
        }
    }

    var style: UIUserInterfaceStyle {
        switch self {
        case .system: .unspecified
        case .light: .light
        case .dark: .dark
        }
    }
}

/// Puts the theme on the app's window, and with it on everything in it, alerts too. SwiftUI's
/// `preferredColorScheme` does not reliably go back to the system's, and an alert may not follow
/// it. It shows nothing itself.
struct WindowTheme: UIViewRepresentable {
    let theme: Theme

    final class Probe: UIView {
        var style = UIUserInterfaceStyle.unspecified {
            didSet { window?.overrideUserInterfaceStyle = style }
        }

        // Before the first frame: no flash of the other theme.
        override func didMoveToWindow() {
            super.didMoveToWindow()
            window?.overrideUserInterfaceStyle = style
        }
    }

    func makeUIView(context: Context) -> Probe {
        let probe = Probe()
        probe.style = theme.style
        return probe
    }

    func updateUIView(_ probe: Probe, context: Context) {
        probe.style = theme.style
    }
}
