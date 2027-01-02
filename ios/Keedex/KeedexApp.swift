import SwiftUI

@main
struct KeedexApp: App {
    @Environment(\.scenePhase) private var scenePhase
    @State private var model = AppModel()

    var body: some Scene {
        WindowGroup {
            RootView()
                .environment(model)
                // Only files arrive: the app declares no URL scheme.
                .onOpenURL { model.receive($0) }
        }
        // Auto-lock: going to the background always locks.
        .onChange(of: scenePhase) { _, phase in
            if phase == .background {
                model.lockForBackground()
                Inbox.empty()
            }
        }
        // Also when the app is active already at the first look. Apart from the lock above,
        // which must not run at launch.
        .onChange(of: scenePhase, initial: true) { _, phase in
            if phase == .active {
                model.becameActive()
            } else {
                model.resignedActive()
            }
        }
    }
}

struct RootView: View {
    @Environment(AppModel.self) private var model
    @Environment(\.scenePhase) private var scenePhase

    var body: some View {
        screen
            .background(WindowTheme(theme: model.theme))
            // Covered as soon as the app is not active, not only in the background: the app
            // switcher shows an inactive app live (a revealed password, notes, a code), and the
            // system takes its picture on the way to the background, maybe before what `lock()`
            // changes is redrawn. The lock itself stays at `.background`: Control Center, a
            // system alert or the file picker must not lock. No cover under the Face ID prompt.
            .overlay {
                if scenePhase != .active && !model.isCoverOff {
                    PrivacyCover()
                }
            }
    }

    @ViewBuilder private var screen: some View {
        if model.isUnlocked {
            EntriesView()
        } else if model.database != nil {
            UnlockView()
        } else {
            FirstRunView()
        }
    }
}

/// Hides the screen. Nothing on it comes from the database.
private struct PrivacyCover: View {
    var body: some View {
        ZStack {
            Color(.systemBackground)
            Text("Keedex")
                .font(.largeTitle.bold())
        }
        .ignoresSafeArea()
    }
}
