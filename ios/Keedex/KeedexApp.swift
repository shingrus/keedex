import SwiftUI

@main
struct KeedexApp: App {
    @Environment(\.scenePhase) private var scenePhase
    @State private var model = AppModel()

    var body: some Scene {
        WindowGroup {
            RootView()
                .environment(model)
        }
        // Auto-lock: going to the background always locks.
        .onChange(of: scenePhase) { _, phase in
            if phase == .background {
                model.lock()
            }
        }
    }
}

struct RootView: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        if model.isUnlocked {
            EntriesView()
        } else if model.database != nil {
            UnlockView()
        } else {
            FirstRunView()
        }
    }
}
