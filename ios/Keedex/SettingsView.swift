import SwiftUI

struct SettingsView: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        Form {
            // No switch without a name, should biometrics stop being usable while this is up.
            if let name = model.biometry {
                Toggle(
                    name,
                    isOn: Binding(
                        get: { model.usesBiometry },
                        set: { model.setUsesBiometry($0) }))
            }
        }
        .navigationTitle("Settings")
        .navigationBarTitleDisplayMode(.inline)
    }
}
