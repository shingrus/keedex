import SwiftUI

struct SettingsView: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        @Bindable var model = model
        Form {
            // No switch without a name, should biometrics stop being usable while this is up.
            if let name = model.biometry {
                Toggle(
                    name,
                    isOn: Binding(
                        get: { model.usesBiometry },
                        set: { model.setUsesBiometry($0) }))
            }
            VStack(alignment: .leading) {
                Text("Theme")
                Picker("Theme", selection: $model.theme) {
                    ForEach(Theme.allCases, id: \.self) { theme in
                        Text(theme.name).tag(theme)
                    }
                }
                .pickerStyle(.segmented)
                // A segmented control does not show its label: VoiceOver is told here.
                .accessibilityElement(children: .contain)
                .accessibilityLabel("Theme")
            }
        }
        .navigationTitle("Settings")
        .navigationBarTitleDisplayMode(.inline)
    }
}
