import SwiftUI

struct EntriesView: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        @Bindable var model = model
        NavigationStack(path: $model.path) {
            List(model.rows, id: \.id) { row in
                HStack {
                    Button {
                        model.path = [.entry(id: row.id)]
                    } label: {
                        VStack(alignment: .leading) {
                            Text(row.title.isEmpty ? "Untitled" : row.title)
                            if !row.username.isEmpty {
                                Text(row.username)
                                    .font(.footnote)
                                    .foregroundStyle(.secondary)
                            }
                        }
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)

                    CopyButton(label: "Copy password") {
                        model.copyPassword(row.id)
                    }
                }
            }
            .listStyle(.plain)
            .safeAreaInset(edge: .top) {
                HStack(spacing: 12) {
                    TextField("Search entries", text: $model.query)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .padding(10)
                        .background(
                            Color(.secondarySystemBackground),
                            in: RoundedRectangle(cornerRadius: 10))
                    if model.biometry != nil {
                        Button {
                            model.path = [.settings]
                        } label: {
                            Image(systemName: "gearshape")
                                .font(.title3)
                        }
                        .accessibilityLabel("Settings")
                    }
                    Button {
                        model.lockByButton()
                    } label: {
                        Image(systemName: "lock")
                            .font(.title3)
                    }
                    .accessibilityLabel("Lock")
                }
                .padding(.horizontal)
                .padding(.vertical, 8)
                .background(.bar)
            }
            // The title names the back button of the entry screen.
            .navigationTitle("Entries")
            .toolbar(.hidden, for: .navigationBar)
            .navigationDestination(for: Screen.self) { screen in
                switch screen {
                case .entry(let id): EntryView(id: id)
                case .settings: SettingsView()
                }
            }
        }
        // The setter does nothing: SwiftUI may call it before the button's action, which still
        // needs the password. The buttons and `lock()` are the ways out, and each drops it.
        .alert(
            "Use \(model.offeredName)?",
            isPresented: Binding(get: { model.isOffering }, set: { _ in })
        ) {
            Button("No", role: .cancel) { model.declineOffer() }
            Button("Yes") { model.acceptOffer() }
        }
        .overlay(alignment: .bottom) {
            if let notice = model.notice {
                Text(notice)
                    .font(.footnote)
                    .padding(.horizontal, 16)
                    .padding(.vertical, 10)
                    .background(.regularMaterial, in: Capsule())
                    .padding(.bottom, 24)
                    .allowsHitTesting(false)
            }
        }
    }
}

struct CopyButton: View {
    let label: String
    let action: () -> Void

    var body: some View {
        Button(action: action) {
            Image(systemName: "doc.on.doc")
                .frame(minWidth: 32, minHeight: 32)
        }
        .buttonStyle(.borderless)
        .accessibilityLabel(label)
    }
}
