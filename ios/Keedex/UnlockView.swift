import SwiftUI

struct UnlockView: View {
    private enum Field {
        case hidden, visible
    }

    /// When the file's facts are asked for again.
    private struct FactsRequest: Equatable {
        let file: DatabaseFile?
        let isActive: Bool
    }

    @Environment(AppModel.self) private var model
    @Environment(\.scenePhase) private var scenePhase
    @State private var picking = false
    @State private var facts: DatabaseFile.Facts?
    @FocusState private var focus: Field?

    var body: some View {
        @Bindable var model = model
        VStack(spacing: 16) {
            VStack(spacing: 4) {
                Text(facts?.current.name ?? model.database?.name ?? "")
                    .font(.title2.bold())
                // A space holds the line until the facts arrive.
                Text(facts?.line ?? " ")
                    .font(.footnote)
                    .foregroundStyle(.secondary)
            }
            .padding(.top, 32)

            HStack {
                Group {
                    if model.isPasswordShown {
                        TextField("Master password", text: $model.password)
                            .focused($focus, equals: .visible)
                    } else {
                        SecureField("Master password", text: $model.password)
                            .focused($focus, equals: .hidden)
                    }
                }
                // The keyboard must not learn or correct a password.
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
                .submitLabel(.go)
                .onSubmit { model.unlock() }

                Button {
                    model.isPasswordShown.toggle()
                    focusPassword()
                } label: {
                    Image(systemName: model.isPasswordShown ? "eye.slash" : "eye")
                }
                .accessibilityLabel(model.isPasswordShown ? "Hide password" : "Show password")
            }
            .padding(12)
            .background(Color(.secondarySystemBackground), in: RoundedRectangle(cornerRadius: 10))

            if let problem = model.problem {
                Text(problem)
                    .font(.footnote)
                    .foregroundStyle(.red)
                    .frame(maxWidth: .infinity, alignment: .leading)
            }

            Button {
                model.unlock()
            } label: {
                Group {
                    if model.isUnlocking || model.isOpening {
                        ProgressView()
                    } else {
                        Text("Unlock")
                    }
                }
                .frame(maxWidth: .infinity)
            }
            .buttonStyle(.borderedProminent)
            .controlSize(.large)
            .disabled(model.isUnlocking || model.isOpening)

            Button("Open another database") {
                // Its prompt must not come up over the file picker.
                model.endCheck()
                picking = true
            }
            .font(.footnote)
            .disabled(model.isUnlocking || model.isOpening)

            Spacer()
            PrivacyLink()
        }
        .padding(24)
        .scrollingWhenTooTall()
        .databasePicker(isPresented: $picking, model: model)
        .onChange(of: model.database) {
            facts = nil
        }
        // At first, for another database, and every time the app is active again.
        .task(id: FactsRequest(file: model.database, isActive: scenePhase == .active)) {
            guard scenePhase == .active else { return }
            if !picking {
                model.checkIfDue()
                // No keyboard under the Face ID prompt, nor once it has started an unlock.
                if !model.isChecking && !model.isUnlocking {
                    focusPassword()
                }
            }
            let found = await model.databaseFacts()
            if !Task.isCancelled {
                facts = found
            }
        }
        // The keyboard's Go key drops the focus; after a failed try it comes back.
        .onChange(of: model.isUnlocking) { _, isUnlocking in
            if !isUnlocking {
                focusPassword()
            }
        }
        // A check that the picker held back must not come up later, out of nowhere.
        .onChange(of: picking) { _, isPicking in
            guard !isPicking, scenePhase == .active else { return }
            model.skipDueCheck()
            if !model.isOpening {
                focusPassword()
            }
        }
        // And after a check that did not lead to an unlock.
        .onChange(of: model.endedChecks) {
            if !model.isUnlocking && !picking {
                focusPassword()
            }
        }
    }

    private func focusPassword() {
        focus = model.isPasswordShown ? .visible : .hidden
    }
}
