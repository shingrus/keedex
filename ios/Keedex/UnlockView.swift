import SwiftUI

struct UnlockView: View {
    private enum Field {
        case hidden, visible
    }

    /// What the file picker is up for.
    private enum Pick {
        case database
        /// For this database: another one may arrive while the picker is up.
        case keyFile(databaseID: String)
    }

    /// When the file's facts are asked for again.
    private struct FactsRequest: Equatable {
        /// Only the id: a change of the key file must not ask again.
        let databaseID: String?
        let isActive: Bool
    }

    @Environment(AppModel.self) private var model
    @Environment(\.scenePhase) private var scenePhase
    @State private var picking = false
    @State private var pickedFor = Pick.database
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

            keyFileRow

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
                pickedFor = .database
                picking = true
            }
            .font(.footnote)
            .disabled(model.isUnlocking || model.isOpening)

            Spacer()
            PrivacyLink()
        }
        .padding(24)
        .scrollingWhenTooTall()
        // One picker for both: two `fileImporter`s on one view do not work reliably.
        .fileImporter(isPresented: $picking, allowedContentTypes: [.data]) { result in
            guard case .success(let url) = result else { return }
            switch pickedFor {
            case .database:
                model.open(url)
            case .keyFile(let databaseID):
                if model.database?.id == databaseID {
                    model.pickKeyFile(url)
                }
            }
        }
        .onChange(of: model.database?.id) {
            facts = nil
        }
        // At first, for another database, and every time the app is active again.
        .task(id: FactsRequest(databaseID: model.database?.id, isActive: scenePhase == .active)) {
            guard scenePhase == .active else { return }
            if !picking {
                model.checkIfDue()
                // No keyboard under the Face ID prompt, nor once it has started an unlock.
                if !model.isChecking && !model.isUnlocking {
                    focusPassword()
                }
            }
            // Side by side: a slow key file must not hold up the database's line.
            // `model` in `body` is a `var`, which a concurrent child cannot capture.
            let shared = model
            async let keyFile: Void = shared.refreshKeyFile()
            let found = await model.databaseFacts()
            if !Task.isCancelled {
                facts = found
            }
            await keyFile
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
        // After a key file was picked no new database brings the focus back.
        .onChange(of: model.endedKeyFilePicks) {
            if !model.isUnlocking && !model.isOpening && !picking {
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

    /// Both states are as tall as their line of text, so that nothing below jumps.
    private var keyFileRow: some View {
        HStack(spacing: 6) {
            if let keyFile = model.database?.keyFile {
                Image(systemName: "doc")
                    .accessibilityHidden(true)
                Text(keyFile.name)
                    .lineLimit(1)
                    .truncationMode(.middle)
                Spacer(minLength: 16)
                Button {
                    model.removeKeyFile()
                } label: {
                    Image(systemName: "xmark")
                        // A larger place to tap that takes no room.
                        .padding(14)
                        .contentShape(Rectangle())
                        .padding(-14)
                }
                .accessibilityLabel("Remove key file")
            } else {
                Button {
                    // Its prompt must not come up over the file picker.
                    model.endCheck()
                    if let id = model.database?.id {
                        pickedFor = .keyFile(databaseID: id)
                        picking = true
                    }
                } label: {
                    HStack(spacing: 6) {
                        Image(systemName: "doc")
                            .accessibilityHidden(true)
                        Text("Add key file")
                    }
                }
                Spacer()
            }
        }
        .font(.footnote)
        .disabled(model.isUnlocking || model.isOpening)
    }

    private func focusPassword() {
        focus = model.isPasswordShown ? .visible : .hidden
    }
}
