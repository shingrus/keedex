import SwiftUI

struct UnlockView: View {
    private enum Field {
        case hidden, visible
    }

    @Environment(AppModel.self) private var model
    @State private var showPassword = false
    @State private var picking = false
    @State private var facts = ""
    @FocusState private var focus: Field?

    var body: some View {
        @Bindable var model = model
        VStack(spacing: 16) {
            VStack(spacing: 4) {
                Text(model.database?.name ?? "")
                    .font(.title2.bold())
                Text(facts)
                    .font(.footnote)
                    .foregroundStyle(.secondary)
            }
            .padding(.top, 32)

            HStack {
                Group {
                    if showPassword {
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
                    showPassword.toggle()
                    focus = showPassword ? .visible : .hidden
                } label: {
                    Image(systemName: showPassword ? "eye.slash" : "eye")
                }
                .accessibilityLabel(showPassword ? "Hide password" : "Show password")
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
                    if model.isUnlocking {
                        ProgressView()
                    } else {
                        Text("Unlock")
                    }
                }
                .frame(maxWidth: .infinity)
            }
            .buttonStyle(.borderedProminent)
            .controlSize(.large)
            .disabled(model.isUnlocking)

            Button("Open another database") {
                picking = true
            }
            .font(.footnote)
            .disabled(model.isUnlocking)

            Spacer()
        }
        .padding(24)
        .databasePicker(isPresented: $picking, model: model)
        .task(id: model.database?.url) {
            facts = model.database?.facts ?? ""
            focus = .hidden
        }
    }
}
