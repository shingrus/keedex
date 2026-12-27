import SwiftUI

struct FirstRunView: View {
    @Environment(AppModel.self) private var model
    @State private var picking = false

    var body: some View {
        VStack(spacing: 16) {
            Spacer()
            Text("Keedex")
                .font(.largeTitle.bold())
            Text("Your passwords stay in your own KeePass file. No account.")
                .multilineTextAlignment(.center)
                .foregroundStyle(.secondary)
            Spacer()
            if let problem = model.problem {
                Text(problem)
                    .font(.footnote)
                    .foregroundStyle(.red)
            }
            Button {
                picking = true
            } label: {
                Text("Open a database")
                    .frame(maxWidth: .infinity)
            }
            .buttonStyle(.borderedProminent)
            .controlSize(.large)
        }
        .padding(24)
        .databasePicker(isPresented: $picking, model: model)
    }
}

extension View {
    /// The system file picker. Any file can be chosen: other apps declare their own types for
    /// `.kdbx`, and a file that is no database is refused when it is opened.
    func databasePicker(isPresented: Binding<Bool>, model: AppModel) -> some View {
        fileImporter(isPresented: isPresented, allowedContentTypes: [.data]) { result in
            if case .success(let url) = result {
                model.open(url)
            }
        }
    }
}
