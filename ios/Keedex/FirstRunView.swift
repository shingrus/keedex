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
            PrivacyLink()
        }
        .padding(24)
        .scrollingWhenTooTall()
        .databasePicker(isPresented: $picking, model: model)
    }
}

extension View {
    /// The screen gets the whole height, so that a `Spacer` still works. When it needs more (large
    /// text, a small iPhone with the keyboard open) it scrolls instead of running off both ends.
    func scrollingWhenTooTall() -> some View {
        GeometryReader { visible in
            ScrollView {
                self.frame(minHeight: visible.size.height)
            }
            .scrollBounceBehavior(.basedOnSize)
            // A drag must not take the keyboard away.
            .scrollDismissesKeyboard(.never)
        }
    }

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
