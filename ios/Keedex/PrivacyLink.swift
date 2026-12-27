import SwiftUI

/// Opens the privacy policy in the system browser. App Review wants it reachable inside the app.
struct PrivacyLink: View {
    var body: some View {
        Link("Privacy policy", destination: URL(string: "https://keedex.app/privacy/")!)
            .font(.footnote)
    }
}
