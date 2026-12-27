import SwiftUI

/// One entry, read only.
struct EntryView: View {
    let id: String
    @Environment(AppModel.self) private var model

    private static let mask = "••••••••"

    var body: some View {
        List {
            if let entry = model.details, entry.id == id {
                row("Username") {
                    Text(entry.usernameHidden ? Self.mask : entry.username)
                } buttons: {
                    if entry.usernameHidden || !entry.username.isEmpty {
                        CopyButton(label: "Copy username") { model.copyUsername(id) }
                    }
                }

                row("Password") {
                    if entry.hasPassword {
                        Text(model.revealedPassword ?? Self.mask)
                            .monospaced()
                    } else {
                        Text("None")
                            .foregroundStyle(.secondary)
                    }
                } buttons: {
                    if entry.hasPassword {
                        Button {
                            model.togglePassword()
                        } label: {
                            Image(systemName: model.revealedPassword == nil ? "eye" : "eye.slash")
                                .frame(minWidth: 32, minHeight: 32)
                        }
                        .buttonStyle(.borderless)
                        .accessibilityLabel(
                            model.revealedPassword == nil ? "Show password" : "Hide password")
                        CopyButton(label: "Copy password") { model.copyPassword(id) }
                    }
                }

                if entry.hasCode {
                    row("One-time code") {
                        if let code = model.code {
                            HStack(spacing: 8) {
                                Text(code.code)
                                    .monospaced()
                                Text("\(code.secondsLeft) s")
                                    .font(.footnote)
                                    .foregroundStyle(.secondary)
                            }
                        } else {
                            Text("Unavailable")
                                .foregroundStyle(.secondary)
                        }
                    } buttons: {
                        if model.code != nil {
                            CopyButton(label: "Copy code") { model.copyCode(id) }
                        }
                    }
                }

                row("URL") {
                    if entry.urlHidden {
                        Text("Protected")
                            .foregroundStyle(.secondary)
                    } else if let address = entry.webUrl, let url = URL(string: address) {
                        Link(entry.url, destination: url)
                            .buttonStyle(.borderless)
                    } else {
                        Text(entry.url)
                    }
                } buttons: {
                }

                row("Notes") {
                    if entry.notesHidden {
                        Text("Protected")
                            .foregroundStyle(.secondary)
                    } else {
                        Text(entry.notes)
                    }
                } buttons: {
                }
            }
        }
        .navigationTitle(title)
        .navigationBarTitleDisplayMode(.inline)
        .task(id: id) {
            model.showEntry(id)
            while !Task.isCancelled {
                try? await Task.sleep(for: .seconds(1))
                model.refreshCode()
            }
        }
        // Leaving the screen drops the revealed password.
        .onDisappear { model.closeEntry(id) }
    }

    private var title: String {
        guard let entry = model.details, entry.id == id else { return "" }
        return entry.title.isEmpty ? "Untitled" : entry.title
    }

    private func row(
        _ name: String,
        @ViewBuilder value: () -> some View,
        @ViewBuilder buttons: () -> some View
    ) -> some View {
        HStack {
            VStack(alignment: .leading, spacing: 2) {
                Text(name)
                    .font(.footnote)
                    .foregroundStyle(.secondary)
                value()
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            buttons()
        }
    }
}
