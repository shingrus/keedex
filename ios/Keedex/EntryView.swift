import SwiftUI

/// One entry. "Edit" puts the form of `EditView` in its place.
struct EntryView: View {
    let id: String
    @Environment(AppModel.self) private var model
    @Environment(\.openURL) private var openURL

    private static let mask = "••••••••"

    /// How the field of a row is copied: by its icon, and by a tap on the row outside its other
    /// icons (eye, open).
    private struct RowCopy {
        let label: String
        let action: () -> Void
    }

    var body: some View {
        // A container of its own, so that what is attached below stays when the form comes and
        // goes.
        ZStack {
            if model.edit?.id == id {
                EditView()
            } else {
                fields
                    .toolbar {
                        if model.canEdit && model.details?.id == id {
                            ToolbarItem(placement: .primaryAction) {
                                Button("Edit") { model.startEditing() }
                            }
                        }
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
        // In the model, so that a lock takes it away.
        .alert(
            "Discard changes?",
            isPresented: Binding(
                get: { model.edit?.isAskingDiscard == true },
                set: { if !$0 { model.stopAskingDiscard() } })
        ) {
            Button("Discard", role: .destructive) { model.discardEditing() }
            Button("Keep editing", role: .cancel) {}
        }
    }

    private var fields: some View {
        List {
            if let entry = model.details, entry.id == id {
                row(
                    "Username",
                    copy: entry.usernameHidden || !entry.username.isEmpty
                        ? RowCopy(label: "Copy username") { model.copyUsername(id) } : nil
                ) {
                    Text(entry.usernameHidden ? Self.mask : entry.username)
                } buttons: {
                }

                row(
                    "Password",
                    copy: entry.hasPassword
                        ? RowCopy(label: "Copy password") { model.copyPassword(id) } : nil
                ) {
                    if entry.hasPassword {
                        Text(model.revealedPassword ?? Self.mask)
                            .monospaced()
                    } else {
                        Text("None")
                            .foregroundStyle(Color.secondary)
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
                    }
                }

                if entry.hasCode {
                    row(
                        "One-time code",
                        copy: model.code != nil
                            ? RowCopy(label: "Copy code") { model.copyCode(id) } : nil
                    ) {
                        if let code = model.code {
                            HStack(spacing: 8) {
                                Text(code.code)
                                    .monospaced()
                                Text("\(code.secondsLeft) s")
                                    .font(.footnote)
                                    .foregroundStyle(Color.secondary)
                            }
                        } else {
                            Text("Unavailable")
                                .foregroundStyle(Color.secondary)
                        }
                    } buttons: {
                    }
                }

                row(
                    "URL",
                    copy: entry.urlHidden || !entry.url.isEmpty
                        ? RowCopy(label: "Copy URL") { model.copyUrl(id) } : nil
                ) {
                    if entry.urlHidden {
                        Text("Protected")
                            .foregroundStyle(Color.secondary)
                    } else {
                        Text(entry.url)
                    }
                } buttons: {
                    if let address = entry.webUrl, let url = URL(string: address) {
                        Button {
                            openURL(url)
                        } label: {
                            Image(systemName: "arrow.up.right.square")
                                .frame(minWidth: 32, minHeight: 32)
                        }
                        .buttonStyle(.borderless)
                        .accessibilityLabel("Open URL")
                    }
                }

                row(
                    "Notes",
                    copy: entry.notesHidden || !entry.notes.isEmpty
                        ? RowCopy(label: "Copy notes") { model.copyNotes(id) } : nil
                ) {
                    if entry.notesHidden {
                        Text("Protected")
                            .foregroundStyle(Color.secondary)
                    } else {
                        Text(entry.notes)
                    }
                } buttons: {
                }
            }
        }
    }

    private var title: String {
        guard let entry = model.details, entry.id == id else { return "" }
        return entry.title.isEmpty ? "Untitled" : entry.title
    }

    /// The name and value of a field, then its `buttons` and the copy icon. With `copy`, the name
    /// and value are a button of the default style: the List gives it the whole row, apart from
    /// the borderless icons.
    private func row(
        _ name: String,
        copy: RowCopy?,
        @ViewBuilder value: () -> some View,
        @ViewBuilder buttons: () -> some View
    ) -> some View {
        let field = VStack(alignment: .leading, spacing: 2) {
            Text(name)
                .font(.footnote)
                .foregroundStyle(Color.secondary)
            value()
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        return HStack {
            if let copy {
                Button(action: copy.action) {
                    // Not the accent colour of a button.
                    field
                        .foregroundStyle(Color.primary)
                        .multilineTextAlignment(.leading)
                }
                .accessibilityHint(copy.label)
            } else {
                field
            }
            buttons()
            if let copy {
                CopyButton(label: copy.label, action: copy.action)
            }
        }
    }
}
