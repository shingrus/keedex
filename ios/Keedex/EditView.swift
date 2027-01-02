import SwiftUI

/// The edit form, drawn by `EntryView` in place of the entry. Not a sheet: the privacy cover of
/// `RootView` would not cover one.
struct EditView: View {
    @Environment(AppModel.self) private var model
    /// The field whose mask was just tapped: it takes the focus.
    @State private var tapped: EntryField?

    var body: some View {
        List {
            if let form = model.edit {
                row("Title", .title, form)
                row("Username", .username, form)
                row("Password", .password, form)
                row("URL", .url, form)
                row("Notes", .notes, form)
            }
        }
        .disabled(model.isSaving)
        // No way out but the two buttons; this also takes the swipe back away.
        .navigationBarBackButtonHidden(true)
        .toolbar {
            ToolbarItem(placement: .cancellationAction) {
                Button("Cancel") { model.cancelEditing() }
                    .disabled(model.isSaving)
            }
            ToolbarItem(placement: .confirmationAction) {
                Button("Save") { model.save() }
                    .disabled(model.isSaving)
            }
        }
    }

    private func row(_ name: String, _ field: EntryField, _ form: EditForm) -> some View {
        let state = form[field]
        return HStack {
            VStack(alignment: .leading, spacing: 2) {
                Text(name)
                    .font(.footnote)
                    .foregroundStyle(Color.secondary)
                input(name, field, state)
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            if state.isHidden {
                Button {
                    model.toggleShown(field)
                } label: {
                    Image(systemName: state.isShown ? "eye.slash" : "eye")
                        .frame(minWidth: 32, minHeight: 32)
                }
                .buttonStyle(.borderless)
                .accessibilityLabel(
                    "\(state.isShown ? "Hide" : "Show") \(field == .url ? name : name.lowercased())")
            }
        }
    }

    @ViewBuilder
    private func input(_ name: String, _ field: EntryField, _ state: EditForm.Field) -> some View {
        // Neither capitals nor corrections, and nothing for the keyboard to learn.
        let isExact = state.isHidden || field != .title && field != .notes
        let text = Binding(
            get: { model.edit?[field].text ?? "" },
            set: { model.setText($0, of: field) })
        if !state.isLoaded || field == .notes && state.isHidden && !state.isShown {
            // The mask, not a field: nothing can be written over a value that is not there.
            Button {
                if field == .notes {
                    model.toggleShown(field)
                } else if model.loadField(field) {
                    tapped = field
                }
            } label: {
                Text("••••••••")
                    .foregroundStyle(Color.secondary)
                    .frame(maxWidth: .infinity, alignment: .leading)
            }
            .buttonStyle(.borderless)
            .accessibilityLabel(name)
        } else if !isExact {
            Group {
                if field == .notes {
                    // The insets of its UITextView are cancelled: the text lines up with the other fields.
                    TextEditor(text: text)
                        .frame(minHeight: 120)
                        .padding(.horizontal, -5)
                        .padding(.top, -8)
                } else {
                    TextField("", text: text)
                }
            }
            .accessibilityLabel(name)
        } else if field == .notes {
            ExactTextView(text: state.text, label: name) { text.wrappedValue = $0 }
        } else {
            ExactTextField(
                text: state.text, isSecure: state.isHidden && !state.isShown,
                keyboard: field == .url ? .URL : .default, label: name,
                takesFocus: tapped == field,
                onFocus: { if tapped == field { tapped = nil } },
                onEdit: { text.wrappedValue = $0 })
        }
    }
}
