import SwiftUI

/// The edit form, drawn by `EntryView` in place of the entry. Not a sheet: the privacy cover of
/// `RootView` would not cover one.
struct EditView: View {
    /// Apart for the two forms of a field, so that the focus can follow the eye.
    private struct Focus: Hashable {
        let field: EntryField
        let isShown: Bool
    }

    @Environment(AppModel.self) private var model
    @FocusState private var focus: Focus?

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
                    toggle(field)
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
        let focused = Focus(field: field, isShown: state.isShown)
        if !state.isLoaded || field == .notes && state.isHidden && !state.isShown {
            // The mask, not a field: nothing can be written over a value that is not there.
            Button {
                if field == .notes {
                    toggle(field)
                } else if model.loadField(field) {
                    // Once the field is there.
                    Task { focus = focused }
                }
            } label: {
                Text("••••••••")
                    .foregroundStyle(Color.secondary)
                    .frame(maxWidth: .infinity, alignment: .leading)
            }
            .buttonStyle(.borderless)
            .accessibilityLabel(name)
        } else {
            Group {
                if field == .notes {
                    TextEditor(text: text)
                        .frame(minHeight: 120)
                } else if state.isHidden && !state.isShown {
                    SecureField("", text: text)
                } else {
                    TextField("", text: text)
                }
            }
            .focused($focus, equals: focused)
            .textInputAutocapitalization(isExact ? .never : nil)
            .autocorrectionDisabled(isExact)
            .keyboardType(field == .url ? .URL : .default)
            .accessibilityLabel(name)
        }
    }

    private func toggle(_ field: EntryField) {
        let wasFocused = focus?.field == field
        model.toggleShown(field)
        if wasFocused, let isShown = model.edit?[field].isShown {
            Task { focus = Focus(field: field, isShown: isShown) }
        }
    }
}
