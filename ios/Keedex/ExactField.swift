import SwiftUI
import UIKit

// Fields that take what is typed as it is: no capitals, corrections, predictions or smart
// punctuation, which a SwiftUI field cannot all switch off. They report only what the user does:
// setting their text from here calls nothing.

/// One line, hidden or plain. The eye changes the field it is on, so the focus and the cursor
/// stay.
struct ExactTextField: UIViewRepresentable {
    let text: String
    let isSecure: Bool
    let keyboard: UIKeyboardType
    let label: String
    /// Take the focus when made: the mask that was tapped has become this field.
    let takesFocus: Bool
    let onFocus: () -> Void
    let onEdit: (String) -> Void

    func makeCoordinator() -> Coordinator {
        Coordinator()
    }

    func makeUIView(context: Context) -> Field {
        let field = Field()
        field.makeExact()
        field.autocapitalizationType = .none
        field.autocorrectionType = .no
        field.spellCheckingType = .no
        field.smartQuotesType = .no
        field.smartDashesType = .no
        field.smartInsertDeleteType = .no
        field.inlinePredictionType = .no
        field.isSecureTextEntry = isSecure
        field.text = text
        field.focusesWhenShown = takesFocus
        field.delegate = context.coordinator
        field.addTarget(
            context.coordinator, action: #selector(Coordinator.edited(_:)), for: .editingChanged)
        return field
    }

    func updateUIView(_ field: Field, context: Context) {
        context.coordinator.onFocus = onFocus
        context.coordinator.onEdit = onEdit
        field.onEdit = onEdit
        field.keyboardType = keyboard
        field.accessibilityLabel = label
        field.isEnabled = context.environment.isEnabled
        if field.isSecureTextEntry != isSecure {
            let selection = field.selectedTextRange
            field.isSecureTextEntry = isSecure
            field.selectedTextRange = selection
        }
        if !(field.text ?? "").utf8.elementsEqual(text.utf8) {
            field.text = text
        }
    }

    /// As wide as the row, however long the text is.
    func sizeThatFits(_ proposal: ProposedViewSize, uiView: Field, context: Context) -> CGSize? {
        CGSize(
            width: proposal.replacingUnspecifiedDimensions().width,
            height: uiView.intrinsicContentSize.height)
    }

    final class Field: UITextField {
        var onEdit: (String) -> Void = { _ in }
        var focusesWhenShown = false

        func makeExact() {
            font = .preferredFont(forTextStyle: .body)
            adjustsFontForContentSizeCategory = true
            setContentCompressionResistancePriority(.defaultLow, for: .horizontal)
        }

        override func didMoveToWindow() {
            super.didMoveToWindow()
            guard window != nil, focusesWhenShown else { return }
            focusesWhenShown = false
            DispatchQueue.main.async { self.becomeFirstResponder() }
        }

        /// A hidden field of the system empties itself at the first key after it got the focus.
        /// Here that key removes one character, or what is selected.
        override func deleteBackward() {
            guard isSecureTextEntry, markedTextRange == nil, let selected = selectedTextRange
            else {
                super.deleteBackward()
                return
            }
            var start = offset(from: beginningOfDocument, to: selected.start)
            let end = offset(from: beginningOfDocument, to: selected.end)
            if start == end {
                guard start > 0 else { return }
                start = ((text ?? "") as NSString).rangeOfComposedCharacterSequence(at: start - 1)
                    .location
            }
            replace(NSRange(location: start, length: end - start), with: "")
        }

        /// Change the text as the user asked, put the cursor behind the change and report it.
        func replace(_ range: NSRange, with string: String) {
            let changed = ((text ?? "") as NSString).replacingCharacters(in: range, with: string)
            text = changed
            let caret = range.location + (string as NSString).length
            if let position = position(from: beginningOfDocument, offset: caret) {
                selectedTextRange = textRange(from: position, to: position)
            }
            onEdit(changed)
        }
    }

    final class Coordinator: NSObject, UITextFieldDelegate {
        var onFocus: () -> Void = {}
        var onEdit: (String) -> Void = { _ in }

        @objc func edited(_ field: UITextField) {
            onEdit(field.text ?? "")
        }

        /// A hidden field is changed here and not by the system, which would empty it first.
        func textField(
            _ field: UITextField, shouldChangeCharactersIn range: NSRange,
            replacementString string: String
        ) -> Bool {
            guard field.isSecureTextEntry, field.markedTextRange == nil,
                let field = field as? Field
            else { return true }
            field.replace(range, with: string)
            return false
        }

        func textFieldDidBeginEditing(_ field: UITextField) {
            onFocus()
        }

        func textFieldShouldReturn(_ field: UITextField) -> Bool {
            field.resignFirstResponder()
            return false
        }
    }
}

/// Several lines, never hidden.
struct ExactTextView: UIViewRepresentable {
    let text: String
    let label: String
    let onEdit: (String) -> Void

    func makeCoordinator() -> Coordinator {
        Coordinator()
    }

    func makeUIView(context: Context) -> UITextView {
        let view = UITextView()
        view.font = .preferredFont(forTextStyle: .body)
        view.adjustsFontForContentSizeCategory = true
        view.textColor = .label
        view.backgroundColor = .clear
        view.textContainerInset = .zero
        view.textContainer.lineFragmentPadding = 0
        view.autocapitalizationType = .none
        view.autocorrectionType = .no
        view.spellCheckingType = .no
        view.smartQuotesType = .no
        view.smartDashesType = .no
        view.smartInsertDeleteType = .no
        view.inlinePredictionType = .no
        view.text = text
        view.delegate = context.coordinator
        return view
    }

    func updateUIView(_ view: UITextView, context: Context) {
        context.coordinator.onEdit = onEdit
        view.accessibilityLabel = label
        view.isEditable = context.environment.isEnabled
        if !view.text.utf8.elementsEqual(text.utf8) {
            view.text = text
        }
    }

    /// A fixed height, with the text scrolling inside.
    func sizeThatFits(
        _ proposal: ProposedViewSize, uiView: UITextView, context: Context
    ) -> CGSize? {
        CGSize(width: proposal.replacingUnspecifiedDimensions().width, height: 120)
    }

    final class Coordinator: NSObject, UITextViewDelegate {
        var onEdit: (String) -> Void = { _ in }

        func textViewDidChange(_ view: UITextView) {
            onEdit(view.text)
        }
    }
}
