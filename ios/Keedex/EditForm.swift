/// The state of the edit form of one entry. AppModel holds it, so that a lock can take what was
/// typed.
struct EditForm {
    struct Field {
        /// Empty while not `isLoaded`: then it stands for nothing.
        var text: String
        /// What the entry holds; nil when a hidden value was not fetched.
        var original: String?
        /// Drawn with an eye.
        let isHidden: Bool
        var isShown = false
        /// `text` is the value. A hidden one is fetched only when it is looked at or edited.
        var isLoaded: Bool

        /// What is to be saved: nil for a field that was not changed.
        var change: String? {
            // By the bytes: Swift takes two spellings of one character for equal.
            let isSame = original.map { $0.utf8.elementsEqual(text.utf8) } ?? false
            return isLoaded && !isSame ? text : nil
        }

        mutating func load(_ value: String) {
            text = value
            original = value
            isLoaded = true
        }
    }

    let id: String
    /// Made from typing that was kept when the app locked.
    let isRestored: Bool
    /// "Discard changes?" is up.
    var isAskingDiscard = false
    private var title: Field
    private var username: Field
    private var password: Field
    private var url: Field
    private var notes: Field

    /// `kept` holds the values that were typed before a lock; they are shown as typed, hidden
    /// ones with the eye closed.
    init(_ entry: EntryDetails, kept: EntryEdit? = nil) {
        func field(_ value: String, hidden: Bool, typed: String?) -> Field {
            Field(
                text: typed ?? (hidden ? "" : value), original: hidden ? nil : value,
                isHidden: hidden, isLoaded: typed != nil || !hidden)
        }
        id = entry.id
        isRestored = kept != nil
        title = field(entry.title, hidden: entry.titleHidden, typed: kept?.title)
        username = field(entry.username, hidden: entry.usernameHidden, typed: kept?.username)
        url = field(entry.url, hidden: entry.urlHidden, typed: kept?.url)
        notes = field(entry.notes, hidden: entry.notesHidden, typed: kept?.notes)
        // Always hidden. Without one there is nothing to fetch: it is empty.
        password = field("", hidden: true, typed: kept?.password)
        if !entry.hasPassword {
            password.original = ""
            password.isLoaded = true
        }
    }

    subscript(_ field: EntryField) -> Field {
        get {
            switch field {
            case .title: title
            case .username: username
            case .password: password
            case .url: url
            case .notes: notes
            }
        }
        set {
            switch field {
            case .title: title = newValue
            case .username: username = newValue
            case .password: password = newValue
            case .url: url = newValue
            case .notes: notes = newValue
            }
        }
    }

    /// Only the changed fields.
    var edit: EntryEdit {
        EntryEdit(
            title: title.change, username: username.change, password: password.change,
            url: url.change, notes: notes.change)
    }

    var hasChanges: Bool {
        [title, username, password, url, notes].contains { $0.change != nil }
    }
}
