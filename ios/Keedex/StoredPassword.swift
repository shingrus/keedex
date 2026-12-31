import Foundation
// `LAContext` is not marked `Sendable`; `invalidate()` is made to be called while a prompt is up.
@preconcurrency import LocalAuthentication
import Security

/// The master password of the remembered database, in the Keychain, behind Face ID or Touch ID.
/// The item stays on this iPhone, needs a passcode to be set, and is lost when the enrolled face
/// or fingers change. Its account is the database's id, so that it is only ever found for the
/// database it opened, also when a delete failed. There is one item at most.
///
/// Every Keychain call runs on one serial queue, in the order it was asked for on the main actor:
/// not on the main thread, and not in Swift's thread pool. The queue does not wait for the
/// system's prompt, so a delete or a store asked for meanwhile is not held up. A store or a delete
/// that fails says nothing.
enum StoredPassword {
    enum Answer: Sendable {
        case password(String)
        case notFound
        case cancelled
        /// Everything else, among it a lockout after failed tries.
        case failed
    }

    private static let queue = DispatchQueue(
        label: "app.keedex.ios.stored-password", qos: .userInitiated)

    /// Every item of the app's service.
    private static var items: [CFString: Any] {
        [kSecClass: kSecClassGenericPassword, kSecAttrService: "app.keedex.ios.master-password"]
    }

    @MainActor
    static func store(_ password: String, account: String) {
        queue.async {
            SecItemDelete(items as CFDictionary)
            guard
                let access = SecAccessControlCreateWithFlags(
                    nil, kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly, .biometryCurrentSet,
                    nil)
            else { return }
            var item = items
            item[kSecAttrAccount] = account
            item[kSecAttrAccessControl] = access
            item[kSecAttrSynchronizable] = false
            item[kSecValueData] = Data(password.utf8)
            SecItemAdd(item as CFDictionary, nil)
        }
    }

    @MainActor
    static func delete() {
        queue.async {
            SecItemDelete(items as CFDictionary)
        }
    }

    /// Ask for the face or finger and read the password; `completion` is called once. The system
    /// asks only when there is an item. There is no way to the passcode instead. Invalidating
    /// `context` takes the prompt away.
    ///
    /// The item's own access control is what requires biometry. `evaluatePolicy` only brings the
    /// prompt up ahead of the read, in a way that can be cancelled and does not block the queue.
    @MainActor
    static func read(
        account: String, context: LAContext,
        completion: @escaping @MainActor @Sendable (Answer) -> Void
    ) {
        context.localizedFallbackTitle = ""
        queue.async {
            if let answer = withoutPrompt(account: account) {
                deliver(answer, to: completion)
                return
            }
            context.evaluatePolicy(
                .deviceOwnerAuthenticationWithBiometrics, localizedReason: Biometry.reason
            ) { passed, error in
                guard passed else {
                    deliver(answer(refused: error), to: completion)
                    return
                }
                queue.async {
                    deliver(answer(account: account, context: context), to: completion)
                }
            }
        }
    }

    private static func deliver(
        _ answer: Answer, to completion: @escaping @MainActor @Sendable (Answer) -> Void
    ) {
        Task { @MainActor in completion(answer) }
    }

    private static func query(account: String, context: LAContext) -> CFDictionary {
        var query = items
        query[kSecAttrAccount] = account
        query[kSecReturnData] = true
        query[kSecMatchLimit] = kSecMatchLimitOne
        query[kSecUseAuthenticationContext] = context
        return query as CFDictionary
    }

    /// The answer when there is nothing to ask for; nil when there is an item.
    private static func withoutPrompt(account: String) -> Answer? {
        let silent = LAContext()
        silent.interactionNotAllowed = true
        // Whatever data comes with it is dropped.
        var found: CFTypeRef?
        switch SecItemCopyMatching(query(account: account, context: silent), &found) {
        case errSecSuccess, errSecInteractionNotAllowed: return nil
        case errSecItemNotFound: return .notFound
        default: return .failed
        }
    }

    /// What it means that the prompt did not pass.
    private static func answer(refused error: Error?) -> Answer {
        switch (error as? LAError)?.code {
        case .userCancel, .systemCancel, .appCancel, .invalidContext: .cancelled
        default: .failed
        }
    }

    /// The read after the prompt passed. The item may have been deleted meanwhile.
    private static func answer(account: String, context: LAContext) -> Answer {
        var found: CFTypeRef?
        switch SecItemCopyMatching(query(account: account, context: context), &found) {
        case errSecSuccess:
            guard let data = found as? Data, let password = String(data: data, encoding: .utf8)
            else { return .failed }
            return .password(password)
        case errSecItemNotFound:
            return .notFound
        case errSecUserCanceled:
            return .cancelled
        default:
            return .failed
        }
    }
}
