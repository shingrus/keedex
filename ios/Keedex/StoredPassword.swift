import Foundation
// `LAContext` is not marked `Sendable`; `invalidate()` is made to be called while a prompt is up.
@preconcurrency import LocalAuthentication
import Security

/// The master password of the remembered database, in the Keychain, behind Face ID or Touch ID.
/// The item stays on this iPhone, needs a passcode to be set, and is lost when the enrolled face
/// or fingers change. Its account is the database's id, so that it is only ever found for the
/// database it opened, also when a delete failed. There is one item at most.
///
/// Everything runs on one serial queue, in the order it was asked for on the main actor: not on
/// the main thread, and not in Swift's thread pool, which a read would block for as long as the
/// system's prompt is up. A store or a delete that fails says nothing.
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

    /// The system asks for the face or finger only when there is an item. There is no way to
    /// the passcode instead. Invalidating `context` takes the prompt away.
    @MainActor
    static func read(
        account: String, context: LAContext,
        completion: @escaping @MainActor @Sendable (Answer) -> Void
    ) {
        context.localizedReason = Biometry.reason
        context.localizedFallbackTitle = ""
        queue.async {
            let answer = answer(account: account, context: context)
            Task { @MainActor in completion(answer) }
        }
    }

    private static func answer(account: String, context: LAContext) -> Answer {
        guard context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil)
        else { return .failed }
        var query = items
        query[kSecAttrAccount] = account
        query[kSecReturnData] = true
        query[kSecMatchLimit] = kSecMatchLimitOne
        query[kSecUseAuthenticationContext] = context
        var found: CFTypeRef?
        switch SecItemCopyMatching(query as CFDictionary, &found) {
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
