import LocalAuthentication

/// Face ID or Touch ID, as this iPhone has it. Optic ID counts as none.
enum Biometry {
    /// Why the app asks: Touch ID shows it in its prompt. Face ID shows the project's
    /// `NSFaceIDUsageDescription` when it asks for permission, which says the same.
    static let reason = "Unlock passwords"

    /// "Face ID" or "Touch ID"; nil when neither can be used: none is enrolled, there is no
    /// passcode or the permission was refused. One that is locked out after failed tries still
    /// counts: it comes back. It asks the system, so call it off the main thread.
    static func name() -> String? {
        let context = LAContext()
        var error: NSError?
        let usable = context.canEvaluatePolicy(
            .deviceOwnerAuthenticationWithBiometrics, error: &error)
        guard usable || error?.code == LAError.Code.biometryLockout.rawValue else { return nil }
        switch context.biometryType {
        case .faceID: return "Face ID"
        case .touchID: return "Touch ID"
        default: return nil
        }
    }
}
