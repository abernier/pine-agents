import Foundation
import LocalAuthentication

let reason = CommandLine.arguments.count > 1
    ? CommandLine.arguments[1]
    : "Unlock encrypted pass-rotator vault"

let context = LAContext()
var authError: NSError?

// deviceOwnerAuthentication supports Touch ID, Apple Watch, and macOS password fallback
guard context.canEvaluatePolicy(.deviceOwnerAuthentication, error: &authError) else {
    let msg = authError?.localizedDescription ?? "Biometric/device authentication unavailable"
    fputs("AUTH_UNAVAILABLE: \(msg)\n", stderr)
    exit(2)
}

let semaphore = DispatchSemaphore(value: 0)
var authenticated = false
var failureMessage = ""

context.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: reason) { success, error in
    authenticated = success
    if let error = error {
        failureMessage = error.localizedDescription
    }
    semaphore.signal()
}

semaphore.wait()

if authenticated {
    print("OK")
    exit(0)
} else {
    fputs("AUTH_FAILED: \(failureMessage)\n", stderr)
    exit(1)
}
