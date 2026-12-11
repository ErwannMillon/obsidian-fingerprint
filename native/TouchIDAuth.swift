// TouchIDAuth.swift
//
// A tiny, dependency-free command line helper that prompts macOS Touch ID
// (via the LocalAuthentication framework) and reports the result on stdout
// with an exit code. It never touches the filesystem and never sees or
// stores any biometric data itself -- that's all handled by macOS's Secure
// Enclave. This binary only asks the OS "did the current user just prove it
// with their fingerprint?" and relays a yes/no answer.
//
// Usage (build.sh names the compiled binary "Obsidian" so that macOS shows
// that name in the Touch ID dialog):
//   ./Obsidian --reason "unlock your Obsidian vault"
//
// Output / exit codes:
//   stdout "BACKGROUNDED"            exit 3   - foreground-only request lost its app
//   stdout "SUCCESS"                 exit 0   - Touch ID succeeded
//   stdout "FAILURE:<message>"       exit 1   - user cancelled, failed, etc.
//   stdout "UNAVAILABLE:<message>"   exit 2   - no Touch ID hardware / not enrolled

import AppKit
import Foundation
import LocalAuthentication

func readReasonArgument() -> String {
	let args = CommandLine.arguments
	if let flagIndex = args.firstIndex(of: "--reason"), args.count > flagIndex + 1 {
		return args[flagIndex + 1]
	}
	return "unlock your Obsidian vault"
}

let reason = readReasonArgument()
let context = LAContext()

// We only want biometrics here (Touch ID), not a fallback to the macOS
// account password -- Obsidian's own optional password fallback covers that
// case, and keeping this binary biometrics-only makes its behavior predictable.
context.localizedFallbackTitle = ""
context.localizedCancelTitle = "Cancel"

// The verification sheet may briefly own focus. A switch to another regular
// app is what should dismiss a foreground-only request.
func isOtherForegroundApp(_ app: NSRunningApplication?) -> Bool {
	guard let app = app, app.activationPolicy == .regular else { return false }
	if app.bundleIdentifier == "md.obsidian" { return false }
	let authenticationAgents = ["com.apple.LocalAuthentication.UIAgent", "com.apple.SecurityAgent",
	                            "com.apple.LocalAuthenticationRemoteService"]
	if let id = app.bundleIdentifier, authenticationAgents.contains(id),
	   app.bundleURL?.path.hasPrefix("/System/Library/") == true {
		return false
	}
	return true
}

let foregroundOnly = CommandLine.arguments.dropFirst().first == "--foreground-only"
let workspace = NSWorkspace.shared
var backgrounded = false

if foregroundOnly {
	_ = workspace.notificationCenter.addObserver(forName: NSWorkspace.didActivateApplicationNotification,
	                                             object: nil, queue: .main) { notification in
		let app = notification.userInfo?[NSWorkspace.applicationUserInfoKey] as? NSRunningApplication
		if isOtherForegroundApp(app) {
			backgrounded = true
			context.invalidate()
		}
	}
	guard workspace.frontmostApplication?.bundleIdentifier == "md.obsidian" else {
		print("BACKGROUNDED")
		exit(3)
	}
}

var availabilityError: NSError?
guard context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &availabilityError) else {
	let message = availabilityError?.localizedDescription ?? "Touch ID is not available on this Mac."
	print("UNAVAILABLE:\(message)")
	exit(2)
}

context.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, localizedReason: reason) { success, error in
	DispatchQueue.main.async {
		// The result can arrive before the workspace notification for an app switch.
		if foregroundOnly && (backgrounded || isOtherForegroundApp(workspace.frontmostApplication)) {
			print("BACKGROUNDED")
			exit(3)
		}
		if success {
			print("SUCCESS")
			exit(0)
		}
		print("FAILURE:\(error?.localizedDescription ?? "Authentication failed.")")
		exit(1)
	}
}

// Keep Cocoa's main run loop available for workspace notifications and completion.
RunLoop.main.run()
