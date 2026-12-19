import { execFile, type ExecFileException } from "child_process";
import { createHash } from "crypto";
import { FileSystemAdapter, type Vault } from "obsidian";
import * as fs from "fs";
import { homedir } from "os";
import * as path from "path";
import touchIdSource from "../native/TouchIDAuth.swift";
import windowsHelloSource from "../native/WindowsHelloAuth.ps1";

export type BiometricResult =
	| { status: "success" }
	| { status: "backgrounded" }
	| { status: "failed"; message: string; repairable?: boolean }
	| { status: "unavailable"; message: string }
	| { status: "not-installed" };

/** Outcome of preparing this platform's helper (writing sources, compiling on macOS). */
export type HelperSetupResult =
	| { status: "ready" }
	| { status: "unsupported"; message: string }
	| { status: "failed"; message: string };

export type BiometricPlatform = "touchid" | "windows-hello";

/**
 * Biometric unlock is backed by a per-platform helper:
 *  - macOS: a compiled Swift binary calling LocalAuthentication (Touch ID).
 *  - Windows: a PowerShell script calling WinRT's UserConsentVerifier
 *    (Windows Hello — fingerprint, face, or PIN). No build step needed;
 *    Windows PowerShell 5.1 ships with every Windows 10/11 install.
 * Both speak the same stdout protocol: SUCCESS / FAILURE:<msg> / UNAVAILABLE:<msg>.
 */
export function getBiometricPlatform(): BiometricPlatform | null {
	if (process.platform === "darwin") return "touchid";
	if (process.platform === "win32") return "windows-hello";
	return null;
}

export function isBiometricPlatformSupported(): boolean {
	return getBiometricPlatform() !== null;
}

/** Human-readable name of this platform's biometric method, for UI labels. */
export function getBiometricMethodName(): string {
	switch (getBiometricPlatform()) {
		case "touchid":
			return "Touch ID";
		case "windows-hello":
			return "Windows Hello";
		default:
			return "Biometrics";
	}
}

// Keep executable code local even when the vault is synced or evicted by iCloud.
// A source or architecture change gets a fresh, independently signed build.
const touchIdBuild = createHash("sha256").update(touchIdSource).digest("hex").slice(0, 16);

const AUTH_TIMEOUT_MS = 60_000;
const SUCCESS_MARKER = "SUCCESS";
const FAILURE_PREFIX = "FAILURE:";
const UNAVAILABLE_PREFIX = "UNAVAILABLE:";

export function getNativeDir(vault: Vault, pluginDir: string): string | null {
	const adapter = vault.adapter;
	if (!(adapter instanceof FileSystemAdapter)) return null;
	if (getBiometricPlatform() === "touchid") {
		return path.join(
			homedir(), "Library", "Application Support", "obsidian", "fingerprint-lock",
			`${process.arch}-${touchIdBuild}`
		);
	}
	return path.join(adapter.getFullPath(pluginDir), "native");
}

export function getNativeHelperPath(nativeDir: string | null): string | null {
	if (!nativeDir) return null;
	switch (getBiometricPlatform()) {
		case "touchid":
			// macOS displays the requesting executable's name in the Touch ID dialog.
			return path.join(nativeDir, "Obsidian");
		case "windows-hello":
			return path.join(nativeDir, "WindowsHelloAuth.ps1");
		default:
			return null;
	}
}

function parseHelperOutput(
	error: ExecFileException | null,
	stdout: string,
	methodName: string
): BiometricResult {
	const out = stdout.trim();

	// The helpers report structured results on stdout even when exiting non-zero,
	// so check for the protocol markers before treating an error as fatal.
	if (out === "BACKGROUNDED") {
		return { status: "backgrounded" };
	}
	if (out.startsWith(UNAVAILABLE_PREFIX)) {
		return { status: "unavailable", message: out.slice(UNAVAILABLE_PREFIX.length).trim() };
	}
	if (out.startsWith(FAILURE_PREFIX)) {
		return { status: "failed", message: out.slice(FAILURE_PREFIX.length).trim() };
	}
	if (out === SUCCESS_MARKER && !error) {
		return { status: "success" };
	}

	if (error?.code === "ENOENT") return { status: "not-installed" };
	if (error?.killed) return { status: "failed", message: "The request timed out. Please try again." };

	// Child process error messages include the command, vault path and prompt text.
	// A signal before any helper response can indicate a rejected executable.
	console.warn("Fingerprint Lock: helper exited unexpectedly", error?.code, error?.signal);
	const repairable = error?.signal === "SIGKILL" || error?.code === "EACCES" || error?.code === "ENOEXEC";
	return { status: "failed", message: `Couldn't start ${methodName}. Please try again.`, repairable };
}

export function runBiometricAuth(
	helperPath: string,
	reason: string,
	foregroundOnly = false,
	signal?: AbortSignal
): Promise<BiometricResult> {
	if (signal?.aborted) return Promise.resolve({ status: "backgrounded" });
	const platform = getBiometricPlatform();
	const methodName = getBiometricMethodName();

	if (!platform) {
		return Promise.resolve({
			status: "unavailable",
			message: "Biometric unlock is only supported on macOS and Windows.",
		});
	}

	let command: string;
	let args: string[];
	if (platform === "windows-hello") {
		// The script ships with the plugin, so a missing file means a broken
		// install — surface that as not-installed rather than a PowerShell error.
		if (!fs.existsSync(helperPath)) {
			return Promise.resolve({ status: "not-installed" });
		}
		// Windows PowerShell 5.1 (powershell.exe) specifically: its WinRT
		// projection is what lets the script reach UserConsentVerifier.
		command = "powershell.exe";
		args = [
			"-NoProfile",
			"-NonInteractive",
			"-ExecutionPolicy",
			"Bypass",
			"-File",
			helperPath,
			"-Reason",
			reason,
		];
	} else {
		command = helperPath;
		args = foregroundOnly ? ["--foreground-only", "--reason", reason] : ["--reason", reason];
	}

	return new Promise((resolve) => {
		execFile(command, args, { timeout: AUTH_TIMEOUT_MS, windowsHide: true, signal }, (error, stdout) => {
			if (signal?.aborted) resolve({ status: "backgrounded" });
			else resolve(parseHelperOutput(error, stdout ?? "", methodName));
		});
	});
}

const BUILD_TIMEOUT_MS = 120_000;

async function validTouchIdHelper(executable: string): Promise<boolean> {
	try {
		if (!fs.lstatSync(executable).isFile()) return false;
		fs.accessSync(executable, fs.constants.X_OK);
	} catch {
		return false;
	}
	const check = await execFileAsync("/usr/bin/codesign", [
		"--verify", "--strict", "-R=identifier \"Obsidian\"", executable,
	], { timeout: 10_000 });
	return !check.error;
}

function execFileAsync(
	command: string,
	args: string[],
	options: { cwd?: string; timeout: number }
): Promise<{ error: ExecFileException | null }> {
	return new Promise((resolve) => {
		execFile(command, args, { ...options, windowsHide: true }, (error) => resolve({ error }));
	});
}

export async function ensureNativeHelper(
	nativeDir: string | null,
	helperPath: string | null,
	options: { force?: boolean } = {}
): Promise<HelperSetupResult> {
	const platform = getBiometricPlatform();
	if (!platform) {
		return { status: "unsupported", message: "Biometric unlock is only supported on macOS and Windows." };
	}
	if (!nativeDir || !helperPath) {
		return { status: "failed", message: "This vault isn't stored on the local filesystem." };
	}

	try {
		fs.mkdirSync(nativeDir, { recursive: true, mode: 0o700 });
		if (platform === "windows-hello") {
			if (!fs.existsSync(helperPath) || fs.readFileSync(helperPath, "utf8") !== windowsHelloSource) {
				fs.writeFileSync(helperPath, windowsHelloSource);
			}
			return { status: "ready" };
		}
		if (!options.force && await validTouchIdHelper(helperPath)) return { status: "ready" };
		return await compileTouchIdHelper(nativeDir, helperPath);
	} catch {
		return { status: "failed", message: "Couldn’t install the biometric helper. Check folder permissions." };
	}
}

async function compileTouchIdHelper(nativeDir: string, helperPath: string): Promise<HelperSetupResult> {
	const which = await execFileAsync("/usr/bin/which", ["swiftc"], { timeout: 15_000 });
	if (which.error) {
		return {
			status: "failed",
			message:
				"The Swift compiler isn't installed, so the Touch ID helper can't be built. Run " +
				"xcode-select --install in Terminal, then build it from this plugin's settings.",
		};
	}

	let buildDir: string | undefined;
	try {
		buildDir = fs.mkdtempSync(path.join(nativeDir, ".touchid-build-"));
		const executable = path.basename(helperPath);
		const stagedHelper = path.join(buildDir, executable);
		fs.writeFileSync(path.join(buildDir, "TouchIDAuth.swift"), touchIdSource);
		const compile = await execFileAsync("swiftc", ["-O", "TouchIDAuth.swift", "-o", executable], {
			cwd: buildDir, timeout: BUILD_TIMEOUT_MS,
		});
		if (compile.error) {
			return {
				status: "failed",
				message: "Couldn’t build the Touch ID helper. Check the Xcode Command Line Tools and rebuild it in settings.",
			};
		}

		const sign = await execFileAsync("/usr/bin/codesign", [
			"--force", "--identifier", "Obsidian", "--sign", "-", executable,
		], { cwd: buildDir, timeout: BUILD_TIMEOUT_MS });
		fs.chmodSync(stagedHelper, 0o700);
		if (sign.error || !(await validTouchIdHelper(stagedHelper))) {
			return { status: "failed", message: "macOS couldn’t verify the Touch ID helper. Rebuild it in settings." };
		}

		// A failed build leaves the last verified executable intact.
		fs.renameSync(stagedHelper, helperPath);
		return { status: "ready" };
	} finally {
		if (buildDir) {
			// Cleanup must not turn a completed setup into a rejected startup.
			fs.rm(buildDir, { recursive: true, force: true }, (err) => {
				if (err) console.warn("Fingerprint Lock: cleaning up the helper build directory failed.", err);
			});
		}
	}
}
