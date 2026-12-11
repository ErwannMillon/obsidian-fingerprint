import { setIcon } from "obsidian";
import type TouchIDLockPlugin from "./main";
import { getBiometricPlatform, isBiometricPlatformSupported } from "./nativeAuth";

// Allow a quick pass through this window during an app switch to settle.
const RETURN_PROMPT_DELAY_MS = 200;

export class LockScreen {
	private readonly plugin: TouchIDLockPlugin;
	private overlayEl: HTMLElement | null = null;
	private statusEl: HTMLElement | null = null;
	private passwordInputEl: HTMLInputElement | null = null;
	private biometricButtonEl: HTMLButtonElement | null = null;
	private securityKeyButtonEl: HTMLButtonElement | null = null;
	private busy = false;
	private promptOnReturn = false;
	private returnTimer: number | null = null;
	private refocusedWhileBusy = false;

	constructor(plugin: TouchIDLockPlugin) {
		this.plugin = plugin;
	}

	get isVisible(): boolean {
		return this.overlayEl !== null;
	}

	private get methodName(): string {
		return this.plugin.biometricMethodName;
	}

	private securityKeysEnabled(): boolean {
		return this.plugin.settings.securityKeyEnabled && this.plugin.settings.securityKeys.length > 0;
	}

	private passwordFallbackAvailable(): boolean {
		return this.plugin.settings.passwordFallbackEnabled && this.plugin.hasFallbackPassword;
	}

	show(): void {
		if (this.overlayEl) return;

		const biometricsSupported = isBiometricPlatformSupported();
		const securityKeys = this.securityKeysEnabled();

		const overlay = createDiv({
			cls: "fingerprint-lock-overlay",
			attr: { role: "dialog", "aria-modal": "true", "aria-labelledby": "fingerprint-lock-title" },
		});

		const card = overlay.createDiv({ cls: "fingerprint-lock-card" });
		const icon = card.createDiv({ cls: "fingerprint-lock-icon", attr: { "aria-hidden": "true" } });
		setIcon(icon, "lock-keyhole");
		card.createEl("h2", {
			cls: "fingerprint-lock-title",
			text: "Vault locked",
			attr: { id: "fingerprint-lock-title" },
		});

		let biometricBtn: HTMLButtonElement | null = null;
		if (biometricsSupported) {
			biometricBtn = card.createEl("button", {
				cls: "mod-cta fingerprint-lock-unlock-btn",
			});
			const glyph = biometricBtn.createSpan({ attr: { "aria-hidden": "true" } });
			setIcon(glyph, "fingerprint");
			biometricBtn.createSpan({ text: `Unlock with ${this.methodName}` });
			biometricBtn.addEventListener("click", () => void this.attemptBiometric());
		}

		let securityKeyBtn: HTMLButtonElement | null = null;
		if (securityKeys) {
			securityKeyBtn = card.createEl("button", {
				cls: biometricsSupported ? "fingerprint-lock-unlock-btn" : "mod-cta fingerprint-lock-unlock-btn",
				text: "Use security key",
			});
			securityKeyBtn.addEventListener("click", () => void this.attemptSecurityKey());
		}

		let passwordInput: HTMLInputElement | null = null;
		if (this.passwordFallbackAvailable()) {
			const row = card.createDiv({ cls: "fingerprint-lock-password-row" });
			passwordInput = row.createEl("input", {
				cls: "fingerprint-lock-password-input",
				type: "password",
				placeholder: "Password",
				attr: { "aria-label": "Fallback password" },
			});
			const submitBtn = row.createEl("button", { text: "Unlock" });
			const submit = () => {
				if (passwordInput) void this.attemptPassword(passwordInput.value);
			};
			submitBtn.addEventListener("click", submit);
			passwordInput.addEventListener("keydown", (evt) => {
				if (evt.key === "Enter") {
					evt.preventDefault();
					submit();
				}
			});
		}

		const status = card.createDiv({ cls: "fingerprint-lock-status", attr: { role: "status" } });
		document.body.appendChild(overlay);
		this.overlayEl = overlay;
		this.statusEl = status;
		this.passwordInputEl = passwordInput;
		this.biometricButtonEl = biometricBtn;
		this.securityKeyButtonEl = securityKeyBtn;

		// Swallow keyboard/mouse input outside the overlay while locked, so hotkeys
		// and clicks can't reach the underlying vault while it's supposed to be hidden.
		document.addEventListener("keydown", this.blockOutsideInput, true);
		document.addEventListener("keyup", this.blockOutsideInput, true);
		document.addEventListener("mousedown", this.blockOutsideInput, true);

		this.promptOnReturn = !document.hasFocus();
		window.addEventListener("blur", this.onWindowBlur);
		window.addEventListener("focus", this.onWindowFocus);
		this.focusUnlockControl();
	}

	private onWindowBlur = (): void => {
		this.cancelReturnTimer();
		// The native sheet can take keyboard focus. Its dismissal is not a new visit.
		if (!this.busy) this.promptOnReturn = true;
	};

	private onWindowFocus = (): void => {
		this.focusUnlockControl();
		if (this.busy) {
			this.refocusedWhileBusy = true;
			return;
		}
		this.scheduleReturnPrompt();
	};

	private scheduleReturnPrompt(): void {
		if (!this.promptOnReturn || this.returnTimer !== null || getBiometricPlatform() !== "touchid") return;
		this.returnTimer = window.setTimeout(() => {
			this.returnTimer = null;
			if (this.overlayEl && !document.hidden && document.hasFocus() && this.plugin.isForegroundTouchIdReady) {
				void this.attemptBiometric(true);
			}
		}, RETURN_PROMPT_DELAY_MS);
	}

	private cancelReturnTimer(): void {
		if (this.returnTimer !== null) window.clearTimeout(this.returnTimer);
		this.returnTimer = null;
	}

	private focusUnlockControl = (): void => {
		if (!document.hasFocus() || !this.overlayEl || this.overlayEl.contains(document.activeElement)) return;
		const first = this.biometricButtonEl ?? this.securityKeyButtonEl ?? this.passwordInputEl;
		first?.focus({ preventScroll: true });
	};

	hide(): void {
		if (!this.overlayEl) return;
		this.busy = false;
		this.cancelReturnTimer();
		window.removeEventListener("focus", this.onWindowFocus);
		window.removeEventListener("blur", this.onWindowBlur);
		document.removeEventListener("keydown", this.blockOutsideInput, true);
		document.removeEventListener("keyup", this.blockOutsideInput, true);
		document.removeEventListener("mousedown", this.blockOutsideInput, true);
		this.overlayEl.remove();
		this.overlayEl = null;
		this.statusEl = null;
		this.passwordInputEl = null;
		this.biometricButtonEl = null;
		this.securityKeyButtonEl = null;
	}

	private blockOutsideInput = (evt: Event): void => {
		if (!this.overlayEl) return;
		const target = evt.target as Node | null;
		if (target && this.overlayEl.contains(target)) {
			if (evt.type !== "keydown" || (evt as KeyboardEvent).key !== "Tab") return;
			const controls = this.overlayEl.querySelectorAll<HTMLElement>("button, input");
			const first = controls[0];
			const last = controls[controls.length - 1];
			const backwards = (evt as KeyboardEvent).shiftKey;
			if (target !== (backwards ? first : last)) return;
			(backwards ? last : first)?.focus();
		}
		evt.stopImmediatePropagation();
		evt.preventDefault();
	};

	private setStatus(text: string, isError = false): void {
		if (!this.statusEl) return;
		this.statusEl.setText(text);
		this.statusEl.toggleClass("fingerprint-lock-status-error", isError);
	}

	private setBusy(busy: boolean): void {
		this.busy = busy;
		if (busy) {
			this.cancelReturnTimer();
			this.promptOnReturn = false;
			this.refocusedWhileBusy = false;
		}
		// Keep keyboard focus on the action during the system prompt and on retry.
		this.overlayEl?.querySelectorAll("button").forEach((button) => {
			button.setAttribute("aria-disabled", String(busy));
		});
	}

	private notInstalledMessage(): string {
		// Only point at the password field when it's actually on screen.
		const fallback = this.passwordFallbackAvailable() ? ", or use your password below" : "";
		// Prefer the concrete reason the automatic setup failed, when there is one.
		const setupError = this.plugin.helperSetupError;
		if (setupError) {
			return `${setupError}${fallback ? ` You can unlock with your password below.` : ""}`;
		}
		if (getBiometricPlatform() === "windows-hello") {
			return (
				"The Windows Hello helper script (native/WindowsHelloAuth.ps1) is missing from the " +
				`plugin folder. Reinstall the plugin${fallback}.`
			);
		}
		return (
			"The Touch ID helper isn't installed. Rebuild it from this plugin's settings " +
			`(it needs the Xcode Command Line Tools)${fallback}.`
		);
	}

	private async attemptBiometric(foregroundOnly = this.plugin.isForegroundTouchIdReady): Promise<void> {
		const overlay = this.overlayEl;
		if (!overlay || this.busy || document.hidden || !document.hasFocus()) return;
		this.setBusy(true);
		this.setStatus(`Waiting for ${this.methodName}…`);

		const result = await this.plugin.runBiometricAuth(foregroundOnly);
		if (this.overlayEl !== overlay) return;
		this.setBusy(false);

		switch (result.status) {
			case "backgrounded":
				this.setStatus("");
				this.promptOnReturn = true;
				// A fast switch back can beat delivery of the helper's cancellation result.
				if (this.refocusedWhileBusy && document.hasFocus()) this.scheduleReturnPrompt();
				return;
			case "success":
				this.plugin.unlock();
				return;
			case "failed":
				this.setStatus(`${this.methodName} failed: ${result.message}`, true);
				return;
			case "unavailable":
				this.setStatus(`${this.methodName} unavailable: ${result.message}`, true);
				return;
			case "not-installed":
				this.setStatus(this.notInstalledMessage(), true);
				return;
		}
	}

	private async attemptSecurityKey(): Promise<void> {
		if (this.busy) return;
		this.setBusy(true);
		this.setStatus("Waiting for security key… Insert and touch your key.");

		const result = await this.plugin.runSecurityKeyAuth();
		this.setBusy(false);
		if (!this.overlayEl) return;

		switch (result.status) {
			case "success":
				this.plugin.unlock();
				return;
			case "failed":
				this.setStatus(`Security key failed: ${result.message}`, true);
				return;
			case "unavailable":
				this.setStatus(`Security key unavailable: ${result.message}`, true);
				return;
		}
	}

	private async attemptPassword(password: string): Promise<void> {
		if (this.busy || !password) return;
		this.setBusy(true);
		const ok = await this.plugin.verifyFallbackPassword(password);
		this.setBusy(false);
		if (!this.overlayEl) return;

		if (ok) {
			this.plugin.unlock();
			return;
		}
		this.setStatus("Wrong password.", true);
		if (this.passwordInputEl) {
			this.passwordInputEl.value = "";
			this.passwordInputEl.focus();
		}
	}
}
