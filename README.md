# Tachyon Optimizer v3.1

A clean, open-source, hardware-aware **Windows 10/11 Optimizer** built with pure **PowerShell 5.1+ and WPF/XAML** — zero unsigned `.exe` binaries, zero SmartScreen surprises, and 100% auditable declarative JSON tweaks.

---

## Quick Launch (One-Liner)

Run in **PowerShell** (it will prompt for Administrator elevation automatically):

```powershell
irm https://raw.githubusercontent.com/Hwaanx/Tachyon-Optimizer/main/dist/TachyonOptimizer.ps1 | iex
```

To skip the warp splash animation:

```powershell
$env:TACHYON_NOSPLASH='1'; irm https://raw.githubusercontent.com/Hwaanx/Tachyon-Optimizer/main/dist/TachyonOptimizer.ps1 | iex
```

---

## Key Features

- **Real-State Delta Toggles:** Launch toggles reflect your PC's **actual current state** (`APPLIED` = ON), starting at **`0 pending`**. Changing a toggle ON queues an apply; switching an already-applied tweak OFF queues a revert from `backup_state.json`.
- **Configurable Hold-to-Apply:** Bottom dock button uses a live **3s Hold-to-Apply** fill bar (adjustable to `1.5s` or `Instant` in **Settings**) with a pre-apply diff preview modal.
- **Smart Presets & Shareable JSON Profiles:**
  - **Adaptive Auto-Profile** — Selects safe tweaks matched to your detected Desktop/Laptop chassis, `C:` drive type (NVMe/SSD/HDD), RAM size, and GPU vendor.
  - **Competitive Gaming** — GameDVR off, HAGS, Instant Menus, Accessibility suppression, privacy cleanup, and adapter power-saving off while respecting laptop/HDD rules.
  - **Minimal / Safe** — Lightest touch essentials only.
  - Import/export your own custom `.json` toggle profiles.
- **Merged Expandable `Apps & Debloat`:** Scans Microsoft Store / preinstalled Appx packages asynchronously (Win32 desktop programs excluded). Expand any group to toggle individual apps with friendly names, descriptions, and real installed counts.
- **Startup Apps Manager:** Non-destructive HKCU/HKLM `StartupApproved\Run` toggles synced with Windows Task Manager, plus live search and **Open File Location**.
- **3-Choice Restore Point Prompt:** Top-bar **Restore Point** asks whether to create a restore point asynchronously in the background, open the Restore Point Manager (`rstrui.exe` + list), or cancel.
- **Backup Vault, Snapshots & Viewer:** Automatic baseline `backup_state.json`, named/auto snapshots with restore picker, and a read-only **Backup Viewer** comparing saved original values against live system state.
- **Optimizer Settings Tab:** Persistent preferences in `%ProgramData%\TachyonOptimizer\ui_prefs.json` (Skip Splash, Hide PS Console, Auto-Update Check, Auto-Scan Store Apps, Hold-to-Apply duration, Diff Preview toggle, Auto-Snapshot before Apply, log/snapshot cleanup, and Reset Settings).
- **In-App Console Log & Integrity:** Captures logs inside the app with background PowerShell hidden by default, plus SHA-256 verification (`dist/TachyonOptimizer.ps1.sha256`).

---

## Built-In Safety Guarantees

- **Mandatory JSON Backup:** Every modified Registry value, Service `Start` type, Power Plan GUID, `fsutil` setting, `bcdedit` element, and Hibernate state is recorded in `%ProgramData%\TachyonOptimizer\backup_state.json` before changing anything.
- **Verified Revert:** Clicking **Revert Backup** restores every recorded original value and runs `Verify-RevertState` to confirm the machine matches its pre-Tachyon state.
- **Hardware-Aware Rules:**
  - *Ultimate Performance*, *Core Unparking*, *Power Throttling*, and *Disable Hibernation* stay unchecked by default on laptops (`Win32_Battery`).
  - *SysMain / Prefetch / Superfetch* stays enabled unless `C:` is SSD/NVMe **and** RAM > 8 GB.
  - Non-English Windows power plan matching (supports both `"Ultimate Performance"` and `"Nihai Performans"`).
- **No Placebo or Destructive Tweaks:** Explicitly blocks `AutoEndTasks`, `DefaultTTL=128`, forced `useplatformtick`/`disabledynamictick`, and unconditional IPv6/LAN disables.

---

## Built-In Tester Lab

Community testers can safely verify tweaks on any hardware rig:
- **Dry Run** — Simulates every tweak against your system and reports `[WOULD APPLY]` / `[WOULD SKIP: reason]` without modifying Windows.
- **Round-Trip Test** — Backs up -> applies -> verifies target -> reverts from `backup_state.json` -> verifies original state (`[REVERT OK]` / `[FAIL]`).
- **Export Anonymized Report** — Generates Discord/GitHub-ready Markdown + `tachyon-test-report.json` with **Copy to Clipboard**, automatically stripping usernames, hostnames, paths, SIDs, MAC addresses, and serial numbers.
- **Windows Sandbox Generator** — Creates a ready-to-launch `.wsb` config file for safe smoke testing of non-kernel tweaks.

---

## Repository Structure

```text
Tachyon-Optimizer/
├── src/
│   ├── Core/
│   │   ├── GetAdminPermissions.ps1      # Admin elevation & hidden console helper
│   │   ├── DetectSystemHardware.ps1     # OS, Desktop/Laptop, CPU, GPU, RAM, C: drive
│   │   ├── BackupAndRevertManager.ps1   # JSON backup, snapshots, revert & verify
│   │   ├── RunAndVerifyTweaks.ps1       # Declarative tweak runner & status badges
│   │   └── SystemToolsAndApps.ps1       # DNS, Startup, Debloat, Inspector, Profiles, Updates
│   ├── Tweaks/
│   │   ├── PerformanceTweaks.json
│   │   ├── PrivacyTweaks.json
│   │   ├── UIAndExplorerTweaks.json
│   │   └── NetworkAndDNSTweaks.json
│   ├── UI/
│   │   ├── StartupSplashAnimation.ps1   # Seamless logo explosion & loading bar overlay
│   │   └── MainAppWindow.ps1            # Dark Option A WPF interface & Console Log
│   └── Tester/
│       └── TesterLabTools.ps1           # Dry-Run, Round-Trip Test, Anonymizer, .wsb
├── tests/
│   └── ValidateAllTweaksAndScripts.Tests.ps1
├── dist/                                # Self-contained bundle + .sha256 checksum
├── .github/                             # CI PR summary + issue templates
├── build.ps1                            # Bundles src/ + JSON + SHA-256
├── release.ps1                          # One-click release check & tag commands
├── CONTRIBUTING.md
└── LICENSE
```

---

## Building & Running Tests

```powershell
.\build.ps1
Invoke-Pester -Script .\tests\ValidateAllTweaksAndScripts.Tests.ps1
```

## Contact & License

Discord: Hwaan#2050  
Released under the [MIT License](LICENSE).
