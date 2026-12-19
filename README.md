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

## Smart Presets

- **Adaptive Auto-Profile** — Automatically checks only safe tweaks matched to your detected Desktop/Laptop chassis, `C:` drive type (NVMe/SSD/HDD), RAM size, and GPU vendor.
- **Competitive Gaming** — Enables GameDVR off, HAGS, Instant Menus, Accessibility popup suppression, privacy cleanup, and adapter power-saving off while still protecting laptops and HDD/low-RAM systems.
- **Minimal / Safe** — Lightest touch: System Responsiveness, GameDVR off, Telemetry, Bing Web Search off, Delivery Optimization P2P off, Driver overwrite block, Instant Menus, and Accessibility keys.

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
│   ├── Core/              # Admin check, Backup/Revert/Verify, HardwareProfile, TweakEngine
│   ├── Tweaks/            # Declarative JSON tweaks (performance, privacy, ui, network)
│   ├── UI/                # Warp SplashScreen + Dark Tachyon MainWindow (WPF)
│   └── Tester/            # Dry-Run, Round-Trip Test, Anonymizer, .wsb generator
├── tests/                 # Pester test suite (syntax, schema, safety, PII)
├── dist/                  # Self-contained bundle built by build.ps1
├── .github/               # CI gatekeeper + tweak/tester issue templates
├── build.ps1              # Bundles src/ + JSON into dist/TachyonOptimizer.ps1
├── CONTRIBUTING.md        # Guide to adding tweaks in JSON without touching UI code
└── LICENSE                # MIT License
```

---

## Building & Running Tests

```powershell
.\build.ps1
Invoke-Pester -Script .\tests\Tachyon.Tests.ps1
```

## Contact & License

Discord: Hwaan#2050  
Released under the [MIT License](LICENSE).
