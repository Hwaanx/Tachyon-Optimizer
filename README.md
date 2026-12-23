# Tachyon Optimizer v3.1

[![CI Gatekeeper](https://github.com/Hwaanx/Tachyon-Optimizer/actions/workflows/ci.yml/badge.svg)](https://github.com/Hwaanx/Tachyon-Optimizer/actions/workflows/ci.yml)
![PowerShell 5.1+](https://img.shields.io/badge/PowerShell-5.1%2B-2563EB?style=flat)
![Zero Binaries](https://img.shields.io/badge/Binaries-Zero%20.exe-10B981?style=flat)
![License: MIT](https://img.shields.io/badge/License-MIT-F43F5E?style=flat)

A lightweight, open-source **Windows 10/11 optimizer** written in pure **PowerShell 5.1+ and WPF**. No unsigned `.exe` binaries, no hidden changes, and every tweak is defined in readable JSON.

---

## Quick Launch

Run in **PowerShell** (prompts for Administrator automatically):

```powershell
irm https://raw.githubusercontent.com/Hwaanx/Tachyon-Optimizer/main/dist/TachyonOptimizer.ps1 | iex
```

Skip the splash animation on launch:

```powershell
$env:TACHYON_NOSPLASH='1'; irm https://raw.githubusercontent.com/Hwaanx/Tachyon-Optimizer/main/dist/TachyonOptimizer.ps1 | iex
```

---

## Why Tachyon?

- **Hardware-Aware Safety:** Detects Desktop vs. Laptop, `C:` drive type (NVMe/SSD/HDD), RAM, and GPU vendor. Keeps aggressive power tweaks off on laptops and skips *SysMain* on HDDs or low-RAM rigs.
- **Fully Reversible:** Automatically saves original values to `%ProgramData%\TachyonOptimizer\backup_state.json` before changing anything, with one-click restore and verification.
- **Zero Placebo Tweaks:** Explicitly blocks `AutoEndTasks`, `DefaultTTL=128`, and forced `useplatformtick`/`disabledynamictick` overrides.
- **100% Auditable:** All 31 tweaks live in plain JSON under [`src/Tweaks/`](src/Tweaks/) and are validated by automated CI checks on every push and PR.

---

## Verified Build Metrics & Performance Testing

### Verified Build Specs
| Metric | Result |
| :--- | :--- |
| Bundle size (`dist/TachyonOptimizer.ps1`) | **~415 KB** (single self-contained script) |
| Unsigned `.exe` / `.dll` binaries | **0** (pure PowerShell + built-in Windows WPF) |
| Declarative tweaks | **31** across 4 JSON files |
| Backup & revert coverage | **100%** (original state recorded prior to modification) |
| CI test suite | Automated AST, BOM, schema, safety & PII checks |

### Real-World Benchmark Results *(Before vs. After)*
We don't publish invented FPS claims. Results below are populated from **repeatable before/after runs** using clean Windows baselines and the built-in **Tester Lab**:

| Metric | How to Measure | Stock Windows | Tachyon Gaming Preset | Delta |
| :--- | :--- | :---: | :---: | :---: |
| **Idle RAM Usage** | Task Manager, 2 min after boot | *Pending* | *Pending* | — |
| **Background Processes** | Task Manager process count at idle | *Pending* | *Pending* | — |
| **1% Low FPS** | CapFrameX / PresentMon (3x 60s runs) | *Pending* | *Pending* | — |
| **Average FPS** | CapFrameX / PresentMon (3x 60s runs) | *Pending* | *Pending* | — |
| **Boot Time** | Event Viewer / Task Manager "Last BIOS time" | *Pending* | *Pending* | — |

> **Want to contribute benchmarks?** Open **Tester Lab** inside the app, run **Dry Run** / **Round-Trip Test**, and export an **anonymized Markdown report** (usernames, hostnames, SIDs, MACs, and serial numbers are stripped automatically) to submit via a [Tester Report issue](https://github.com/Hwaanx/Tachyon-Optimizer/issues/new?template=tester_report.yml).

---

## Contributing & Verification

Tweaks are plain JSON — no UI coding required to open a PR. See [`CONTRIBUTING.md`](CONTRIBUTING.md) for the schema and safety rules.

```powershell
.\build.ps1
Invoke-Pester -Path .\tests\ValidateAllTweaksAndScripts.Tests.ps1
```

Each release includes a SHA-256 checksum at [`dist/TachyonOptimizer.ps1.sha256`](dist/TachyonOptimizer.ps1.sha256).

## Contact & License

Discord: `Hwaan#2050`  
Released under the [MIT License](LICENSE).
