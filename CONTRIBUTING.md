# Contributing to Tachyon Optimizer

Thanks for helping make Windows tweaking safer and more transparent!

Tachyon Optimizer separates **all tweak definitions** (`src/Tweaks/*.json`) from **all UI code** (`src/UI/`). Adding or updating a tweak usually means editing **10–15 lines of JSON** — no PowerShell UI changes required.

---

## Adding a New Tweak

1. Pick the matching file in `src/Tweaks/`:
   - `PerformanceTweaks.json` — power plans, CPU/GPU scheduling, timers, storage
   - `PrivacyTweaks.json` — telemetry, ads, search, Windows Update policies
   - `UIAndExplorerTweaks.json` — Explorer, menus, mouse input, accessibility popups
   - `NetworkAndDNSTweaks.json` — adapter properties, throttling, and latency settings

2. Add a JSON object following this schema:

```json
{
  "id": "MyUniqueTweakId",
  "category": "Performance",
  "title": "Short Human-Readable Title",
  "description": "Plain-English explanation of what changes and why.",
  "badge": "SAFE",
  "minBuild": 19045,
  "defaultRule": "notLaptop",
  "presets": ["gaming"],
  "actions": [
    {
      "type": "registry",
      "path": "HKCU:\\Software\\Example",
      "name": "ExampleSetting",
      "value": 1,
      "valueType": "DWord"
    }
  ]
}
```

### Supported `defaultRule` Values
- `"always"` — checked by default on all PCs
- `"never"` — unchecked by default (optional/advanced)
- `"notLaptop"` — checked by default only on desktops (no battery detected)
- `"ssdAndHighRam"` — checked by default only when `C:` is SSD/NVMe **and** RAM > 8 GB
- `{ "gpuVendorIn": ["NVIDIA", "AMD"] }` — checked only for matching GPU vendors

### Supported Action Types (All Auto-Backed Up)
| `type` | Fields |
|---|---|
| `registry` | `path`, `name`, `value`, `valueType` (`DWord`, `String`, `ExpandString`, `QWord`) |
| `registry_class_enum` | `path`, `names` (array), `value`, `valueType` |
| `service` | `name`, `startType` (`2` = Auto, `3` = Manual, `4` = Disabled) |
| `powercfg` | `operation`: `"set_ultimate_plan"` (with `matchPattern`, `templateGuid`) or `"hibernate"` (`value`: `"off"`/`"on"`) |
| `fsutil` | `setting` (`encryptpagingfile`, `disablelastaccess`), `value` |
| `bcdedit_delete` | `element` |
| `bcdedit_set` | `element`, `value` |

### Forbidden Tweaks
PRs containing the following are automatically rejected by CI:
- `AutoEndTasks`
- `DefaultTTL` (e.g. `DefaultTTL=128`)
- Forced `bcdedit_set` on `useplatformclock`, `useplatformtick`, or `disabledynamictick`
- Unconditional IPv6 or LAN binding disables

---

## Testing & Building Before Opening a PR

Run these two commands in PowerShell 5.1+:

```powershell
.\build.ps1
Invoke-Pester -Script .\tests\ValidateAllTweaksAndScripts.Tests.ps1
```

Before submitting a tweak, please also test it in the built-in **Tester Lab**:
1. Run **Dry Run** to confirm hardware rule behavior.
2. Run **Round-Trip Test** on your tweak and verify `[REVERT OK]`.
3. Paste the anonymized output from **Export & Copy Report** into your PR description.

> **Note:** GitHub Actions automatically runs `build.ps1` and Pester tests on every PR.
