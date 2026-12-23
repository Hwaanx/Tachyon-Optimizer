#Requires -Version 5.1
# Compatible with Pester 5.x (used on GitHub Actions windows-latest)

BeforeAll {
    $script:RepoRoot  = Split-Path -Parent (Split-Path -Parent $PSCommandPath)
    $script:SrcDir    = Join-Path $script:RepoRoot "src"
    $script:TweaksDir = Join-Path $script:SrcDir "Tweaks"
    $script:DistFile  = Join-Path $script:RepoRoot "dist\TachyonOptimizer.ps1"

    . (Join-Path $script:SrcDir "Core\GetAdminPermissions.ps1")
    . (Join-Path $script:SrcDir "Core\DetectSystemHardware.ps1")
    . (Join-Path $script:SrcDir "Core\BackupAndRevertManager.ps1")
    . (Join-Path $script:SrcDir "Core\RunAndVerifyTweaks.ps1")
    . (Join-Path $script:SrcDir "Core\SystemToolsAndApps.ps1")
    . (Join-Path $script:SrcDir "Tester\TesterLabTools.ps1")
    . (Join-Path $script:SrcDir "UI\StartupSplashAnimation.ps1")
}

Describe "PowerShell Syntax Validation" {
    BeforeAll {
        $script:PsFiles = @(Get-ChildItem -Path $script:SrcDir -Filter "*.ps1" -Recurse -File)
    }

    It "has valid AST syntax across all src\**\*.ps1 files" {
        $script:PsFiles.Count | Should -BeGreaterOrEqual 8
        foreach ($file in $script:PsFiles) {
            $tokens = $null
            $errors = $null
            [void][System.Management.Automation.Language.Parser]::ParseFile($file.FullName, [ref]$tokens, [ref]$errors)
            $errors.Count | Should -Be 0 -Because "file $($file.Name) must parse cleanly"
        }
    }

    It "has valid AST syntax in build.ps1 and release.ps1" {
        foreach ($scriptName in @("build.ps1", "release.ps1")) {
            $tokens = $null
            $errors = $null
            [void][System.Management.Automation.Language.Parser]::ParseFile((Join-Path $script:RepoRoot $scriptName), [ref]$tokens, [ref]$errors)
            $errors.Count | Should -Be 0 -Because "$scriptName must parse cleanly"
        }
    }

    It "matches the generated dist\TachyonOptimizer.ps1.sha256 checksum when built" {
        $shaFile = "$($script:DistFile).sha256"
        if (Test-Path -LiteralPath $script:DistFile) {
            (Test-Path -LiteralPath $shaFile) | Should -Be $true
            $expected = ((Get-Content -LiteralPath $shaFile -Raw) -split '\s+')[0].Trim().ToLowerInvariant()
            $actual   = (Get-FileHash -LiteralPath $script:DistFile -Algorithm SHA256).Hash.ToLowerInvariant()
            $expected | Should -Be $actual
        } else {
            (Test-Path -LiteralPath $shaFile) | Should -Be $false
        }
    }

    It "has valid AST syntax, no BOM, single #Requires, and top-level param block in dist\TachyonOptimizer.ps1" {
        if (Test-Path -LiteralPath $script:DistFile) {
            $bytes = [System.IO.File]::ReadAllBytes($script:DistFile)
            $hasBom = ($bytes.Length -ge 3 -and $bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF)
            $hasBom | Should -Be $false

            $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
            $raw = [System.IO.File]::ReadAllText($script:DistFile, $utf8NoBom)
            ([regex]::Matches($raw, '(?im)^\s*#Requires\b').Count) | Should -Be 1
            ([regex]::Matches($raw, '[^\x00-\x7F]').Count) | Should -Be 0

            $tokens = $null
            $errors = $null
            $ast = [System.Management.Automation.Language.Parser]::ParseFile($script:DistFile, [ref]$tokens, [ref]$errors)
            $errors.Count | Should -Be 0
            ($null -ne $ast.ParamBlock) | Should -Be $true
        } else {
            (Test-Path -LiteralPath $script:DistFile) | Should -Be $false
        }
    }

    It "keeps all src\**\*.ps1 files free of UTF-8 BOM and duplicate #Requires" {
        $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
        foreach ($file in $script:PsFiles) {
            $bytes = [System.IO.File]::ReadAllBytes($file.FullName)
            $hasBom = ($bytes.Length -ge 3 -and $bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF)
            $hasBom | Should -Be $false -Because "$($file.Name) must be UTF-8 without BOM"

            $raw = [System.IO.File]::ReadAllText($file.FullName, $utf8NoBom)
            ([regex]::Matches($raw, '(?im)^\s*#Requires\b').Count) | Should -Be 0 -Because "$($file.Name) must not duplicate #Requires"
        }
    }
}

Describe "Declarative Tweak Schema & Safety Rules" {
    BeforeAll {
        $jsonFiles = Get-ChildItem -LiteralPath $script:TweaksDir -Filter "*.json" -File
        $script:AllTweaks = @()
        foreach ($jf in $jsonFiles) {
            $raw = Get-Content -LiteralPath $jf.FullName -Raw -Encoding UTF8
            $items = $raw | ConvertFrom-Json
            foreach ($item in @($items)) {
                $script:AllTweaks += $item
            }
        }
        $script:AllowedActionTypes = @("registry", "registry_class_enum", "service", "powercfg", "fsutil", "bcdedit_delete", "bcdedit_set")
        $script:ForbiddenRegNames  = @("AutoEndTasks", "DefaultTTL")
        $script:ForbiddenBcdSets   = @("useplatformtick", "disabledynamictick", "useplatformclock")
    }

    It "loads at least 20 tweaks from src\Tweaks\*.json" {
        $script:AllTweaks.Count | Should -BeGreaterOrEqual 20
    }

    It "has strictly unique tweak IDs" {
        $ids = @($script:AllTweaks | ForEach-Object { [string]$_.id })
        $unique = @($ids | Select-Object -Unique)
        $unique.Count | Should -Be $ids.Count
    }

    It "defines required schema fields on every tweak" {
        $required = @("id", "category", "title", "description", "badge", "defaultRule", "actions")
        foreach ($t in $script:AllTweaks) {
            foreach ($field in $required) {
                ($t.PSObject.Properties.Name -contains $field) | Should -Be $true -Because "tweak $($t.id) needs $field"
            }
            (@($t.actions).Count -gt 0) | Should -Be $true
        }
    }

    It "uses only allowed declarative action types and blocks forbidden keys" {
        foreach ($t in $script:AllTweaks) {
            foreach ($a in @($t.actions)) {
                ($script:AllowedActionTypes -contains [string]$a.type) | Should -Be $true -Because "tweak $($t.id) action type $($a.type)"

                if ($a.type -eq "registry") {
                    ($script:ForbiddenRegNames -contains [string]$a.name) | Should -Be $false
                    [string]::IsNullOrWhiteSpace([string]$a.path) | Should -Be $false
                    [string]::IsNullOrWhiteSpace([string]$a.name) | Should -Be $false
                }

                if ($a.type -eq "bcdedit_set") {
                    ($script:ForbiddenBcdSets -contains ([string]$a.element).ToLowerInvariant()) | Should -Be $false
                }

                if ($a.type -eq "service") {
                    [string]::IsNullOrWhiteSpace([string]$a.name) | Should -Be $false
                    (@(2, 3, 4) -contains [int]$a.startType) | Should -Be $true
                }
            }
        }
    }

    It "keeps PowerPlan, CoreUnpark, and Hibernate unchecked by default on laptops" {
        $laptopProfile = [PSCustomObject]@{
            OSBuild   = 22631
            IsLaptop  = $true
            IsSSD     = $true
            IsLowRam  = $false
            GPUVendor = "NVIDIA"
        }
        foreach ($id in @("PowerPlan", "CoreUnpark", "Hibernate")) {
            $tweak = $script:AllTweaks | Where-Object { $_.id -eq $id } | Select-Object -First 1
            ($null -ne $tweak) | Should -Be $true
            $elig = Get-TweakEligibility -Tweak $tweak -Profile $laptopProfile
            $elig.Default | Should -Be $false
        }
    }

    It "keeps SysMain disabled by default ONLY on SSD/NVMe with >8GB RAM" {
        $sysMain = $script:AllTweaks | Where-Object { $_.id -eq "SysMain" } | Select-Object -First 1
        ($null -ne $sysMain) | Should -Be $true

        $hddHighRam = [PSCustomObject]@{ OSBuild = 22631; IsLaptop = $false; IsSSD = $false; IsLowRam = $false; GPUVendor = "AMD" }
        $ssdLowRam  = [PSCustomObject]@{ OSBuild = 22631; IsLaptop = $false; IsSSD = $true;  IsLowRam = $true;  GPUVendor = "AMD" }
        $ssdHighRam = [PSCustomObject]@{ OSBuild = 22631; IsLaptop = $false; IsSSD = $true;  IsLowRam = $false; GPUVendor = "AMD" }

        (Get-TweakEligibility -Tweak $sysMain -Profile $hddHighRam).Default | Should -Be $false
        (Get-TweakEligibility -Tweak $sysMain -Profile $ssdLowRam).Default  | Should -Be $false
        (Get-TweakEligibility -Tweak $sysMain -Profile $ssdHighRam).Default | Should -Be $true
    }

    It "matches Ultimate Performance plan for both English and Turkish Windows" {
        $plan = $script:AllTweaks | Where-Object { $_.id -eq "PowerPlan" } | Select-Object -First 1
        $pattern = [string]$plan.actions[0].matchPattern
        ("Ultimate Performance" -match $pattern) | Should -Be $true
        ("Nihai Performans" -match $pattern)     | Should -Be $true
    }
}

Describe "Tester Lab Anonymizer, Engine & UI Helpers" {
    It "strips usernames, hostnames, paths, SIDs, MACs, and serial numbers" {
        $sample = "Path=C:\Users\AliceSmith\Desktop Host=$env:COMPUTERNAME User=$env:USERNAME SerialNumber=ABC-123456 UUID=11111111-2222-3333-4444-555555555555 SID=S-1-5-21-123456-789012-345678-1001 MAC=AA:BB:CC:DD:EE:FF"
        $clean = Remove-TachyonPii -Text $sample

        ($clean -match "AliceSmith") | Should -Be $false
        ($clean -match "ABC-123456") | Should -Be $false
        ($clean -match "11111111-2222-3333-4444-555555555555") | Should -Be $false
        ($clean -match "S-1-5-21-123456-789012-345678-1001") | Should -Be $false
        ($clean -match "AA:BB:CC:DD:EE:FF") | Should -Be $false
        if ($env:COMPUTERNAME -and $env:COMPUTERNAME.Length -ge 2) {
            ($clean -match [regex]::Escape($env:COMPUTERNAME)) | Should -Be $false
        }
        if ($env:USERNAME -and $env:USERNAME.Length -ge 2) {
            ($clean -match [regex]::Escape($env:USERNAME)) | Should -Be $false
        }
    }

    It "produces Dry Run results without modifying Windows" {
        $tweaks = Load-TachyonTweaks -TweaksDir $script:TweaksDir
        $mockProfile = [PSCustomObject]@{
            OSName    = "Windows 11"
            OSBuild   = 22631
            IsWin11   = $true
            Chassis   = "Laptop"
            IsLaptop  = $true
            CPUName   = "Mock CPU"
            CPUVendor = "AMD"
            CPUCores  = 8
            GPUName   = "Mock Radeon"
            GPUVendor = "AMD"
            RamGB     = 8
            IsLowRam  = $true
            DriveType = "HDD"
            IsSSD     = $false
        }
        $dry = Invoke-TachyonDryRun -Tweaks $tweaks -Profile $mockProfile
        $dry.Count | Should -Be $tweaks.Count

        $powerPlan = $dry | Where-Object { $_.Id -eq "PowerPlan" }
        $powerPlan.Verdict | Should -Be "WOULD SKIP"

        $sysMain = $dry | Where-Object { $_.Id -eq "SysMain" }
        $sysMain.Verdict | Should -Be "WOULD SKIP"
    }

    It "compares and converts unsigned 0xFFFFFFFF DWord values properly" {
        (ConvertTo-RegDWordInt32 -Value 4294967295) | Should -Be (-1)
        (Compare-TachyonValue -Expected 4294967295 -Actual (-1) -Type "DWord") | Should -Be $true
        (Compare-TachyonValue -Expected 4294967295 -Actual 10 -Type "DWord")   | Should -Be $false
    }

    It "provides action summaries for every tweak" {
        $tweaks = Load-TachyonTweaks -TweaksDir $script:TweaksDir
        foreach ($t in $tweaks) {
            $lines = Get-TweakActionSummaries -Tweak $t
            (@($lines).Count -gt 0) | Should -Be $true
        }
    }

    It "includes requested v3.1 tweaks with safe defaults" {
        $tweaks = Load-TachyonTweaks -TweaksDir $script:TweaksDir
        $ids = @($tweaks | ForEach-Object { [string]$_.id })
        foreach ($reqId in @("MouseAccel", "NetworkThrottling", "TelemetryServices", "ClipboardSync", "WidgetsCopilot")) {
            ($ids -contains $reqId) | Should -Be $true
        }
        ($ids -contains "WindowsRecall") | Should -Be $false
    }

    It "round-trips custom profile JSON export and import" {
        $tmpProfile = Join-Path $env:TEMP "tachyon_unit_profile.json"
        try {
            [void](Export-TachyonProfile -OutputPath $tmpProfile -SelectedTweakIds @("GameDVR", "MouseAccel", "ClipboardSync") -ProfileName "TestRig")
            $loaded = Import-TachyonProfile -InputPath $tmpProfile
            $loaded.Name | Should -Be "TestRig"
            $loaded.TweakIds.Count | Should -Be 3
            ($loaded.TweakIds -contains "MouseAccel") | Should -Be $true
        } finally {
            Remove-Item -LiteralPath $tmpProfile -Force -ErrorAction SilentlyContinue
        }
    }

    It "compares semantic release versions and provides DNS and Debloat catalogs" {
        (Compare-TachyonVersion -Current "3.1" -Remote "v3.2") | Should -Be $true
        (Compare-TachyonVersion -Current "3.1" -Remote "v3.1") | Should -Be $false
        (@(Get-TachyonDnsPresets).Count -eq 4) | Should -Be $true
        (@(Get-TachyonDebloatCatalog).Count -ge 5) | Should -Be $true
    }

    It "returns descriptive badges instead of generic DEFAULT tags" {
        $tweaks = Load-TachyonTweaks -TweaksDir $script:TweaksDir
        $desktopProfile = [PSCustomObject]@{
            OSBuild   = 26100
            IsLaptop  = $false
            IsSSD     = $true
            IsLowRam  = $false
            GPUVendor = "NVIDIA"
        }
        $sysMain = $tweaks | Where-Object { $_.id -eq "SysMain" } | Select-Object -First 1
        $hags    = $tweaks | Where-Object { $_.id -eq "HAGS" }    | Select-Object -First 1
        $bSys    = Get-TweakStatusBadge -Tweak $sysMain -Profile $desktopProfile
        $bHags   = Get-TweakStatusBadge -Tweak $hags    -Profile $desktopProfile
        ($bSys.Text -ne "DEFAULT")  | Should -Be $true
        ($bHags.Text -ne "DEFAULT") | Should -Be $true
        if ($bSys.Text -ne "APPLIED")  { $bSys.Text  | Should -Be "SSD + >8GB" }
        if ($bHags.Text -ne "APPLIED") { $bHags.Text | Should -Be "GPU: NVIDIA" }
    }

    It "defines console hiding, splash loading bar, and core UI controls" {
        ($null -ne (Get-Command -Name Set-TachyonConsoleVisible -ErrorAction SilentlyContinue)) | Should -Be $true
        $ov = Get-TachyonSplashOverlayXaml
        ($ov -match 'SplashProgressBar') | Should -Be $true
        ($ov -match 'SplashLoadingLabel') | Should -Be $true
        $mwRaw = [System.IO.File]::ReadAllText((Join-Path $script:SrcDir "UI\MainAppWindow.ps1"))
        ($mwRaw -match 'AmbientCanvas') | Should -Be $true
        ($mwRaw -match 'TxtAppConsole') | Should -Be $true
        foreach ($uiName in @('ToastCard','DiffModal','RestorePointModal','PageSettings','NavSettings','PillPerf','HoldApplyWrap','CmbSnapshots','ChkSkipSplashPref','ChkHideConsolePref','ChkAutoUpdatePref','ChkAutoScanAppsPref','ChkShowDiffPref','ChkAutoSnapPref','BtnHold3s','BtnHold15s','BtnHoldInstant','BtnOpenRstrui','BtnRescanDebloat','TxtRestorePoints','TxtDriverSummary','BtnLinkBug','BtnLinkSuggest','BtnResetUiPrefs','BtnHeroSkipped','WorkProgressWrap','TxtSearchStartup','TxtBackupViewer','BtnViewBaseline','BtnViewSnapshot','DarkComboBox','RowCard')) {
            ($mwRaw -match $uiName) | Should -Be $true -Because "UI control/style $uiName should exist"
        }
        ($mwRaw -match 'PageApps') | Should -Be $false
    }

    It "computes stable tweak hashes and saves/lists named backup snapshots" {
        $tweaks = Load-TachyonTweaks -TweaksDir $script:TweaksDir
        $h1 = Get-TachyonTweakHash -Tweaks $tweaks
        $h2 = Get-TachyonTweakHash -Tweaks $tweaks
        $h1 | Should -Be $h2
        $h1.Length | Should -Be 16

        $tmpDir = Join-Path $env:TEMP ("tachyon_snap_" + [guid]::NewGuid().ToString("N"))
        $tmpBak = Join-Path $tmpDir "backup_state.json"
        $tmpSnaps = Join-Path $tmpDir "snapshots"
        try {
            New-Item -ItemType Directory -Path $tmpDir -Force | Out-Null
            $script:BackupState = New-EmptyBackupState
            $script:BackupState.AppVersion = "3.1"
            $script:BackupState.TweakHash  = $h1
            Save-BackupState -Path $tmpBak
            $snap = Save-NamedBackupSnapshot -Name "Pre Test Run" -SourceBackupPath $tmpBak -SnapshotDirectory $tmpSnaps
            (Test-Path -LiteralPath $snap.Path) | Should -Be $true
            $listed = @(Get-NamedBackupSnapshots -SnapshotDirectory $tmpSnaps)
            $listed.Count | Should -Be 1
        } finally {
            Remove-Item -LiteralPath $tmpDir -Recurse -Force -ErrorAction SilentlyContinue
        }
    }

    It "builds accurate pending diff summaries and anonymized system spec reports" {
        $tweaks = Load-TachyonTweaks -TweaksDir $script:TweaksDir
        $uiTweak = $tweaks | Where-Object { $_.id -eq "MenuSpeed" } | Select-Object -First 1
        $diffUi  = Get-TachyonPendingDiffSummary -SelectedTweaks @($uiTweak)
        $diffUi.UiOnly | Should -Be $true
        $diffUi.RebootCount | Should -Be 0

        $hags = $tweaks | Where-Object { $_.id -eq "HAGS" } | Select-Object -First 1
        $diffReb = Get-TachyonPendingDiffSummary -SelectedTweaks @($uiTweak, $hags)
        $diffReb.UiOnly | Should -Be $false
        $diffReb.RebootCount | Should -Be 1

        $mockP = [PSCustomObject]@{
            OSName = "Windows 11"; OSBuild = 26100; Chassis = "Desktop";
            CPUName = "Test CPU $env:COMPUTERNAME"; CPUVendor = "AMD"; CPUCores = 8;
            GPUName = "Test GPU"; GPUVendor = "NVIDIA";
            RamGB = 32; RamDetails = "DDR5 | 6000 MT/s | 2x16 GB";
            DriveType = "NVMe SSD"; DriveDetails = "Samsung 990 PRO | 420/931 GB free | Healthy"
        }
        $spec = New-TachyonSystemSpecReport -Profile $mockP -Version "3.1"
        ($spec -match "DDR5") | Should -Be $true
        if ($env:COMPUTERNAME -and $env:COMPUTERNAME.Length -ge 2) {
            ($spec -match [regex]::Escape($env:COMPUTERNAME)) | Should -Be $false
        }
    }

    It "resolves friendly names and descriptions for known Microsoft Store packages" {
        $mc = Get-TachyonKnownAppInfo -PackageName "Microsoft.4297127D64EC6"
        ($null -ne $mc) | Should -Be $true
        $mc.Title | Should -Be "Minecraft Launcher"
        $mc.Status | Should -Be "KEEP"

        $compat = Get-TachyonKnownAppInfo -PackageName "Microsoft.ApplicationCompatibilityEnhancements"
        ($null -ne $compat) | Should -Be $true
        $compat.Status | Should -Be "KEEP"
        ($compat.Desc.Length -gt 10) | Should -Be $true

        $news = Get-TachyonKnownAppInfo -PackageName "Microsoft.BingNews"
        $news.Status | Should -Be "BLOAT"
    }

    It "round-trips extended UI preferences JSON and resets cleanly" {
        $tmpPref = Join-Path $env:TEMP ("tachyon_prefs_" + [guid]::NewGuid().ToString("N") + ".json")
        try {
            (Save-TachyonUiPrefs -SkipSplash $true -HideConsoleOnLaunch $false -AutoCheckUpdates $false -HoldApplySeconds 1.5 -AutoSnapshotOnApply $true -ShowDiffBeforeApply $false -AutoScanStoreApps $false -Path $tmpPref) | Should -Be $true
            $loaded = Get-TachyonUiPrefs -Path $tmpPref
            $loaded.SkipSplash | Should -Be $true
            $loaded.HideConsoleOnLaunch | Should -Be $false
            $loaded.AutoCheckUpdates | Should -Be $false
            $loaded.HoldApplySeconds | Should -Be 1.5
            $loaded.AutoSnapshotOnApply | Should -Be $true
            $loaded.ShowDiffBeforeApply | Should -Be $false
            $loaded.AutoScanStoreApps | Should -Be $false

            (Save-TachyonUiPrefs -SkipSplash $false -Path $tmpPref) | Should -Be $true
            $partial = Get-TachyonUiPrefs -Path $tmpPref
            $partial.SkipSplash | Should -Be $false
            $partial.HoldApplySeconds | Should -Be 1.5

            (Reset-TachyonUiPrefs -Path $tmpPref) | Should -Be $true
            $reset = Get-TachyonUiPrefs -Path $tmpPref
            $reset.SkipSplash | Should -Be $false
            $reset.HideConsoleOnLaunch | Should -Be $true
            $reset.AutoCheckUpdates | Should -Be $true
            $reset.HoldApplySeconds | Should -Be 3.0
            $reset.AutoSnapshotOnApply | Should -Be $false
            $reset.ShowDiffBeforeApply | Should -Be $true
            $reset.AutoScanStoreApps | Should -Be $true
        } finally {
            Remove-Item -LiteralPath $tmpPref -Force -ErrorAction SilentlyContinue
        }
    }

    It "builds delta diff summaries with both applying and reverting sections" {
        $tweaks = Load-TachyonTweaks -TweaksDir $script:TweaksDir
        $menu = $tweaks | Where-Object { $_.id -eq "MenuSpeed" } | Select-Object -First 1
        $dvr  = $tweaks | Where-Object { $_.id -eq "GameDVR" } | Select-Object -First 1
        $diff = Get-TachyonPendingDiffSummary -ToApply @($menu) -ToRevert @($dvr)
        ($diff.DetailsText -match 'APPLYING \(1\)') | Should -Be $true
        ($diff.DetailsText -match 'REVERTING TO BACKUP \(1\)') | Should -Be $true
        $diff.TotalTweaks | Should -Be 2
    }

    It "excludes Win32 desktop programs from Get-TachyonInstalledApps" {
        $apps = @(Get-TachyonInstalledApps)
        $win32Count = @($apps | Where-Object { $_.Kind -eq "Win32" }).Count
        $win32Count | Should -Be 0
    }

    It "formats Backup Viewer reports and resolves valid startup executable paths" {
        $tmpDir = Join-Path $env:TEMP ("tachyon_view_" + [guid]::NewGuid().ToString("N"))
        $tmpBak = Join-Path $tmpDir "backup_state.json"
        try {
            New-Item -ItemType Directory -Path $tmpDir -Force | Out-Null
            $script:BackupState = New-EmptyBackupState
            $script:BackupState.AppVersion = "3.1"
            Save-BackupState -Path $tmpBak
            $rep = Format-TachyonBackupViewerReport -Path $tmpBak -Label "Test Baseline"
            ($rep -match "Test Baseline") | Should -Be $true
            ($rep -match "Tracked: 0") | Should -Be $true
        } finally {
            Remove-Item -LiteralPath $tmpDir -Recurse -Force -ErrorAction SilentlyContinue
        }

        $psExe = Join-Path $env:SystemRoot "System32\WindowsPowerShell\v1.0\powershell.exe"
        (Resolve-TachyonStartupExePath -Command "`"$psExe`" -NoProfile") | Should -Be $psExe
        ($null -eq (Resolve-TachyonStartupExePath -Command "C:\NonExistent\FakeApp.exe --flag")) | Should -Be $true
    }
}
