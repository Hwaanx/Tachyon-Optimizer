<#
.SYNOPSIS
    Tachyon Optimizer v3.1 - Declarative Tweak Engine
.DESCRIPTION
    Loads human-readable JSON tweak definitions from src/Tweaks/*.json (or embedded JSON
    inside the bundled dist/TachyonOptimizer.ps1), evaluates hardware rules against $Profile,
    applies actions with automatic backup, verifies current state, and computes UI badges.
#>

function Get-TachyonTweaksFromDirectory {
    param([string]$TweaksDir)
    $list = New-Object System.Collections.ArrayList
    if (-not (Test-Path -LiteralPath $TweaksDir)) {
        return @()
    }
    $order = @("PerformanceTweaks.json", "PrivacyTweaks.json", "UIAndExplorerTweaks.json", "NetworkAndDNSTweaks.json")
    $files = Get-ChildItem -LiteralPath $TweaksDir -Filter "*.json" -File | Sort-Object {
        $idx = $order.IndexOf($_.Name)
        if ($idx -ge 0) { $idx } else { 99 }
    }, Name

    foreach ($file in $files) {
        $raw = Get-Content -LiteralPath $file.FullName -Raw -Encoding UTF8
        $items = $raw | ConvertFrom-Json
        foreach ($item in @($items)) {
            [void]$list.Add($item)
        }
    }
    return $list.ToArray()
}

function Load-TachyonTweaks {
    param([string]$TweaksDir)
    if ($script:EmbeddedTweaksJson) {
        $parsed = $script:EmbeddedTweaksJson | ConvertFrom-Json
        return @($parsed)
    }
    return Get-TachyonTweaksFromDirectory -TweaksDir $TweaksDir
}

function Evaluate-DefaultRule {
    param(
        $Rule,
        [Parameter(Mandatory = $true)] $Profile
    )

    if ($null -eq $Rule) {
        return @{ Selected = $false; Reason = "No default rule" }
    }

    if ($Rule -is [string]) {
        $trimmed = $Rule.Trim()
        switch ($trimmed) {
            "always"        { return @{ Selected = $true;  Reason = "Safe default" } }
            "never"         { return @{ Selected = $false; Reason = "Optional (off by default)" } }
            "notLaptop"     {
                if ($Profile.IsLaptop) { return @{ Selected = $false; Reason = "LAPTOP" } }
                return @{ Selected = $true; Reason = "Desktop recommended" }
            }
            "ssdAndHighRam" {
                if (-not $Profile.IsSSD)    { return @{ Selected = $false; Reason = "HDD/LOW RAM" } }
                if ($Profile.IsLowRam)      { return @{ Selected = $false; Reason = "HDD/LOW RAM" } }
                return @{ Selected = $true; Reason = "SSD + >8GB RAM" }
            }
            default {
                # Support string form: gpuVendorIn: ["NVIDIA","AMD"]
                if ($trimmed -match '^gpuVendorIn\s*:\s*(.+)$') {
                    try {
                        $vendors = @($Matches[1] | ConvertFrom-Json)
                        $hit = $vendors -contains $Profile.GPUVendor
                        return @{ Selected = $hit; Reason = if ($hit) { "GPU $($Profile.GPUVendor)" } else { "GPU $($Profile.GPUVendor)" } }
                    } catch {
                        return @{ Selected = $false; Reason = "Invalid gpuVendorIn rule" }
                    }
                }
                return @{ Selected = $false; Reason = "Unknown rule: $trimmed" }
            }
        }
    }

    # Object form: { "gpuVendorIn": ["NVIDIA", "AMD"] }
    if ($Rule.PSObject -and ($Rule.PSObject.Properties.Name -contains "gpuVendorIn")) {
        $vendors = @($Rule.gpuVendorIn)
        $hit = $vendors -contains $Profile.GPUVendor
        return @{
            Selected = [bool]$hit
            Reason   = "GPU $($Profile.GPUVendor)"
        }
    }

    return @{ Selected = $false; Reason = "Unsupported rule format" }
}

function Get-TweakEligibility {
    param(
        [Parameter(Mandatory = $true)] $Tweak,
        [Parameter(Mandatory = $true)] $Profile
    )

    if ($Tweak.PSObject.Properties.Name -contains "minBuild" -and $null -ne $Tweak.minBuild) {
        if ($Profile.OSBuild -lt [int]$Tweak.minBuild) {
            return @{
                Eligible = $false
                Default  = $false
                Reason   = "BUILD $($Tweak.minBuild)+"
            }
        }
    }

    $eval = Evaluate-DefaultRule -Rule $Tweak.defaultRule -Profile $Profile
    return @{
        Eligible = $true
        Default  = [bool]$eval.Selected
        Reason   = $eval.Reason
    }
}

function Test-TweakIsInPreset {
    param(
        [Parameter(Mandatory = $true)] $Tweak,
        [Parameter(Mandatory = $true)] [string]$PresetName,
        [Parameter(Mandatory = $true)] $Profile
    )

    $elig = Get-TweakEligibility -Tweak $Tweak -Profile $Profile
    if (-not $elig.Eligible) { return $false }

    if ($PresetName -eq "auto") {
        return [bool]$elig.Default
    }

    $presets = @()
    if ($Tweak.PSObject.Properties.Name -contains "presets" -and $null -ne $Tweak.presets) {
        $presets = @($Tweak.presets)
    }

    if ($presets -notcontains $PresetName) {
        return $false
    }

    # Enforce laptop and HDD/low-RAM safety rules even in Gaming preset
    if ($Tweak.defaultRule -is [string] -and $Tweak.defaultRule -eq "notLaptop" -and $Profile.IsLaptop) {
        return $false
    }
    if ($Tweak.defaultRule -is [string] -and $Tweak.defaultRule -eq "ssdAndHighRam" -and (-not $Profile.IsSSD -or $Profile.IsLowRam)) {
        return $false
    }

    return $true
}

function Get-MatchingClassSubkeys {
    param(
        [string]$ClassPath,
        [string[]]$PropertyNames
    )
    $matchesList = New-Object System.Collections.ArrayList
    if (-not (Test-Path -LiteralPath $ClassPath)) { return @() }
    Get-ChildItem -LiteralPath $ClassPath -ErrorAction SilentlyContinue | ForEach-Object {
        $subPath = $_.PSPath
        foreach ($prop in $PropertyNames) {
            try {
                $regKey = Get-Item -LiteralPath $subPath -ErrorAction Stop
                if ($regKey.GetValueNames() -contains $prop) {
                    [void]$matchesList.Add(@{ Path = $subPath; Name = $prop })
                }
            } catch {}
        }
    }
    return $matchesList.ToArray()
}

function Invoke-PowerCfgUltimatePlan {
    param(
        [string]$MatchPattern = "Ultimate Performance|Nihai Performans",
        [string]$TemplateGuid = "e9a42b02-d5df-448d-aa00-03f14749eb61"
    )
    Backup-PowerPlan
    $list = & powercfg /list 2>$null
    $guid = $null
    foreach ($line in $list) {
        if ($line -match $MatchPattern) {
            if ($line -match "([a-fA-F0-9]{8}-[a-fA-F0-9]{4}-[a-fA-F0-9]{4}-[a-fA-F0-9]{4}-[a-fA-F0-9]{12})") {
                $guid = $Matches[1].ToLowerInvariant()
                break
            }
        }
    }
    if (-not $guid) {
        $dup = (& powercfg /duplicatescheme $TemplateGuid 2>$null) | Out-String
        if ($dup -match "([a-fA-F0-9]{8}-[a-fA-F0-9]{4}-[a-fA-F0-9]{4}-[a-fA-F0-9]{4}-[a-fA-F0-9]{12})") {
            $guid = $Matches[1].ToLowerInvariant()
        }
    }
    if (-not $guid) {
        throw "Could not locate or create Ultimate Performance power plan."
    }
    & powercfg /setactive $guid 2>$null | Out-Null
    return $guid
}

function Apply-Tweak {
    param([Parameter(Mandatory = $true)] $Tweak)

    $touched = @{
        RegistryKeys     = New-Object System.Collections.ArrayList
        Services         = New-Object System.Collections.ArrayList
        FsutilSettings   = New-Object System.Collections.ArrayList
        BcdeditElements  = New-Object System.Collections.ArrayList
        IncludePowerPlan = $false
        IncludeHibernate = $false
    }

    foreach ($action in @($Tweak.actions)) {
        switch ([string]$action.type) {
            "registry" {
                $vType = if ($action.valueType) { [string]$action.valueType } else { "DWord" }
                Set-RegTweak -Path ([string]$action.path) -Name ([string]$action.name) -Value $action.value -Type $vType
                [void]$touched.RegistryKeys.Add("$($action.path)||$($action.name)")
            }
            "registry_class_enum" {
                $vType = if ($action.valueType) { [string]$action.valueType } else { "String" }
                $targets = Get-MatchingClassSubkeys -ClassPath ([string]$action.path) -PropertyNames @($action.names)
                foreach ($t in $targets) {
                    Set-RegTweak -Path $t.Path -Name $t.Name -Value $action.value -Type $vType
                    [void]$touched.RegistryKeys.Add("$($t.Path)||$($t.Name)")
                }
            }
            "service" {
                Set-ServiceStart -ServiceName ([string]$action.name) -StartType ([int]$action.startType)
                [void]$touched.Services.Add([string]$action.name)
            }
            "powercfg" {
                if ($action.operation -eq "set_ultimate_plan") {
                    $pattern = if ($action.matchPattern) { [string]$action.matchPattern } else { "Ultimate Performance|Nihai Performans" }
                    $tplGuid = if ($action.templateGuid) { [string]$action.templateGuid } else { "e9a42b02-d5df-448d-aa00-03f14749eb61" }
                    [void](Invoke-PowerCfgUltimatePlan -MatchPattern $pattern -TemplateGuid $tplGuid)
                    $touched.IncludePowerPlan = $true
                } elseif ($action.operation -eq "hibernate") {
                    Backup-HibernateState
                    $mode = [string]$action.value
                    & powercfg /hibernate $mode 2>$null | Out-Null
                    $touched.IncludeHibernate = $true
                } else {
                    throw "Unsupported powercfg operation: $($action.operation)"
                }
            }
            "fsutil" {
                $setting = [string]$action.setting
                Backup-FsutilSetting -Setting $setting
                & fsutil behavior set $setting ([int]$action.value) 2>$null | Out-Null
                [void]$touched.FsutilSettings.Add($setting)
            }
            "bcdedit_delete" {
                $el = [string]$action.element
                Backup-BcdeditElement -Element $el
                & bcdedit /deletevalue $el 2>$null | Out-Null
                [void]$touched.BcdeditElements.Add($el)
            }
            "bcdedit_set" {
                $el = [string]$action.element
                Backup-BcdeditElement -Element $el
                & bcdedit /set $el ([string]$action.value) 2>$null | Out-Null
                [void]$touched.BcdeditElements.Add($el)
            }
            default {
                throw "Unsupported tweak action type: $($action.type)"
            }
        }
    }

    return [PSCustomObject]@{
        TweakId          = [string]$Tweak.id
        RegistryKeys     = $touched.RegistryKeys.ToArray()
        Services         = $touched.Services.ToArray()
        FsutilSettings   = $touched.FsutilSettings.ToArray()
        BcdeditElements  = $touched.BcdeditElements.ToArray()
        IncludePowerPlan = $touched.IncludePowerPlan
        IncludeHibernate = $touched.IncludeHibernate
    }
}

function Test-TweakState {
    param([Parameter(Mandatory = $true)] $Tweak)

    $details = New-Object System.Collections.ArrayList
    $total   = 0
    $matched = 0

    foreach ($action in @($Tweak.actions)) {
        switch ([string]$action.type) {
            "registry" {
                $total++
                $vType = if ($action.valueType) { [string]$action.valueType } else { "DWord" }
                $curr  = Get-CurrentRegValue -Path ([string]$action.path) -Name ([string]$action.name)
                $ok    = $curr.Existed -and (Compare-TachyonValue -Expected $action.value -Actual $curr.Value -Type $vType)
                if ($ok) { $matched++ }
                [void]$details.Add([PSCustomObject]@{
                    Kind = "Registry"; Target = "$($action.path)\$($action.name)"; Expected = $action.value; Actual = if ($curr.Existed) { $curr.Value } else { "<absent>" }; Matched = [bool]$ok
                })
            }
            "registry_class_enum" {
                $vType = if ($action.valueType) { [string]$action.valueType } else { "String" }
                $targets = Get-MatchingClassSubkeys -ClassPath ([string]$action.path) -PropertyNames @($action.names)
                if ($targets.Count -eq 0) {
                    $total++
                    $matched++
                    [void]$details.Add([PSCustomObject]@{
                        Kind = "NICClass"; Target = "No matching adapter properties"; Expected = $action.value; Actual = "N/A"; Matched = $true
                    })
                } else {
                    foreach ($t in $targets) {
                        $total++
                        $curr = Get-CurrentRegValue -Path $t.Path -Name $t.Name
                        $ok   = $curr.Existed -and (Compare-TachyonValue -Expected $action.value -Actual $curr.Value -Type $vType)
                        if ($ok) { $matched++ }
                        [void]$details.Add([PSCustomObject]@{
                            Kind = "NICClass"; Target = "$($t.Name)"; Expected = $action.value; Actual = if ($curr.Existed) { $curr.Value } else { "<absent>" }; Matched = [bool]$ok
                        })
                    }
                }
            }
            "service" {
                $total++
                $curr = Get-CurrentServiceStart -ServiceName ([string]$action.name)
                $ok   = ($null -ne $curr -and $curr -eq [int]$action.startType)
                if ($ok) { $matched++ }
                [void]$details.Add([PSCustomObject]@{
                    Kind = "Service"; Target = [string]$action.name; Expected = [int]$action.startType; Actual = $curr; Matched = [bool]$ok
                })
            }
            "powercfg" {
                $total++
                if ($action.operation -eq "set_ultimate_plan") {
                    $pattern = if ($action.matchPattern) { [string]$action.matchPattern } else { "Ultimate Performance|Nihai Performans" }
                    $active  = (& powercfg /getactivescheme 2>$null) | Out-String
                    $ok = ($active -match $pattern)
                    if ($ok) { $matched++ }
                    [void]$details.Add([PSCustomObject]@{
                        Kind = "PowerCfg"; Target = "Active Plan"; Expected = $pattern; Actual = $active.Trim(); Matched = [bool]$ok
                    })
                } elseif ($action.operation -eq "hibernate") {
                    $curr = Get-CurrentHibernateState
                    $expectedVal = if ([string]$action.value -eq "off") { 0 } else { 1 }
                    $ok = ($curr.Existed -and [int]$curr.Value -eq $expectedVal)
                    if ($ok) { $matched++ }
                    [void]$details.Add([PSCustomObject]@{
                        Kind = "PowerCfg"; Target = "HibernateEnabled"; Expected = $expectedVal; Actual = $curr.Value; Matched = [bool]$ok
                    })
                }
            }
            "fsutil" {
                $total++
                $curr = Get-CurrentFsutilSetting -Setting ([string]$action.setting)
                $ok   = ($null -ne $curr -and $curr -eq [int]$action.value)
                if ($ok) { $matched++ }
                [void]$details.Add([PSCustomObject]@{
                    Kind = "Fsutil"; Target = [string]$action.setting; Expected = [int]$action.value; Actual = $curr; Matched = [bool]$ok
                })
            }
            "bcdedit_delete" {
                $total++
                $curr = Get-CurrentBcdeditElement -Element ([string]$action.element)
                $ok   = (-not $curr.Existed)
                if ($ok) { $matched++ }
                [void]$details.Add([PSCustomObject]@{
                    Kind = "Bcdedit"; Target = [string]$action.element; Expected = "<absent>"; Actual = if ($curr.Existed) { $curr.Value } else { "<absent>" }; Matched = [bool]$ok
                })
            }
            "bcdedit_set" {
                $total++
                $curr = Get-CurrentBcdeditElement -Element ([string]$action.element)
                $ok   = $curr.Existed -and (Compare-TachyonValue -Expected ([string]$action.value) -Actual $curr.Value)
                if ($ok) { $matched++ }
                [void]$details.Add([PSCustomObject]@{
                    Kind = "Bcdedit"; Target = [string]$action.element; Expected = [string]$action.value; Actual = if ($curr.Existed) { $curr.Value } else { "<absent>" }; Matched = [bool]$ok
                })
            }
        }
    }

    return [PSCustomObject]@{
        TweakId      = [string]$Tweak.id
        TotalCount   = $total
        MatchedCount = $matched
        IsApplied    = ($total -gt 0 -and $matched -eq $total)
        Details      = $details.ToArray()
    }
}

function Get-TweakStatusBadge {
    param(
        [Parameter(Mandatory = $true)] $Tweak,
        [Parameter(Mandatory = $true)] $Profile
    )

    $elig  = Get-TweakEligibility -Tweak $Tweak -Profile $Profile
    $state = Test-TweakState -Tweak $Tweak

    if (-not $elig.Eligible) {
        return @{ Text = "SKIP: $($elig.Reason)"; Bg = "#2A2012"; Fg = "#FBBF24" }
    }
    if ($state.IsApplied) {
        return @{ Text = "APPLIED"; Bg = "#0E2920"; Fg = "#34D399" }
    }
    if ($Tweak.defaultRule -is [string] -and $Tweak.defaultRule -eq "notLaptop" -and $Profile.IsLaptop) {
        return @{ Text = "SKIP: LAPTOP"; Bg = "#2B141C"; Fg = "#FB7185" }
    }
    if ($Tweak.defaultRule -is [string] -and $Tweak.defaultRule -eq "ssdAndHighRam" -and (-not $Profile.IsSSD -or $Profile.IsLowRam)) {
        return @{ Text = "SKIP: HDD/LOW RAM"; Bg = "#2B141C"; Fg = "#FB7185" }
    }

    # Dynamic hardware-specific tag labels
    $label = if ($Tweak.badge) { ([string]$Tweak.badge).ToUpperInvariant() } else { "OPTIONAL" }
    if ($Tweak.id -eq "HAGS" -and $Profile.GPUVendor -ne "Unknown") {
        $label = "GPU: $($Profile.GPUVendor.ToUpperInvariant())"
    } elseif ($Tweak.id -eq "SysMain" -and $Profile.IsSSD -and -not $Profile.IsLowRam) {
        $label = "SSD + >8GB"
    }

    # Distinct, consistent badge palette (never hides real tags behind generic "DEFAULT")
    switch -Wildcard ($label) {
        "ADVANCED"      { return @{ Text = $label; Bg = "#2B141C"; Fg = "#FB7185" } }
        "OPTIONAL"      { return @{ Text = $label; Bg = "#181F2E"; Fg = "#94A3B8" } }
        "SAFE"          { return @{ Text = $label; Bg = "#0F2622"; Fg = "#34D399" } }
        "NO DISCONNECT" { return @{ Text = $label; Bg = "#0F2622"; Fg = "#34D399" } }
        "HIGH IMPACT"   { return @{ Text = $label; Bg = "#231936"; Fg = "#C084FC" } }
        "GAMING"        { return @{ Text = $label; Bg = "#281523"; Fg = "#FB7185" } }
        default         {
            if ($elig.Default) {
                return @{ Text = $label; Bg = "#11223E"; Fg = "#60A5FA" }
            }
            return @{ Text = $label; Bg = "#181F2E"; Fg = "#94A3B8" }
        }
    }
}

function Get-TweakActionSummaries {
    param([Parameter(Mandatory = $true)] $Tweak)
    $lines = New-Object System.Collections.ArrayList
    foreach ($a in @($Tweak.actions)) {
        switch ([string]$a.type) {
            "registry" {
                $vt = if ($a.valueType) { [string]$a.valueType } else { "DWord" }
                [void]$lines.Add("REG [$vt] $($a.path)\$($a.name) = $($a.value)")
            }
            "registry_class_enum" {
                $names = (@($a.names) -join ", ")
                [void]$lines.Add("NIC CLASS $($a.path) -> [$names] = $($a.value)")
            }
            "service" {
                $label = switch ([int]$a.startType) { 2 { "Auto (2)" } 3 { "Manual (3)" } 4 { "Disabled (4)" } default { "$($a.startType)" } }
                [void]$lines.Add("SERVICE $($a.name) Start = $label")
            }
            "powercfg" {
                if ($a.operation -eq "set_ultimate_plan") {
                    [void]$lines.Add("POWERCFG Activate plan matching '$($a.matchPattern)'")
                } else {
                    [void]$lines.Add("POWERCFG /hibernate $($a.value)")
                }
            }
            "fsutil" {
                [void]$lines.Add("FSUTIL behavior set $($a.setting) $($a.value)")
            }
            "bcdedit_delete" {
                [void]$lines.Add("BCDEDIT /deletevalue $($a.element)")
            }
            "bcdedit_set" {
                [void]$lines.Add("BCDEDIT /set $($a.element) $($a.value)")
            }
        }
    }
    return $lines.ToArray()
}

function Get-TweakBackupTargets {
    param([Parameter(Mandatory = $true)] $Tweak)
    $regKeys = New-Object System.Collections.ArrayList
    $svcs    = New-Object System.Collections.ArrayList
    $fsutils = New-Object System.Collections.ArrayList
    $bcds    = New-Object System.Collections.ArrayList
    $incPlan = $false
    $incHib  = $false

    foreach ($a in @($Tweak.actions)) {
        switch ([string]$a.type) {
            "registry" {
                [void]$regKeys.Add("$($a.path)||$($a.name)")
            }
            "registry_class_enum" {
                $targets = Get-MatchingClassSubkeys -ClassPath ([string]$a.path) -PropertyNames @($a.names)
                foreach ($t in $targets) {
                    [void]$regKeys.Add("$($t.Path)||$($t.Name)")
                }
            }
            "service"        { [void]$svcs.Add([string]$a.name) }
            "fsutil"         { [void]$fsutils.Add([string]$a.setting) }
            "bcdedit_delete" { [void]$bcds.Add([string]$a.element) }
            "bcdedit_set"    { [void]$bcds.Add([string]$a.element) }
            "powercfg" {
                if ($a.operation -eq "set_ultimate_plan") { $incPlan = $true }
                elseif ($a.operation -eq "hibernate")     { $incHib  = $true }
            }
        }
    }

    return [PSCustomObject]@{
        RegistryKeys     = $regKeys.ToArray()
        Services         = $svcs.ToArray()
        FsutilSettings   = $fsutils.ToArray()
        BcdeditElements  = $bcds.ToArray()
        IncludePowerPlan = $incPlan
        IncludeHibernate = $incHib
    }
}

function Test-TweakHasBackup {
    param(
        [Parameter(Mandatory = $true)] $Tweak,
        [string]$BackupPath = $script:BackupFile
    )
    try {
        if (-not (Test-Path -LiteralPath $BackupPath -ErrorAction Stop)) { return $false }
    } catch {
        return $false
    }
    $state = Load-BackupState -Path $BackupPath
    $targets = Get-TweakBackupTargets -Tweak $Tweak

    foreach ($k in $targets.RegistryKeys)    { if ($state.Registry.ContainsKey($k)) { return $true } }
    foreach ($s in $targets.Services)        { if ($state.Services.ContainsKey($s)) { return $true } }
    foreach ($f in $targets.FsutilSettings)  { if ($state.Fsutil.ContainsKey($f))   { return $true } }
    foreach ($b in $targets.BcdeditElements) { if ($state.Bcdedit.ContainsKey($b))  { return $true } }
    if ($targets.IncludePowerPlan -and $state.PowerPlanGuid) { return $true }
    if ($targets.IncludeHibernate -and $null -ne $state.Hibernate) { return $true }
    return $false
}

function Restore-SingleTweak {
    param(
        [Parameter(Mandatory = $true)] $Tweak,
        [string]$BackupPath = $script:BackupFile
    )
    $targets = Get-TweakBackupTargets -Tweak $Tweak
    $rev = Restore-TachyonBackup -Path $BackupPath `
        -RegistryKeys $targets.RegistryKeys `
        -Services $targets.Services `
        -FsutilSettings $targets.FsutilSettings `
        -BcdeditElements $targets.BcdeditElements `
        -IncludePowerPlan:$targets.IncludePowerPlan `
        -IncludeHibernate:$targets.IncludeHibernate

    $ver = Verify-RevertState -Path $BackupPath `
        -RegistryKeys $targets.RegistryKeys `
        -Services $targets.Services `
        -FsutilSettings $targets.FsutilSettings `
        -BcdeditElements $targets.BcdeditElements `
        -IncludePowerPlan:$targets.IncludePowerPlan `
        -IncludeHibernate:$targets.IncludeHibernate

    return [PSCustomObject]@{
        TweakId       = [string]$Tweak.id
        RevertedCount = $rev.RevertedCount
        AllPassed     = $ver.AllPassed
        PassedCount   = $ver.PassedCount
        TotalChecks   = $ver.TotalChecks
        Errors        = $rev.Errors
    }
}
