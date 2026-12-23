<#
.SYNOPSIS
    Tachyon Optimizer v3.1 - Backup, Revert, and Verification Engine
.DESCRIPTION
    Saves original system values to %ProgramData%\TachyonOptimizer\backup_state.json
    before modification. Never overwrites a previously saved original value so repeated
    applies still revert cleanly to the user's true pre-Tachyon state.
#>

$script:TachyonDataDir = Join-Path $env:ProgramData "TachyonOptimizer"
$script:BackupFile     = Join-Path $script:TachyonDataDir "backup_state.json"
$script:SnapshotDir    = Join-Path $script:TachyonDataDir "snapshots"
$script:LogFile        = Join-Path $script:TachyonDataDir "tachyon.log"

function Initialize-TachyonPaths {
    try {
        if (-not (Test-Path -LiteralPath $script:TachyonDataDir -ErrorAction Stop)) {
            New-Item -ItemType Directory -Path $script:TachyonDataDir -Force -ErrorAction Stop | Out-Null
        }
    } catch {}
    try {
        if (-not (Test-Path -LiteralPath $script:SnapshotDir -ErrorAction Stop)) {
            New-Item -ItemType Directory -Path $script:SnapshotDir -Force -ErrorAction Stop | Out-Null
        }
    } catch {}
}

function Get-TachyonTweakHash {
    param([Parameter(Mandatory = $true)] $Tweaks)
    $parts = @($Tweaks | ForEach-Object {
        $actStr = (@($_.actions) | ConvertTo-Json -Compress -Depth 6)
        "$($_.id)|$actStr"
    } | Sort-Object)
    $joined = $parts -join "`n"
    $bytes  = [System.Text.Encoding]::UTF8.GetBytes($joined)
    $sha    = [System.Security.Cryptography.SHA256]::Create()
    try {
        $hashBytes = $sha.ComputeHash($bytes)
        return ([System.BitConverter]::ToString($hashBytes) -replace '-', '').Substring(0, 16).ToLowerInvariant()
    } finally {
        $sha.Dispose()
    }
}

function New-EmptyBackupState {
    return @{
        SchemaVersion = 3
        AppVersion    = ""
        TweakHash     = ""
        PowerPlanGuid = $null
        Hibernate     = $null
        Registry      = @{}
        Services      = @{}
        Fsutil        = @{}
        Bcdedit       = @{}
    }
}

function Load-BackupState {
    param([string]$Path = $script:BackupFile)
    $state = New-EmptyBackupState
    try {
        if (-not (Test-Path -LiteralPath $Path -ErrorAction Stop)) {
            return $state
        }
    } catch {
        return $state
    }
    try {
        $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
        $raw = [System.IO.File]::ReadAllText($Path, $utf8NoBom).TrimStart([char]0xFEFF)
        if ([string]::IsNullOrWhiteSpace($raw)) { return $state }
        $obj = $raw | ConvertFrom-Json

        if ($obj.PSObject.Properties.Name -contains "AppVersion" -and $null -ne $obj.AppVersion) {
            $state.AppVersion = [string]$obj.AppVersion
        }
        if ($obj.PSObject.Properties.Name -contains "TweakHash" -and $null -ne $obj.TweakHash) {
            $state.TweakHash = [string]$obj.TweakHash
        }
        if ($obj.PSObject.Properties.Name -contains "PowerPlanGuid") {
            $state.PowerPlanGuid = $obj.PowerPlanGuid
        }
        if ($obj.PSObject.Properties.Name -contains "Hibernate" -and $null -ne $obj.Hibernate) {
            $state.Hibernate = @{
                Existed = [bool]$obj.Hibernate.Existed
                Value   = $obj.Hibernate.Value
            }
        }
        if ($obj.Registry) {
            foreach ($prop in $obj.Registry.PSObject.Properties) {
                $state.Registry[$prop.Name] = @{
                    Path    = [string]$prop.Value.Path
                    Name    = [string]$prop.Value.Name
                    Existed = [bool]$prop.Value.Existed
                    Value   = $prop.Value.Value
                    Type    = if ($prop.Value.Type) { [string]$prop.Value.Type } else { "DWord" }
                }
            }
        }
        if ($obj.Services) {
            foreach ($prop in $obj.Services.PSObject.Properties) {
                $state.Services[$prop.Name] = [int]$prop.Value
            }
        }
        if ($obj.Fsutil) {
            foreach ($prop in $obj.Fsutil.PSObject.Properties) {
                $state.Fsutil[$prop.Name] = [int]$prop.Value
            }
        }
        if ($obj.Bcdedit) {
            foreach ($prop in $obj.Bcdedit.PSObject.Properties) {
                $state.Bcdedit[$prop.Name] = @{
                    Existed = [bool]$prop.Value.Existed
                    Value   = if ($null -ne $prop.Value.Value) { [string]$prop.Value.Value } else { $null }
                }
            }
        }
    } catch {
        Write-Warning "Failed to load backup state from $Path : $($_.Exception.Message)"
    }
    return $state
}

if (-not $script:BackupState) {
    $script:BackupState = Load-BackupState
}

function ConvertTo-RegDWordInt32 {
    param($Value)
    $u = [uint32]([Convert]::ToInt64($Value) -band 0xFFFFFFFFL)
    return [BitConverter]::ToInt32([BitConverter]::GetBytes($u), 0)
}

function Save-BackupState {
    param([string]$Path = $script:BackupFile)
    $parent = Split-Path -Path $Path -Parent
    if ($parent -and -not (Test-Path -LiteralPath $parent)) {
        New-Item -ItemType Directory -Path $parent -Force | Out-Null
    }
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    $json = $script:BackupState | ConvertTo-Json -Depth 6
    $tmpPath = "$Path.tmp"
    [System.IO.File]::WriteAllText($tmpPath, $json, $utf8NoBom)
    Move-Item -LiteralPath $tmpPath -Destination $Path -Force
}

function Backup-AllTweaksBaseline {
    param(
        [Parameter(Mandatory = $true)] $Tweaks,
        [string]$Path = $script:BackupFile,
        [string]$AppVersion = "3.1",
        [switch]$Force
    )
    $script:BackupState = Load-BackupState -Path $Path
    $currentHash = Get-TachyonTweakHash -Tweaks $Tweaks
    $beforeCount = Get-BackupItemCount

    # Short-circuit if baseline already exists for this exact version & tweak set
    if (-not $Force -and $beforeCount -gt 0 -and (Test-Path -LiteralPath $Path) -and
        $script:BackupState.AppVersion -eq $AppVersion -and
        $script:BackupState.TweakHash -eq $currentHash) {
        return $beforeCount
    }

    foreach ($t in @($Tweaks)) {
        foreach ($action in @($t.actions)) {
            switch ([string]$action.type) {
                "registry" {
                    Backup-RegValue -Path ([string]$action.path) -Name ([string]$action.name)
                }
                "registry_class_enum" {
                    $classPath = [string]$action.path
                    if (Test-Path -LiteralPath $classPath) {
                        Get-ChildItem -LiteralPath $classPath -ErrorAction SilentlyContinue | ForEach-Object {
                            $subPath = $_.PSPath
                            $regKey = Get-Item -LiteralPath $subPath -ErrorAction SilentlyContinue
                            if ($regKey) {
                                $existingNames = $regKey.GetValueNames()
                                foreach ($prop in @($action.names)) {
                                    if ($existingNames -contains $prop) {
                                        Backup-RegValue -Path $subPath -Name $prop
                                    }
                                }
                            }
                        }
                    }
                }
                "service" {
                    Backup-ServiceStart -ServiceName ([string]$action.name)
                }
                "powercfg" {
                    if ($action.operation -eq "set_ultimate_plan") {
                        Backup-PowerPlan
                    } elseif ($action.operation -eq "hibernate") {
                        Backup-HibernateState
                    }
                }
                "fsutil" {
                    Backup-FsutilSetting -Setting ([string]$action.setting)
                }
                "bcdedit_delete" {
                    Backup-BcdeditElement -Element ([string]$action.element)
                }
                "bcdedit_set" {
                    Backup-BcdeditElement -Element ([string]$action.element)
                }
            }
        }
    }

    $afterCount = Get-BackupItemCount
    $metaChanged = ($script:BackupState.AppVersion -ne $AppVersion) -or ($script:BackupState.TweakHash -ne $currentHash)
    if (-not (Test-Path -LiteralPath $Path) -or $afterCount -gt $beforeCount -or $metaChanged) {
        $script:BackupState.AppVersion = $AppVersion
        $script:BackupState.TweakHash  = $currentHash
        Save-BackupState -Path $Path
    }
    return $afterCount
}

function Save-NamedBackupSnapshot {
    param(
        [Parameter(Mandatory = $true)] [string]$Name,
        [string]$SourceBackupPath = $script:BackupFile,
        [string]$SnapshotDirectory = $script:SnapshotDir,
        $Tweaks = $null,
        [string]$AppVersion = "3.1"
    )
    if (-not (Test-Path -LiteralPath $SnapshotDirectory)) {
        New-Item -ItemType Directory -Path $SnapshotDirectory -Force | Out-Null
    }
    $safeName = ($Name -replace '[^a-zA-Z0-9_\-\s]', '').Trim()
    if ([string]::IsNullOrWhiteSpace($safeName)) {
        $safeName = "snapshot"
    }
    $safeSlug = ($safeName -replace '\s+', '-')
    $stamp = (Get-Date).ToString("yyyyMMdd-HHmmss")
    $destPath = Join-Path $SnapshotDirectory "$safeSlug-$stamp.json"

    if ($Tweaks) {
        [void](Backup-AllTweaksBaseline -Tweaks $Tweaks -Path $SourceBackupPath -AppVersion $AppVersion)
    }

    if (Test-Path -LiteralPath $SourceBackupPath) {
        Copy-Item -LiteralPath $SourceBackupPath -Destination $destPath -Force
    } else {
        Save-BackupState -Path $destPath
    }

    return [PSCustomObject]@{
        Name = $safeSlug
        Path = $destPath
        Date = (Get-Date).ToString("yyyy-MM-dd HH:mm:ss")
    }
}

function Get-NamedBackupSnapshots {
    param([string]$SnapshotDirectory = $script:SnapshotDir)
    try {
        if (-not (Test-Path -LiteralPath $SnapshotDirectory -ErrorAction Stop)) { return @() }
    } catch { return @() }

    return @(Get-ChildItem -LiteralPath $SnapshotDirectory -Filter "*.json" -File -ErrorAction SilentlyContinue |
        Sort-Object LastWriteTime -Descending |
        ForEach-Object {
            [PSCustomObject]@{
                FileName = $_.Name
                Name     = [System.IO.Path]::GetFileNameWithoutExtension($_.Name)
                Path     = $_.FullName
                SizeKB   = [Math]::Round($_.Length / 1KB, 1)
                Date     = $_.LastWriteTime.ToString("yyyy-MM-dd HH:mm")
            }
        })
}

function Restore-FromNamedSnapshot {
    param(
        [Parameter(Mandatory = $true)] [string]$SnapshotPath,
        [string]$SnapshotDirectory = $script:SnapshotDir
    )
    $resolvedSnap = [System.IO.Path]::GetFullPath($SnapshotPath)
    $resolvedDir  = [System.IO.Path]::GetFullPath($SnapshotDirectory)
    if (-not $resolvedSnap.StartsWith($resolvedDir, [System.StringComparison]::OrdinalIgnoreCase)) {
        throw "Invalid snapshot path (outside snapshots directory)."
    }
    if (-not (Test-Path -LiteralPath $resolvedSnap)) {
        throw "Snapshot file not found: $resolvedSnap"
    }
    $rev = Restore-TachyonBackup -Path $resolvedSnap -All
    $ver = Verify-RevertState -Path $resolvedSnap -All
    return [PSCustomObject]@{
        RevertedCount = $rev.RevertedCount
        AllPassed     = $ver.AllPassed
        PassedCount   = $ver.PassedCount
        TotalChecks   = $ver.TotalChecks
        FailedCount   = $ver.FailedCount
        Errors        = $rev.Errors
    }
}

$script:UiPrefsFile = Join-Path $script:TachyonDataDir "ui_prefs.json"

function New-DefaultTachyonUiPrefs {
    return [PSCustomObject]@{
        SkipSplash          = $false
        HideConsoleOnLaunch = $true
        AutoCheckUpdates    = $true
        HoldApplySeconds    = 3.0
        AutoSnapshotOnApply = $false
        ShowDiffBeforeApply = $true
        AutoScanStoreApps   = $true
    }
}

function Get-TachyonUiPrefs {
    param([string]$Path = $script:UiPrefsFile)
    $prefs = New-DefaultTachyonUiPrefs
    try {
        if (-not (Test-Path -LiteralPath $Path -ErrorAction Stop)) { return $prefs }
        $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
        $raw = [System.IO.File]::ReadAllText($Path, $utf8NoBom).TrimStart([char]0xFEFF)
        if ([string]::IsNullOrWhiteSpace($raw)) { return $prefs }
        $obj = $raw | ConvertFrom-Json
        if ($obj) {
            $names = @($obj.PSObject.Properties.Name)
            if ($names -contains "skipSplash")          { $prefs.SkipSplash          = [bool]$obj.skipSplash }
            if ($names -contains "hideConsoleOnLaunch") { $prefs.HideConsoleOnLaunch = [bool]$obj.hideConsoleOnLaunch }
            if ($names -contains "autoCheckUpdates")    { $prefs.AutoCheckUpdates    = [bool]$obj.autoCheckUpdates }
            if ($names -contains "autoSnapshotOnApply") { $prefs.AutoSnapshotOnApply = [bool]$obj.autoSnapshotOnApply }
            if ($names -contains "showDiffBeforeApply") { $prefs.ShowDiffBeforeApply = [bool]$obj.showDiffBeforeApply }
            if ($names -contains "autoScanStoreApps")   { $prefs.AutoScanStoreApps   = [bool]$obj.autoScanStoreApps }
            if ($names -contains "holdApplySeconds") {
                $hv = [double]$obj.holdApplySeconds
                if ($hv -le 0.0) { $prefs.HoldApplySeconds = 0.0 }
                elseif ($hv -le 1.5) { $prefs.HoldApplySeconds = 1.5 }
                else { $prefs.HoldApplySeconds = 3.0 }
            }
        }
    } catch {}
    return $prefs
}

function Save-TachyonUiPrefs {
    param(
        $Prefs = $null,
        [Nullable[bool]]$SkipSplash = $null,
        [Nullable[bool]]$HideConsoleOnLaunch = $null,
        [Nullable[bool]]$AutoCheckUpdates = $null,
        [Nullable[double]]$HoldApplySeconds = $null,
        [Nullable[bool]]$AutoSnapshotOnApply = $null,
        [Nullable[bool]]$ShowDiffBeforeApply = $null,
        [Nullable[bool]]$AutoScanStoreApps = $null,
        [string]$Path = $script:UiPrefsFile
    )
    try {
        $target = if ($null -ne $Prefs) { $Prefs } else { Get-TachyonUiPrefs -Path $Path }
        if ($null -ne $SkipSplash)          { $target.SkipSplash          = [bool]$SkipSplash }
        if ($null -ne $HideConsoleOnLaunch) { $target.HideConsoleOnLaunch = [bool]$HideConsoleOnLaunch }
        if ($null -ne $AutoCheckUpdates)    { $target.AutoCheckUpdates    = [bool]$AutoCheckUpdates }
        if ($null -ne $AutoSnapshotOnApply) { $target.AutoSnapshotOnApply = [bool]$AutoSnapshotOnApply }
        if ($null -ne $ShowDiffBeforeApply) { $target.ShowDiffBeforeApply = [bool]$ShowDiffBeforeApply }
        if ($null -ne $AutoScanStoreApps)   { $target.AutoScanStoreApps   = [bool]$AutoScanStoreApps }
        if ($null -ne $HoldApplySeconds) {
            $hv = [double]$HoldApplySeconds
            if ($hv -le 0.0) { $target.HoldApplySeconds = 0.0 }
            elseif ($hv -le 1.5) { $target.HoldApplySeconds = 1.5 }
            else { $target.HoldApplySeconds = 3.0 }
        }
        $parent = Split-Path -Path $Path -Parent
        if ($parent -and -not (Test-Path -LiteralPath $parent)) {
            New-Item -ItemType Directory -Path $parent -Force | Out-Null
        }
        $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
        $payload = [ordered]@{
            skipSplash          = [bool]$target.SkipSplash
            hideConsoleOnLaunch = [bool]$target.HideConsoleOnLaunch
            autoCheckUpdates    = [bool]$target.AutoCheckUpdates
            holdApplySeconds    = [double]$target.HoldApplySeconds
            autoSnapshotOnApply = [bool]$target.AutoSnapshotOnApply
            showDiffBeforeApply = [bool]$target.ShowDiffBeforeApply
            autoScanStoreApps   = [bool]$target.AutoScanStoreApps
        }
        $json = ($payload | ConvertTo-Json -Depth 2)
        [System.IO.File]::WriteAllText($Path, $json, $utf8NoBom)
        return $true
    } catch {
        return $false
    }
}

function Reset-TachyonUiPrefs {
    param([string]$Path = $script:UiPrefsFile)
    return (Save-TachyonUiPrefs -Prefs (New-DefaultTachyonUiPrefs) -Path $Path)
}

function Get-BackupItemCount {
    if (-not $script:BackupState) { return 0 }
    $count = 0
    $count += $script:BackupState.Registry.Count
    $count += $script:BackupState.Services.Count
    $count += $script:BackupState.Fsutil.Count
    $count += $script:BackupState.Bcdedit.Count
    if ($script:BackupState.PowerPlanGuid) { $count++ }
    if ($null -ne $script:BackupState.Hibernate) { $count++ }
    return $count
}

# --- Current Value Readers (Shared by Backup & Verification) ---

function Get-CurrentRegValue {
    param([string]$Path, [string]$Name)
    $result = @{ Path = $Path; Name = $Name; Existed = $false; Value = $null; Type = "DWord" }
    try {
        if (Test-Path -LiteralPath $Path) {
            $regKey = Get-Item -LiteralPath $Path -ErrorAction Stop
            if ($regKey.GetValueNames() -contains $Name) {
                $result.Existed = $true
                $result.Value   = $regKey.GetValue($Name, $null, 'DoNotExpandEnvironmentNames')
                $result.Type    = $regKey.GetValueKind($Name).ToString()
            }
        }
    } catch {}
    return $result
}

function Get-CurrentServiceStart {
    param([string]$ServiceName)
    $svcPath = "HKLM:\SYSTEM\CurrentControlSet\Services\$ServiceName"
    try {
        if (Test-Path -LiteralPath $svcPath) {
            $val = Get-ItemProperty -LiteralPath $svcPath -Name "Start" -ErrorAction Stop
            return [int]$val.Start
        }
    } catch {}
    return $null
}

function Get-CurrentPowerPlanGuid {
    try {
        $out = (& powercfg /getactivescheme 2>$null) | Out-String
        if ($out -match "([a-fA-F0-9]{8}-[a-fA-F0-9]{4}-[a-fA-F0-9]{4}-[a-fA-F0-9]{4}-[a-fA-F0-9]{12})") {
            return $Matches[1].ToLowerInvariant()
        }
    } catch {}
    return $null
}

function Get-CurrentHibernateState {
    $reg = Get-CurrentRegValue -Path "HKLM:\SYSTEM\CurrentControlSet\Control\Power" -Name "HibernateEnabled"
    return @{
        Existed = $reg.Existed
        Value   = if ($reg.Existed) { [int]$reg.Value } else { $null }
    }
}

function Get-CurrentFsutilSetting {
    param([string]$Setting)
    try {
        $out = (& fsutil behavior query $Setting 2>$null) | Out-String
        if ($out -match "=\s*(\d+)") {
            return [int]$Matches[1]
        }
    } catch {}
    return $null
}

function Get-CurrentBcdeditElement {
    param([string]$Element)
    try {
        $lines = & bcdedit /enum "{current}" 2>$null
        foreach ($line in $lines) {
            if ($line -match "^\s*$([regex]::Escape($Element))\s+(.+?)\s*$") {
                return @{ Existed = $true; Value = $Matches[1].Trim() }
            }
        }
    } catch {}
    return @{ Existed = $false; Value = $null }
}

# --- Backup Helpers (Idempotent: Keep First Recorded Original) ---

function Backup-RegValue {
    param([string]$Path, [string]$Name)
    $keyId = "$Path||$Name"
    if ($script:BackupState.Registry.ContainsKey($keyId)) { return }
    $script:BackupState.Registry[$keyId] = Get-CurrentRegValue -Path $Path -Name $Name
}

function Set-RegTweak {
    param(
        [string]$Path,
        [string]$Name,
        $Value,
        [ValidateSet("DWord","String","ExpandString","QWord")]
        [string]$Type = "DWord"
    )
    Backup-RegValue -Path $Path -Name $Name
    if (-not (Test-Path -LiteralPath $Path)) {
        New-Item -Path $Path -Force | Out-Null
    }
    $typedValue = switch ($Type) {
        "DWord"        { ConvertTo-RegDWordInt32 -Value $Value }
        "QWord"        { [long]$Value }
        "String"       { [string]$Value }
        "ExpandString" { [string]$Value }
        default        { $Value }
    }
    New-ItemProperty -LiteralPath $Path -Name $Name -Value $typedValue -PropertyType $Type -Force | Out-Null
}

function Backup-ServiceStart {
    param([string]$ServiceName)
    if ($script:BackupState.Services.ContainsKey($ServiceName)) { return }
    $start = Get-CurrentServiceStart -ServiceName $ServiceName
    if ($null -ne $start) {
        $script:BackupState.Services[$ServiceName] = $start
    }
}

function Set-ServiceStart {
    param([string]$ServiceName, [int]$StartType)
    Backup-ServiceStart -ServiceName $ServiceName
    $svcPath = "HKLM:\SYSTEM\CurrentControlSet\Services\$ServiceName"
    if (Test-Path -LiteralPath $svcPath) {
        Set-ItemProperty -LiteralPath $svcPath -Name "Start" -Value ([int]$StartType) -Type DWord -Force -ErrorAction SilentlyContinue
    }
}

function Backup-PowerPlan {
    if ($script:BackupState.PowerPlanGuid) { return }
    $guid = Get-CurrentPowerPlanGuid
    if ($guid) {
        $script:BackupState.PowerPlanGuid = $guid
    }
}

function Backup-HibernateState {
    if ($null -ne $script:BackupState.Hibernate) { return }
    $script:BackupState.Hibernate = Get-CurrentHibernateState
}

function Backup-FsutilSetting {
    param([string]$Setting)
    if ($script:BackupState.Fsutil.ContainsKey($Setting)) { return }
    $val = Get-CurrentFsutilSetting -Setting $Setting
    if ($null -ne $val) {
        $script:BackupState.Fsutil[$Setting] = $val
    }
}

function Backup-BcdeditElement {
    param([string]$Element)
    if ($script:BackupState.Bcdedit.ContainsKey($Element)) { return }
    $script:BackupState.Bcdedit[$Element] = Get-CurrentBcdeditElement -Element $Element
}

# --- Value Comparison Helper ---

function Compare-TachyonValue {
    param($Expected, $Actual, [string]$Type = "")
    if ($null -eq $Expected -and $null -eq $Actual) { return $true }
    if ($null -eq $Expected -or $null -eq $Actual) { return $false }
    if ($Type -eq "DWord") {
        try {
            $expU = [uint32]([Convert]::ToInt64($Expected) -band 0xFFFFFFFFL)
            $actU = [uint32]([Convert]::ToInt64($Actual) -band 0xFFFFFFFFL)
            return ($expU -eq $actU)
        } catch {}
    }
    if ($Type -eq "QWord") {
        try { return ([long]$Expected -eq [long]$Actual) } catch {}
    }
    return ([string]$Expected).Equals([string]$Actual, [System.StringComparison]::OrdinalIgnoreCase)
}

# --- Revert & Verify ---

function Restore-TachyonBackup {
    param(
        [string]$Path = $script:BackupFile,
        [string[]]$RegistryKeys,
        [string[]]$Services,
        [string[]]$FsutilSettings,
        [string[]]$BcdeditElements,
        [switch]$IncludePowerPlan,
        [switch]$IncludeHibernate,
        [switch]$All
    )

    $state = Load-BackupState -Path $Path
    $reverted = 0
    $errors = @()

    if ($All) {
        $IncludePowerPlan = $true
        $IncludeHibernate = $true
        $RegistryKeys     = @($state.Registry.Keys)
        $Services         = @($state.Services.Keys)
        $FsutilSettings   = @($state.Fsutil.Keys)
        $BcdeditElements  = @($state.Bcdedit.Keys)
    }

    if ($IncludePowerPlan -and $state.PowerPlanGuid) {
        try {
            & powercfg /setactive $state.PowerPlanGuid 2>$null | Out-Null
            $reverted++
        } catch {
            $errors += "PowerPlan: $($_.Exception.Message)"
        }
    }

    if ($IncludeHibernate -and $null -ne $state.Hibernate) {
        try {
            if ($state.Hibernate.Existed -and [int]$state.Hibernate.Value -eq 0) {
                & powercfg /hibernate off 2>$null | Out-Null
            } else {
                & powercfg /hibernate on 2>$null | Out-Null
            }
            $reverted++
        } catch {
            $errors += "Hibernate: $($_.Exception.Message)"
        }
    }

    if ($RegistryKeys) {
        foreach ($keyId in $RegistryKeys) {
            if (-not $state.Registry.ContainsKey($keyId)) { continue }
            $entry = $state.Registry[$keyId]
            try {
                if ($entry.Existed) {
                    if (-not (Test-Path -LiteralPath $entry.Path)) {
                        New-Item -Path $entry.Path -Force | Out-Null
                    }
                    $typedVal = switch ($entry.Type) {
                        "DWord" { ConvertTo-RegDWordInt32 -Value $entry.Value }
                        "QWord" { [long]$entry.Value }
                        default { $entry.Value }
                    }
                    New-ItemProperty -LiteralPath $entry.Path -Name $entry.Name -Value $typedVal -PropertyType $entry.Type -Force | Out-Null
                } else {
                    if (Test-Path -LiteralPath $entry.Path) {
                        Remove-ItemProperty -LiteralPath $entry.Path -Name $entry.Name -ErrorAction SilentlyContinue
                    }
                }
                $reverted++
            } catch {
                $errors += "Registry [$($entry.Path)\$($entry.Name)]: $($_.Exception.Message)"
            }
        }
    }

    if ($Services) {
        foreach ($svc in $Services) {
            if (-not $state.Services.ContainsKey($svc)) { continue }
            $svcPath = "HKLM:\SYSTEM\CurrentControlSet\Services\$svc"
            try {
                if (Test-Path -LiteralPath $svcPath) {
                    Set-ItemProperty -LiteralPath $svcPath -Name "Start" -Value ([int]$state.Services[$svc]) -Type DWord -Force -ErrorAction Stop
                }
                $reverted++
            } catch {
                $errors += "Service [$svc]: $($_.Exception.Message)"
            }
        }
    }

    if ($FsutilSettings) {
        foreach ($setting in $FsutilSettings) {
            if (-not $state.Fsutil.ContainsKey($setting)) { continue }
            try {
                & fsutil behavior set $setting $state.Fsutil[$setting] 2>$null | Out-Null
                $reverted++
            } catch {
                $errors += "Fsutil [$setting]: $($_.Exception.Message)"
            }
        }
    }

    if ($BcdeditElements) {
        foreach ($el in $BcdeditElements) {
            if (-not $state.Bcdedit.ContainsKey($el)) { continue }
            $entry = $state.Bcdedit[$el]
            try {
                if ($entry.Existed -and -not [string]::IsNullOrWhiteSpace($entry.Value)) {
                    & bcdedit /set $el $entry.Value 2>$null | Out-Null
                } else {
                    & bcdedit /deletevalue $el 2>$null | Out-Null
                }
                $reverted++
            } catch {
                $errors += "Bcdedit [$el]: $($_.Exception.Message)"
            }
        }
    }

    return [PSCustomObject]@{
        RevertedCount = $reverted
        Errors        = $errors
        Success       = ($errors.Count -eq 0)
    }
}

function Verify-RevertState {
    param(
        [string]$Path = $script:BackupFile,
        [string[]]$RegistryKeys,
        [string[]]$Services,
        [string[]]$FsutilSettings,
        [string[]]$BcdeditElements,
        [switch]$IncludePowerPlan,
        [switch]$IncludeHibernate,
        [switch]$All
    )

    $state = Load-BackupState -Path $Path
    $checks = New-Object System.Collections.ArrayList

    if ($All) {
        $IncludePowerPlan = $true
        $IncludeHibernate = $true
        $RegistryKeys     = @($state.Registry.Keys)
        $Services         = @($state.Services.Keys)
        $FsutilSettings   = @($state.Fsutil.Keys)
        $BcdeditElements  = @($state.Bcdedit.Keys)
    }

    if ($IncludePowerPlan -and $state.PowerPlanGuid) {
        $curr = Get-CurrentPowerPlanGuid
        $ok = ($curr -and $curr.Equals($state.PowerPlanGuid, [System.StringComparison]::OrdinalIgnoreCase))
        [void]$checks.Add([PSCustomObject]@{
            Kind     = "PowerPlan"
            Target   = "Active Power Plan"
            Expected = $state.PowerPlanGuid
            Actual   = $curr
            Passed   = [bool]$ok
        })
    }

    if ($IncludeHibernate -and $null -ne $state.Hibernate) {
        $curr = Get-CurrentHibernateState
        $expectedVal = if ($state.Hibernate.Existed) { [int]$state.Hibernate.Value } else { $null }
        $actualVal   = if ($curr.Existed) { [int]$curr.Value } else { $null }
        $ok = if ($state.Hibernate.Existed) { $curr.Existed -and ($expectedVal -eq $actualVal) } else { $true }
        [void]$checks.Add([PSCustomObject]@{
            Kind     = "Hibernate"
            Target   = "HibernateEnabled"
            Expected = $expectedVal
            Actual   = $actualVal
            Passed   = [bool]$ok
        })
    }

    if ($RegistryKeys) {
        foreach ($keyId in $RegistryKeys) {
            if (-not $state.Registry.ContainsKey($keyId)) { continue }
            $entry = $state.Registry[$keyId]
            $curr  = Get-CurrentRegValue -Path $entry.Path -Name $entry.Name
            $ok = if ($entry.Existed) {
                $curr.Existed -and (Compare-TachyonValue -Expected $entry.Value -Actual $curr.Value -Type $entry.Type)
            } else {
                (-not $curr.Existed)
            }
            [void]$checks.Add([PSCustomObject]@{
                Kind     = "Registry"
                Target   = "$($entry.Path)\$($entry.Name)"
                Expected = if ($entry.Existed) { $entry.Value } else { "<absent>" }
                Actual   = if ($curr.Existed) { $curr.Value } else { "<absent>" }
                Passed   = [bool]$ok
            })
        }
    }

    if ($Services) {
        foreach ($svc in $Services) {
            if (-not $state.Services.ContainsKey($svc)) { continue }
            $expected = [int]$state.Services[$svc]
            $actual   = Get-CurrentServiceStart -ServiceName $svc
            $ok = ($null -ne $actual -and $actual -eq $expected)
            [void]$checks.Add([PSCustomObject]@{
                Kind     = "Service"
                Target   = $svc
                Expected = $expected
                Actual   = $actual
                Passed   = [bool]$ok
            })
        }
    }

    if ($FsutilSettings) {
        foreach ($setting in $FsutilSettings) {
            if (-not $state.Fsutil.ContainsKey($setting)) { continue }
            $expected = [int]$state.Fsutil[$setting]
            $actual   = Get-CurrentFsutilSetting -Setting $setting
            $ok = ($null -ne $actual -and $actual -eq $expected)
            [void]$checks.Add([PSCustomObject]@{
                Kind     = "Fsutil"
                Target   = $setting
                Expected = $expected
                Actual   = $actual
                Passed   = $actual -eq $expected
            })
        }
    }

    if ($BcdeditElements) {
        foreach ($el in $BcdeditElements) {
            if (-not $state.Bcdedit.ContainsKey($el)) { continue }
            $entry = $state.Bcdedit[$el]
            $curr  = Get-CurrentBcdeditElement -Element $el
            $ok = if ($entry.Existed) {
                $curr.Existed -and (Compare-TachyonValue -Expected $entry.Value -Actual $curr.Value)
            } else {
                (-not $curr.Existed)
            }
            [void]$checks.Add([PSCustomObject]@{
                Kind     = "Bcdedit"
                Target   = $el
                Expected = if ($entry.Existed) { $entry.Value } else { "<absent>" }
                Actual   = if ($curr.Existed) { $curr.Value } else { "<absent>" }
                Passed   = [bool]$ok
            })
        }
    }

    $allPassed = ($checks | Where-Object { -not $_.Passed }).Count -eq 0
    $failedCount = ($checks | Where-Object { -not $_.Passed }).Count
    return [PSCustomObject]@{
        AllPassed   = [bool]$allPassed
        TotalChecks = $checks.Count
        PassedCount = $checks.Count - $failedCount
        FailedCount = $failedCount
        Details     = $checks.ToArray()
    }
}

function Format-TachyonBackupViewerReport {
    param(
        [string]$Path = $script:BackupFile,
        [string]$Label = "Baseline backup_state.json"
    )
    if (-not (Test-Path -LiteralPath $Path)) {
        return "No backup file found at: $Path"
    }
    $state   = Load-BackupState -Path $Path
    $ver     = Verify-RevertState -Path $Path -All
    $sb      = New-Object System.Text.StringBuilder
    $verTag  = if ($state.AppVersion) { "v$($state.AppVersion)" } else { "unknown" }
    $hashTag = if ($state.TweakHash) { $state.TweakHash } else { "n/a" }
    [void]$sb.AppendLine("$Label  |  App: $verTag  |  Hash: $hashTag")
    [void]$sb.AppendLine("Tracked: $($ver.TotalChecks)  |  Matching Original: $($ver.PassedCount)  |  Currently Modified: $($ver.FailedCount)")
    [void]$sb.AppendLine(('-' * 74))

    if ($ver.TotalChecks -eq 0) {
        [void]$sb.AppendLine("(This backup file contains no saved tweak entries yet.)")
        return $sb.ToString()
    }

    # Show modified entries first so users immediately see what differs from defaults
    $ordered = @($ver.Details | Sort-Object @{ Expression = { if ($_.Passed) { 1 } else { 0 } } }, Kind, Target)
    foreach ($d in $ordered) {
        $tag = if ($d.Passed) { "[ORIGINAL]" } else { "[MODIFIED]" }
        [void]$sb.AppendLine("$tag [$($d.Kind)] $($d.Target)")
        [void]$sb.AppendLine("    Saved: $($d.Expected)  |  Current: $($d.Actual)")
    }
    return $sb.ToString()
}
