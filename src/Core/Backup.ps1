#Requires -Version 5.1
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
$script:LogFile        = Join-Path $script:TachyonDataDir "tachyon.log"

function Initialize-TachyonPaths {
    if (-not (Test-Path -LiteralPath $script:TachyonDataDir)) {
        New-Item -ItemType Directory -Path $script:TachyonDataDir -Force | Out-Null
    }
}

function New-EmptyBackupState {
    return @{
        SchemaVersion = 2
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
    if (-not (Test-Path -LiteralPath $Path)) {
        return $state
    }
    try {
        $raw = Get-Content -LiteralPath $Path -Raw -Encoding UTF8
        if ([string]::IsNullOrWhiteSpace($raw)) { return $state }
        $obj = $raw | ConvertFrom-Json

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

function Save-BackupState {
    param([string]$Path = $script:BackupFile)
    $parent = Split-Path -Path $Path -Parent
    if ($parent -and -not (Test-Path -LiteralPath $parent)) {
        New-Item -ItemType Directory -Path $parent -Force | Out-Null
    }
    $script:BackupState | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $Path -Encoding UTF8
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
        "DWord"        { [int]$Value }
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
    if ($Type -in @("DWord","QWord")) {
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
                        "DWord" { [int]$entry.Value }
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
