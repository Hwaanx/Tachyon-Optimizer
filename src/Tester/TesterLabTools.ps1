<#
.SYNOPSIS
    Tachyon Optimizer v3.1 - Built-In Tester Lab Module
.DESCRIPTION
    Provides safe, repeatable testing utilities for community testers:
      - Dry Run simulation against $Profile (zero Windows modifications)
      - Round-Trip Revert Test (backup -> apply -> verify -> revert from backup_state.json -> verify)
      - Strict PII anonymizer & Discord/GitHub Markdown + JSON report exporter
      - Windows Sandbox (.wsb) config generator
#>

function Invoke-TachyonDryRun {
    param(
        [Parameter(Mandatory = $true)] $Tweaks,
        [Parameter(Mandatory = $true)] $Profile
    )

    $results = New-Object System.Collections.ArrayList
    foreach ($t in @($Tweaks)) {
        $elig  = Get-TweakEligibility -Tweak $t -Profile $Profile
        $state = Test-TweakState -Tweak $t

        $verdict = if (-not $elig.Eligible) {
            "WOULD SKIP"
        } elseif ($elig.Default) {
            "WOULD APPLY"
        } else {
            "WOULD SKIP"
        }

        $reason = if (-not $elig.Eligible) {
            $elig.Reason
        } elseif ($elig.Default) {
            $elig.Reason
        } else {
            $elig.Reason
        }

        [void]$results.Add([PSCustomObject]@{
            Id        = [string]$t.id
            Category  = [string]$t.category
            Title     = [string]$t.title
            Verdict   = $verdict
            Reason    = $reason
            IsApplied = [bool]$state.IsApplied
            Summary   = if ($verdict -eq "WOULD APPLY") {
                "[WOULD APPLY] $($t.id) ($($t.category)) - $reason" + $(if ($state.IsApplied) { " [already applied]" } else { "" })
            } else {
                "[WOULD SKIP: $reason] $($t.id) ($($t.category))"
            }
        })
    }
    return $results.ToArray()
}

function Invoke-TachyonRoundTripTest {
    param(
        [Parameter(Mandatory = $true)] $Tweaks,
        [string]$BackupPath = $script:BackupFile
    )

    # Preserve pre-existing backup_state.json bytes so running a test never corrupts a user's real backup
    $hadExistingFile = Test-Path -LiteralPath $BackupPath
    $previousBytes   = if ($hadExistingFile) { [System.IO.File]::ReadAllBytes($BackupPath) } else { $null }
    $previousState   = $script:BackupState

    $results = New-Object System.Collections.ArrayList

    try {
        foreach ($t in @($Tweaks)) {
            $script:BackupState = New-EmptyBackupState
            $applyStatus  = "FAIL"
            $revertStatus = "FAIL"
            $errorMsg     = $null
            $applyDetail  = ""
            $revertDetail = ""

            try {
                # 1. Apply tweak (automatically records exact original values into $script:BackupState)
                $touched = Apply-Tweak -Tweak $t
                Save-BackupState -Path $BackupPath

                # 2. Verify every action matches target
                $applyCheck = Test-TweakState -Tweak $t
                $applyStatus = if ($applyCheck.IsApplied) { "APPLY OK" } else { "APPLY FAIL" }
                $applyDetail = "$($applyCheck.MatchedCount)/$($applyCheck.TotalCount)"

                # 3. Revert from backup_state.json
                [void](Restore-TachyonBackup -Path $BackupPath `
                    -RegistryKeys $touched.RegistryKeys `
                    -Services $touched.Services `
                    -FsutilSettings $touched.FsutilSettings `
                    -BcdeditElements $touched.BcdeditElements `
                    -IncludePowerPlan:$touched.IncludePowerPlan `
                    -IncludeHibernate:$touched.IncludeHibernate)

                # 4. Verify every action matches original state
                $revCheck = Verify-RevertState -Path $BackupPath `
                    -RegistryKeys $touched.RegistryKeys `
                    -Services $touched.Services `
                    -FsutilSettings $touched.FsutilSettings `
                    -BcdeditElements $touched.BcdeditElements `
                    -IncludePowerPlan:$touched.IncludePowerPlan `
                    -IncludeHibernate:$touched.IncludeHibernate

                $revertStatus = if ($revCheck.AllPassed) { "REVERT OK" } else { "FAIL" }
                $revertDetail = "$($revCheck.PassedCount)/$($revCheck.TotalChecks)"
                if (-not $revCheck.AllPassed) {
                    $failedItems = ($revCheck.Details | Where-Object { -not $_.Passed } | ForEach-Object { "$($_.Target): expected $($_.Expected), got $($_.Actual)" }) -join "; "
                    $errorMsg = $failedItems
                }
            } catch {
                $errorMsg = $_.Exception.Message
                $revertStatus = "FAIL"
            }

            $passed = ($applyStatus -eq "APPLY OK" -and $revertStatus -eq "REVERT OK")
            [void]$results.Add([PSCustomObject]@{
                Id           = [string]$t.id
                Title        = [string]$t.title
                ApplyStatus  = $applyStatus
                ApplyDetail  = $applyDetail
                RevertStatus = $revertStatus
                RevertDetail = $revertDetail
                Passed       = [bool]$passed
                Error        = $errorMsg
                Summary      = if ($passed) {
                    "[REVERT OK] $($t.id) (apply $applyDetail, revert $revertDetail)"
                } else {
                    "[FAIL] $($t.id) ($applyStatus $applyDetail, $revertStatus $revertDetail)" + $(if ($errorMsg) { " :: $errorMsg" } else { "" })
                }
            })
        }
    } finally {
        # Restore prior backup file & in-memory state cleanly
        $script:BackupState = $previousState
        if ($hadExistingFile -and $null -ne $previousBytes) {
            [System.IO.File]::WriteAllBytes($BackupPath, $previousBytes)
        } elseif (-not $hadExistingFile -and (Test-Path -LiteralPath $BackupPath)) {
            Remove-Item -LiteralPath $BackupPath -Force -ErrorAction SilentlyContinue
        }
    }

    return $results.ToArray()
}

function Remove-TachyonPii {
    param(
        [AllowEmptyString()]
        [string]$Text,
        [string[]]$ExtraSecrets = @()
    )

    if ([string]::IsNullOrEmpty($Text)) { return "" }
    $clean = $Text

    # Strip Windows user profile paths (C:\Users\SomeName\...)
    $clean = [regex]::Replace($clean, '(?i)([A-Z]:\\Users\\)[^\\/\r\n:"''<>|]+', '$1<REDACTED_USER>')

    # Strip explicit environment identifiers
    $sensitive = New-Object System.Collections.ArrayList
    if ($env:USERNAME -and $env:USERNAME.Length -ge 2) { [void]$sensitive.Add($env:USERNAME) }
    if ($env:COMPUTERNAME -and $env:COMPUTERNAME.Length -ge 2) { [void]$sensitive.Add($env:COMPUTERNAME) }
    if ($env:USERDOMAIN -and $env:USERDOMAIN.Length -ge 2 -and $env:USERDOMAIN -ne "WORKGROUP" -and $env:USERDOMAIN -ne "NT AUTHORITY") {
        [void]$sensitive.Add($env:USERDOMAIN)
    }
    foreach ($secret in $ExtraSecrets) {
        if (-not [string]::IsNullOrWhiteSpace($secret) -and $secret.Length -ge 2) {
            [void]$sensitive.Add($secret)
        }
    }

    foreach ($token in ($sensitive | Select-Object -Unique)) {
        $escaped = [regex]::Escape($token)
        $clean = [regex]::Replace($clean, "(?i)\b$escaped\b", "<REDACTED>")
    }

    # Strip labeled serial numbers / UUIDs / BIOS IDs / product keys
    $clean = [regex]::Replace($clean, '(?i)((?:serial(?:\s*number)?|uuid|bios\s*id|mac(?:\s*address)?)\s*[:=]\s*)[^\s,;]+', '$1<REDACTED>')

    # Strip Windows SIDs
    $clean = [regex]::Replace($clean, 'S-1-5-\d+(?:-\d+)+', '<REDACTED_SID>')

    # Strip MAC addresses
    $clean = [regex]::Replace($clean, '(?i)\b(?:[0-9A-F]{2}[:-]){5}[0-9A-F]{2}\b', '<REDACTED_MAC>')

    return $clean
}

function New-TachyonTestReport {
    param(
        [Parameter(Mandatory = $true)] $Profile,
        $DryRunResults = @(),
        $RoundTripResults = @(),
        [string]$Version = "3.1",
        [string]$OutputJsonPath = ""
    )

    $timestamp = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
    $anonCpu   = Remove-TachyonPii -Text ([string]$Profile.CPUName)
    $anonGpu   = Remove-TachyonPii -Text ([string]$Profile.GPUName)

    $dryApplyCount = @($DryRunResults | Where-Object { $_.Verdict -eq "WOULD APPLY" }).Count
    $drySkipCount  = @($DryRunResults | Where-Object { $_.Verdict -eq "WOULD SKIP" }).Count
    $rtPassCount   = @($RoundTripResults | Where-Object { $_.Passed }).Count
    $rtFailCount   = @($RoundTripResults | Where-Object { -not $_.Passed }).Count

    $reportObj = [ordered]@{
        tool      = "Tachyon Optimizer"
        version   = $Version
        timestamp = $timestamp
        hardware  = [ordered]@{
            os        = "$($Profile.OSName) (Build $($Profile.OSBuild))"
            chassis   = [string]$Profile.Chassis
            cpu       = $anonCpu
            cpuVendor = [string]$Profile.CPUVendor
            cpuCores  = [int]$Profile.CPUCores
            gpu       = $anonGpu
            gpuVendor = [string]$Profile.GPUVendor
            ramGB     = [int]$Profile.RamGB
            driveType = [string]$Profile.DriveType
        }
        summary   = [ordered]@{
            dryRunWouldApply = $dryApplyCount
            dryRunWouldSkip  = $drySkipCount
            roundTripPassed  = $rtPassCount
            roundTripFailed  = $rtFailCount
        }
        dryRun    = @($DryRunResults | ForEach-Object {
            [ordered]@{
                id      = Remove-TachyonPii -Text $_.Id
                verdict = $_.Verdict
                reason  = Remove-TachyonPii -Text $_.Reason
                applied = [bool]$_.IsApplied
            }
        })
        roundTrip = @($RoundTripResults | ForEach-Object {
            [ordered]@{
                id           = Remove-TachyonPii -Text $_.Id
                applyStatus  = $_.ApplyStatus
                revertStatus = $_.RevertStatus
                passed       = [bool]$_.Passed
                error        = if ($_.Error) { Remove-TachyonPii -Text ([string]$_.Error) } else { $null }
            }
        })
    }

    $json = $reportObj | ConvertTo-Json -Depth 6
    $json = Remove-TachyonPii -Text $json

    if (-not [string]::IsNullOrWhiteSpace($OutputJsonPath)) {
        $parent = Split-Path -Path $OutputJsonPath -Parent
        if ($parent -and -not (Test-Path -LiteralPath $parent)) {
            New-Item -ItemType Directory -Path $parent -Force | Out-Null
        }
        $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
        [System.IO.File]::WriteAllText($OutputJsonPath, $json, $utf8NoBom)
    }

    # Build Discord / GitHub-ready Markdown summary
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.AppendLine("### Tachyon Optimizer v$Version - Anonymized Tester Report")
    [void]$sb.AppendLine("- **Timestamp:** ``$timestamp``")
    [void]$sb.AppendLine("- **OS:** $($Profile.OSName) (Build $($Profile.OSBuild)) | **Chassis:** $($Profile.Chassis)")
    [void]$sb.AppendLine("- **CPU:** $anonCpu ($($Profile.CPUCores) cores)")
    [void]$sb.AppendLine("- **GPU:** $anonGpu ($($Profile.GPUVendor))")
    [void]$sb.AppendLine("- **RAM:** $($Profile.RamGB) GB | **OS Drive (C:):** $($Profile.DriveType)")

    if (@($DryRunResults).Count -gt 0) {
        [void]$sb.AppendLine("")
        [void]$sb.AppendLine("**Dry Run:** $dryApplyCount would apply, $drySkipCount would skip")
        [void]$sb.AppendLine('```text')
        foreach ($r in $DryRunResults) {
            [void]$sb.AppendLine((Remove-TachyonPii -Text $r.Summary))
        }
        [void]$sb.AppendLine('```')
    }

    if (@($RoundTripResults).Count -gt 0) {
        [void]$sb.AppendLine("")
        [void]$sb.AppendLine("**Round-Trip Test:** $rtPassCount passed, $rtFailCount failed")
        [void]$sb.AppendLine('```text')
        foreach ($r in $RoundTripResults) {
            [void]$sb.AppendLine((Remove-TachyonPii -Text $r.Summary))
        }
        [void]$sb.AppendLine('```')
    }

    $markdown = Remove-TachyonPii -Text $sb.ToString()

    return [PSCustomObject]@{
        Markdown   = $markdown
        Json       = $json
        ReportPath = $OutputJsonPath
    }
}

function New-TachyonSandboxConfig {
    param(
        [Parameter(Mandatory = $true)] [string]$OutputPath,
        [Parameter(Mandatory = $true)] [string]$HostFolder
    )

    $resolvedHost = [System.IO.Path]::GetFullPath($HostFolder)
    $escapedHost  = [System.Security.SecurityElement]::Escape($resolvedHost)
    $folderName   = Split-Path -Path $resolvedHost -Leaf
    $sandboxTarget = "C:\Users\WDAGUtilityAccount\Desktop\$folderName"
    $scriptCandidate = if (Test-Path -LiteralPath (Join-Path $resolvedHost "dist\TachyonOptimizer.ps1")) {
        "$sandboxTarget\dist\TachyonOptimizer.ps1"
    } elseif (Test-Path -LiteralPath (Join-Path $resolvedHost "TachyonOptimizer.ps1")) {
        "$sandboxTarget\TachyonOptimizer.ps1"
    } else {
        "$sandboxTarget\dist\TachyonOptimizer.ps1"
    }

    $escapedCmdPath = [System.Security.SecurityElement]::Escape($scriptCandidate)

    $wsb = @"
<Configuration>
  <VGpu>Enable</VGpu>
  <Networking>Disable</Networking>
  <MappedFolders>
    <MappedFolder>
      <HostFolder>$escapedHost</HostFolder>
      <ReadOnly>true</ReadOnly>
    </MappedFolder>
  </MappedFolders>
  <LogonCommand>
    <Command>powershell.exe -NoProfile -ExecutionPolicy Bypass -File "$escapedCmdPath" -NoSplash</Command>
  </LogonCommand>
</Configuration>
"@

    $parent = Split-Path -Path $OutputPath -Parent
    if ($parent -and -not (Test-Path -LiteralPath $parent)) {
        New-Item -ItemType Directory -Path $parent -Force | Out-Null
    }
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($OutputPath, $wsb, $utf8NoBom)
    return $OutputPath
}
