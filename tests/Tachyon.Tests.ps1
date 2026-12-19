#Requires -Version 5.1
# Compatible with Windows PowerShell 5.1 built-in Pester 3.4.0

$script:RepoRoot  = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
$script:SrcDir    = Join-Path $script:RepoRoot "src"
$script:TweaksDir = Join-Path $script:SrcDir "Tweaks"
$script:DistFile  = Join-Path $script:RepoRoot "dist\TachyonOptimizer.ps1"

. (Join-Path $script:SrcDir "Core\HardwareProfile.ps1")
. (Join-Path $script:SrcDir "Core\Backup.ps1")
. (Join-Path $script:SrcDir "Core\TweakEngine.ps1")
. (Join-Path $script:SrcDir "Tester\TesterModule.ps1")

Describe "PowerShell Syntax Validation" {
    $psFiles = Get-ChildItem -Path $script:SrcDir -Filter "*.ps1" -Recurse -File
    foreach ($file in $psFiles) {
        It "has valid AST syntax: $($file.Name)" {
            $tokens = $null
            $errors = $null
            [void][System.Management.Automation.Language.Parser]::ParseFile($file.FullName, [ref]$tokens, [ref]$errors)
            $errors.Count | Should Be 0
        }
    }

    It "has valid AST syntax in build.ps1" {
        $tokens = $null
        $errors = $null
        [void][System.Management.Automation.Language.Parser]::ParseFile((Join-Path $script:RepoRoot "build.ps1"), [ref]$tokens, [ref]$errors)
        $errors.Count | Should Be 0
    }

    It "has valid AST syntax in dist\TachyonOptimizer.ps1 when built" {
        if (Test-Path -LiteralPath $script:DistFile) {
            $tokens = $null
            $errors = $null
            [void][System.Management.Automation.Language.Parser]::ParseFile($script:DistFile, [ref]$tokens, [ref]$errors)
            $errors.Count | Should Be 0
        } else {
            (Test-Path -LiteralPath $script:DistFile) | Should Be $false
        }
    }
}

Describe "Declarative Tweak Schema & Safety Rules" {
    $jsonFiles = Get-ChildItem -LiteralPath $script:TweaksDir -Filter "*.json" -File
    $allTweaks = @()
    foreach ($jf in $jsonFiles) {
        $raw = Get-Content -LiteralPath $jf.FullName -Raw -Encoding UTF8
        $items = $raw | ConvertFrom-Json
        foreach ($item in @($items)) {
            $allTweaks += $item
        }
    }

    $allowedActionTypes = @("registry", "registry_class_enum", "service", "powercfg", "fsutil", "bcdedit_delete", "bcdedit_set")
    $forbiddenRegNames  = @("AutoEndTasks", "DefaultTTL")
    $forbiddenBcdSets   = @("useplatformtick", "disabledynamictick", "useplatformclock")

    It "loads at least 20 tweaks from src\Tweaks\*.json" {
        ($allTweaks.Count -ge 20) | Should Be $true
    }

    It "has strictly unique tweak IDs" {
        $ids = @($allTweaks | ForEach-Object { [string]$_.id })
        $unique = @($ids | Select-Object -Unique)
        $unique.Count | Should Be $ids.Count
    }

    It "defines required schema fields on every tweak" {
        $required = @("id", "category", "title", "description", "badge", "defaultRule", "actions")
        foreach ($t in $allTweaks) {
            foreach ($field in $required) {
                ($t.PSObject.Properties.Name -contains $field) | Should Be $true
            }
            (@($t.actions).Count -gt 0) | Should Be $true
        }
    }

    It "uses only allowed declarative action types and blocks forbidden keys" {
        foreach ($t in $allTweaks) {
            foreach ($a in @($t.actions)) {
                ($allowedActionTypes -contains [string]$a.type) | Should Be $true

                if ($a.type -eq "registry") {
                    ($forbiddenRegNames -contains [string]$a.name) | Should Be $false
                    [string]::IsNullOrWhiteSpace([string]$a.path) | Should Be $false
                    [string]::IsNullOrWhiteSpace([string]$a.name) | Should Be $false
                }

                if ($a.type -eq "bcdedit_set") {
                    ($forbiddenBcdSets -contains ([string]$a.element).ToLowerInvariant()) | Should Be $false
                }

                if ($a.type -eq "service") {
                    [string]::IsNullOrWhiteSpace([string]$a.name) | Should Be $false
                    (@(2, 3, 4) -contains [int]$a.startType) | Should Be $true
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
            $tweak = $allTweaks | Where-Object { $_.id -eq $id } | Select-Object -First 1
            ($null -ne $tweak) | Should Be $true
            $elig = Get-TweakEligibility -Tweak $tweak -Profile $laptopProfile
            $elig.Default | Should Be $false
        }
    }

    It "keeps SysMain disabled by default ONLY on SSD/NVMe with >8GB RAM" {
        $sysMain = $allTweaks | Where-Object { $_.id -eq "SysMain" } | Select-Object -First 1
        ($null -ne $sysMain) | Should Be $true

        $hddHighRam = [PSCustomObject]@{ OSBuild = 22631; IsLaptop = $false; IsSSD = $false; IsLowRam = $false; GPUVendor = "AMD" }
        $ssdLowRam  = [PSCustomObject]@{ OSBuild = 22631; IsLaptop = $false; IsSSD = $true;  IsLowRam = $true;  GPUVendor = "AMD" }
        $ssdHighRam = [PSCustomObject]@{ OSBuild = 22631; IsLaptop = $false; IsSSD = $true;  IsLowRam = $false; GPUVendor = "AMD" }

        (Get-TweakEligibility -Tweak $sysMain -Profile $hddHighRam).Default | Should Be $false
        (Get-TweakEligibility -Tweak $sysMain -Profile $ssdLowRam).Default  | Should Be $false
        (Get-TweakEligibility -Tweak $sysMain -Profile $ssdHighRam).Default | Should Be $true
    }

    It "matches Ultimate Performance plan for both English and Turkish Windows" {
        $plan = $allTweaks | Where-Object { $_.id -eq "PowerPlan" } | Select-Object -First 1
        $pattern = [string]$plan.actions[0].matchPattern
        ("Ultimate Performance" -match $pattern) | Should Be $true
        ("Nihai Performans" -match $pattern)     | Should Be $true
    }
}

Describe "Tester Lab Anonymizer & Dry Run" {
    It "strips usernames, hostnames, paths, SIDs, MACs, and serial numbers" {
        $sample = "Path=C:\Users\AliceSmith\Desktop Host=$env:COMPUTERNAME User=$env:USERNAME SerialNumber=ABC-123456 UUID=11111111-2222-3333-4444-555555555555 SID=S-1-5-21-123456-789012-345678-1001 MAC=AA:BB:CC:DD:EE:FF"
        $clean = Remove-TachyonPii -Text $sample

        ($clean -match "AliceSmith") | Should Be $false
        ($clean -match "ABC-123456") | Should Be $false
        ($clean -match "11111111-2222-3333-4444-555555555555") | Should Be $false
        ($clean -match "S-1-5-21-123456-789012-345678-1001") | Should Be $false
        ($clean -match "AA:BB:CC:DD:EE:FF") | Should Be $false
        if ($env:COMPUTERNAME -and $env:COMPUTERNAME.Length -ge 2) {
            ($clean -match [regex]::Escape($env:COMPUTERNAME)) | Should Be $false
        }
        if ($env:USERNAME -and $env:USERNAME.Length -ge 2) {
            ($clean -match [regex]::Escape($env:USERNAME)) | Should Be $false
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
        $dry.Count | Should Be $tweaks.Count

        $powerPlan = $dry | Where-Object { $_.Id -eq "PowerPlan" }
        $powerPlan.Verdict | Should Be "WOULD SKIP"

        $sysMain = $dry | Where-Object { $_.Id -eq "SysMain" }
        $sysMain.Verdict | Should Be "WOULD SKIP"
    }
}
