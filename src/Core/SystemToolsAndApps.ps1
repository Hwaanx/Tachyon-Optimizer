<#
.SYNOPSIS
    Tachyon Optimizer v3.1 - System Tools, Profiles, Debloat Catalog & Update Checker
.DESCRIPTION
    Pure PowerShell helpers (zero UI dependencies) for:
      - One-click DNS switcher (Cloudflare, Google, Quad9, DHCP)
      - Startup Apps manager using official Windows StartupApproved\Run state
      - Categorized App Debloat catalog with vector icon metadata
      - Custom Profile JSON export/import
      - Non-blocking read-only GitHub release/tag update check
#>

function Get-TachyonDnsPresets {
    return @(
        [PSCustomObject]@{ Id = "cloudflare"; Name = "Cloudflare";  Servers = @("1.1.1.1", "1.0.0.1");   Desc = "Fast privacy-focused public DNS" }
        [PSCustomObject]@{ Id = "google";     Name = "Google DNS";  Servers = @("8.8.8.8", "8.8.4.4");   Desc = "Reliable global anycast DNS" }
        [PSCustomObject]@{ Id = "quad9";      Name = "Quad9";       Servers = @("9.9.9.9", "149.112.112.112"); Desc = "DNS with malware domain blocking" }
        [PSCustomObject]@{ Id = "dhcp";       Name = "Auto (DHCP)"; Servers = @();                       Desc = "Reset active adapters to router default" }
    )
}

function Set-TachyonDnsPreset {
    param(
        [Parameter(Mandatory = $true)]
        [ValidateSet("cloudflare","google","quad9","dhcp")]
        [string]$PresetId
    )
    $adapters = @(Get-NetAdapter -ErrorAction Stop | Where-Object { $_.Status -eq "Up" -and $_.Virtual -eq $false })
    if ($adapters.Count -eq 0) {
        $adapters = @(Get-NetAdapter -ErrorAction Stop | Where-Object { $_.Status -eq "Up" })
    }
    if ($adapters.Count -eq 0) {
        throw "No active network adapters found."
    }

    $preset = Get-TachyonDnsPresets | Where-Object { $_.Id -eq $PresetId } | Select-Object -First 1
    $changed = New-Object System.Collections.ArrayList
    foreach ($nic in $adapters) {
        if ($PresetId -eq "dhcp") {
            Set-DnsClientServerAddress -InterfaceIndex $nic.ifIndex -ResetServerAddresses -ErrorAction Stop
        } else {
            Set-DnsClientServerAddress -InterfaceIndex $nic.ifIndex -ServerAddresses $preset.Servers -ErrorAction Stop
        }
        [void]$changed.Add($nic.Name)
    }
    try { & ipconfig /flushdns 2>$null | Out-Null } catch {}

    return [PSCustomObject]@{
        Preset   = $preset.Name
        Adapters = $changed.ToArray()
    }
}

function Get-TachyonCurrentDnsSummary {
    try {
        $adapters = @(Get-NetAdapter -ErrorAction Stop | Where-Object { $_.Status -eq "Up" -and $_.Virtual -eq $false })
        if ($adapters.Count -eq 0) { return "No active adapter" }
        $parts = @()
        foreach ($nic in $adapters) {
            $dns = Get-DnsClientServerAddress -InterfaceIndex $nic.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue
            $addrs = if ($dns -and $dns.ServerAddresses) { ($dns.ServerAddresses -join ", ") } else { "DHCP / Auto" }
            $parts += "$($nic.Name): $addrs"
        }
        return ($parts -join " | ")
    } catch {
        return "Unable to query DNS"
    }
}

function Get-TachyonStartupItems {
    $items = New-Object System.Collections.ArrayList
    $locations = @(
        @{
            Scope        = "User"
            RunPath      = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run"
            ApprovedPath = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run"
        },
        @{
            Scope        = "Machine"
            RunPath      = "HKLM:\Software\Microsoft\Windows\CurrentVersion\Run"
            ApprovedPath = "HKLM:\Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run"
        }
    )

    foreach ($loc in $locations) {
        if (-not (Test-Path -LiteralPath $loc.RunPath)) { continue }
        $key = Get-Item -LiteralPath $loc.RunPath -ErrorAction SilentlyContinue
        if (-not $key) { continue }
        foreach ($name in $key.GetValueNames()) {
            if ([string]::IsNullOrWhiteSpace($name)) { continue }
            $cmd = [string]$key.GetValue($name, "")
            $enabled = $true
            try {
                if (Test-Path -LiteralPath $loc.ApprovedPath) {
                    $appKey = Get-Item -LiteralPath $loc.ApprovedPath -ErrorAction SilentlyContinue
                    if ($appKey -and ($appKey.GetValueNames() -contains $name)) {
                        $bytes = $appKey.GetValue($name, $null)
                        if ($bytes -is [byte[]] -and $bytes.Length -ge 1) {
                            # Odd first byte (e.g., 0x03) = Disabled in Windows Task Manager
                            $enabled = (($bytes[0] % 2) -eq 0)
                        }
                    }
                }
            } catch {}

            [void]$items.Add([PSCustomObject]@{
                Name         = $name
                Command      = $cmd
                Scope        = $loc.Scope
                RunPath      = $loc.RunPath
                ApprovedPath = $loc.ApprovedPath
                Enabled      = [bool]$enabled
            })
        }
    }

    return ($items | Sort-Object Scope, Name)
}

function Resolve-TachyonStartupExePath {
    param([string]$Command)
    if ([string]::IsNullOrWhiteSpace($Command)) { return $null }
    $raw = [Environment]::ExpandEnvironmentVariables($Command.Trim())
    $candidate = $null
    if ($raw -match '^"([^"]+)"') {
        $candidate = $Matches[1]
    } elseif ($raw -match '^([A-Za-z]:\\.+?\.(?:exe|bat|cmd|vbs|ps1|lnk))(?:\s|$)') {
        $candidate = $Matches[1]
    } elseif ($raw -match '^(\S+)') {
        $candidate = $Matches[1]
    }
    if (-not $candidate) { return $null }
    try {
        if (Test-Path -LiteralPath $candidate -ErrorAction Stop) {
            return $candidate
        }
    } catch {}
    return $null
}

function Set-TachyonStartupState {
    param(
        [Parameter(Mandatory = $true)] $Item,
        [Parameter(Mandatory = $true)] [bool]$Enabled
    )
    if (-not (Test-Path -LiteralPath $Item.ApprovedPath)) {
        New-Item -Path $Item.ApprovedPath -Force | Out-Null
    }
    $bytes = New-Object byte[] 12
    if ($Enabled) {
        $bytes[0] = 0x02
    } else {
        $bytes[0] = 0x03
        $fileTime = [BitConverter]::GetBytes([DateTime]::UtcNow.ToFileTime())
        [Array]::Copy($fileTime, 0, $bytes, 4, 8)
    }
    Set-ItemProperty -LiteralPath $Item.ApprovedPath -Name ([string]$Item.Name) -Value ([byte[]]$bytes) -Type Binary -Force -ErrorAction Stop
    return $Enabled
}

function Get-TachyonDebloatCatalog {
    return @(
        [PSCustomObject]@{
            Id       = "bing_suite"
            Title    = "Bing Apps Suite"
            Desc     = "News, Weather, Finance, Sports, Translator, Food & Drink, Travel, Health & Fitness."
            Color    = "#60A5FA"
            IconPath = "M2,12 A10,10 0 1,1 22,12 A10,10 0 1,1 2,12 M2,12 H22 M12,2 A15,15 0 0,1 12,22 A15,15 0 0,1 12,2"
            Default  = $true
            Patterns = @("Microsoft.BingNews","Microsoft.BingFinance","Microsoft.BingSports","Microsoft.BingTranslator","Microsoft.BingWeather","Microsoft.BingFoodAndDrink","Microsoft.BingTravel","Microsoft.BingHealthAndFitness")
        },
        [PSCustomObject]@{
            Id       = "xbox_casual"
            Title    = "Solitaire & Mixed Reality"
            Desc     = "Solitaire Collection, 3D Builder, 3D Viewer, Mixed Reality Portal."
            Color    = "#FB7185"
            IconPath = "M6,8 H18 A4,4 0 0,1 22,12 V14 A4,4 0 0,1 18,18 H15 L13,15 H11 L9,18 H6 A4,4 0 0,1 2,14 V12 A4,4 0 0,1 6,8 Z"
            Default  = $true
            Patterns = @("Microsoft.MicrosoftSolitaireCollection","Microsoft.3DBuilder","Microsoft.Microsoft3DViewer","Microsoft.MixedReality.Portal")
        },
        [PSCustomObject]@{
            Id       = "tips_help"
            Title    = "Tips, Get Help & Feedback Hub"
            Desc     = "Get Help, Get Started/Tips, Feedback Hub, Network Speed Test, Wallet, Maps."
            Color    = "#FBBF24"
            IconPath = "M12,2 A10,10 0 1,1 2,12 A10,10 0 0,1 12,2 Z M12,10 V16 M12,7 H12.01"
            Default  = $true
            Patterns = @("Microsoft.GetHelp","Microsoft.Getstarted","Microsoft.WindowsFeedbackHub","Microsoft.NetworkSpeedTest","Microsoft.Wallet","Microsoft.WindowsMaps")
        },
        [PSCustomObject]@{
            Id       = "office_extras"
            Title    = "Office Hub, Sway & Power BI"
            Desc     = "Promotional Office Hub, Sway, People, Reading List, OneConnect, Connectivity Store."
            Color    = "#A78BFA"
            IconPath = "M4,4 H20 V20 H4 Z M8,9 H16 M8,13 H16 M8,17 H12"
            Default  = $true
            Patterns = @("Microsoft.MicrosoftOfficeHub","Microsoft.Office.Sway","Microsoft.MicrosoftPowerBIForWindows","Microsoft.People","Microsoft.WindowsReadingList","Microsoft.OneConnect","Microsoft.ConnectivityStore","Microsoft.Appconnector","Microsoft.Advertising.Xaml")
        },
        [PSCustomObject]@{
            Id       = "comms_legacy"
            Title    = "Skype & Legacy Messaging"
            Desc     = "Skype App, Messaging, CommsPhone, Windows Phone, PPIProjection."
            Color    = "#34D399"
            IconPath = "M4,5 H20 V15 H9 L4,20 Z"
            Default  = $true
            Patterns = @("Microsoft.SkypeApp","Microsoft.Messaging","Microsoft.CommsPhone","Microsoft.WindowsPhone","Microsoft.PPIProjection")
        },
        [PSCustomObject]@{
            Id       = "phone_link"
            Title    = "Phone Link (Your Phone)"
            Desc     = "Optional. Leave OFF if you sync texts, photos, or calls with your Android/iPhone."
            Color    = "#94A3B8"
            IconPath = "M7,2 H17 A2,2 0 0,1 19,4 V20 A2,2 0 0,1 17,22 H7 A2,2 0 0,1 5,20 V4 A2,2 0 0,1 7,2 Z M10,18 H14"
            Default  = $false
            Patterns = @("Microsoft.YourPhone")
        }
    )
}

function Invoke-TachyonDebloatPackages {
    param([Parameter(Mandatory = $true)] [string[]]$PackageNames)
    $cleanNames = @($PackageNames | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } | Select-Object -Unique)
    if ($cleanNames.Count -eq 0) {
        return [PSCustomObject]@{ RemovedCount = 0; RemovedNames = @() }
    }
    $regex = "^(?:" + (($cleanNames | ForEach-Object { [regex]::Escape($_) }) -join "|") + ")$"
    $removed = New-Object System.Collections.ArrayList
    $pkgs = @(Get-AppxPackage -ErrorAction SilentlyContinue | Where-Object { $_.Name -match $regex })
    foreach ($pkg in $pkgs) {
        try {
            Remove-AppxPackage -Package $pkg.PackageFullName -ErrorAction Stop
            [void]$removed.Add($pkg.Name)
        } catch {}
    }
    return [PSCustomObject]@{
        RemovedCount = $removed.Count
        RemovedNames = $removed.ToArray()
    }
}

function Invoke-TachyonDebloatGroups {
    param([Parameter(Mandatory = $true)] [string[]]$GroupIds)
    $catalog = Get-TachyonDebloatCatalog
    $selectedGroups = @($catalog | Where-Object { $GroupIds -contains $_.Id })
    if ($selectedGroups.Count -eq 0) {
        return [PSCustomObject]@{ RemovedCount = 0; RemovedNames = @() }
    }
    $patterns = @()
    foreach ($g in $selectedGroups) { $patterns += @($g.Patterns) }
    return (Invoke-TachyonDebloatPackages -PackageNames $patterns)
}

function Export-TachyonProfile {
    param(
        [Parameter(Mandatory = $true)] [string]$OutputPath,
        [Parameter(Mandatory = $true)] [string[]]$SelectedTweakIds,
        [string]$Version = "3.1",
        [string]$ProfileName = "Custom Profile"
    )
    $obj = [ordered]@{
        format      = "tachyon-profile"
        version     = $Version
        name        = $ProfileName
        exportedUtc = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
        tweakIds    = @($SelectedTweakIds | Sort-Object -Unique)
    }
    $json = $obj | ConvertTo-Json -Depth 4
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($OutputPath, $json, $utf8NoBom)
    return $OutputPath
}

function Import-TachyonProfile {
    param([Parameter(Mandatory = $true)] [string]$InputPath)
    if (-not (Test-Path -LiteralPath $InputPath)) {
        throw "Profile file not found: $InputPath"
    }
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    $raw = [System.IO.File]::ReadAllText($InputPath, $utf8NoBom).TrimStart([char]0xFEFF)
    $obj = $raw | ConvertFrom-Json
    if (-not $obj -or -not ($obj.PSObject.Properties.Name -contains "tweakIds")) {
        throw "Invalid Tachyon profile JSON (missing tweakIds)."
    }
    return [PSCustomObject]@{
        Name     = if ($obj.name) { [string]$obj.name } else { [System.IO.Path]::GetFileNameWithoutExtension($InputPath) }
        Version  = if ($obj.version) { [string]$obj.version } else { "unknown" }
        TweakIds = @($obj.tweakIds | ForEach-Object { [string]$_ })
    }
}

function Compare-TachyonVersion {
    param([string]$Current, [string]$Remote)
    try {
        $c = [version](($Current -replace '^[vV]', '') -replace '[^0-9\.]', '')
        $r = [version](($Remote  -replace '^[vV]', '') -replace '[^0-9\.]', '')
        return ($r -gt $c)
    } catch {
        return $false
    }
}

function Get-TachyonLatestReleaseInfo {
    param(
        [string]$Repo = "Hwaanx/Tachyon-Optimizer",
        [string]$CurrentVersion = "3.1"
    )
    try {
        [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
        $headers = @{ "User-Agent" = "TachyonOptimizer/$CurrentVersion" }
        $rel = Invoke-RestMethod -Uri "https://api.github.com/repos/$Repo/releases/latest" -Headers $headers -TimeoutSec 4 -ErrorAction Stop
        $tag = [string]$rel.tag_name
        $url = [string]$rel.html_url
        $safeBase = "https://github.com/$Repo/"
        $safeUrl = if ($url -and $url.StartsWith($safeBase, [System.StringComparison]::OrdinalIgnoreCase)) {
            $url
        } else {
            "https://github.com/$Repo/releases"
        }
        if (-not [string]::IsNullOrWhiteSpace($tag)) {
            return [PSCustomObject]@{
                Available = (Compare-TachyonVersion -Current $CurrentVersion -Remote $tag)
                LatestTag = $tag
                Url       = $safeUrl
            }
        }
    } catch {}
    return [PSCustomObject]@{
        Available = $false
        LatestTag = ""
        Url       = "https://github.com/$Repo/releases"
    }
}

function Get-TachyonKnownAppInfo {
    param([string]$PackageName)
    $map = @{
        "Microsoft.4297127D64EC6"                          = @{ Title = "Minecraft Launcher";                  Status = "KEEP";     Desc = "Official Microsoft Store launcher for Minecraft Java and Bedrock editions." }
        "Microsoft.ApplicationCompatibilityEnhancements"   = @{ Title = "App Compatibility Enhancements";      Status = "KEEP";     Desc = "Built-in Windows component that improves compatibility for older games and Win32 apps." }
        "Microsoft.AV1VideoExtension"                      = @{ Title = "AV1 Video Extension";                 Status = "KEEP";     Desc = "Hardware/software AV1 video codec for YouTube, Twitch, and media players." }
        "Microsoft.HEIFImageExtension"                     = @{ Title = "HEIF Image Extension";                Status = "KEEP";     Desc = "Lets Windows view HEIC/HEIF photos from iPhones and cameras." }
        "Microsoft.HEVCVideoExtension"                     = @{ Title = "HEVC Video Extension";                Status = "KEEP";     Desc = "H.265/HEVC video codec support for 4K media playback." }
        "Microsoft.VP9VideoExtensions"                     = @{ Title = "VP9 Video Extensions";                Status = "KEEP";     Desc = "VP9 codec used by YouTube and browser video playback." }
        "Microsoft.WebMediaExtensions"                     = @{ Title = "Web Media Extensions";                Status = "KEEP";     Desc = "Adds OGG, Vorbis, and Theora web media codec support." }
        "Microsoft.WebpImageExtension"                     = @{ Title = "WebP Image Extension";                Status = "KEEP";     Desc = "Lets Windows Photos view WebP images." }
        "Microsoft.RawImageExtension"                      = @{ Title = "RAW Image Extension";                 Status = "KEEP";     Desc = "Adds camera RAW photo thumbnail and viewer support." }
        "Microsoft.ScreenSketch"                           = @{ Title = "Snipping Tool";                       Status = "KEEP";     Desc = "Built-in Windows screenshot and screen recording utility." }
        "Microsoft.WindowsCalculator"                      = @{ Title = "Calculator";                          Status = "KEEP";     Desc = "Built-in Windows Calculator app." }
        "Microsoft.WindowsCamera"                          = @{ Title = "Camera";                              Status = "KEEP";     Desc = "Built-in webcam photo and video app." }
        "Microsoft.WindowsNotepad"                         = @{ Title = "Notepad";                             Status = "KEEP";     Desc = "Built-in Windows text editor." }
        "Microsoft.Paint"                                  = @{ Title = "Paint";                               Status = "KEEP";     Desc = "Built-in image editor." }
        "Microsoft.WindowsTerminal"                        = @{ Title = "Windows Terminal";                    Status = "KEEP";     Desc = "Modern tabbed console for PowerShell and CMD." }
        "Microsoft.WindowsStore"                           = @{ Title = "Microsoft Store";                     Status = "KEEP";     Desc = "Required to install and update Store apps and drivers." }
        "Microsoft.DesktopAppInstaller"                    = @{ Title = "App Installer (winget)";              Status = "KEEP";     Desc = "Provides winget CLI and MSIX package installation." }
        "Microsoft.StorePurchaseApp"                       = @{ Title = "Store Purchase Host";                 Status = "KEEP";     Desc = "Required for Microsoft Store downloads and licenses." }
        "Microsoft.XboxIdentityProvider"                   = @{ Title = "Xbox Identity Provider";              Status = "KEEP";     Desc = "Needed for Xbox / Game Pass / Minecraft sign-in." }
        "Microsoft.GamingServices"                         = @{ Title = "Gaming Services";                     Status = "KEEP";     Desc = "Core service for Xbox App and PC Game Pass titles." }
        "Microsoft.GamingApp"                              = @{ Title = "Xbox App";                            Status = "OPTIONAL"; Desc = "PC Game Pass launcher. Safe to remove if you never use Xbox / Game Pass." }
        "Microsoft.XboxGamingOverlay"                      = @{ Title = "Xbox Game Bar";                       Status = "OPTIONAL"; Desc = "Overlay for captures and party chat. Safe to disable if unused." }
        "Microsoft.Xbox.TCUI"                              = @{ Title = "Xbox Live UI";                        Status = "OPTIONAL"; Desc = "Xbox Live sign-in/UI helper used by some Microsoft Store games." }
        "Microsoft.XboxSpeechToTextOverlay"                = @{ Title = "Xbox Speech-to-Text";                 Status = "BLOAT";    Desc = "Xbox voice transcription overlay; rarely needed on desktop PCs." }
        "Microsoft.BingNews"                               = @{ Title = "Microsoft News";                      Status = "BLOAT";    Desc = "Preinstalled Bing news feed app." }
        "Microsoft.BingWeather"                            = @{ Title = "MSN Weather";                         Status = "BLOAT";    Desc = "Preinstalled weather forecast app." }
        "Microsoft.BingFinance"                            = @{ Title = "MSN Money / Finance";                 Status = "BLOAT";    Desc = "Preinstalled stock and finance app." }
        "Microsoft.BingSports"                             = @{ Title = "MSN Sports";                          Status = "BLOAT";    Desc = "Preinstalled sports news app." }
        "Microsoft.BingTranslator"                         = @{ Title = "Microsoft Translator";                Status = "BLOAT";    Desc = "Preinstalled Bing translation app." }
        "Microsoft.BingFoodAndDrink"                       = @{ Title = "MSN Food & Drink";                    Status = "BLOAT";    Desc = "Legacy preinstalled recipe app." }
        "Microsoft.BingTravel"                             = @{ Title = "MSN Travel";                          Status = "BLOAT";    Desc = "Legacy preinstalled travel app." }
        "Microsoft.BingHealthAndFitness"                   = @{ Title = "MSN Health & Fitness";                Status = "BLOAT";    Desc = "Legacy preinstalled fitness app." }
        "Microsoft.MicrosoftSolitaireCollection"           = @{ Title = "Solitaire & Casual Games";            Status = "BLOAT";    Desc = "Ad-supported preinstalled card game bundle." }
        "Microsoft.3DBuilder"                              = @{ Title = "3D Builder";                          Status = "BLOAT";    Desc = "Legacy 3D modeling app; unused by most users." }
        "Microsoft.Microsoft3DViewer"                      = @{ Title = "3D Viewer";                           Status = "BLOAT";    Desc = "Basic 3D model viewer; safe to remove if unused." }
        "Microsoft.MixedReality.Portal"                    = @{ Title = "Mixed Reality Portal";                Status = "BLOAT";    Desc = "Deprecated Windows VR portal app." }
        "Microsoft.GetHelp"                                = @{ Title = "Get Help";                            Status = "BLOAT";    Desc = "Microsoft support/troubleshooter wrapper." }
        "Microsoft.Getstarted"                             = @{ Title = "Microsoft Tips";                      Status = "BLOAT";    Desc = "Onboarding tips app showing Windows feature promos." }
        "Microsoft.WindowsFeedbackHub"                     = @{ Title = "Feedback Hub";                        Status = "BLOAT";    Desc = "Sends bug reports/telemetry feedback to Microsoft." }
        "Microsoft.WindowsMaps"                            = @{ Title = "Windows Maps";                        Status = "BLOAT";    Desc = "Deprecated offline maps app." }
        "Microsoft.People"                                 = @{ Title = "Microsoft People";                    Status = "BLOAT";    Desc = "Legacy contacts integration app." }
        "Microsoft.Wallet"                                 = @{ Title = "Microsoft Pay / Wallet";              Status = "BLOAT";    Desc = "Deprecated payment wallet app." }
        "Microsoft.MicrosoftOfficeHub"                     = @{ Title = "Microsoft 365 (Office Hub)";          Status = "BLOAT";    Desc = "Promotional web wrapper for Microsoft 365." }
        "Microsoft.Office.Sway"                            = @{ Title = "Microsoft Sway";                      Status = "BLOAT";    Desc = "Presentation web app; rarely needed." }
        "Microsoft.MicrosoftPowerBIForWindows"             = @{ Title = "Power BI";                            Status = "BLOAT";    Desc = "Business analytics app; unnecessary for home/gaming PCs." }
        "Microsoft.OneConnect"                             = @{ Title = "Paid Wi-Fi & Cellular";               Status = "BLOAT";    Desc = "Legacy mobile hotspot billing helper." }
        "Microsoft.SkypeApp"                               = @{ Title = "Skype";                               Status = "BLOAT";    Desc = "Legacy Skype messaging app." }
        "Microsoft.Messaging"                              = @{ Title = "Microsoft Messaging";                 Status = "BLOAT";    Desc = "Legacy SMS/carrier messaging app." }
        "Microsoft.YourPhone"                              = @{ Title = "Phone Link";                          Status = "OPTIONAL"; Desc = "Syncs texts, calls, and photos with your phone. Keep if you use it." }
        "Microsoft.Copilot"                                = @{ Title = "Microsoft Copilot";                   Status = "OPTIONAL"; Desc = "Windows AI assistant app. Safe to remove if unused." }
        "Clipchamp.Clipchamp"                              = @{ Title = "Clipchamp Video Editor";              Status = "OPTIONAL"; Desc = "Preinstalled web-based video editor." }
        "Microsoft.ZuneMusic"                              = @{ Title = "Media Player";                        Status = "KEEP";     Desc = "Built-in audio/video player (kept by Tachyon Debloat)." }
        "Microsoft.ZuneVideo"                              = @{ Title = "Movies & TV";                         Status = "OPTIONAL"; Desc = "Legacy Microsoft Store video player/storefront." }
        "Microsoft.WindowsAlarms"                          = @{ Title = "Clock & Alarms";                      Status = "KEEP";     Desc = "Built-in timer, stopwatch, and alarms app." }
        "Microsoft.MicrosoftStickyNotes"                   = @{ Title = "Sticky Notes";                        Status = "KEEP";     Desc = "Built-in desktop sticky notes app." }
        "Microsoft.PowerAutomateDesktop"                   = @{ Title = "Power Automate";                      Status = "OPTIONAL"; Desc = "Microsoft workflow automation tool. Safe to remove if unused." }
        "Microsoft.Todos"                                  = @{ Title = "Microsoft To Do";                     Status = "OPTIONAL"; Desc = "Cloud task list app. Safe to remove if unused." }
        "Microsoft.Windows.DevHome"                        = @{ Title = "Dev Home";                            Status = "OPTIONAL"; Desc = "Developer dashboard app. Safe to remove if unused." }
        "Microsoft.OutlookForWindows"                      = @{ Title = "Outlook (New)";                       Status = "OPTIONAL"; Desc = "Web-based Outlook email client." }
        "Microsoft.StartExperiencesApp"                    = @{ Title = "Start Experiences";                   Status = "OPTIONAL"; Desc = "Powers Start Menu tips/feed experiences on Windows 11." }
        "Microsoft.WidgetsPlatformRuntime"                 = @{ Title = "Widgets Runtime";                     Status = "OPTIONAL"; Desc = "Runtime backing the Windows Widgets / News panel." }
        "Microsoft.SecHealthUI"                            = @{ Title = "Windows Security";                    Status = "KEEP";     Desc = "Core Windows Defender & security dashboard. Do not remove." }
        "MicrosoftCorporationII.QuickAssist"               = @{ Title = "Quick Assist";                        Status = "OPTIONAL"; Desc = "Remote screen-sharing support tool. Safe to remove if unused." }
        "MicrosoftWindows.Client.WebExperience"            = @{ Title = "Windows Web Experience Pack";         Status = "OPTIONAL"; Desc = "Provides taskbar Widgets feed UI." }
        "MSTeams"                                          = @{ Title = "Microsoft Teams";                     Status = "OPTIONAL"; Desc = "Work/chat client. Safe to remove if you use Discord instead." }
    }

    if ($map.ContainsKey($PackageName)) {
        return $map[$PackageName]
    }
    return $null
}

function Get-AppxFriendlyDisplayName {
    param($Package)
    try {
        if ($Package.InstallLocation) {
            $manifestPath = Join-Path $Package.InstallLocation "AppxManifest.xml"
            if (Test-Path -LiteralPath $manifestPath) {
                [xml]$xml = Get-Content -LiteralPath $manifestPath -Raw -ErrorAction Stop
                $dn = [string]$xml.Package.Properties.DisplayName
                if (-not [string]::IsNullOrWhiteSpace($dn) -and ($dn -notmatch '^ms-resource:')) {
                    return $dn.Trim()
                }
            }
        }
    } catch {}
    return ""
}

function Get-TachyonInstalledApps {
    $list = New-Object System.Collections.ArrayList
    $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)

    # Strictly Microsoft Store / preinstalled Appx packages (Win32 apps intentionally excluded)
    try {
        Get-AppxPackage -ErrorAction SilentlyContinue |
            Where-Object { -not $_.IsFramework -and -not $_.IsResourcePackage -and $_.SignatureKind -ne "System" } |
            ForEach-Object {
                $nm = [string]$_.Name
                if (-not [string]::IsNullOrWhiteSpace($nm) -and $seen.Add("APPX|$nm")) {
                    $pub = if ($_.PublisherDisplayName) { [string]$_.PublisherDisplayName } else { ([string]$_.Publisher -replace '^CN=([^,]+).*$', '$1') }
                    $known = Get-TachyonKnownAppInfo -PackageName $nm
                    if ($known) {
                        $display = $known.Title
                        $desc    = $known.Desc
                        $status  = $known.Status
                    } else {
                        $manifestName = Get-AppxFriendlyDisplayName -Package $_
                        $display = if ($manifestName) {
                            $manifestName
                        } elseif ($nm -match '^Microsoft\.([A-Za-z][A-Za-z0-9]+)$') {
                            ($Matches[1] -creplace '([a-z])([A-Z])', '$1 $2')
                        } else {
                            $nm
                        }
                        $desc   = "Microsoft Store / preinstalled package."
                        $status = "STORE"
                    }

                    [void]$list.Add([PSCustomObject]@{
                        Name        = $nm
                        DisplayName = $display
                        Description = $desc
                        Status      = $status
                        Publisher   = $pub
                        Version     = [string]$_.Version
                        Kind        = "Store"
                    })
                }
            }
    } catch {}

    return ($list | Sort-Object @{ Expression = { switch ($_.Status) { "BLOAT" { 0 } "OPTIONAL" { 1 } "KEEP" { 2 } default { 3 } } } }, DisplayName)
}

function Get-TachyonDriverUpdateInfo {
    $gpuDriverVer  = "Unknown"
    $gpuDriverDate = "Unknown"
    $gpuName       = "Unknown"
    try {
        $gpu = Get-CimInstance -ClassName Win32_VideoController -ErrorAction Stop |
               Where-Object { $_.Name -notmatch "Basic Display|Virtual|Indirect|Parsec|RDP" } |
               Select-Object -First 1
        if (-not $gpu) {
            $gpu = Get-CimInstance -ClassName Win32_VideoController -ErrorAction Stop | Select-Object -First 1
        }
        if ($gpu) {
            $gpuName      = ([string]$gpu.Name).Trim()
            $gpuDriverVer = if ($gpu.DriverVersion) { [string]$gpu.DriverVersion } else { "Unknown" }
            if ($gpu.DriverDate) {
                $gpuDriverDate = ([datetime]$gpu.DriverDate).ToString("yyyy-MM-dd")
            }
        }
    } catch {}

    $lastUpdateId   = "Unavailable"
    $lastUpdateDate = "Unavailable"
    try {
        $hf = Get-HotFix -ErrorAction Stop |
              Where-Object { $null -ne $_.InstalledOn } |
              Sort-Object InstalledOn -Descending |
              Select-Object -First 1
        if ($hf) {
            $lastUpdateId   = [string]$hf.HotFixID
            $lastUpdateDate = ([datetime]$hf.InstalledOn).ToString("yyyy-MM-dd")
        }
    } catch {}

    return [PSCustomObject]@{
        GpuName        = $gpuName
        GpuDriverVer   = $gpuDriverVer
        GpuDriverDate  = $gpuDriverDate
        LastHotFixId   = $lastUpdateId
        LastUpdateDate = $lastUpdateDate
    }
}

function Get-TachyonRestorePoints {
    try {
        $pts = @(Get-ComputerRestorePoint -ErrorAction Stop | Sort-Object SequenceNumber -Descending)
        return @($pts | ForEach-Object {
            $created = "Unknown"
            try {
                if ($_.CreationTime) {
                    $dt = [System.Management.ManagementDateTimeConverter]::ToDateTime([string]$_.CreationTime)
                    $created = $dt.ToString("yyyy-MM-dd HH:mm")
                }
            } catch {}
            [PSCustomObject]@{
                SequenceNumber = [int]$_.SequenceNumber
                Description    = [string]$_.Description
                Created        = $created
            }
        })
    } catch {
        return @()
    }
}

function New-TachyonSystemSpecReport {
    param(
        [Parameter(Mandatory = $true)] $Profile,
        [string]$Version = "3.1",
        $DriverInfo = $null
    )
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.AppendLine("### Tachyon System Spec Sheet (v$Version)")
    [void]$sb.AppendLine("- **OS:** $($Profile.OSName) (Build $($Profile.OSBuild)) | **Chassis:** $($Profile.Chassis)")
    [void]$sb.AppendLine("- **CPU:** $($Profile.CPUName) ($($Profile.CPUVendor), $($Profile.CPUCores) cores)")
    [void]$sb.AppendLine("- **GPU:** $($Profile.GPUName) ($($Profile.GPUVendor))")
    if ($DriverInfo) {
        [void]$sb.AppendLine("- **GPU Driver:** $($DriverInfo.GpuDriverVer) ($($DriverInfo.GpuDriverDate))")
        [void]$sb.AppendLine("- **Last Windows Update:** $($DriverInfo.LastHotFixId) ($($DriverInfo.LastUpdateDate))")
    }
    $ramLine = "$($Profile.RamGB) GB"
    if ($Profile.PSObject.Properties.Name -contains "RamDetails" -and $Profile.RamDetails) {
        $ramLine += " ($($Profile.RamDetails))"
    }
    [void]$sb.AppendLine("- **RAM:** $ramLine")
    $drvLine = "$($Profile.DriveType)"
    if ($Profile.PSObject.Properties.Name -contains "DriveDetails" -and $Profile.DriveDetails) {
        $drvLine += " ($($Profile.DriveDetails))"
    }
    [void]$sb.AppendLine("- **OS Drive (C:):** $drvLine")

    $text = $sb.ToString()
    if (Get-Command -Name Remove-TachyonPii -ErrorAction SilentlyContinue) {
        $text = Remove-TachyonPii -Text $text
    }
    return $text
}

function Get-TachyonPendingDiffSummary {
    param(
        $ToApply = @(),
        $ToRevert = @(),
        $SelectedTweaks = $null
    )
    # Backward compatibility if called with -SelectedTweaks
    if ($null -ne $SelectedTweaks -and @($ToApply).Count -eq 0 -and @($ToRevert).Count -eq 0) {
        $ToApply = @($SelectedTweaks)
    }

    $regCount = 0; $svcCount = 0; $pwrCount = 0; $otherCount = 0
    $rebootCount = 0; $uiOnly = $true
    $lines = New-Object System.Collections.ArrayList

    if (@($ToApply).Count -gt 0) {
        [void]$lines.Add("=== APPLYING ($(@($ToApply).Count)) ===")
        foreach ($t in @($ToApply)) {
            if ([string]$t.category -ne "UI") { $uiOnly = $false }
            if ($t.PSObject.Properties.Name -contains "requiresRestart" -and [bool]$t.requiresRestart) {
                $rebootCount++
            }
            $tag = if ($t.PSObject.Properties.Name -contains "requiresRestart" -and [bool]$t.requiresRestart) { " [REBOOT]" } else { "" }
            [void]$lines.Add("+ $($t.title)$tag")
            foreach ($a in @($t.actions)) {
                switch ([string]$a.type) {
                    "registry"            { $regCount++ }
                    "registry_class_enum" { $regCount += @($a.names).Count }
                    "service"             { $svcCount++ }
                    "powercfg"            { $pwrCount++ }
                    default               { $otherCount++ }
                }
                if (Get-Command -Name Get-TweakActionSummaries -ErrorAction SilentlyContinue) {
                    $sum = Get-TweakActionSummaries -Tweak ([PSCustomObject]@{ actions = @($a) })
                    foreach ($s in @($sum)) { [void]$lines.Add("    $s") }
                }
            }
        }
    }

    if (@($ToRevert).Count -gt 0) {
        if ($lines.Count -gt 0) { [void]$lines.Add("") }
        [void]$lines.Add("=== REVERTING TO BACKUP ($(@($ToRevert).Count)) ===")
        foreach ($t in @($ToRevert)) {
            if ([string]$t.category -ne "UI") { $uiOnly = $false }
            if ($t.PSObject.Properties.Name -contains "requiresRestart" -and [bool]$t.requiresRestart) {
                $rebootCount++
            }
            [void]$lines.Add("- $($t.title) (restore from backup_state.json)")
        }
    }

    $totalChanges = @($ToApply).Count + @($ToRevert).Count
    $header = "$(@($ToApply).Count) to apply ($regCount reg, $svcCount svc, $pwrCount power, $otherCount cmd)"
    if (@($ToRevert).Count -gt 0) {
        $header += "  |  $(@($ToRevert).Count) to revert"
    }
    if ($rebootCount -gt 0) {
        $header += "`n$rebootCount change(s) require a PC restart."
    } elseif ($uiOnly -and $totalChanges -gt 0) {
        $header += "`nUI tweaks only - you will be prompted to restart Explorer."
    }

    return [PSCustomObject]@{
        Header      = $header
        DetailsText = ($lines -join "`r`n")
        RebootCount = $rebootCount
        UiOnly      = ($uiOnly -and $totalChanges -gt 0)
        TotalTweaks = $totalChanges
    }
}
