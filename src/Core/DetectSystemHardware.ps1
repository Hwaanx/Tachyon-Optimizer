<#
.SYNOPSIS
    Tachyon Optimizer v3.1 - Hardware & System Profiling
.DESCRIPTION
    Detects OS/Build, Desktop vs Laptop (Win32_Battery), CPU vendor/cores,
    GPU vendor, detailed RAM info (GB, DDR type, speed MT/s, stick config),
    and OS drive (C:) model, bus/media type, capacity/free space, and health.
    Intentionally excludes usernames, hostnames, and hardware serial numbers.
#>

function Get-SystemProfile {
    $os  = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction SilentlyContinue
    $cs  = Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction SilentlyContinue
    $cpu = Get-CimInstance -ClassName Win32_Processor -ErrorAction SilentlyContinue | Select-Object -First 1
    $gpu = Get-CimInstance -ClassName Win32_VideoController -ErrorAction SilentlyContinue |
           Where-Object { $_.Name -notmatch "Basic Display|Virtual|Indirect|Parsec|RDP" } |
           Select-Object -First 1
    if (-not $gpu) {
        $gpu = Get-CimInstance -ClassName Win32_VideoController -ErrorAction SilentlyContinue | Select-Object -First 1
    }

    $battery  = Get-CimInstance -ClassName Win32_Battery -ErrorAction SilentlyContinue
    $isLaptop = ($null -ne $battery)

    $ramGB = if ($cs -and $cs.TotalPhysicalMemory) {
        [int][math]::Round($cs.TotalPhysicalMemory / 1GB)
    } else {
        8
    }

    # Detailed Memory Info (no serial numbers collected)
    $ramType   = ""
    $ramSpeed  = 0
    $ramSticks = 0
    $ramStickGB = 0
    try {
        $dimms = @(Get-CimInstance -ClassName Win32_PhysicalMemory -ErrorAction Stop)
        if ($dimms.Count -gt 0) {
            $ramSticks = $dimms.Count
            $firstDimm = $dimms[0]
            if ($firstDimm.Capacity) {
                $ramStickGB = [int][math]::Round([double]$firstDimm.Capacity / 1GB)
            }
            $speeds = @($dimms | Where-Object { $_.ConfiguredClockSpeed -gt 0 } | ForEach-Object { [int]$_.ConfiguredClockSpeed })
            if ($speeds.Count -eq 0) {
                $speeds = @($dimms | Where-Object { $_.Speed -gt 0 } | ForEach-Object { [int]$_.Speed })
            }
            if ($speeds.Count -gt 0) {
                $ramSpeed = ($speeds | Measure-Object -Maximum).Maximum
            }
            $smbios = [int]$firstDimm.SMBIOSMemoryType
            $ramType = switch ($smbios) {
                24 { "DDR3" }
                26 { "DDR4" }
                34 { "DDR5" }
                35 { "LPDDR5" }
                30 { "LPDDR4" }
                default {
                    if ($ramSpeed -ge 4800) { "DDR5" }
                    elseif ($ramSpeed -ge 2133) { "DDR4" }
                    else { "" }
                }
            }
        }
    } catch {}

    $ramDetailParts = @()
    if ($ramType) { $ramDetailParts += $ramType }
    if ($ramSpeed -gt 0) { $ramDetailParts += "$ramSpeed MT/s" }
    if ($ramSticks -gt 0 -and $ramStickGB -gt 0) { $ramDetailParts += "${ramSticks}x${ramStickGB} GB" }
    $ramDetails = if ($ramDetailParts.Count -gt 0) {
        $ramDetailParts -join " | "
    } elseif ($ramGB -le 8) {
        "Low RAM profile"
    } else {
        "Standard/High RAM"
    }

    $build = if ($os -and $os.BuildNumber) { [int]$os.BuildNumber } else { 19045 }
    $isWin11 = ($build -ge 22000)

    $cpuName = if ($cpu -and $cpu.Name) { ($cpu.Name -replace "\s+", " ").Trim() } else { "Unknown CPU" }
    $cpuVendor = "Unknown"
    if ($cpuName -match "Intel") { $cpuVendor = "Intel" }
    elseif ($cpuName -match "AMD|Ryzen") { $cpuVendor = "AMD" }
    elseif ($cpuName -match "Qualcomm|Snapdragon") { $cpuVendor = "ARM" }

    $gpuName = if ($gpu -and $gpu.Name) { $gpu.Name.Trim() } else { "Unknown GPU" }
    $gpuVendor = "Unknown"
    if ($gpuName -match "NVIDIA|GeForce|RTX|GTX|Quadro") { $gpuVendor = "NVIDIA" }
    elseif ($gpuName -match "AMD|Radeon|RX\s") { $gpuVendor = "AMD" }
    elseif ($gpuName -match "Intel|Arc|Iris|UHD") { $gpuVendor = "Intel" }

    # Detailed OS Drive (C:) Info (no serial numbers collected)
    $driveType   = "Unknown"
    $driveModel  = ""
    $driveHealth = ""
    $driveSizeGB = 0
    $driveFreeGB = 0
    try {
        $vol = Get-CimInstance -ClassName Win32_LogicalDisk -Filter "DeviceID='C:'" -ErrorAction SilentlyContinue
        if ($vol) {
            if ($vol.Size)      { $driveSizeGB = [int][math]::Round([double]$vol.Size / 1GB) }
            if ($vol.FreeSpace) { $driveFreeGB = [int][math]::Round([double]$vol.FreeSpace / 1GB) }
        }
    } catch {}

    try {
        $diskNum = (Get-Partition -DriveLetter C -ErrorAction Stop).DiskNumber
        $pd = Get-PhysicalDisk -ErrorAction Stop | Where-Object { $_.DeviceId -eq "$diskNum" } | Select-Object -First 1
        if ($pd) {
            if ($pd.FriendlyName) { $driveModel = ([string]$pd.FriendlyName).Trim() }
            if ($pd.HealthStatus) { $driveHealth = [string]$pd.HealthStatus }
            if ($pd.BusType -eq "NVMe") {
                $driveType = "NVMe SSD"
            } elseif ($pd.MediaType -eq "SSD") {
                $bus = if ($pd.BusType -and $pd.BusType -ne "Unknown") { "$($pd.BusType) " } else { "" }
                $driveType = "${bus}SSD"
            } elseif ($pd.MediaType -eq "HDD") {
                $driveType = "HDD"
            } else {
                $driveType = [string]$pd.MediaType
            }
        }
    } catch {
        $driveType = "Unknown"
    }

    $driveParts = @()
    if ($driveModel) { $driveParts += $driveModel }
    if ($driveSizeGB -gt 0) { $driveParts += "$driveFreeGB/$driveSizeGB GB free" }
    if ($driveHealth) { $driveParts += $driveHealth }
    $driveDetails = if ($driveParts.Count -gt 0) {
        $driveParts -join " | "
    } elseif ($driveType -match "SSD|NVMe") {
        "SSD tweaks ready"
    } else {
        "HDD-safe defaults"
    }

    return [PSCustomObject]@{
        OSName       = if ($isWin11) { "Windows 11" } else { "Windows 10" }
        OSBuild      = $build
        IsWin11      = $isWin11
        Chassis      = if ($isLaptop) { "Laptop" } else { "Desktop" }
        IsLaptop     = $isLaptop
        CPUName      = $cpuName
        CPUVendor    = $cpuVendor
        CPUCores     = if ($cpu -and $cpu.NumberOfCores) { [int]$cpu.NumberOfCores } else { 0 }
        GPUName      = $gpuName
        GPUVendor    = $gpuVendor
        RamGB        = $ramGB
        RamType      = $ramType
        RamSpeedMTs  = $ramSpeed
        RamSticks    = $ramSticks
        RamDetails   = $ramDetails
        IsLowRam     = ($ramGB -le 8)
        DriveType    = $driveType
        DriveModel   = $driveModel
        DriveSizeGB  = $driveSizeGB
        DriveFreeGB  = $driveFreeGB
        DriveHealth  = $driveHealth
        DriveDetails = $driveDetails
        IsSSD        = ($driveType -match "SSD|NVMe")
    }
}
