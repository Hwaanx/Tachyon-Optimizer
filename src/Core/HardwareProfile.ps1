#Requires -Version 5.1
<#
.SYNOPSIS
    Tachyon Optimizer v3.1 - Hardware & System Profiling
.DESCRIPTION
    Detects OS/Build, Desktop vs Laptop (Win32_Battery), CPU vendor/cores,
    GPU vendor, total RAM GB, and OS drive (C:) media type (NVMe/SSD/HDD).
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

    $driveType = "Unknown"
    try {
        $diskNum = (Get-Partition -DriveLetter C -ErrorAction Stop).DiskNumber
        $pd = Get-PhysicalDisk -ErrorAction Stop | Where-Object { $_.DeviceId -eq "$diskNum" } | Select-Object -First 1
        if ($pd) {
            if ($pd.BusType -eq "NVMe") {
                $driveType = "NVMe SSD"
            } elseif ($pd.MediaType -eq "SSD") {
                $driveType = "SSD"
            } elseif ($pd.MediaType -eq "HDD") {
                $driveType = "HDD"
            } else {
                $driveType = [string]$pd.MediaType
            }
        }
    } catch {
        $driveType = "Unknown"
    }

    return [PSCustomObject]@{
        OSName    = if ($isWin11) { "Windows 11" } else { "Windows 10" }
        OSBuild   = $build
        IsWin11   = $isWin11
        Chassis   = if ($isLaptop) { "Laptop" } else { "Desktop" }
        IsLaptop  = $isLaptop
        CPUName   = $cpuName
        CPUVendor = $cpuVendor
        CPUCores  = if ($cpu -and $cpu.NumberOfCores) { [int]$cpu.NumberOfCores } else { 0 }
        GPUName   = $gpuName
        GPUVendor = $gpuVendor
        RamGB     = $ramGB
        IsLowRam  = ($ramGB -le 8)
        DriveType = $driveType
        IsSSD     = ($driveType -match "SSD|NVMe")
    }
}
