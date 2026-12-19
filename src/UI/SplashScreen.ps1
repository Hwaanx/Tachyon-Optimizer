#Requires -Version 5.1
<#
.SYNOPSIS
    Tachyon Optimizer v3.1 - Warp Loading Splash Screen (WPF)
.DESCRIPTION
    Lightweight obsidian (#090C12) splash with neon violet (#A855F7) and cyan (#06B6D4)
    warp streaks animated via RenderTransform on a Canvas (frozen brushes, no opacity churn).
    Runs Get-SystemProfile asynchronously on a background runspace while the animation plays.
    Supports Click-to-Skip and -NoSplash.
#>

function Show-TachyonSplash {
    param(
        [switch]$NoSplash,
        [int]$MinDurationMs = 1900,
        [string]$Version = "v3.1"
    )

    if ($NoSplash) {
        return (Get-SystemProfile)
    }

    # Prepare background runspace so hardware detection never freezes the splash animation
    $profileScriptDef = ${function:Get-SystemProfile}.ToString()
    $rs = [runspacefactory]::CreateRunspace()
    $rs.Open()
    $ps = [powershell]::Create()
    $ps.Runspace = $rs
    [void]$ps.AddScript("function Get-SystemProfile { $profileScriptDef }; Get-SystemProfile")
    $asyncHandle = $ps.BeginInvoke()

    [xml]$splashXaml = @"
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
        xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="Tachyon Optimizer"
        Width="660" Height="370"
        WindowStartupLocation="CenterScreen"
        WindowStyle="None"
        AllowsTransparency="True"
        Background="Transparent"
        ResizeMode="NoResize"
        Topmost="True"
        ShowInTaskbar="False"
        Cursor="Hand">
    <Border CornerRadius="14" Background="#090C12" BorderThickness="1.5" ClipToBounds="True">
        <Border.BorderBrush>
            <LinearGradientBrush StartPoint="0,0" EndPoint="1,1">
                <GradientStop Color="#A855F7" Offset="0"/>
                <GradientStop Color="#1F293D" Offset="0.5"/>
                <GradientStop Color="#06B6D4" Offset="1"/>
            </LinearGradientBrush>
        </Border.BorderBrush>
        <Grid>
            <!-- GPU-friendly warp streak canvas -->
            <Canvas x:Name="WarpCanvas" Width="660" Height="370" IsHitTestVisible="False" ClipToBounds="True"/>

            <!-- Soft dark radial center backing for crisp title contrast -->
            <Ellipse Width="340" Height="170" IsHitTestVisible="False" HorizontalAlignment="Center" VerticalAlignment="Center">
                <Ellipse.Fill>
                    <RadialGradientBrush>
                        <GradientStop Color="#E8090C12" Offset="0"/>
                        <GradientStop Color="#88090C12" Offset="0.65"/>
                        <GradientStop Color="#00090C12" Offset="1"/>
                    </RadialGradientBrush>
                </Ellipse.Fill>
            </Ellipse>

            <!-- Brand Overlay -->
            <StackPanel HorizontalAlignment="Center" VerticalAlignment="Center" IsHitTestVisible="False">
                <TextBlock Text="TACHYON" FontSize="48" FontWeight="Black" Foreground="#F9FAFB" HorizontalAlignment="Center">
                    <TextBlock.Effect>
                        <DropShadowEffect Color="#A855F7" BlurRadius="22" ShadowDepth="0" Opacity="0.85"/>
                    </TextBlock.Effect>
                </TextBlock>
                <TextBlock Text="OPTIMIZER  $Version" FontSize="13.5" FontWeight="Bold" Foreground="#06B6D4" HorizontalAlignment="Center" Margin="0,-2,0,14"/>
                <Border Width="220" Height="2.5" CornerRadius="1" HorizontalAlignment="Center" Margin="0,0,0,12">
                    <Border.Background>
                        <LinearGradientBrush StartPoint="0,0" EndPoint="1,0">
                            <GradientStop Color="#A855F7" Offset="0"/>
                            <GradientStop Color="#06B6D4" Offset="1"/>
                        </LinearGradientBrush>
                    </Border.Background>
                </Border>
                <TextBlock x:Name="TxtSplashStatus" Text="Scanning hardware profile..." FontSize="12" Foreground="#9CA3AF" HorizontalAlignment="Center"/>
            </StackPanel>

            <!-- Skip Hint -->
            <TextBlock Text="Click anywhere to skip" FontSize="10.5" Foreground="#4B5563"
                       HorizontalAlignment="Right" VerticalAlignment="Bottom" Margin="0,0,16,12" IsHitTestVisible="False"/>
        </Grid>
    </Border>
</Window>
"@

    $reader = New-Object System.Xml.XmlNodeReader $splashXaml
    $splash = [Windows.Markup.XamlReader]::Load($reader)
    $canvas = $splash.FindName("WarpCanvas")
    $txtStatus = $splash.FindName("TxtSplashStatus")

    # Frozen brushes (zero per-frame allocation, GPU-friendly)
    $brushViolet = New-Object System.Windows.Media.SolidColorBrush ([System.Windows.Media.Color]::FromRgb(168, 85, 247))
    $brushCyan   = New-Object System.Windows.Media.SolidColorBrush ([System.Windows.Media.Color]::FromRgb(6, 182, 212))
    $brushLight  = New-Object System.Windows.Media.SolidColorBrush ([System.Windows.Media.Color]::FromRgb(192, 132, 252))
    $brushViolet.Freeze()
    $brushCyan.Freeze()
    $brushLight.Freeze()
    $palette = @($brushViolet, $brushCyan, $brushLight)

    $centerX = 330.0
    $centerY = 185.0
    $maxDist = 420.0
    $rand = New-Object System.Random
    $stars = New-Object System.Collections.ArrayList

    # Create 72 lightweight Canvas Line particles driven strictly by RenderTransform
    for ($i = 0; $i -lt 72; $i++) {
        $angle = $rand.NextDouble() * [Math]::PI * 2.0
        $cos   = [Math]::Cos($angle)
        $sin   = [Math]::Sin($angle)

        $dist  = 18.0 + ($rand.NextDouble() * $maxDist)
        $speed = 190.0 + ($rand.NextDouble() * 440.0)
        $baseLen = 10.0 + ($rand.NextDouble() * 14.0)

        $line = New-Object System.Windows.Shapes.Line
        $line.X1 = 0
        $line.Y1 = 0
        $line.X2 = $cos * $baseLen
        $line.Y2 = $sin * $baseLen
        $line.Stroke = $palette[$i % $palette.Count]
        $line.StrokeThickness = if (($i % 5) -eq 0) { 2.2 } else { 1.3 }
        $line.StrokeStartLineCap = [System.Windows.Media.PenLineCap]::Round
        $line.StrokeEndLineCap   = [System.Windows.Media.PenLineCap]::Round
        $line.IsHitTestVisible   = $false

        $scale     = New-Object System.Windows.Media.ScaleTransform 1.0, 1.0
        $translate = New-Object System.Windows.Media.TranslateTransform ($centerX + $cos * $dist), ($centerY + $sin * $dist)
        $tg        = New-Object System.Windows.Media.TransformGroup
        $tg.Children.Add($scale) | Out-Null
        $tg.Children.Add($translate) | Out-Null
        $line.RenderTransform = $tg

        [void]$canvas.Children.Add($line)
        [void]$stars.Add([PSCustomObject]@{
            Cos       = $cos
            Sin       = $sin
            Dist      = $dist
            Speed     = $speed
            Scale     = $scale
            Translate = $translate
        })
    }

    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $state = @{
        Skipped   = $false
        LastMs    = 0.0
        Profile   = $null
        JobDone   = $false
        Closing   = $false
    }

    # Click anywhere or press key to skip
    $splash.Add_MouseLeftButtonDown({
        $state.Skipped = $true
    })
    $splash.Add_KeyDown({
        $state.Skipped = $true
    })

    $renderHandler = [System.EventHandler]{
        if ($state.Closing) { return }

        $nowMs = $sw.Elapsed.TotalMilliseconds
        $dt = ($nowMs - $state.LastMs) / 1000.0
        if ($dt -gt 0.05) { $dt = 0.05 }
        $state.LastMs = $nowMs

        # Update warp particles purely via RenderTransform (no opacity churn)
        for ($j = 0; $j -lt $stars.Count; $j++) {
            $s = $stars[$j]
            $s.Dist += $s.Speed * $dt * (1.0 + ($s.Dist / 260.0))
            if ($s.Dist -gt $maxDist) {
                $s.Dist = 14.0 + (($j * 7) % 30)
            }
            $stretch = 0.6 + ($s.Dist / 110.0)
            $s.Scale.ScaleX = $stretch
            $s.Scale.ScaleY = $stretch
            $s.Translate.X = $centerX + ($s.Cos * $s.Dist)
            $s.Translate.Y = $centerY + ($s.Sin * $s.Dist)
        }

        # Check async hardware profile job
        if (-not $state.JobDone -and $asyncHandle.IsCompleted) {
            try {
                $state.Profile = $ps.EndInvoke($asyncHandle) | Select-Object -First 1
            } catch {
                $state.Profile = $null
            }
            $state.JobDone = $true
            if ($state.Profile) {
                $txtStatus.Text = "$($state.Profile.Chassis) • $($state.Profile.DriveType) • $($state.Profile.RamGB) GB RAM • $($state.Profile.GPUVendor)"
            } else {
                $txtStatus.Text = "Ready."
            }
        }

        # Close when skipped or when minimum animation time elapsed & profile finished
        if ($state.Skipped -or ($state.JobDone -and $nowMs -ge $MinDurationMs)) {
            $state.Closing = $true
            $splash.Close()
        }
    }

    try {
        [System.Windows.Media.CompositionTarget]::add_Rendering($renderHandler)
        [void]$splash.ShowDialog()
    } finally {
        [System.Windows.Media.CompositionTarget]::remove_Rendering($renderHandler)
        $sw.Stop()
        if (-not $state.JobDone) {
            try {
                $state.Profile = $ps.EndInvoke($asyncHandle) | Select-Object -First 1
            } catch {
                $state.Profile = $null
            }
        }
        $ps.Dispose()
        $rs.Close()
        $rs.Dispose()
    }

    if ($null -eq $state.Profile) {
        $state.Profile = Get-SystemProfile
    }
    return $state.Profile
}
