<#
.SYNOPSIS
    Tachyon Optimizer v3.1 - Seamless Vector Logo Splash Overlay (WPF)
.DESCRIPTION
    Provides the exact symmetrical Tachyon SVG logo explosion animation as an overlay
    inside the single main WPF window (zero window close/reopen gap):
      0.00s - 0.16s : Crisp white core dot charges at (500, 500)
      0.16s - 0.56s : Prominent white spark/explosion (core flash + shockwave ring + starburst flares)
      0.45s - 1.05s : Redshifted & Blueshifted lobes burst outward AFTER the explosion (CubicEase Out)
      1.05s - 1.35s : Logo holds crisp while Get-SystemProfile finishes in background
      1.35s - 1.75s : Cross-fade overlay out (1.0 -> 0.0, scale 1.0 -> 1.06) while MainContent reveals (0.0 -> 1.0)
    Uses direct BeginAnimation on ScaleTransform/Opacity (100% reliable in WPF/PS 5.1).
    Preserves Click-to-Skip and the -NoSplash switch.
#>

function Get-TachyonSplashOverlayXaml {
    return @'
<Grid x:Name="SplashOverlay" Panel.ZIndex="20" Background="#090C12" Opacity="1.0" Cursor="Hand">
    <Grid.RenderTransform>
        <ScaleTransform x:Name="SplashOverlayScale" ScaleX="1" ScaleY="1"/>
    </Grid.RenderTransform>
    <Viewbox MaxWidth="540" MaxHeight="540" Stretch="Uniform" HorizontalAlignment="Center" VerticalAlignment="Center" IsHitTestVisible="False">
        <Canvas Width="1000" Height="1000" Background="#090C12" IsHitTestVisible="False">
            <!-- Both lobes centered at (500, 500) and rotated -45 degrees (hidden until 0.45s) -->
            <Canvas x:Name="SplashLogoGroup" Canvas.Left="500" Canvas.Top="500" IsHitTestVisible="False">
                <Canvas.RenderTransform>
                    <TransformGroup>
                        <ScaleTransform x:Name="SplashLogoGroupScale" ScaleX="1" ScaleY="1" CenterX="0" CenterY="0"/>
                        <RotateTransform Angle="-45" CenterX="0" CenterY="0"/>
                    </TransformGroup>
                </Canvas.RenderTransform>

                <!-- Top-right (Redshifted) lobe: tip at (0,0), center at (460,0), r=135 -->
                <Path x:Name="SplashLobeRed"
                      Data="M 0 0 L 420.38 -129.07 A 135 135 0 1 1 420.38 129.07 Z"
                      IsHitTestVisible="False">
                    <Path.RenderTransform>
                        <ScaleTransform x:Name="SplashLobeRedScale" ScaleX="0" ScaleY="0" CenterX="0" CenterY="0"/>
                    </Path.RenderTransform>
                </Path>

                <!-- Bottom-left (Blueshifted) lobe: same geometry rotated 180 deg around (0,0) -->
                <Path x:Name="SplashLobeBlue"
                      Data="M 0 0 L 420.38 -129.07 A 135 135 0 1 1 420.38 129.07 Z"
                      IsHitTestVisible="False">
                    <Path.RenderTransform>
                        <TransformGroup>
                            <ScaleTransform x:Name="SplashLobeBlueScale" ScaleX="0" ScaleY="0" CenterX="0" CenterY="0"/>
                            <RotateTransform Angle="180" CenterX="0" CenterY="0"/>
                        </TransformGroup>
                    </Path.RenderTransform>
                </Path>
            </Canvas>

            <!-- Expanding white shockwave ring centered at (500, 500) -->
            <Ellipse x:Name="SplashShockRing"
                     Width="440" Height="440"
                     Canvas.Left="280" Canvas.Top="280"
                     StrokeThickness="10"
                     Opacity="0.0"
                     IsHitTestVisible="False">
                <Ellipse.RenderTransform>
                    <ScaleTransform x:Name="SplashShockRingScale" ScaleX="0.05" ScaleY="0.05" CenterX="220" CenterY="220"/>
                </Ellipse.RenderTransform>
            </Ellipse>

            <!-- Prominent white radial core explosion centered at (500, 500) -->
            <Ellipse x:Name="SplashCoreFlash"
                     Width="660" Height="660"
                     Canvas.Left="170" Canvas.Top="170"
                     Opacity="0.0"
                     IsHitTestVisible="False">
                <Ellipse.RenderTransform>
                    <ScaleTransform x:Name="SplashCoreFlashScale" ScaleX="0.15" ScaleY="0.15" CenterX="330" CenterY="330"/>
                </Ellipse.RenderTransform>
            </Ellipse>

            <!-- Crisp starburst spark flares radiating from (500, 500) -->
            <Canvas x:Name="SplashSparkGroup" Canvas.Left="500" Canvas.Top="500" Opacity="0.0" IsHitTestVisible="False">
                <Canvas.RenderTransform>
                    <ScaleTransform x:Name="SplashSparkScale" ScaleX="0" ScaleY="0" CenterX="0" CenterY="0"/>
                </Canvas.RenderTransform>
                <Path x:Name="SplashSparkDiag"
                      Data="M 0 -220 L 14 -14 L 220 0 L 14 14 L 0 220 L -14 14 L -220 0 L -14 -14 Z"
                      IsHitTestVisible="False">
                    <Path.RenderTransform>
                        <RotateTransform Angle="-45" CenterX="0" CenterY="0"/>
                    </Path.RenderTransform>
                </Path>
                <Path x:Name="SplashSparkAxial"
                      Data="M 0 -300 L 10 -10 L 300 0 L 10 10 L 0 300 L -10 10 L -300 0 L -10 -10 Z"
                      IsHitTestVisible="False"/>
            </Canvas>

            <!-- Charging white center dot at (500, 500) -->
            <Ellipse x:Name="SplashPulseDot"
                     Width="44" Height="44"
                     Canvas.Left="478" Canvas.Top="478"
                     Opacity="1.0"
                     IsHitTestVisible="False">
                <Ellipse.RenderTransform>
                    <ScaleTransform x:Name="SplashPulseDotScale" ScaleX="0" ScaleY="0" CenterX="22" CenterY="22"/>
                </Ellipse.RenderTransform>
            </Ellipse>
        </Canvas>
    </Viewbox>

    <TextBlock Text="Click anywhere to skip"
               FontSize="10.5"
               Foreground="#3F485A"
               HorizontalAlignment="Right"
               VerticalAlignment="Bottom"
               Margin="0,0,22,18"
               IsHitTestVisible="False"/>

    <!-- Minimal slim loading bar near bottom center -->
    <StackPanel HorizontalAlignment="Center" VerticalAlignment="Bottom" Margin="0,0,0,58" IsHitTestVisible="False">
        <Border Width="168" Height="3.5" CornerRadius="2" Background="#161D2B" ClipToBounds="True">
            <Border x:Name="SplashProgressBar" HorizontalAlignment="Left" Width="0" CornerRadius="2">
                <Border.Background>
                    <LinearGradientBrush StartPoint="0,0" EndPoint="1,0">
                        <GradientStop Color="#F43F5E" Offset="0"/>
                        <GradientStop Color="#FFFFFF" Offset="0.5"/>
                        <GradientStop Color="#2563EB" Offset="1"/>
                    </LinearGradientBrush>
                </Border.Background>
            </Border>
        </Border>
        <TextBlock x:Name="SplashLoadingLabel"
                   Text="Initializing..."
                   FontSize="9.8"
                   Foreground="#4B5568"
                   HorizontalAlignment="Center"
                   Margin="0,7,0,0"/>
    </StackPanel>
</Grid>
'@
}

function Initialize-TachyonSplashOverlay {
    param(
        [Parameter(Mandatory = $true)] $Window,
        [Parameter(Mandatory = $true)] $MainContent,
        [Parameter(Mandatory = $true)] $MainContentScale,
        [Parameter(Mandatory = $true)] [scriptblock]$OnProfileReady,
        $Tweaks = $null,
        [string]$BackupFile = "",
        [string]$AppVersion = "3.1",
        [switch]$NoSplash,
        [int]$HoldEndMs = 1350,
        [int]$FadeDurationMs = 420
    )

    $overlay        = $Window.FindName("SplashOverlay")
    $lobeRed        = $Window.FindName("SplashLobeRed")
    $lobeBlue       = $Window.FindName("SplashLobeBlue")
    $pulseDot       = $Window.FindName("SplashPulseDot")
    $coreFlash      = $Window.FindName("SplashCoreFlash")
    $shockRing      = $Window.FindName("SplashShockRing")
    $sparkGroup     = $Window.FindName("SplashSparkGroup")
    $sparkDiag      = $Window.FindName("SplashSparkDiag")
    $sparkAxial     = $Window.FindName("SplashSparkAxial")
    $lobeRedScale   = $Window.FindName("SplashLobeRedScale")
    $lobeBlueScale  = $Window.FindName("SplashLobeBlueScale")
    $pulseDotScale  = $Window.FindName("SplashPulseDotScale")
    $coreFlashScale = $Window.FindName("SplashCoreFlashScale")
    $shockRingScale = $Window.FindName("SplashShockRingScale")
    $sparkScale     = $Window.FindName("SplashSparkScale")
    $logoScale      = $Window.FindName("SplashLogoGroupScale")
    $progressBar    = $Window.FindName("SplashProgressBar")
    $loadingLabel   = $Window.FindName("SplashLoadingLabel")

    if ($NoSplash) {
        $overlay.Visibility       = "Collapsed"
        $overlay.IsHitTestVisible = $false
        $MainContent.Opacity      = 1.0
        $MainContentScale.ScaleX  = 1.0
        $MainContentScale.ScaleY  = 1.0
        if ($Tweaks -and -not [string]::IsNullOrWhiteSpace($BackupFile)) {
            try { [void](Backup-AllTweaksBaseline -Tweaks $Tweaks -Path $BackupFile -AppVersion $AppVersion) } catch {}
        }
        $syncProfile = Get-SystemProfile
        & $OnProfileReady $syncProfile
        return $null
    }

    # Frozen brushes for smooth GPU-friendly 60+ FPS rendering
    $redBrush = New-Object System.Windows.Media.LinearGradientBrush
    $redBrush.StartPoint = New-Object System.Windows.Point(0, 0.5)
    $redBrush.EndPoint   = New-Object System.Windows.Point(1, 0.5)
    $redBrush.GradientStops.Add((New-Object System.Windows.Media.GradientStop ([System.Windows.Media.Color]::FromRgb(255, 255, 255)), 0.0)) | Out-Null
    $redBrush.GradientStops.Add((New-Object System.Windows.Media.GradientStop ([System.Windows.Media.Color]::FromRgb(244, 63, 94)), 1.0)) | Out-Null
    $redBrush.Freeze()
    $lobeRed.Fill = $redBrush

    $blueBrush = New-Object System.Windows.Media.LinearGradientBrush
    $blueBrush.StartPoint = New-Object System.Windows.Point(0, 0.5)
    $blueBrush.EndPoint   = New-Object System.Windows.Point(1, 0.5)
    $blueBrush.GradientStops.Add((New-Object System.Windows.Media.GradientStop ([System.Windows.Media.Color]::FromRgb(255, 255, 255)), 0.0)) | Out-Null
    $blueBrush.GradientStops.Add((New-Object System.Windows.Media.GradientStop ([System.Windows.Media.Color]::FromRgb(37, 99, 235)), 1.0)) | Out-Null
    $blueBrush.Freeze()
    $lobeBlue.Fill = $blueBrush

    $whiteBrush = New-Object System.Windows.Media.SolidColorBrush ([System.Windows.Media.Colors]::White)
    $whiteBrush.Freeze()
    $pulseDot.Fill    = $whiteBrush
    $shockRing.Stroke = $whiteBrush
    $sparkDiag.Fill   = $whiteBrush

    $sparkSoftBrush = New-Object System.Windows.Media.SolidColorBrush ([System.Windows.Media.Color]::FromArgb(215, 255, 255, 255))
    $sparkSoftBrush.Freeze()
    $sparkAxial.Fill = $sparkSoftBrush

    $flashBrush = New-Object System.Windows.Media.RadialGradientBrush
    $flashBrush.GradientStops.Add((New-Object System.Windows.Media.GradientStop ([System.Windows.Media.Color]::FromArgb(255, 255, 255, 255)), 0.0)) | Out-Null
    $flashBrush.GradientStops.Add((New-Object System.Windows.Media.GradientStop ([System.Windows.Media.Color]::FromArgb(245, 255, 255, 255)), 0.25)) | Out-Null
    $flashBrush.GradientStops.Add((New-Object System.Windows.Media.GradientStop ([System.Windows.Media.Color]::FromArgb(145, 255, 255, 255)), 0.55)) | Out-Null
    $flashBrush.GradientStops.Add((New-Object System.Windows.Media.GradientStop ([System.Windows.Media.Color]::FromArgb(0, 255, 255, 255)), 1.0)) | Out-Null
    $flashBrush.Freeze()
    $coreFlash.Fill = $flashBrush

    # Background runspace: hardware profiling + baseline backup snapshot during splash animation
    $profileScriptDef = ${function:Get-SystemProfile}.ToString()
    $rs = [runspacefactory]::CreateRunspace()
    $rs.Open()
    $ps = [powershell]::Create()
    $ps.Runspace = $rs

    if ($Tweaks -and -not [string]::IsNullOrWhiteSpace($BackupFile) -and (Get-Command -Name Backup-AllTweaksBaseline -ErrorAction SilentlyContinue)) {
        $backupFuncs = @(
            "Get-TachyonTweakHash",
            "New-EmptyBackupState",
            "Load-BackupState",
            "Save-BackupState",
            "Get-BackupItemCount",
            "Get-CurrentRegValue",
            "Get-CurrentServiceStart",
            "Get-CurrentPowerPlanGuid",
            "Get-CurrentHibernateState",
            "Get-CurrentFsutilSetting",
            "Get-CurrentBcdeditElement",
            "Backup-RegValue",
            "Backup-ServiceStart",
            "Backup-PowerPlan",
            "Backup-HibernateState",
            "Backup-FsutilSetting",
            "Backup-BcdeditElement",
            "Backup-AllTweaksBaseline"
        )
        $fnDefs = New-Object System.Text.StringBuilder
        [void]$fnDefs.AppendLine("function Get-SystemProfile { $profileScriptDef }")
        foreach ($fn in $backupFuncs) {
            $cmd = Get-Command -Name $fn -ErrorAction SilentlyContinue
            if ($cmd) {
                [void]$fnDefs.AppendLine("function $fn { $($cmd.Definition) }")
            }
        }
        $tweaksJson = $Tweaks | ConvertTo-Json -Depth 12
        [void]$ps.AddScript(@"
param([string]`$TweaksJsonParam, [string]`$BackupPathParam, [string]`$AppVerParam)
$($fnDefs.ToString())
`$script:BackupFile = `$BackupPathParam
`$script:BackupState = Load-BackupState -Path `$BackupPathParam
`$tweakItems = `$TweaksJsonParam | ConvertFrom-Json
`$prof = Get-SystemProfile
try { [void](Backup-AllTweaksBaseline -Tweaks `$tweakItems -Path `$BackupPathParam -AppVersion `$AppVerParam) } catch {}
return `$prof
"@)
        [void]$ps.AddParameter("TweaksJsonParam", $tweaksJson)
        [void]$ps.AddParameter("BackupPathParam", $BackupFile)
        [void]$ps.AddParameter("AppVerParam", $AppVersion)
    } else {
        [void]$ps.AddScript("function Get-SystemProfile { $profileScriptDef }; Get-SystemProfile")
    }
    $asyncHandle = $ps.BeginInvoke()

    $kt = { param([double]$ms) [System.Windows.Media.Animation.KeyTime]::FromTimeSpan([TimeSpan]::FromMilliseconds($ms)) }
    $cubicOut = New-Object System.Windows.Media.Animation.CubicEase
    $cubicOut.EasingMode = [System.Windows.Media.Animation.EasingMode]::EaseOut
    $cubicIn  = New-Object System.Windows.Media.Animation.CubicEase
    $cubicIn.EasingMode  = [System.Windows.Media.Animation.EasingMode]::EaseIn

    # Phase 1: Core charge dot
    $dotScaleAnim = New-Object System.Windows.Media.Animation.DoubleAnimationUsingKeyFrames
    [void]$dotScaleAnim.KeyFrames.Add((New-Object System.Windows.Media.Animation.DiscreteDoubleKeyFrame 0.0, (& $kt 0)))
    [void]$dotScaleAnim.KeyFrames.Add((New-Object System.Windows.Media.Animation.EasingDoubleKeyFrame 1.5, (& $kt 150), $cubicOut))
    [void]$dotScaleAnim.KeyFrames.Add((New-Object System.Windows.Media.Animation.EasingDoubleKeyFrame 0.2, (& $kt 320), $cubicIn))

    $dotOpacityAnim = New-Object System.Windows.Media.Animation.DoubleAnimationUsingKeyFrames
    [void]$dotOpacityAnim.KeyFrames.Add((New-Object System.Windows.Media.Animation.DiscreteDoubleKeyFrame 1.0, (& $kt 0)))
    [void]$dotOpacityAnim.KeyFrames.Add((New-Object System.Windows.Media.Animation.DiscreteDoubleKeyFrame 1.0, (& $kt 280)))
    [void]$dotOpacityAnim.KeyFrames.Add((New-Object System.Windows.Media.Animation.LinearDoubleKeyFrame 0.0, (& $kt 420)))

    # Phase 2: Prominent white explosion (radial flash + shockwave ring + 8-point starburst)
    $flashOpacityAnim = New-Object System.Windows.Media.Animation.DoubleAnimationUsingKeyFrames
    [void]$flashOpacityAnim.KeyFrames.Add((New-Object System.Windows.Media.Animation.DiscreteDoubleKeyFrame 0.0, (& $kt 0)))
    [void]$flashOpacityAnim.KeyFrames.Add((New-Object System.Windows.Media.Animation.DiscreteDoubleKeyFrame 1.0, (& $kt 160)))
    [void]$flashOpacityAnim.KeyFrames.Add((New-Object System.Windows.Media.Animation.EasingDoubleKeyFrame 0.85, (& $kt 310), $cubicOut))
    [void]$flashOpacityAnim.KeyFrames.Add((New-Object System.Windows.Media.Animation.EasingDoubleKeyFrame 0.0, (& $kt 760), $cubicOut))

    $flashScaleAnim = New-Object System.Windows.Media.Animation.DoubleAnimationUsingKeyFrames
    [void]$flashScaleAnim.KeyFrames.Add((New-Object System.Windows.Media.Animation.DiscreteDoubleKeyFrame 0.15, (& $kt 160)))
    [void]$flashScaleAnim.KeyFrames.Add((New-Object System.Windows.Media.Animation.EasingDoubleKeyFrame 1.25, (& $kt 560), $cubicOut))

    $ringScaleAnim = New-Object System.Windows.Media.Animation.DoubleAnimationUsingKeyFrames
    [void]$ringScaleAnim.KeyFrames.Add((New-Object System.Windows.Media.Animation.DiscreteDoubleKeyFrame 0.05, (& $kt 160)))
    [void]$ringScaleAnim.KeyFrames.Add((New-Object System.Windows.Media.Animation.EasingDoubleKeyFrame 1.45, (& $kt 620), $cubicOut))

    $ringOpacityAnim = New-Object System.Windows.Media.Animation.DoubleAnimationUsingKeyFrames
    [void]$ringOpacityAnim.KeyFrames.Add((New-Object System.Windows.Media.Animation.DiscreteDoubleKeyFrame 0.0, (& $kt 0)))
    [void]$ringOpacityAnim.KeyFrames.Add((New-Object System.Windows.Media.Animation.DiscreteDoubleKeyFrame 0.95, (& $kt 160)))
    [void]$ringOpacityAnim.KeyFrames.Add((New-Object System.Windows.Media.Animation.EasingDoubleKeyFrame 0.0, (& $kt 600), $cubicOut))

    $sparkScaleAnim = New-Object System.Windows.Media.Animation.DoubleAnimationUsingKeyFrames
    [void]$sparkScaleAnim.KeyFrames.Add((New-Object System.Windows.Media.Animation.DiscreteDoubleKeyFrame 0.0, (& $kt 0)))
    [void]$sparkScaleAnim.KeyFrames.Add((New-Object System.Windows.Media.Animation.DiscreteDoubleKeyFrame 0.1, (& $kt 160)))
    [void]$sparkScaleAnim.KeyFrames.Add((New-Object System.Windows.Media.Animation.EasingDoubleKeyFrame 1.35, (& $kt 340), $cubicOut))
    [void]$sparkScaleAnim.KeyFrames.Add((New-Object System.Windows.Media.Animation.EasingDoubleKeyFrame 0.4, (& $kt 580), $cubicIn))

    $sparkOpacityAnim = New-Object System.Windows.Media.Animation.DoubleAnimationUsingKeyFrames
    [void]$sparkOpacityAnim.KeyFrames.Add((New-Object System.Windows.Media.Animation.DiscreteDoubleKeyFrame 0.0, (& $kt 0)))
    [void]$sparkOpacityAnim.KeyFrames.Add((New-Object System.Windows.Media.Animation.DiscreteDoubleKeyFrame 1.0, (& $kt 160)))
    [void]$sparkOpacityAnim.KeyFrames.Add((New-Object System.Windows.Media.Animation.DiscreteDoubleKeyFrame 0.95, (& $kt 280)))
    [void]$sparkOpacityAnim.KeyFrames.Add((New-Object System.Windows.Media.Animation.EasingDoubleKeyFrame 0.0, (& $kt 560), $cubicOut))

    # Phase 3: Red & Blue lobes emerge strictly AFTER the white explosion peaks (begins 450ms)
    $lobeBurstAnim = New-Object System.Windows.Media.Animation.DoubleAnimation
    $lobeBurstAnim.From           = 0.0
    $lobeBurstAnim.To             = 1.0
    $lobeBurstAnim.BeginTime      = [TimeSpan]::FromMilliseconds(450)
    $lobeBurstAnim.Duration       = [System.Windows.Duration]::new([TimeSpan]::FromMilliseconds(600))
    $lobeBurstAnim.EasingFunction = $cubicOut
    $lobeBurstAnim.FillBehavior   = [System.Windows.Media.Animation.FillBehavior]::HoldEnd

    # Phase 4: Seamless cross-fade out of overlay + reveal of MainContent
    $logoOutAnim = New-Object System.Windows.Media.Animation.DoubleAnimation
    $logoOutAnim.From           = 1.0
    $logoOutAnim.To             = 1.08
    $logoOutAnim.Duration       = [System.Windows.Duration]::new([TimeSpan]::FromMilliseconds($FadeDurationMs))
    $logoOutAnim.EasingFunction = $cubicOut
    $logoOutAnim.FillBehavior   = [System.Windows.Media.Animation.FillBehavior]::HoldEnd

    $overlayFadeAnim = New-Object System.Windows.Media.Animation.DoubleAnimation
    $overlayFadeAnim.From         = 1.0
    $overlayFadeAnim.To           = 0.0
    $overlayFadeAnim.Duration     = [System.Windows.Duration]::new([TimeSpan]::FromMilliseconds($FadeDurationMs))
    $overlayFadeAnim.FillBehavior = [System.Windows.Media.Animation.FillBehavior]::HoldEnd

    $contentFadeAnim = New-Object System.Windows.Media.Animation.DoubleAnimation
    $contentFadeAnim.From           = 0.0
    $contentFadeAnim.To             = 1.0
    $contentFadeAnim.Duration       = [System.Windows.Duration]::new([TimeSpan]::FromMilliseconds($FadeDurationMs))
    $contentFadeAnim.EasingFunction = $cubicOut
    $contentFadeAnim.FillBehavior   = [System.Windows.Media.Animation.FillBehavior]::HoldEnd

    $contentScaleAnim = New-Object System.Windows.Media.Animation.DoubleAnimation
    $contentScaleAnim.From           = 0.97
    $contentScaleAnim.To             = 1.0
    $contentScaleAnim.Duration       = [System.Windows.Duration]::new([TimeSpan]::FromMilliseconds($FadeDurationMs))
    $contentScaleAnim.EasingFunction = $cubicOut
    $contentScaleAnim.FillBehavior   = [System.Windows.Media.Animation.FillBehavior]::HoldEnd

    $state = @{
        Profile          = $null
        JobDone          = $false
        ProfileApplied   = $false
        TransitionActive = $false
        Finished         = $false
        Disposed         = $false
    }

    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $timer = New-Object System.Windows.Threading.DispatcherTimer
    $timer.Interval = [TimeSpan]::FromMilliseconds(25)

    $cleanup = {
        if ($state.Disposed) { return }
        $state.Disposed = $true
        $timer.Stop()
        $sw.Stop()
        try { $ps.Dispose() } catch {}
        try { $rs.Close(); $rs.Dispose() } catch {}
    }.GetNewClosure()

    $startTransition = {
        if ($state.Finished -or $state.TransitionActive) { return }
        $state.TransitionActive = $true
        $logoScale.BeginAnimation([System.Windows.Media.ScaleTransform]::ScaleXProperty, $logoOutAnim)
        $logoScale.BeginAnimation([System.Windows.Media.ScaleTransform]::ScaleYProperty, $logoOutAnim)
        $overlay.BeginAnimation([System.Windows.UIElement]::OpacityProperty, $overlayFadeAnim)
        $MainContent.BeginAnimation([System.Windows.UIElement]::OpacityProperty, $contentFadeAnim)
        $MainContentScale.BeginAnimation([System.Windows.Media.ScaleTransform]::ScaleXProperty, $contentScaleAnim)
        $MainContentScale.BeginAnimation([System.Windows.Media.ScaleTransform]::ScaleYProperty, $contentScaleAnim)
    }.GetNewClosure()

    $finishOverlay = {
        if ($state.Finished) { return }
        $state.Finished           = $true
        $overlay.Visibility       = "Collapsed"
        $overlay.IsHitTestVisible = $false
        $overlay.BeginAnimation([System.Windows.UIElement]::OpacityProperty, $null)
        $MainContent.BeginAnimation([System.Windows.UIElement]::OpacityProperty, $null)
        $MainContentScale.BeginAnimation([System.Windows.Media.ScaleTransform]::ScaleXProperty, $null)
        $MainContentScale.BeginAnimation([System.Windows.Media.ScaleTransform]::ScaleYProperty, $null)
        $MainContent.Opacity     = 1.0
        $MainContentScale.ScaleX = 1.0
        $MainContentScale.ScaleY = 1.0
        if ($state.JobDone) {
            & $cleanup
        }
    }.GetNewClosure()

    $overlayFadeAnim.Add_Completed($finishOverlay)

    $timer.Add_Tick({
        if (-not $state.JobDone -and $asyncHandle.IsCompleted) {
            try {
                $state.Profile = $ps.EndInvoke($asyncHandle) | Select-Object -First 1
            } catch {
                $state.Profile = $null
            }
            if ($null -eq $state.Profile) {
                $state.Profile = Get-SystemProfile
            }
            $state.JobDone = $true
            if (-not [string]::IsNullOrWhiteSpace($BackupFile)) {
                try { $script:BackupState = Load-BackupState -Path $BackupFile } catch {}
            }
            if ($loadingLabel) { $loadingLabel.Text = "Ready" }
            if (-not $state.ProfileApplied) {
                $state.ProfileApplied = $true
                & $OnProfileReady $state.Profile
            }
        }

        # Smoothly advance tiny splash progress bar (caps at 88% until background job finishes)
        if ($progressBar -and -not $state.TransitionActive) {
            $elapsed = [double]$sw.ElapsedMilliseconds
            $targetRatio = [Math]::Min(0.88, ($elapsed / [Math]::Max(1.0, [double]$HoldEndMs)) * 0.92)
            if ($state.JobDone) {
                $targetRatio = [Math]::Min(1.0, ($elapsed / [Math]::Max(1.0, [double]$HoldEndMs)))
            }
            $progressBar.Width = [Math]::Round($targetRatio * 168.0, 1)
            if ($loadingLabel -and -not $state.JobDone) {
                if ($elapsed -lt 450)      { $loadingLabel.Text = "Scanning hardware..." }
                elseif ($elapsed -lt 1050) { $loadingLabel.Text = "Saving baseline backup..." }
                else                       { $loadingLabel.Text = "Finalizing profile..." }
            }
        }

        if (-not $state.TransitionActive -and $sw.ElapsedMilliseconds -ge $HoldEndMs -and $state.ProfileApplied) {
            if ($progressBar) { $progressBar.Width = 168.0 }
            & $startTransition
        }

        if ($state.Finished -and $state.JobDone) {
            & $cleanup
        }
    }.GetNewClosure())

    $skipHandler = {
        if ($state.Finished -or $state.TransitionActive) { return }
        if ($state.ProfileApplied) {
            & $startTransition
        } else {
            & $finishOverlay
        }
    }.GetNewClosure()

    $overlay.Add_MouseLeftButtonDown($skipHandler)
    $Window.Add_KeyDown({
        if (-not $state.Finished -and -not $state.TransitionActive) {
            & $skipHandler
        }
    }.GetNewClosure())

    $Window.Add_Closed({
        & $cleanup
    }.GetNewClosure())

    $Window.Add_Loaded({
        $sw.Restart()
        $pulseDotScale.BeginAnimation([System.Windows.Media.ScaleTransform]::ScaleXProperty, $dotScaleAnim)
        $pulseDotScale.BeginAnimation([System.Windows.Media.ScaleTransform]::ScaleYProperty, $dotScaleAnim)
        $pulseDot.BeginAnimation([System.Windows.UIElement]::OpacityProperty, $dotOpacityAnim)

        $coreFlash.BeginAnimation([System.Windows.UIElement]::OpacityProperty, $flashOpacityAnim)
        $coreFlashScale.BeginAnimation([System.Windows.Media.ScaleTransform]::ScaleXProperty, $flashScaleAnim)
        $coreFlashScale.BeginAnimation([System.Windows.Media.ScaleTransform]::ScaleYProperty, $flashScaleAnim)

        $shockRingScale.BeginAnimation([System.Windows.Media.ScaleTransform]::ScaleXProperty, $ringScaleAnim)
        $shockRingScale.BeginAnimation([System.Windows.Media.ScaleTransform]::ScaleYProperty, $ringScaleAnim)
        $shockRing.BeginAnimation([System.Windows.UIElement]::OpacityProperty, $ringOpacityAnim)

        $sparkScale.BeginAnimation([System.Windows.Media.ScaleTransform]::ScaleXProperty, $sparkScaleAnim)
        $sparkScale.BeginAnimation([System.Windows.Media.ScaleTransform]::ScaleYProperty, $sparkScaleAnim)
        $sparkGroup.BeginAnimation([System.Windows.UIElement]::OpacityProperty, $sparkOpacityAnim)

        $lobeRedScale.BeginAnimation([System.Windows.Media.ScaleTransform]::ScaleXProperty, $lobeBurstAnim)
        $lobeRedScale.BeginAnimation([System.Windows.Media.ScaleTransform]::ScaleYProperty, $lobeBurstAnim)
        $lobeBlueScale.BeginAnimation([System.Windows.Media.ScaleTransform]::ScaleXProperty, $lobeBurstAnim)
        $lobeBlueScale.BeginAnimation([System.Windows.Media.ScaleTransform]::ScaleYProperty, $lobeBurstAnim)

        $timer.Start()
    }.GetNewClosure())

    return $state
}
