#Requires -Version 5.1
<#
.SYNOPSIS
    Tachyon Optimizer v3.1 - Dark Tachyon WPF Main Window
.DESCRIPTION
    Pure presentation layer completely decoupled from declarative tweak definitions.
    Includes Dashboard & Smart Presets, Performance, Privacy, UI, Network, App Debloat,
    Maintenance & Fixes, and the built-in Tester Lab tab.
#>

function Show-TachyonMainWindow {
    param(
        [Parameter(Mandatory = $true)] $Profile,
        [Parameter(Mandatory = $true)] $Tweaks,
        [string]$Version = "v3.1",
        [string]$RepoRoot = ""
    )

    $brushConverter = New-Object System.Windows.Media.BrushConverter
    $brushCache = @{}
    $getBrush = {
        param([string]$Hex)
        if (-not $brushCache.ContainsKey($Hex)) {
            $b = $brushConverter.ConvertFromString($Hex)
            if ($b -and $b.CanFreeze) { $b.Freeze() }
            $brushCache[$Hex] = $b
        }
        return $brushCache[$Hex]
    }

    [xml]$xaml = @"
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
        xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="TACHYON OPTIMIZER $Version"
        Height="760" Width="1160"
        MinHeight="660" MinWidth="980"
        WindowStartupLocation="CenterScreen"
        Background="#090C12"
        Foreground="#E5E7EB"
        FontFamily="Segoe UI">

    <Window.Resources>
        <Style x:Key="NeonButton" TargetType="Button">
            <Setter Property="Background" Value="#7C3AED"/>
            <Setter Property="Foreground" Value="#FFFFFF"/>
            <Setter Property="BorderThickness" Value="0"/>
            <Setter Property="Padding" Value="14,9"/>
            <Setter Property="FontWeight" Value="SemiBold"/>
            <Setter Property="FontSize" Value="12.5"/>
            <Setter Property="Cursor" Value="Hand"/>
            <Setter Property="Template">
                <Setter.Value>
                    <ControlTemplate TargetType="Button">
                        <Border x:Name="border" Background="{TemplateBinding Background}" CornerRadius="6" Padding="{TemplateBinding Padding}">
                            <ContentPresenter HorizontalAlignment="Center" VerticalAlignment="Center"/>
                        </Border>
                        <ControlTemplate.Triggers>
                            <Trigger Property="IsMouseOver" Value="True">
                                <Setter TargetName="border" Property="Background" Value="#9333EA"/>
                            </Trigger>
                            <Trigger Property="IsPressed" Value="True">
                                <Setter TargetName="border" Property="Background" Value="#6D28D9"/>
                            </Trigger>
                        </ControlTemplate.Triggers>
                    </ControlTemplate>
                </Setter.Value>
            </Setter>
        </Style>

        <Style x:Key="OutlineButton" TargetType="Button">
            <Setter Property="Background" Value="#141926"/>
            <Setter Property="Foreground" Value="#38BDF8"/>
            <Setter Property="BorderBrush" Value="#253047"/>
            <Setter Property="BorderThickness" Value="1"/>
            <Setter Property="Padding" Value="12,8"/>
            <Setter Property="FontWeight" Value="SemiBold"/>
            <Setter Property="FontSize" Value="12"/>
            <Setter Property="Cursor" Value="Hand"/>
            <Setter Property="Template">
                <Setter.Value>
                    <ControlTemplate TargetType="Button">
                        <Border x:Name="border" Background="{TemplateBinding Background}" BorderBrush="{TemplateBinding BorderBrush}"
                                BorderThickness="{TemplateBinding BorderThickness}" CornerRadius="6" Padding="{TemplateBinding Padding}">
                            <ContentPresenter HorizontalAlignment="Center" VerticalAlignment="Center"/>
                        </Border>
                        <ControlTemplate.Triggers>
                            <Trigger Property="IsMouseOver" Value="True">
                                <Setter TargetName="border" Property="Background" Value="#1E273B"/>
                                <Setter TargetName="border" Property="BorderBrush" Value="#38BDF8"/>
                            </Trigger>
                        </ControlTemplate.Triggers>
                    </ControlTemplate>
                </Setter.Value>
            </Setter>
        </Style>

        <Style x:Key="DangerButton" TargetType="Button" BasedOn="{StaticResource OutlineButton}">
            <Setter Property="Foreground" Value="#F87171"/>
            <Setter Property="BorderBrush" Value="#4B2026"/>
        </Style>

        <Style x:Key="NavButton" TargetType="Button">
            <Setter Property="Background" Value="Transparent"/>
            <Setter Property="Foreground" Value="#9CA3AF"/>
            <Setter Property="BorderThickness" Value="0"/>
            <Setter Property="Padding" Value="14,11"/>
            <Setter Property="HorizontalContentAlignment" Value="Left"/>
            <Setter Property="FontSize" Value="13"/>
            <Setter Property="FontWeight" Value="SemiBold"/>
            <Setter Property="Cursor" Value="Hand"/>
            <Setter Property="Template">
                <Setter.Value>
                    <ControlTemplate TargetType="Button">
                        <Border x:Name="border" Background="{TemplateBinding Background}" CornerRadius="7" Margin="0,2" Padding="{TemplateBinding Padding}">
                            <ContentPresenter HorizontalAlignment="Left" VerticalAlignment="Center"/>
                        </Border>
                        <ControlTemplate.Triggers>
                            <Trigger Property="IsMouseOver" Value="True">
                                <Setter TargetName="border" Property="Background" Value="#171E2E"/>
                                <Setter Property="Foreground" Value="#F3F4F6"/>
                            </Trigger>
                        </ControlTemplate.Triggers>
                    </ControlTemplate>
                </Setter.Value>
            </Setter>
        </Style>

        <Style x:Key="TachyonCard" TargetType="Border">
            <Setter Property="Background" Value="#111622"/>
            <Setter Property="BorderBrush" Value="#1F293D"/>
            <Setter Property="BorderThickness" Value="1"/>
            <Setter Property="CornerRadius" Value="8"/>
            <Setter Property="Padding" Value="14"/>
        </Style>
    </Window.Resources>

    <Grid>
        <Grid.ColumnDefinitions>
            <ColumnDefinition Width="236"/>
            <ColumnDefinition Width="*"/>
        </Grid.ColumnDefinitions>

        <!-- LEFT SIDEBAR -->
        <Border Grid.Column="0" Background="#0D111A" BorderBrush="#1C2436" BorderThickness="0,0,1,0" Padding="14,18">
            <DockPanel>
                <StackPanel DockPanel.Dock="Top" Margin="4,0,0,22">
                    <TextBlock Text="TACHYON" FontSize="24" FontWeight="Black" Foreground="#A855F7"/>
                    <TextBlock Text="OPTIMIZER  $Version" FontSize="11" FontWeight="Bold" Foreground="#06B6D4" Margin="1,1,0,0"/>
                    <Border Height="2" Margin="0,12,0,0">
                        <Border.Background>
                            <LinearGradientBrush StartPoint="0,0" EndPoint="1,0">
                                <GradientStop Color="#A855F7" Offset="0"/>
                                <GradientStop Color="#06B6D4" Offset="1"/>
                            </LinearGradientBrush>
                        </Border.Background>
                    </Border>
                </StackPanel>

                <StackPanel DockPanel.Dock="Bottom" Margin="4,10,0,0">
                    <Border Background="#121826" BorderBrush="#1F293D" BorderThickness="1" CornerRadius="6" Padding="10,8" Margin="0,0,0,10">
                        <StackPanel>
                            <TextBlock Text="ADAPTIVE PROFILE" FontSize="9.5" FontWeight="Bold" Foreground="#6B7280"/>
                            <TextBlock x:Name="TxtSideProfile" Text="Detecting..." FontSize="11" Foreground="#38BDF8" Margin="0,3,0,0" TextWrapping="Wrap"/>
                        </StackPanel>
                    </Border>
                    <TextBlock Text="Open Source • MIT License" FontSize="10.5" Foreground="#6B7280" HorizontalAlignment="Center"/>
                </StackPanel>

                <StackPanel>
                    <Button x:Name="NavDashboard"   Content="  Dashboard &amp; Presets" Style="{StaticResource NavButton}" Background="#1B2235" Foreground="#FFFFFF"/>
                    <Button x:Name="NavPerformance" Content="  Performance &amp; Power"  Style="{StaticResource NavButton}"/>
                    <Button x:Name="NavPrivacy"     Content="  Privacy &amp; Telemetry"  Style="{StaticResource NavButton}"/>
                    <Button x:Name="NavUI"          Content="  UI &amp; Explorer"        Style="{StaticResource NavButton}"/>
                    <Button x:Name="NavNetwork"     Content="  Network &amp; Latency"    Style="{StaticResource NavButton}"/>
                    <Button x:Name="NavDebloat"     Content="  App Debloat"              Style="{StaticResource NavButton}"/>
                    <Button x:Name="NavFixes"       Content="  Maintenance &amp; Fixes"  Style="{StaticResource NavButton}"/>
                    <Button x:Name="NavTester"      Content="  Tester Lab"               Style="{StaticResource NavButton}"/>
                </StackPanel>
            </DockPanel>
        </Border>

        <!-- MAIN AREA -->
        <Grid Grid.Column="1" Margin="20,16,20,14">
            <Grid.RowDefinitions>
                <RowDefinition Height="Auto"/>
                <RowDefinition Height="*"/>
                <RowDefinition Height="Auto"/>
            </Grid.RowDefinitions>

            <!-- Top Action Bar -->
            <Border Grid.Row="0" Style="{StaticResource TachyonCard}" Padding="16,12" Margin="0,0,0,14">
                <DockPanel>
                    <StackPanel DockPanel.Dock="Right" Orientation="Horizontal">
                        <Button x:Name="BtnRestorePoint" Content="Restore Point" Style="{StaticResource OutlineButton}" Margin="0,0,8,0"/>
                        <Button x:Name="BtnRevert"       Content="Revert Backup" Style="{StaticResource DangerButton}" Margin="0,0,8,0"/>
                        <Button x:Name="BtnApply"        Content="APPLY SELECTED" Style="{StaticResource NeonButton}"/>
                    </StackPanel>
                    <StackPanel VerticalAlignment="Center">
                        <TextBlock x:Name="TxtPageTitle" Text="Dashboard &amp; Smart Presets" FontSize="18" FontWeight="Bold" Foreground="#F9FAFB"/>
                        <TextBlock x:Name="TxtPageSub" Text="Hardware-aware profile ready. Select tweaks or pick a preset below." FontSize="12" Foreground="#9CA3AF" Margin="0,2,0,0"/>
                    </StackPanel>
                </DockPanel>
            </Border>

            <!-- Content Pages -->
            <ScrollViewer Grid.Row="1" VerticalScrollBarVisibility="Auto" Padding="0,0,6,0">
                <StackPanel>
                    <!-- PAGE: DASHBOARD -->
                    <StackPanel x:Name="PageDashboard" Visibility="Visible">
                        <UniformGrid Columns="3" Margin="0,0,0,14">
                            <Border Style="{StaticResource TachyonCard}" Margin="0,0,8,8">
                                <StackPanel>
                                    <TextBlock Text="OPERATING SYSTEM" FontSize="10" FontWeight="Bold" Foreground="#6B7280"/>
                                    <TextBlock x:Name="CardOS" Text="..." FontSize="15" FontWeight="Bold" Foreground="#F3F4F6" Margin="0,4,0,0"/>
                                    <TextBlock x:Name="CardChassis" Text="..." FontSize="11.5" Foreground="#38BDF8" Margin="0,2,0,0"/>
                                </StackPanel>
                            </Border>
                            <Border Style="{StaticResource TachyonCard}" Margin="4,0,4,8">
                                <StackPanel>
                                    <TextBlock Text="PROCESSOR (CPU)" FontSize="10" FontWeight="Bold" Foreground="#6B7280"/>
                                    <TextBlock x:Name="CardCPU" Text="..." FontSize="13.5" FontWeight="Bold" Foreground="#F3F4F6" Margin="0,4,0,0" TextTrimming="CharacterEllipsis"/>
                                    <TextBlock x:Name="CardCPUMeta" Text="..." FontSize="11.5" Foreground="#A855F7" Margin="0,2,0,0"/>
                                </StackPanel>
                            </Border>
                            <Border Style="{StaticResource TachyonCard}" Margin="8,0,0,8">
                                <StackPanel>
                                    <TextBlock Text="GRAPHICS (GPU)" FontSize="10" FontWeight="Bold" Foreground="#6B7280"/>
                                    <TextBlock x:Name="CardGPU" Text="..." FontSize="13.5" FontWeight="Bold" Foreground="#F3F4F6" Margin="0,4,0,0" TextTrimming="CharacterEllipsis"/>
                                    <TextBlock x:Name="CardGPUMeta" Text="..." FontSize="11.5" Foreground="#22C55E" Margin="0,2,0,0"/>
                                </StackPanel>
                            </Border>
                            <Border Style="{StaticResource TachyonCard}" Margin="0,0,8,0">
                                <StackPanel>
                                    <TextBlock Text="MEMORY (RAM)" FontSize="10" FontWeight="Bold" Foreground="#6B7280"/>
                                    <TextBlock x:Name="CardRAM" Text="..." FontSize="15" FontWeight="Bold" Foreground="#F3F4F6" Margin="0,4,0,0"/>
                                    <TextBlock x:Name="CardRAMMeta" Text="..." FontSize="11.5" Foreground="#9CA3AF" Margin="0,2,0,0"/>
                                </StackPanel>
                            </Border>
                            <Border Style="{StaticResource TachyonCard}" Margin="4,0,4,0">
                                <StackPanel>
                                    <TextBlock Text="OS DRIVE (C:)" FontSize="10" FontWeight="Bold" Foreground="#6B7280"/>
                                    <TextBlock x:Name="CardDrive" Text="..." FontSize="15" FontWeight="Bold" Foreground="#F3F4F6" Margin="0,4,0,0"/>
                                    <TextBlock x:Name="CardDriveMeta" Text="..." FontSize="11.5" Foreground="#9CA3AF" Margin="0,2,0,0"/>
                                </StackPanel>
                            </Border>
                            <Border Style="{StaticResource TachyonCard}" Margin="8,0,0,0">
                                <StackPanel>
                                    <TextBlock Text="BACKUP STATUS" FontSize="10" FontWeight="Bold" Foreground="#6B7280"/>
                                    <TextBlock x:Name="CardBackup" Text="No backup yet" FontSize="14" FontWeight="Bold" Foreground="#FBBF24" Margin="0,4,0,0"/>
                                    <TextBlock Text="Auto-saved on Apply" FontSize="11.5" Foreground="#9CA3AF" Margin="0,2,0,0"/>
                                </StackPanel>
                            </Border>
                        </UniformGrid>

                        <TextBlock Text="QUICK PRESETS" FontSize="11" FontWeight="Bold" Foreground="#9CA3AF" Margin="2,8,0,8"/>
                        <UniformGrid Columns="3">
                            <Border Style="{StaticResource TachyonCard}" Margin="0,0,8,0">
                                <StackPanel>
                                    <TextBlock Text="Adaptive Auto-Profile" FontSize="14.5" FontWeight="Bold" Foreground="#38BDF8"/>
                                    <TextBlock Text="Automatically selects safe tweaks matched to your Desktop/Laptop, SSD/HDD, RAM, and GPU." FontSize="11.5" Foreground="#9CA3AF" TextWrapping="Wrap" Margin="0,6,0,12"/>
                                    <Button x:Name="PresetAuto" Content="Load Auto-Profile" Style="{StaticResource OutlineButton}"/>
                                </StackPanel>
                            </Border>
                            <Border Style="{StaticResource TachyonCard}" Margin="4,0,4,0">
                                <StackPanel>
                                    <TextBlock Text="Competitive Gaming" FontSize="14.5" FontWeight="Bold" Foreground="#A855F7"/>
                                    <TextBlock Text="Enables GameDVR off, HAGS, Instant Menus, Accessibility off, Privacy cleanup, and Adapter Power Saving off." FontSize="11.5" Foreground="#9CA3AF" TextWrapping="Wrap" Margin="0,6,0,12"/>
                                    <Button x:Name="PresetGaming" Content="Load Gaming Preset" Style="{StaticResource NeonButton}"/>
                                </StackPanel>
                            </Border>
                            <Border Style="{StaticResource TachyonCard}" Margin="8,0,0,0">
                                <StackPanel>
                                    <TextBlock Text="Minimal / Safe" FontSize="14.5" FontWeight="Bold" Foreground="#22C55E"/>
                                    <TextBlock Text="Lightest touch: Telemetry, Web Search off, Delivery Optimization, Driver Block, and Instant Menus only." FontSize="11.5" Foreground="#9CA3AF" TextWrapping="Wrap" Margin="0,6,0,12"/>
                                    <Button x:Name="PresetMinimal" Content="Load Minimal Preset" Style="{StaticResource OutlineButton}"/>
                                </StackPanel>
                            </Border>
                        </UniformGrid>

                        <Border Style="{StaticResource TachyonCard}" Margin="0,12,0,0">
                            <DockPanel>
                                <Button x:Name="BtnRefreshBadges" DockPanel.Dock="Right" Content="Refresh Status Badges" Style="{StaticResource OutlineButton}"/>
                                <StackPanel VerticalAlignment="Center">
                                    <TextBlock Text="Data-Driven Tweak Engine" FontSize="13.5" FontWeight="Bold" Foreground="#F3F4F6"/>
                                    <TextBlock x:Name="TxtTweakCount" Text="Loaded tweaks from declarative JSON definitions." FontSize="11.5" Foreground="#9CA3AF" Margin="0,2,0,0"/>
                                </StackPanel>
                            </DockPanel>
                        </Border>
                    </StackPanel>

                    <!-- PAGE: PERFORMANCE -->
                    <StackPanel x:Name="PagePerformance" Visibility="Collapsed"/>
                    <!-- PAGE: PRIVACY -->
                    <StackPanel x:Name="PagePrivacy" Visibility="Collapsed"/>
                    <!-- PAGE: UI -->
                    <StackPanel x:Name="PageUI" Visibility="Collapsed"/>
                    <!-- PAGE: NETWORK -->
                    <StackPanel x:Name="PageNetwork" Visibility="Collapsed">
                        <StackPanel x:Name="NetworkTweaksHost"/>
                        <Border Style="{StaticResource TachyonCard}" Margin="0,10,0,0">
                            <DockPanel>
                                <Button x:Name="BtnNetReset" DockPanel.Dock="Right" Content="Run Network Reset" Style="{StaticResource DangerButton}"/>
                                <StackPanel VerticalAlignment="Center">
                                    <TextBlock Text="Full Network Stack Reset (TCP/IP, Winsock, DNS)" FontSize="13.5" FontWeight="Bold" Foreground="#F3F4F6"/>
                                    <TextBlock Text="Briefly disconnects your internet to reset networking. Best used for troubleshooting." FontSize="11.5" Foreground="#9CA3AF" Margin="0,2,0,0"/>
                                </StackPanel>
                            </DockPanel>
                        </Border>
                    </StackPanel>

                    <!-- PAGE: DEBLOAT -->
                    <StackPanel x:Name="PageDebloat" Visibility="Collapsed">
                        <Border Style="{StaticResource TachyonCard}" Margin="0,0,0,12">
                            <StackPanel>
                                <TextBlock Text="Optional Windows App Debloat" FontSize="14.5" FontWeight="Bold" Foreground="#F3F4F6"/>
                                <TextBlock Text="Removes common preinstalled bloatware in one fast PowerShell pass. Keeps Snipping Tool, Camera, Alarms, Sticky Notes, and Media Player." FontSize="12" Foreground="#9CA3AF" TextWrapping="Wrap" Margin="0,4,0,12"/>
                                <CheckBox x:Name="ChkRemovePhone" Content="Also remove Phone Link (Microsoft.YourPhone)" Foreground="#E5E7EB" FontSize="12.5" Margin="0,0,0,14"/>
                                <Button x:Name="BtnRunDebloat" Content="Remove Selected Bloat Apps" Style="{StaticResource NeonButton}" Width="220" HorizontalAlignment="Left"/>
                            </StackPanel>
                        </Border>
                    </StackPanel>

                    <!-- PAGE: MAINTENANCE & FIXES -->
                    <StackPanel x:Name="PageFixes" Visibility="Collapsed">
                        <UniformGrid Columns="2">
                            <Border Style="{StaticResource TachyonCard}" Margin="0,0,6,10">
                                <StackPanel>
                                    <TextBlock Text="Clean Temporary Files" FontSize="14" FontWeight="Bold" Foreground="#F3F4F6"/>
                                    <TextBlock Text="Deletes unlocked files inside %TEMP% and C:\Windows\Temp." FontSize="11.5" Foreground="#9CA3AF" TextWrapping="Wrap" Margin="0,4,0,12"/>
                                    <Button x:Name="BtnCleanTemp" Content="Clean Temp Files" Style="{StaticResource OutlineButton}" HorizontalAlignment="Left"/>
                                </StackPanel>
                            </Border>
                            <Border Style="{StaticResource TachyonCard}" Margin="6,0,0,10">
                                <StackPanel>
                                    <TextBlock Text="System File Checker (SFC)" FontSize="14" FontWeight="Bold" Foreground="#F3F4F6"/>
                                    <TextBlock Text="Scans and repairs corrupted Windows system files (opens a console window)." FontSize="11.5" Foreground="#9CA3AF" TextWrapping="Wrap" Margin="0,4,0,12"/>
                                    <Button x:Name="BtnSFC" Content="Run sfc /scannow" Style="{StaticResource OutlineButton}" HorizontalAlignment="Left"/>
                                </StackPanel>
                            </Border>
                            <Border Style="{StaticResource TachyonCard}" Margin="0,0,6,0">
                                <StackPanel>
                                    <TextBlock Text="DISM Component Repair" FontSize="14" FontWeight="Bold" Foreground="#F3F4F6"/>
                                    <TextBlock Text="Repairs the Windows system image using DISM /RestoreHealth." FontSize="11.5" Foreground="#9CA3AF" TextWrapping="Wrap" Margin="0,4,0,12"/>
                                    <Button x:Name="BtnDISM" Content="Run DISM Repair" Style="{StaticResource OutlineButton}" HorizontalAlignment="Left"/>
                                </StackPanel>
                            </Border>
                            <Border Style="{StaticResource TachyonCard}" Margin="6,0,0,0">
                                <StackPanel>
                                    <TextBlock Text="Open Backup Folder" FontSize="14" FontWeight="Bold" Foreground="#F3F4F6"/>
                                    <TextBlock Text="Inspect backup_state.json, tachyon.log, and exported reports in ProgramData." FontSize="11.5" Foreground="#9CA3AF" TextWrapping="Wrap" Margin="0,4,0,12"/>
                                    <Button x:Name="BtnOpenDir" Content="Open Folder" Style="{StaticResource OutlineButton}" HorizontalAlignment="Left"/>
                                </StackPanel>
                            </Border>
                        </UniformGrid>
                    </StackPanel>

                    <!-- PAGE: TESTER LAB -->
                    <StackPanel x:Name="PageTester" Visibility="Collapsed">
                        <UniformGrid Columns="2" Margin="0,0,0,10">
                            <Border Style="{StaticResource TachyonCard}" Margin="0,0,6,8">
                                <StackPanel>
                                    <TextBlock Text="1. Dry Run Simulation" FontSize="14" FontWeight="Bold" Foreground="#38BDF8"/>
                                    <TextBlock Text="Evaluates every tweak against your hardware profile without modifying Windows." FontSize="11.5" Foreground="#9CA3AF" TextWrapping="Wrap" Margin="0,4,0,10"/>
                                    <Button x:Name="BtnDryRun" Content="Run Dry Run" Style="{StaticResource OutlineButton}" HorizontalAlignment="Left"/>
                                </StackPanel>
                            </Border>
                            <Border Style="{StaticResource TachyonCard}" Margin="6,0,0,8">
                                <StackPanel>
                                    <TextBlock Text="2. Round-Trip Revert Test" FontSize="14" FontWeight="Bold" Foreground="#A855F7"/>
                                    <TextBlock Text="Tests checked tweaks: backup -> apply -> verify -> revert from backup_state.json -> verify original state." FontSize="11.5" Foreground="#9CA3AF" TextWrapping="Wrap" Margin="0,4,0,10"/>
                                    <Button x:Name="BtnRoundTrip" Content="Run Round-Trip Test" Style="{StaticResource NeonButton}" HorizontalAlignment="Left"/>
                                </StackPanel>
                            </Border>
                            <Border Style="{StaticResource TachyonCard}" Margin="0,0,6,0">
                                <StackPanel>
                                    <TextBlock Text="3. Export Anonymized Report" FontSize="14" FontWeight="Bold" Foreground="#22C55E"/>
                                    <TextBlock Text="Saves tachyon-test-report.json and copies Discord-ready Markdown to clipboard (strips usernames, hostnames, serials)." FontSize="11.5" Foreground="#9CA3AF" TextWrapping="Wrap" Margin="0,4,0,10"/>
                                    <Button x:Name="BtnExportReport" Content="Export &amp; Copy Report" Style="{StaticResource OutlineButton}" HorizontalAlignment="Left"/>
                                </StackPanel>
                            </Border>
                            <Border Style="{StaticResource TachyonCard}" Margin="6,0,0,0">
                                <StackPanel>
                                    <TextBlock Text="4. Windows Sandbox Generator" FontSize="14" FontWeight="Bold" Foreground="#FBBF24"/>
                                    <TextBlock Text="Creates a ready-to-launch .wsb config for safe smoke testing of non-kernel tweaks." FontSize="11.5" Foreground="#9CA3AF" TextWrapping="Wrap" Margin="0,4,0,10"/>
                                    <Button x:Name="BtnGenSandbox" Content="Generate .wsb Config" Style="{StaticResource OutlineButton}" HorizontalAlignment="Left"/>
                                </StackPanel>
                            </Border>
                        </UniformGrid>

                        <Border Style="{StaticResource TachyonCard}">
                            <StackPanel>
                                <DockPanel Margin="0,0,0,8">
                                    <TextBlock DockPanel.Dock="Left" Text="TESTER CONSOLE OUTPUT" FontSize="10.5" FontWeight="Bold" Foreground="#06B6D4" VerticalAlignment="Center"/>
                                    <Button x:Name="BtnClearTesterLog" DockPanel.Dock="Right" Content="Clear" Style="{StaticResource OutlineButton}" Padding="10,4" FontSize="11"/>
                                </DockPanel>
                                <TextBox x:Name="TxtTesterLog"
                                         Background="#090C12"
                                         Foreground="#E5E7EB"
                                         BorderBrush="#1F293D"
                                         BorderThickness="1"
                                         FontFamily="Consolas"
                                         FontSize="11.5"
                                         IsReadOnly="True"
                                         TextWrapping="Wrap"
                                         VerticalScrollBarVisibility="Auto"
                                         AcceptsReturn="True"
                                         Height="240"
                                         Padding="10"
                                         Text="Ready. Run Dry Run to simulate tweaks or select tweaks and run Round-Trip Test."/>
                            </StackPanel>
                        </Border>
                    </StackPanel>
                </StackPanel>
            </ScrollViewer>

            <!-- Bottom Status Bar -->
            <Border Grid.Row="2" Background="#0D111A" BorderBrush="#1F293D" BorderThickness="1" CornerRadius="6" Padding="10,8" Margin="0,12,0,0">
                <DockPanel>
                    <TextBlock DockPanel.Dock="Left" Text="STATUS" FontSize="10" FontWeight="Bold" Foreground="#06B6D4" VerticalAlignment="Center" Margin="0,0,10,0"/>
                    <TextBlock x:Name="TxtStatus" Text="Ready. Review tweaks or apply a preset." FontSize="12" Foreground="#D1D5DB" VerticalAlignment="Center" TextTrimming="CharacterEllipsis"/>
                </DockPanel>
            </Border>
        </Grid>
    </Grid>
</Window>
"@

    $reader = New-Object System.Xml.XmlNodeReader $xaml
    $Window = [Windows.Markup.XamlReader]::Load($reader)

    $NavButtons = @{
        Dashboard   = $Window.FindName("NavDashboard")
        Performance = $Window.FindName("NavPerformance")
        Privacy     = $Window.FindName("NavPrivacy")
        UI          = $Window.FindName("NavUI")
        Network     = $Window.FindName("NavNetwork")
        Debloat     = $Window.FindName("NavDebloat")
        Fixes       = $Window.FindName("NavFixes")
        Tester      = $Window.FindName("NavTester")
    }
    $Pages = @{
        Dashboard   = $Window.FindName("PageDashboard")
        Performance = $Window.FindName("PagePerformance")
        Privacy     = $Window.FindName("PagePrivacy")
        UI          = $Window.FindName("PageUI")
        Network     = $Window.FindName("PageNetwork")
        Debloat     = $Window.FindName("PageDebloat")
        Fixes       = $Window.FindName("PageFixes")
        Tester      = $Window.FindName("PageTester")
    }

    $TxtPageTitle = $Window.FindName("TxtPageTitle")
    $TxtPageSub   = $Window.FindName("TxtPageSub")
    $TxtStatus    = $Window.FindName("TxtStatus")
    $TxtTesterLog = $Window.FindName("TxtTesterLog")

    $script:LastDryRun    = @()
    $script:LastRoundTrip = @()

    $setStatus = {
        param([string]$Msg, [string]$Color = "#D1D5DB")
        $TxtStatus.Text = $Msg
        $TxtStatus.Foreground = (& $getBrush $Color)
        $timestamp = (Get-Date).ToString("yyyy-MM-dd HH:mm:ss")
        Initialize-TachyonPaths
        Add-Content -LiteralPath $script:LogFile -Value "[$timestamp] $Msg" -ErrorAction SilentlyContinue
    }

    # Populate Profile Cards
    $Window.FindName("CardOS").Text         = "$($Profile.OSName) (Build $($Profile.OSBuild))"
    $Window.FindName("CardChassis").Text    = "$($Profile.Chassis) detected"
    $Window.FindName("CardCPU").Text        = $Profile.CPUName
    $Window.FindName("CardCPUMeta").Text    = "$($Profile.CPUVendor) • $($Profile.CPUCores) cores"
    $Window.FindName("CardGPU").Text        = $Profile.GPUName
    $Window.FindName("CardGPUMeta").Text    = "Vendor: $($Profile.GPUVendor)"
    $Window.FindName("CardRAM").Text        = "$($Profile.RamGB) GB"
    $Window.FindName("CardRAMMeta").Text    = if ($Profile.IsLowRam) { "Low RAM profile" } else { "High/Standard RAM" }
    $Window.FindName("CardDrive").Text      = $Profile.DriveType
    $Window.FindName("CardDriveMeta").Text  = if ($Profile.IsSSD) { "SSD tweaks available" } else { "HDD-safe defaults" }
    $Window.FindName("TxtSideProfile").Text = "$($Profile.OSName) • $($Profile.Chassis)`n$($Profile.DriveType) • $($Profile.RamGB)GB • $($Profile.GPUVendor)"
    $Window.FindName("TxtTweakCount").Text  = "Loaded $(@($Tweaks).Count) declarative tweaks across Performance, Privacy, UI, and Network."

    $updateBackupCard = {
        $count = Get-BackupItemCount
        $card  = $Window.FindName("CardBackup")
        if ($count -gt 0) {
            $card.Text = "$count items saved"
            $card.Foreground = (& $getBrush "#22C55E")
        } else {
            $card.Text = "No backup yet"
            $card.Foreground = (& $getBrush "#FBBF24")
        }
    }
    & $updateBackupCard

    # Build Tweak Checkboxes + Live Badges
    $Checkboxes   = @{}
    $BadgeWidgets = @{}
    $CategoryContainers = @{
        Performance = $Window.FindName("PagePerformance")
        Privacy     = $Window.FindName("PagePrivacy")
        UI          = $Window.FindName("PageUI")
        Network     = $Window.FindName("NetworkTweaksHost")
    }

    foreach ($t in @($Tweaks)) {
        if (-not $CategoryContainers.ContainsKey([string]$t.category)) { continue }

        $elig  = Get-TweakEligibility -Tweak $t -Profile $Profile
        $badge = Get-TweakStatusBadge -Tweak $t -Profile $Profile

        $border = New-Object System.Windows.Controls.Border
        $border.Background = (& $getBrush "#111622")
        $border.BorderBrush = (& $getBrush "#1F293D")
        $border.BorderThickness = New-Object System.Windows.Thickness(1)
        $border.CornerRadius = New-Object System.Windows.CornerRadius(7)
        $border.Padding = New-Object System.Windows.Thickness(12, 10, 12, 10)
        $border.Margin = New-Object System.Windows.Thickness(0, 0, 0, 7)

        $dock = New-Object System.Windows.Controls.DockPanel

        $badgeBorder = New-Object System.Windows.Controls.Border
        $badgeBorder.Background = (& $getBrush $badge.Bg)
        $badgeBorder.CornerRadius = New-Object System.Windows.CornerRadius(4)
        $badgeBorder.Padding = New-Object System.Windows.Thickness(8, 3, 8, 3)
        $badgeBorder.VerticalAlignment = "Center"
        $badgeBorder.Margin = New-Object System.Windows.Thickness(10, 0, 0, 0)
        [System.Windows.Controls.DockPanel]::SetDock($badgeBorder, "Right")

        $badgeTxt = New-Object System.Windows.Controls.TextBlock
        $badgeTxt.Text = $badge.Text
        $badgeTxt.FontSize = 9.5
        $badgeTxt.FontWeight = "Bold"
        $badgeTxt.Foreground = (& $getBrush $badge.Fg)
        $badgeBorder.Child = $badgeTxt
        $dock.Children.Add($badgeBorder) | Out-Null

        $chk = New-Object System.Windows.Controls.CheckBox
        $chk.IsChecked = [bool]$elig.Default
        $chk.IsEnabled = [bool]$elig.Eligible
        $chk.VerticalAlignment = "Center"
        $chk.Margin = New-Object System.Windows.Thickness(0, 0, 12, 0)

        $textStack = New-Object System.Windows.Controls.StackPanel
        $title = New-Object System.Windows.Controls.TextBlock
        $title.Text = [string]$t.title
        $title.FontSize = 13
        $title.FontWeight = "SemiBold"
        $title.Foreground = (& $getBrush "#F3F4F6")

        $desc = New-Object System.Windows.Controls.TextBlock
        $desc.Text = [string]$t.description
        $desc.FontSize = 11.2
        $desc.Foreground = (& $getBrush "#9CA3AF")
        $desc.TextWrapping = "Wrap"
        $desc.Margin = New-Object System.Windows.Thickness(0, 2, 0, 0)

        $textStack.Children.Add($title) | Out-Null
        $textStack.Children.Add($desc) | Out-Null
        $chk.Content = $textStack
        $dock.Children.Add($chk) | Out-Null

        $border.Child = $dock
        $CategoryContainers[[string]$t.category].Children.Add($border) | Out-Null

        $Checkboxes[[string]$t.id]   = $chk
        $BadgeWidgets[[string]$t.id] = @{ Border = $badgeBorder; Text = $badgeTxt }
    }

    $refreshBadges = {
        foreach ($t in @($Tweaks)) {
            $id = [string]$t.id
            if (-not $BadgeWidgets.ContainsKey($id)) { continue }
            $info = Get-TweakStatusBadge -Tweak $t -Profile $Profile
            $BadgeWidgets[$id].Border.Background = (& $getBrush $info.Bg)
            $BadgeWidgets[$id].Text.Text         = $info.Text
            $BadgeWidgets[$id].Text.Foreground   = (& $getBrush $info.Fg)
        }
    }

    # Navigation
    $PageMeta = @{
        Dashboard   = @("Dashboard & Smart Presets", "Hardware-aware profile ready. Pick a preset or browse categories.")
        Performance = @("Performance & Power", "CPU scheduling, GPU HAGS, GameDVR, timers, and adaptive storage tweaks.")
        Privacy     = @("Privacy & Telemetry", "Block ads, web search lag, P2P updates, and unwanted driver overwrites.")
        UI          = @("UI & Explorer", "Snappier menus, gaming accessibility fixes, and Explorer polish.")
        Network     = @("Network & Latency", "Adapter power saving tweaks (no disconnect) plus optional network reset.")
        Debloat     = @("App Debloat", "Batch remove preinstalled bloatware while keeping essential Windows apps.")
        Fixes       = @("Maintenance & Fixes", "Temp cleanup, SFC/DISM repairs, and backup inspection.")
        Tester      = @("Tester Lab", "Dry-Run simulation, Round-Trip revert verification, anonymized reports, and Sandbox configs.")
    }

    $showPage = {
        param([string]$Name)
        foreach ($k in $Pages.Keys) {
            $Pages[$k].Visibility = if ($k -eq $Name) { "Visible" } else { "Collapsed" }
            $NavButtons[$k].Background = if ($k -eq $Name) { (& $getBrush "#1B2235") } else { (& $getBrush "Transparent") }
            $NavButtons[$k].Foreground = if ($k -eq $Name) { (& $getBrush "#FFFFFF") } else { (& $getBrush "#9CA3AF") }
        }
        $TxtPageTitle.Text = $PageMeta[$Name][0]
        $TxtPageSub.Text   = $PageMeta[$Name][1]
    }

    foreach ($k in $NavButtons.Keys) {
        $keyCopy = $k
        $NavButtons[$k].Add_Click({ & $showPage -Name $keyCopy }.GetNewClosure())
    }

    # Presets
    $Window.FindName("PresetAuto").Add_Click({
        foreach ($t in @($Tweaks)) {
            $elig = Get-TweakEligibility -Tweak $t -Profile $Profile
            $Checkboxes[[string]$t.id].IsChecked = [bool]$elig.Default
        }
        & $setStatus "Loaded Adaptive Auto-Profile for your $($Profile.Chassis) ($($Profile.DriveType), $($Profile.RamGB) GB RAM)." "#38BDF8"
    })

    $Window.FindName("PresetGaming").Add_Click({
        foreach ($t in @($Tweaks)) {
            $Checkboxes[[string]$t.id].IsChecked = Test-TweakIsInPreset -Tweak $t -PresetName "gaming" -Profile $Profile
        }
        & $setStatus "Loaded Competitive Gaming preset (laptop/HDD safety rules preserved)." "#A855F7"
    })

    $Window.FindName("PresetMinimal").Add_Click({
        foreach ($t in @($Tweaks)) {
            $Checkboxes[[string]$t.id].IsChecked = Test-TweakIsInPreset -Tweak $t -PresetName "minimal" -Profile $Profile
        }
        & $setStatus "Loaded Minimal / Safe preset." "#22C55E"
    })

    $Window.FindName("BtnRefreshBadges").Add_Click({
        & $refreshBadges
        & $setStatus "Refreshed live tweak status badges." "#38BDF8"
    })

    # Apply Selected
    $Window.FindName("BtnApply").Add_Click({
        $selected = @($Tweaks | Where-Object { $Checkboxes[[string]$_.id].IsChecked -eq $true })
        if ($selected.Count -eq 0) {
            & $setStatus "No tweaks selected." "#FBBF24"
            return
        }
        Initialize-TachyonPaths
        $applied = 0
        $errs = @()
        foreach ($t in $selected) {
            try {
                [void](Apply-Tweak -Tweak $t)
                $applied++
            } catch {
                $errs += "$($t.title): $($_.Exception.Message)"
            }
        }
        Save-BackupState
        & $updateBackupCard
        & $refreshBadges
        if ($errs.Count -eq 0) {
            & $setStatus "Applied $applied/$($selected.Count) tweaks. Backup saved. RESTART your PC for all changes to take effect." "#22C55E"
            [System.Windows.MessageBox]::Show("Applied $applied tweaks successfully.`nOriginal settings were backed up to:`n$($script:BackupFile)`n`nPlease RESTART your PC for all changes to take effect.", "Tachyon Optimizer", "OK", "Information") | Out-Null
        } else {
            & $setStatus "Applied $applied/$($selected.Count) tweaks with $($errs.Count) error(s). Check tachyon.log." "#FBBF24"
            [System.Windows.MessageBox]::Show("Applied $applied/$($selected.Count) tweaks.`nErrors:`n$($errs -join "`n")", "Tachyon Optimizer", "OK", "Warning") | Out-Null
        }
    })

    # Restore Point
    $Window.FindName("BtnRestorePoint").Add_Click({
        & $setStatus "Creating System Restore Point..." "#38BDF8"
        try {
            Enable-ComputerRestore -Drive "C:\" -ErrorAction SilentlyContinue
            Checkpoint-Computer -Description "Tachyon_Optimizer_PreTweak" -RestorePointType "MODIFY_SETTINGS" -ErrorAction Stop
            & $setStatus "System Restore Point 'Tachyon_Optimizer_PreTweak' created." "#22C55E"
        } catch {
            & $setStatus "Restore point failed (Windows limits creation to once per 24h or protection is off)." "#FBBF24"
        }
    })

    # Revert Backup
    $Window.FindName("BtnRevert").Add_Click({
        if (-not (Test-Path -LiteralPath $script:BackupFile)) {
            & $setStatus "No backup_state.json found yet." "#FBBF24"
            [System.Windows.MessageBox]::Show("No backup file was found at:`n$($script:BackupFile)", "Revert Tachyon Tweaks", "OK", "Information") | Out-Null
            return
        }
        $res = [System.Windows.MessageBox]::Show("Restore all backed-up registry values, services, power plan, fsutil, and bcdedit settings?", "Revert Tachyon Tweaks", "YesNo", "Question")
        if ($res -ne "Yes") { return }

        $rev = Restore-TachyonBackup -All
        $ver = Verify-RevertState -All
        & $refreshBadges
        if ($ver.AllPassed -and $rev.Success) {
            & $setStatus "Reverted and verified $($ver.PassedCount)/$($ver.TotalChecks) settings. Please RESTART your PC." "#22C55E"
            [System.Windows.MessageBox]::Show("Revert completed and verified ($($ver.PassedCount)/$($ver.TotalChecks) passed).`nPlease RESTART your PC for all changes to take effect.", "Tachyon Optimizer", "OK", "Information") | Out-Null
        } else {
            & $setStatus "Revert finished: $($ver.PassedCount)/$($ver.TotalChecks) verified ($($ver.FailedCount) mismatch)." "#FBBF24"
            [System.Windows.MessageBox]::Show("Revert finished with $($ver.FailedCount) verification mismatch(es).`nPassed: $($ver.PassedCount)/$($ver.TotalChecks)", "Tachyon Optimizer", "OK", "Warning") | Out-Null
        }
    })

    # Network Reset
    $Window.FindName("BtnNetReset").Add_Click({
        $res = [System.Windows.MessageBox]::Show("This will briefly disconnect your internet while resetting TCP/IP, Winsock, and DNS. Continue?", "Network Reset", "YesNo", "Warning")
        if ($res -ne "Yes") { return }
        & netsh int tcp reset | Out-Null
        & netsh winsock reset | Out-Null
        & ipconfig /release | Out-Null
        & ipconfig /renew | Out-Null
        & ipconfig /flushdns | Out-Null
        & ipconfig /registerdns | Out-Null
        & $setStatus "Network stack reset completed. Restart PC to finalize." "#22C55E"
    })

    # Debloat
    $Window.FindName("BtnRunDebloat").Add_Click({
        $res = [System.Windows.MessageBox]::Show("Remove selected preinstalled bloat apps? (Keeps Snipping Tool, Camera, Alarms, Sticky Notes, Media Player.)", "Confirm Debloat", "YesNo", "Warning")
        if ($res -ne "Yes") { return }
        $apps = @(
            '*Microsoft.3DBuilder*','*Microsoft.Appconnector*','*Microsoft.Advertising.Xaml*',
            '*Microsoft.BingNews*','*Microsoft.BingFinance*','*Microsoft.BingSports*',
            '*Microsoft.BingTranslator*','*Microsoft.BingWeather*','*Microsoft.BingFoodAndDrink*',
            '*Microsoft.BingTravel*','*Microsoft.BingHealthAndFitness*','*Microsoft.CommsPhone*',
            '*Microsoft.ConnectivityStore*','*Microsoft.GetHelp*','*Microsoft.Getstarted*',
            '*Microsoft.Microsoft3DViewer*','*Microsoft.MicrosoftOfficeHub*',
            '*Microsoft.MicrosoftSolitaireCollection*','*Microsoft.MicrosoftPowerBIForWindows*',
            '*Microsoft.Messaging*','*Microsoft.MixedReality.Portal*','*Microsoft.NetworkSpeedTest*',
            '*Microsoft.OneConnect*','*Microsoft.Office.Sway*','*Microsoft.People*',
            '*Microsoft.PPIProjection*','*Microsoft.Wallet*','*Microsoft.WindowsMaps*',
            '*Microsoft.WindowsPhone*','*Microsoft.WindowsFeedbackHub*',
            '*Microsoft.WindowsReadingList*','*Microsoft.SkypeApp*'
        )
        if ($Window.FindName("ChkRemovePhone").IsChecked -eq $true) {
            $apps += '*Microsoft.YourPhone*'
        }
        $pattern = ($apps | ForEach-Object { [regex]::Escape($_.Trim('*')) }) -join '|'
        Get-AppxPackage -ErrorAction SilentlyContinue |
            Where-Object { $_.Name -match $pattern } |
            Remove-AppxPackage -ErrorAction SilentlyContinue
        & $setStatus "Debloat pass completed." "#22C55E"
    })

    # Maintenance
    $Window.FindName("BtnCleanTemp").Add_Click({
        Remove-Item -Path "$env:TEMP\*" -Recurse -Force -ErrorAction SilentlyContinue
        Remove-Item -Path "C:\Windows\Temp\*" -Recurse -Force -ErrorAction SilentlyContinue
        & $setStatus "Temporary files cleaned (in-use files skipped)." "#22C55E"
    })
    $Window.FindName("BtnSFC").Add_Click({
        Start-Process "cmd.exe" -ArgumentList "/k sfc /scannow"
        & $setStatus "Launched SFC scan in a new window." "#38BDF8"
    })
    $Window.FindName("BtnDISM").Add_Click({
        Start-Process "cmd.exe" -ArgumentList "/k DISM /Online /Cleanup-Image /RestoreHealth"
        & $setStatus "Launched DISM repair in a new window." "#38BDF8"
    })
    $Window.FindName("BtnOpenDir").Add_Click({
        Initialize-TachyonPaths
        Start-Process "explorer.exe" -ArgumentList "`"$($script:TachyonDataDir)`""
    })

    # Tester Lab Handlers
    $Window.FindName("BtnDryRun").Add_Click({
        $script:LastDryRun = Invoke-TachyonDryRun -Tweaks $Tweaks -Profile $Profile
        $lines = $script:LastDryRun | ForEach-Object { $_.Summary }
        $TxtTesterLog.Text = ($lines -join "`r`n")
        $wouldApply = @($script:LastDryRun | Where-Object { $_.Verdict -eq "WOULD APPLY" }).Count
        $wouldSkip  = @($script:LastDryRun | Where-Object { $_.Verdict -eq "WOULD SKIP" }).Count
        & $setStatus "Dry Run complete: $wouldApply would apply, $wouldSkip would skip (no changes made)." "#38BDF8"
    })

    $Window.FindName("BtnRoundTrip").Add_Click({
        $selected = @($Tweaks | Where-Object { $Checkboxes[[string]$_.id].IsChecked -eq $true })
        if ($selected.Count -eq 0) {
            & $setStatus "Check at least one tweak first to run Round-Trip Test." "#FBBF24"
            return
        }
        $res = [System.Windows.MessageBox]::Show(
            "Round-Trip Test will temporarily apply $($selected.Count) checked tweak(s), verify target state, revert them from backup_state.json, and verify every original value matches.`n`nContinue?",
            "Tachyon Round-Trip Test", "YesNo", "Question"
        )
        if ($res -ne "Yes") { return }

        Initialize-TachyonPaths
        $script:LastRoundTrip = Invoke-TachyonRoundTripTest -Tweaks $selected -BackupPath $script:BackupFile
        $lines = $script:LastRoundTrip | ForEach-Object { $_.Summary }
        $TxtTesterLog.Text = ($lines -join "`r`n")
        $passed = @($script:LastRoundTrip | Where-Object { $_.Passed }).Count
        $failed = @($script:LastRoundTrip | Where-Object { -not $_.Passed }).Count
        & $refreshBadges
        if ($failed -eq 0) {
            & $setStatus "Round-Trip Test passed: $passed/$($selected.Count) tweaks cleanly reverted & verified." "#22C55E"
        } else {
            & $setStatus "Round-Trip Test finished: $passed passed, $failed failed. Check Tester Lab output." "#F87171"
        }
    })

    $Window.FindName("BtnExportReport").Add_Click({
        if (@($script:LastDryRun).Count -eq 0 -and @($script:LastRoundTrip).Count -eq 0) {
            $script:LastDryRun = Invoke-TachyonDryRun -Tweaks $Tweaks -Profile $Profile
        }
        Initialize-TachyonPaths
        $reportFile = Join-Path $script:TachyonDataDir "tachyon-test-report.json"
        $report = New-TachyonTestReport `
            -Profile $Profile `
            -DryRunResults $script:LastDryRun `
            -RoundTripResults $script:LastRoundTrip `
            -Version ($Version.TrimStart('v')) `
            -OutputJsonPath $reportFile
        try {
            [System.Windows.Clipboard]::SetText($report.Markdown)
            $clipMsg = "Copied anonymized Discord/GitHub Markdown to clipboard!"
        } catch {
            $clipMsg = "Saved report (clipboard unavailable)."
        }
        $TxtTesterLog.Text = $report.Markdown
        & $setStatus "$clipMsg JSON saved to $reportFile" "#22C55E"
    })

    $Window.FindName("BtnGenSandbox").Add_Click({
        Initialize-TachyonPaths
        $targetHost = if (-not [string]::IsNullOrWhiteSpace($RepoRoot) -and (Test-Path -LiteralPath $RepoRoot)) {
            $RepoRoot
        } elseif ($PSScriptRoot) {
            Split-Path -Path $PSScriptRoot -Parent
        } else {
            $script:TachyonDataDir
        }
        $wsbPath = Join-Path $script:TachyonDataDir "TachyonSandbox.wsb"
        [void](New-TachyonSandboxConfig -OutputPath $wsbPath -HostFolder $targetHost)
        $TxtTesterLog.Text = "Generated Windows Sandbox config:`r`n$wsbPath`r`n`r`nDouble-click the .wsb file on Windows 10/11 Pro (with Windows Sandbox enabled) to smoke-test non-kernel tweaks safely."
        & $setStatus "Generated $wsbPath" "#FBBF24"
    })

    $Window.FindName("BtnClearTesterLog").Add_Click({
        $TxtTesterLog.Text = ""
    })

    [void]$Window.ShowDialog()
}
