<#
.SYNOPSIS
    Tachyon Optimizer v3.1 - Option A Command Rail + Bento Home WPF Main Window
.DESCRIPTION
    Single frameless obsidian (#090C12) window styled with the Redshift (#F43F5E) +
    Blueshift (#2563EB) + White Tachyon brand palette. Hosts the seamless vector logo
    splash overlay directly over the main interface (zero close/reopen gap).
    Includes custom profile import/export, per-tweak inspect & revert, DNS switcher,
    categorized App Debloat picker, Startup Apps manager, post-apply restart banner,
    and async read-only GitHub update checker.
#>

function Show-TachyonMainWindow {
    param(
        $Profile = $null,
        [Parameter(Mandatory = $true)] $Tweaks,
        [switch]$NoSplash,
        [switch]$ShowConsole,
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

    $splashOverlayXml = Get-TachyonSplashOverlayXaml

    [xml]$xaml = @"
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
        xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="TACHYON OPTIMIZER $Version"
        Height="780" Width="1200"
        MinHeight="680" MinWidth="1000"
        WindowStartupLocation="CenterScreen"
        WindowStyle="None"
        AllowsTransparency="True"
        Background="Transparent"
        ResizeMode="CanResizeWithGrip"
        FontFamily="Segoe UI"
        Foreground="#E5E7EB">

    <Window.Resources>
        <!-- Redshift -> Blueshift Primary Gradient Button -->
        <Style x:Key="PrimaryButton" TargetType="Button">
            <Setter Property="Foreground" Value="#FFFFFF"/>
            <Setter Property="BorderThickness" Value="0"/>
            <Setter Property="Padding" Value="18,9"/>
            <Setter Property="FontWeight" Value="SemiBold"/>
            <Setter Property="FontSize" Value="12.5"/>
            <Setter Property="Cursor" Value="Hand"/>
            <Setter Property="Background">
                <Setter.Value>
                    <LinearGradientBrush StartPoint="0,0" EndPoint="1,0">
                        <GradientStop Color="#F43F5E" Offset="0"/>
                        <GradientStop Color="#2563EB" Offset="1"/>
                    </LinearGradientBrush>
                </Setter.Value>
            </Setter>
            <Setter Property="Template">
                <Setter.Value>
                    <ControlTemplate TargetType="Button">
                        <Border x:Name="border" Background="{TemplateBinding Background}" CornerRadius="8" Padding="{TemplateBinding Padding}">
                            <ContentPresenter HorizontalAlignment="Center" VerticalAlignment="Center"/>
                        </Border>
                        <ControlTemplate.Triggers>
                            <Trigger Property="IsMouseOver" Value="True">
                                <Setter TargetName="border" Property="Opacity" Value="0.9"/>
                            </Trigger>
                            <Trigger Property="IsPressed" Value="True">
                                <Setter TargetName="border" Property="Opacity" Value="0.78"/>
                            </Trigger>
                        </ControlTemplate.Triggers>
                    </ControlTemplate>
                </Setter.Value>
            </Setter>
        </Style>

        <!-- Secondary Dark Outline Button -->
        <Style x:Key="GhostButton" TargetType="Button">
            <Setter Property="Background" Value="#121824"/>
            <Setter Property="Foreground" Value="#CBD5E1"/>
            <Setter Property="BorderBrush" Value="#243045"/>
            <Setter Property="BorderThickness" Value="1"/>
            <Setter Property="Padding" Value="13,7"/>
            <Setter Property="FontWeight" Value="SemiBold"/>
            <Setter Property="FontSize" Value="11.8"/>
            <Setter Property="Cursor" Value="Hand"/>
            <Setter Property="Template">
                <Setter.Value>
                    <ControlTemplate TargetType="Button">
                        <Border x:Name="border" Background="{TemplateBinding Background}" BorderBrush="{TemplateBinding BorderBrush}"
                                BorderThickness="{TemplateBinding BorderThickness}" CornerRadius="8" Padding="{TemplateBinding Padding}">
                            <ContentPresenter HorizontalAlignment="Center" VerticalAlignment="Center"/>
                        </Border>
                        <ControlTemplate.Triggers>
                            <Trigger Property="IsMouseOver" Value="True">
                                <Setter TargetName="border" Property="Background" Value="#182032"/>
                                <Setter TargetName="border" Property="BorderBrush" Value="#3B82F6"/>
                                <Setter Property="Foreground" Value="#FFFFFF"/>
                            </Trigger>
                            <Trigger Property="IsPressed" Value="True">
                                <Setter TargetName="border" Property="Background" Value="#111724"/>
                            </Trigger>
                            <Trigger Property="IsEnabled" Value="False">
                                <Setter TargetName="border" Property="Opacity" Value="0.38"/>
                            </Trigger>
                        </ControlTemplate.Triggers>
                    </ControlTemplate>
                </Setter.Value>
            </Setter>
        </Style>

        <!-- Compact Icon Action Button (Inspect / Per-tweak Revert) -->
        <Style x:Key="IconChipButton" TargetType="Button">
            <Setter Property="Background" Value="#141B29"/>
            <Setter Property="Foreground" Value="#94A3B8"/>
            <Setter Property="BorderBrush" Value="#243045"/>
            <Setter Property="BorderThickness" Value="1"/>
            <Setter Property="Width" Value="26"/>
            <Setter Property="Height" Value="24"/>
            <Setter Property="FontSize" Value="11.5"/>
            <Setter Property="FontWeight" Value="Bold"/>
            <Setter Property="Cursor" Value="Hand"/>
            <Setter Property="Template">
                <Setter.Value>
                    <ControlTemplate TargetType="Button">
                        <Border x:Name="bd" Background="{TemplateBinding Background}" BorderBrush="{TemplateBinding BorderBrush}"
                                BorderThickness="{TemplateBinding BorderThickness}" CornerRadius="6">
                            <ContentPresenter HorizontalAlignment="Center" VerticalAlignment="Center"/>
                        </Border>
                        <ControlTemplate.Triggers>
                            <Trigger Property="IsMouseOver" Value="True">
                                <Setter TargetName="bd" Property="Background" Value="#1E293B"/>
                                <Setter TargetName="bd" Property="BorderBrush" Value="#60A5FA"/>
                                <Setter Property="Foreground" Value="#FFFFFF"/>
                            </Trigger>
                            <Trigger Property="IsEnabled" Value="False">
                                <Setter TargetName="bd" Property="Opacity" Value="0.28"/>
                            </Trigger>
                        </ControlTemplate.Triggers>
                    </ControlTemplate>
                </Setter.Value>
            </Setter>
        </Style>

        <!-- Danger Button -->
        <Style x:Key="DangerButton" TargetType="Button" BasedOn="{StaticResource GhostButton}">
            <Setter Property="Background" Value="#1C1216"/>
            <Setter Property="Foreground" Value="#FB7185"/>
            <Setter Property="BorderBrush" Value="#4C1D29"/>
        </Style>

        <!-- Filter Chip Button -->
        <Style x:Key="FilterChip" TargetType="Button">
            <Setter Property="Background" Value="#101520"/>
            <Setter Property="Foreground" Value="#94A3B8"/>
            <Setter Property="BorderBrush" Value="#1E2738"/>
            <Setter Property="BorderThickness" Value="1"/>
            <Setter Property="Padding" Value="12,5"/>
            <Setter Property="FontSize" Value="11.5"/>
            <Setter Property="FontWeight" Value="SemiBold"/>
            <Setter Property="Margin" Value="0,0,6,0"/>
            <Setter Property="Cursor" Value="Hand"/>
            <Setter Property="Template">
                <Setter.Value>
                    <ControlTemplate TargetType="Button">
                        <Border x:Name="bd" Background="{TemplateBinding Background}" BorderBrush="{TemplateBinding BorderBrush}"
                                BorderThickness="{TemplateBinding BorderThickness}" CornerRadius="14" Padding="{TemplateBinding Padding}">
                            <ContentPresenter HorizontalAlignment="Center" VerticalAlignment="Center"/>
                        </Border>
                        <ControlTemplate.Triggers>
                            <Trigger Property="IsMouseOver" Value="True">
                                <Setter TargetName="bd" Property="BorderBrush" Value="#334155"/>
                                <Setter Property="Foreground" Value="#F1F5F9"/>
                            </Trigger>
                        </ControlTemplate.Triggers>
                    </ControlTemplate>
                </Setter.Value>
            </Setter>
        </Style>

        <!-- Command Rail Navigation Button (with 3px Redshift-Blueshift active edge) -->
        <Style x:Key="RailButton" TargetType="Button">
            <Setter Property="Background" Value="Transparent"/>
            <Setter Property="Foreground" Value="#8B98B0"/>
            <Setter Property="BorderThickness" Value="0"/>
            <Setter Property="Padding" Value="11,8.5,10,8.5"/>
            <Setter Property="HorizontalContentAlignment" Value="Left"/>
            <Setter Property="FontSize" Value="12.6"/>
            <Setter Property="FontWeight" Value="SemiBold"/>
            <Setter Property="Cursor" Value="Hand"/>
            <Setter Property="Template">
                <Setter.Value>
                    <ControlTemplate TargetType="Button">
                        <Border x:Name="border" Background="{TemplateBinding Background}" CornerRadius="8" Margin="0,1.5">
                            <Grid>
                                <Border x:Name="activeBar" Width="3" CornerRadius="1.5" HorizontalAlignment="Left" Margin="0,6,0,6" Visibility="Collapsed">
                                    <Border.Background>
                                        <LinearGradientBrush StartPoint="0,0" EndPoint="0,1">
                                            <GradientStop Color="#F43F5E" Offset="0"/>
                                            <GradientStop Color="#2563EB" Offset="1"/>
                                        </LinearGradientBrush>
                                    </Border.Background>
                                </Border>
                                <ContentPresenter Margin="{TemplateBinding Padding}" HorizontalAlignment="{TemplateBinding HorizontalContentAlignment}" VerticalAlignment="Center"/>
                            </Grid>
                        </Border>
                        <ControlTemplate.Triggers>
                            <Trigger Property="Tag" Value="Active">
                                <Setter TargetName="activeBar" Property="Visibility" Value="Visible"/>
                                <Setter TargetName="border" Property="Background" Value="#151C2C"/>
                                <Setter Property="Foreground" Value="#FFFFFF"/>
                            </Trigger>
                            <MultiTrigger>
                                <MultiTrigger.Conditions>
                                    <Condition Property="IsMouseOver" Value="True"/>
                                    <Condition Property="Tag" Value="{x:Null}"/>
                                </MultiTrigger.Conditions>
                                <Setter TargetName="border" Property="Background" Value="#131A28"/>
                                <Setter Property="Foreground" Value="#E2E8F0"/>
                            </MultiTrigger>
                        </ControlTemplate.Triggers>
                    </ControlTemplate>
                </Setter.Value>
            </Setter>
        </Style>

        <!-- Minimal Borderless Link Button (Bottom Dock Secondary Controls) -->
        <Style x:Key="SubtleDockButton" TargetType="Button">
            <Setter Property="Background" Value="Transparent"/>
            <Setter Property="Foreground" Value="#7C8BA1"/>
            <Setter Property="BorderThickness" Value="0"/>
            <Setter Property="Padding" Value="9,5"/>
            <Setter Property="FontWeight" Value="SemiBold"/>
            <Setter Property="FontSize" Value="11"/>
            <Setter Property="Cursor" Value="Hand"/>
            <Setter Property="Template">
                <Setter.Value>
                    <ControlTemplate TargetType="Button">
                        <Border x:Name="bd" Background="{TemplateBinding Background}" CornerRadius="6" Padding="{TemplateBinding Padding}">
                            <ContentPresenter HorizontalAlignment="Center" VerticalAlignment="Center"/>
                        </Border>
                        <ControlTemplate.Triggers>
                            <Trigger Property="IsMouseOver" Value="True">
                                <Setter TargetName="bd" Property="Background" Value="#141C2B"/>
                                <Setter Property="Foreground" Value="#E2E8F0"/>
                            </Trigger>
                        </ControlTemplate.Triggers>
                    </ControlTemplate>
                </Setter.Value>
            </Setter>
        </Style>

        <!-- Dark Minimal ComboBox (replaces bright Windows default dropdown) -->
        <Style x:Key="DarkComboBox" TargetType="ComboBox">
            <Setter Property="Background" Value="#0E1420"/>
            <Setter Property="Foreground" Value="#E2E8F0"/>
            <Setter Property="BorderBrush" Value="#243045"/>
            <Setter Property="BorderThickness" Value="1"/>
            <Setter Property="FontSize" Value="11.5"/>
            <Setter Property="Cursor" Value="Hand"/>
            <Setter Property="ItemContainerStyle">
                <Setter.Value>
                    <Style TargetType="ComboBoxItem">
                        <Setter Property="Background" Value="#0E1420"/>
                        <Setter Property="Foreground" Value="#CBD5E1"/>
                        <Setter Property="Padding" Value="10,7"/>
                        <Setter Property="BorderThickness" Value="0"/>
                        <Setter Property="Template">
                            <Setter.Value>
                                <ControlTemplate TargetType="ComboBoxItem">
                                    <Border x:Name="itemBd" Background="{TemplateBinding Background}" Padding="{TemplateBinding Padding}">
                                        <ContentPresenter/>
                                    </Border>
                                    <ControlTemplate.Triggers>
                                        <Trigger Property="IsHighlighted" Value="True">
                                            <Setter TargetName="itemBd" Property="Background" Value="#1B263B"/>
                                            <Setter Property="Foreground" Value="#FFFFFF"/>
                                        </Trigger>
                                        <Trigger Property="IsSelected" Value="True">
                                            <Setter TargetName="itemBd" Property="Background" Value="#17223B"/>
                                            <Setter Property="Foreground" Value="#93C5FD"/>
                                        </Trigger>
                                    </ControlTemplate.Triggers>
                                </ControlTemplate>
                            </Setter.Value>
                        </Setter>
                    </Style>
                </Setter.Value>
            </Setter>
            <Setter Property="Template">
                <Setter.Value>
                    <ControlTemplate TargetType="ComboBox">
                        <Grid>
                            <ToggleButton x:Name="ToggleButton" Focusable="False"
                                          IsChecked="{Binding IsDropDownOpen, Mode=TwoWay, RelativeSource={RelativeSource TemplatedParent}}"
                                          ClickMode="Press">
                                <ToggleButton.Template>
                                    <ControlTemplate TargetType="ToggleButton">
                                        <Border x:Name="cbBd" Background="#0E1420" BorderBrush="#243045" BorderThickness="1" CornerRadius="8" Padding="10,7">
                                            <DockPanel>
                                                <Path DockPanel.Dock="Right" Data="M0,0 L4,4 L8,0" Stroke="#94A3B8" StrokeThickness="1.6" Fill="Transparent" VerticalAlignment="Center" Margin="8,1,2,0"/>
                                                <Border Background="Transparent"/>
                                            </DockPanel>
                                        </Border>
                                        <ControlTemplate.Triggers>
                                            <Trigger Property="IsMouseOver" Value="True">
                                                <Setter TargetName="cbBd" Property="BorderBrush" Value="#3B82F6"/>
                                                <Setter TargetName="cbBd" Property="Background" Value="#121A2B"/>
                                            </Trigger>
                                        </ControlTemplate.Triggers>
                                    </ControlTemplate>
                                </ToggleButton.Template>
                            </ToggleButton>
                            <ContentPresenter x:Name="ContentSite" IsHitTestVisible="False"
                                              Content="{TemplateBinding SelectionBoxItem}"
                                              ContentTemplate="{TemplateBinding SelectionBoxItemTemplate}"
                                              Margin="11,0,30,0" VerticalAlignment="Center" HorizontalAlignment="Left"/>
                            <Popup x:Name="Popup" Placement="Bottom" IsOpen="{TemplateBinding IsDropDownOpen}"
                                   AllowsTransparency="True" Focusable="False" PopupAnimation="Fade">
                                <Border Background="#0E1420" BorderBrush="#2A3955" BorderThickness="1" CornerRadius="8" Margin="0,4,0,0"
                                        MinWidth="{TemplateBinding ActualWidth}" MaxHeight="220">
                                    <ScrollViewer SnapsToDevicePixels="True" VerticalScrollBarVisibility="Auto">
                                        <StackPanel IsItemsHost="True" KeyboardNavigation.DirectionalNavigation="Contained"/>
                                    </ScrollViewer>
                                </Border>
                            </Popup>
                        </Grid>
                        <ControlTemplate.Triggers>
                            <Trigger Property="IsEnabled" Value="False">
                                <Setter Property="Opacity" Value="0.55"/>
                            </Trigger>
                        </ControlTemplate.Triggers>
                    </ControlTemplate>
                </Setter.Value>
            </Setter>
        </Style>

        <!-- Hover-Brightening Card Style for Tweak & Debloat Rows -->
        <Style x:Key="RowCard" TargetType="Border">
            <Setter Property="Background" Value="#101520"/>
            <Setter Property="BorderBrush" Value="#1E2738"/>
            <Setter Property="BorderThickness" Value="1"/>
            <Setter Property="CornerRadius" Value="10"/>
            <Style.Triggers>
                <Trigger Property="IsMouseOver" Value="True">
                    <Setter Property="BorderBrush" Value="#2E3D59"/>
                    <Setter Property="Background" Value="#121926"/>
                </Trigger>
            </Style.Triggers>
        </Style>

        <!-- Window Chrome Control Button -->
        <Style x:Key="ChromeButton" TargetType="Button">
            <Setter Property="Background" Value="Transparent"/>
            <Setter Property="Foreground" Value="#94A3B8"/>
            <Setter Property="BorderThickness" Value="0"/>
            <Setter Property="Width" Value="36"/>
            <Setter Property="Height" Value="30"/>
            <Setter Property="FontSize" Value="13"/>
            <Setter Property="Cursor" Value="Hand"/>
            <Setter Property="Template">
                <Setter.Value>
                    <ControlTemplate TargetType="Button">
                        <Border x:Name="bd" Background="{TemplateBinding Background}" CornerRadius="6">
                            <ContentPresenter HorizontalAlignment="Center" VerticalAlignment="Center"/>
                        </Border>
                        <ControlTemplate.Triggers>
                            <Trigger Property="IsMouseOver" Value="True">
                                <Setter TargetName="bd" Property="Background" Value="#1C2436"/>
                                <Setter Property="Foreground" Value="#FFFFFF"/>
                            </Trigger>
                        </ControlTemplate.Triggers>
                    </ControlTemplate>
                </Setter.Value>
            </Setter>
        </Style>

        <Style x:Key="ChromeCloseButton" TargetType="Button" BasedOn="{StaticResource ChromeButton}">
            <Setter Property="Template">
                <Setter.Value>
                    <ControlTemplate TargetType="Button">
                        <Border x:Name="bd" Background="{TemplateBinding Background}" CornerRadius="6">
                            <ContentPresenter HorizontalAlignment="Center" VerticalAlignment="Center"/>
                        </Border>
                        <ControlTemplate.Triggers>
                            <Trigger Property="IsMouseOver" Value="True">
                                <Setter TargetName="bd" Property="Background" Value="#E11D48"/>
                                <Setter Property="Foreground" Value="#FFFFFF"/>
                            </Trigger>
                        </ControlTemplate.Triggers>
                    </ControlTemplate>
                </Setter.Value>
            </Setter>
        </Style>

        <!-- Bento Card Style -->
        <Style x:Key="BentoCard" TargetType="Border">
            <Setter Property="Background" Value="#101520"/>
            <Setter Property="BorderBrush" Value="#1E2738"/>
            <Setter Property="BorderThickness" Value="1"/>
            <Setter Property="CornerRadius" Value="12"/>
            <Setter Property="Padding" Value="16"/>
        </Style>

        <!-- Modern Pill Toggle Switch (for CheckBox) -->
        <Style x:Key="PillToggle" TargetType="CheckBox">
            <Setter Property="Cursor" Value="Hand"/>
            <Setter Property="VerticalAlignment" Value="Center"/>
            <Setter Property="Template">
                <Setter.Value>
                    <ControlTemplate TargetType="CheckBox">
                        <Grid Background="Transparent">
                            <Border x:Name="track" Width="40" Height="22" CornerRadius="11" Background="#1C2433" BorderBrush="#2A364C" BorderThickness="1">
                                <Border x:Name="thumb" Width="16" Height="16" CornerRadius="8" Background="#94A3B8" HorizontalAlignment="Left" Margin="2,0,0,0"/>
                            </Border>
                        </Grid>
                        <ControlTemplate.Triggers>
                            <Trigger Property="IsChecked" Value="True">
                                <Setter TargetName="track" Property="BorderThickness" Value="0"/>
                                <Setter TargetName="track" Property="Background">
                                    <Setter.Value>
                                        <LinearGradientBrush StartPoint="0,0" EndPoint="1,0">
                                            <GradientStop Color="#F43F5E" Offset="0"/>
                                            <GradientStop Color="#2563EB" Offset="1"/>
                                        </LinearGradientBrush>
                                    </Setter.Value>
                                </Setter>
                                <Setter TargetName="thumb" Property="Background" Value="#FFFFFF"/>
                                <Setter TargetName="thumb" Property="HorizontalAlignment" Value="Right"/>
                                <Setter TargetName="thumb" Property="Margin" Value="0,0,3,0"/>
                            </Trigger>
                            <Trigger Property="IsEnabled" Value="False">
                                <Setter TargetName="track" Property="Opacity" Value="0.4"/>
                            </Trigger>
                        </ControlTemplate.Triggers>
                    </ControlTemplate>
                </Setter.Value>
            </Setter>
        </Style>

        <!-- Dark Minimal ScrollBar (Vertical & Horizontal) -->
        <Style TargetType="ScrollBar">
            <Setter Property="Background" Value="Transparent"/>
            <Setter Property="Width" Value="6"/>
            <Setter Property="Template">
                <Setter.Value>
                    <ControlTemplate TargetType="ScrollBar">
                        <Grid Background="Transparent" Margin="1,2">
                            <Track x:Name="PART_Track" IsDirectionReversed="True">
                                <Track.Thumb>
                                    <Thumb>
                                        <Thumb.Template>
                                            <ControlTemplate TargetType="Thumb">
                                                <Border x:Name="thumbBd" Background="#253147" CornerRadius="3" Opacity="0.72"/>
                                                <ControlTemplate.Triggers>
                                                    <Trigger Property="IsMouseOver" Value="True">
                                                        <Setter TargetName="thumbBd" Property="Background" Value="#3E5174"/>
                                                        <Setter TargetName="thumbBd" Property="Opacity" Value="1"/>
                                                    </Trigger>
                                                </ControlTemplate.Triggers>
                                            </ControlTemplate>
                                        </Thumb.Template>
                                    </Thumb>
                                </Track.Thumb>
                            </Track>
                        </Grid>
                    </ControlTemplate>
                </Setter.Value>
            </Setter>
            <Style.Triggers>
                <Trigger Property="Orientation" Value="Horizontal">
                    <Setter Property="Height" Value="6"/>
                    <Setter Property="Width" Value="Auto"/>
                    <Setter Property="Template">
                        <Setter.Value>
                            <ControlTemplate TargetType="ScrollBar">
                                <Grid Background="Transparent" Margin="2,1">
                                    <Track x:Name="PART_Track" IsDirectionReversed="False">
                                        <Track.Thumb>
                                            <Thumb>
                                                <Thumb.Template>
                                                    <ControlTemplate TargetType="Thumb">
                                                        <Border Background="#253147" CornerRadius="3" Opacity="0.72"/>
                                                    </ControlTemplate>
                                                </Thumb.Template>
                                            </Thumb>
                                        </Track.Thumb>
                                    </Track>
                                </Grid>
                            </ControlTemplate>
                        </Setter.Value>
                    </Setter>
                </Trigger>
            </Style.Triggers>
        </Style>
    </Window.Resources>

    <!-- Single Frameless Rounded Obsidian Container -->
    <Border x:Name="WindowFrame" CornerRadius="14" Background="#090C12" BorderBrush="#1E2738" BorderThickness="1" ClipToBounds="True">
        <Grid>
            <!-- MAIN CONTENT LAYER (cross-fades in as splash overlay fades out) -->
            <Grid x:Name="MainContent" Opacity="0.0" RenderTransformOrigin="0.5,0.5">
                <Grid.RenderTransform>
                    <ScaleTransform x:Name="MainContentScale" ScaleX="0.97" ScaleY="0.97"/>
                </Grid.RenderTransform>

                <Grid.ColumnDefinitions>
                    <ColumnDefinition Width="226"/>
                    <ColumnDefinition Width="*"/>
                </Grid.ColumnDefinitions>

                <!-- SLEEK COMMAND RAIL (LEFT) -->
                <Border Grid.Column="0" Background="#0C1018" BorderBrush="#1A2232" BorderThickness="0,0,1,0" Padding="14,16">
                    <DockPanel>
                        <!-- Embedded Symmetrical Tachyon SVG Logo + Wordmark -->
                        <StackPanel x:Name="RailBrandHeader" DockPanel.Dock="Top" Margin="4,2,0,16" Background="Transparent">
                            <StackPanel Orientation="Horizontal" VerticalAlignment="Center">
                                <Viewbox Width="32" Height="32" Margin="0,0,10,0" IsHitTestVisible="False">
                                    <Canvas Width="1000" Height="1000">
                                        <Canvas Canvas.Left="500" Canvas.Top="500">
                                            <Canvas.RenderTransform>
                                                <RotateTransform Angle="-45" CenterX="0" CenterY="0"/>
                                            </Canvas.RenderTransform>
                                            <Path Data="M 0 0 L 420.38 -129.07 A 135 135 0 1 1 420.38 129.07 Z">
                                                <Path.Fill>
                                                    <LinearGradientBrush StartPoint="0,0.5" EndPoint="1,0.5">
                                                        <GradientStop Color="#FFFFFF" Offset="0"/>
                                                        <GradientStop Color="#F43F5E" Offset="1"/>
                                                    </LinearGradientBrush>
                                                </Path.Fill>
                                            </Path>
                                            <Path Data="M 0 0 L 420.38 -129.07 A 135 135 0 1 1 420.38 129.07 Z">
                                                <Path.RenderTransform>
                                                    <RotateTransform Angle="180" CenterX="0" CenterY="0"/>
                                                </Path.RenderTransform>
                                                <Path.Fill>
                                                    <LinearGradientBrush StartPoint="0,0.5" EndPoint="1,0.5">
                                                        <GradientStop Color="#FFFFFF" Offset="0"/>
                                                        <GradientStop Color="#2563EB" Offset="1"/>
                                                    </LinearGradientBrush>
                                                </Path.Fill>
                                            </Path>
                                        </Canvas>
                                    </Canvas>
                                </Viewbox>
                                <StackPanel VerticalAlignment="Center">
                                    <TextBlock Text="TACHYON" FontSize="18" FontWeight="Black" Foreground="#FFFFFF"/>
                                    <TextBlock Text="OPTIMIZER  $Version" FontSize="9.5" FontWeight="Bold" Foreground="#60A5FA" Margin="0,-1,0,0"/>
                                </StackPanel>
                            </StackPanel>
                            <Border Height="2" Margin="0,12,0,0" CornerRadius="1">
                                <Border.Background>
                                    <LinearGradientBrush StartPoint="0,0" EndPoint="1,0">
                                        <GradientStop Color="#F43F5E" Offset="0"/>
                                        <GradientStop Color="#2563EB" Offset="1"/>
                                    </LinearGradientBrush>
                                </Border.Background>
                            </Border>
                        </StackPanel>

                        <!-- Bottom System Profile Pill + GitHub Update Pill -->
                        <StackPanel DockPanel.Dock="Bottom" Margin="2,10,2,0">
                            <Button x:Name="BtnUpdateAvailable" Visibility="Collapsed" Style="{StaticResource GhostButton}"
                                    Background="#11223E" BorderBrush="#2563EB" Foreground="#93C5FD"
                                    Margin="0,0,0,8" Padding="10,6" FontSize="10.8" Content="Update Available"/>
                            <Border Background="#101520" BorderBrush="#1E2738" BorderThickness="1" CornerRadius="10" Padding="11,9" Margin="0,0,0,9">
                                <StackPanel>
                                    <TextBlock Text="DETECTED SYSTEM" FontSize="9" FontWeight="Bold" Foreground="#64748B"/>
                                    <TextBlock x:Name="TxtSideProfile" Text="Detecting hardware..." FontSize="10.8" Foreground="#93C5FD" Margin="0,4,0,0" TextWrapping="Wrap"/>
                                </StackPanel>
                            </Border>
                            <StackPanel Orientation="Horizontal" HorizontalAlignment="Center" Margin="0,0,0,4">
                                <Button x:Name="BtnLinkBug" Content="Report Bug" Background="Transparent" BorderThickness="0" Foreground="#64748B" FontSize="9.8" Cursor="Hand" Padding="4,1"/>
                                <TextBlock Text="&#x2022;" Foreground="#334155" FontSize="9.8" VerticalAlignment="Center" Margin="2,0"/>
                                <Button x:Name="BtnLinkSuggest" Content="Suggest Tweak" Background="Transparent" BorderThickness="0" Foreground="#64748B" FontSize="9.8" Cursor="Hand" Padding="4,1"/>
                            </StackPanel>
                            <TextBlock Text="Open Source &#x2022; MIT License" FontSize="10" Foreground="#475569" HorizontalAlignment="Center"/>
                        </StackPanel>

                        <!-- Navigation Items -->
                        <StackPanel>
                            <Button x:Name="NavDashboard" Style="{StaticResource RailButton}" Tag="Active">
                                <StackPanel Orientation="Horizontal">
                                    <Path Data="M3,3 H10 V10 H3 Z M13,3 H20 V10 H13 Z M3,13 H10 V20 H3 Z M13,13 H20 V20 H13 Z" Fill="#F1F5F9" Width="14" Height="14" Stretch="Uniform" Margin="0,0,11,0"/>
                                    <TextBlock Text="Overview" VerticalAlignment="Center"/>
                                </StackPanel>
                            </Button>

                            <TextBlock Text="OPTIMIZATION" FontSize="9" FontWeight="Bold" Foreground="#475569" Margin="10,12,0,3"/>

                            <Button x:Name="NavPerformance" Style="{StaticResource RailButton}" HorizontalContentAlignment="Stretch">
                                <DockPanel LastChildFill="False">
                                    <StackPanel DockPanel.Dock="Left" Orientation="Horizontal">
                                        <Path Data="M13,2 L4,14 H11 L10,22 L20,10 H13 Z" Fill="#8B98B0" Width="14" Height="14" Stretch="Uniform" Margin="0,0,11,0"/>
                                        <TextBlock Text="Performance" VerticalAlignment="Center"/>
                                    </StackPanel>
                                    <Border DockPanel.Dock="Right" Background="#161E30" CornerRadius="8" Padding="6,1.5" VerticalAlignment="Center">
                                        <TextBlock x:Name="PillPerf" Text="0/0" FontSize="9.5" FontWeight="Bold" Foreground="#93C5FD"/>
                                    </Border>
                                </DockPanel>
                            </Button>
                            <Button x:Name="NavPrivacy" Style="{StaticResource RailButton}" HorizontalContentAlignment="Stretch">
                                <DockPanel LastChildFill="False">
                                    <StackPanel DockPanel.Dock="Left" Orientation="Horizontal">
                                        <Path Data="M12,2 L4,5 V11 C4,16.5 7.4,21.5 12,23 C16.6,21.5 20,16.5 20,11 V5 Z" Fill="#8B98B0" Width="14" Height="14" Stretch="Uniform" Margin="0,0,11,0"/>
                                        <TextBlock Text="Privacy" VerticalAlignment="Center"/>
                                    </StackPanel>
                                    <Border DockPanel.Dock="Right" Background="#161E30" CornerRadius="8" Padding="6,1.5" VerticalAlignment="Center">
                                        <TextBlock x:Name="PillPrivacy" Text="0/0" FontSize="9.5" FontWeight="Bold" Foreground="#93C5FD"/>
                                    </Border>
                                </DockPanel>
                            </Button>
                            <Button x:Name="NavUI" Style="{StaticResource RailButton}" HorizontalContentAlignment="Stretch">
                                <DockPanel LastChildFill="False">
                                    <StackPanel DockPanel.Dock="Left" Orientation="Horizontal">
                                        <Path Data="M3,4 H21 V16 H3 Z M8,20 H16 M12,16 V20" Stroke="#8B98B0" StrokeThickness="2" Width="14" Height="14" Stretch="Uniform" Margin="0,0,11,0"/>
                                        <TextBlock Text="UI &amp; Explorer" VerticalAlignment="Center"/>
                                    </StackPanel>
                                    <Border DockPanel.Dock="Right" Background="#161E30" CornerRadius="8" Padding="6,1.5" VerticalAlignment="Center">
                                        <TextBlock x:Name="PillUI" Text="0/0" FontSize="9.5" FontWeight="Bold" Foreground="#93C5FD"/>
                                    </Border>
                                </DockPanel>
                            </Button>
                            <Button x:Name="NavNetwork" Style="{StaticResource RailButton}" HorizontalContentAlignment="Stretch">
                                <DockPanel LastChildFill="False">
                                    <StackPanel DockPanel.Dock="Left" Orientation="Horizontal">
                                        <Path Data="M2,12 A10,10 0 1,1 22,12 A10,10 0 1,1 2,12 M2,12 H22 M12,2 A15,15 0 0,1 12,22 A15,15 0 0,1 12,2" Stroke="#8B98B0" StrokeThickness="1.7" Fill="Transparent" Width="14" Height="14" Stretch="Uniform" Margin="0,0,11,0"/>
                                        <TextBlock Text="Network &amp; DNS" VerticalAlignment="Center"/>
                                    </StackPanel>
                                    <Border DockPanel.Dock="Right" Background="#161E30" CornerRadius="8" Padding="6,1.5" VerticalAlignment="Center">
                                        <TextBlock x:Name="PillNetwork" Text="0/0" FontSize="9.5" FontWeight="Bold" Foreground="#93C5FD"/>
                                    </Border>
                                </DockPanel>
                            </Button>

                            <TextBlock Text="TOOLKIT" FontSize="9" FontWeight="Bold" Foreground="#475569" Margin="10,12,0,3"/>

                            <Button x:Name="NavDebloat" Style="{StaticResource RailButton}">
                                <StackPanel Orientation="Horizontal">
                                    <Path Data="M3,6 H21 M8,6 V4 H16 V6 M6,6 L7,20 H17 L18,6" Stroke="#8B98B0" StrokeThickness="1.9" Fill="Transparent" Width="14" Height="14" Stretch="Uniform" Margin="0,0,11,0"/>
                                    <TextBlock Text="Apps &amp; Debloat" VerticalAlignment="Center"/>
                                </StackPanel>
                            </Button>
                            <Button x:Name="NavStartup" Style="{StaticResource RailButton}">
                                <StackPanel Orientation="Horizontal">
                                    <Path Data="M12,2 V12 M7,5 A8,8 0 1,0 17,5" Stroke="#8B98B0" StrokeThickness="2" Fill="Transparent" Width="14" Height="14" Stretch="Uniform" Margin="0,0,11,0"/>
                                    <TextBlock Text="Startup Apps" VerticalAlignment="Center"/>
                                </StackPanel>
                            </Button>
                            <Button x:Name="NavFixes" Style="{StaticResource RailButton}">
                                <StackPanel Orientation="Horizontal">
                                    <Path Data="M14.7,6.3 A4,4 0 0,0 10,11.7 L4,17.7 L6.3,20 L12.3,14 A4,4 0 0,0 17.7,9.3 L15,12 L12,9 Z" Fill="#8B98B0" Width="14" Height="14" Stretch="Uniform" Margin="0,0,11,0"/>
                                    <TextBlock Text="Maintenance" VerticalAlignment="Center"/>
                                </StackPanel>
                            </Button>
                            <Button x:Name="NavTester" Style="{StaticResource RailButton}">
                                <StackPanel Orientation="Horizontal">
                                    <Path Data="M9,3 H15 M10,3 V9 L5,19 C4.6,19.8 5.2,21 6.2,21 H17.8 C18.8,21 19.4,19.8 19,19 L14,9 V3" Stroke="#8B98B0" StrokeThickness="1.9" Fill="Transparent" Width="14" Height="14" Stretch="Uniform" Margin="0,0,11,0"/>
                                    <TextBlock Text="Tester Lab" VerticalAlignment="Center"/>
                                </StackPanel>
                            </Button>
                            <Button x:Name="NavConsole" Style="{StaticResource RailButton}">
                                <StackPanel Orientation="Horizontal">
                                    <Path Data="M4,6 L10,12 L4,18 M12,18 H20" Stroke="#8B98B0" StrokeThickness="2" Fill="Transparent" Width="14" Height="14" Stretch="Uniform" Margin="0,0,11,0"/>
                                    <TextBlock Text="Console Log" VerticalAlignment="Center"/>
                                </StackPanel>
                            </Button>
                            <Button x:Name="NavSettings" Style="{StaticResource RailButton}">
                                <StackPanel Orientation="Horizontal">
                                    <Path Data="M12,15 A3,3 0 1,0 12,9 A3,3 0 1,0 12,15 M12,2 V5 M12,19 V22 M4.9,4.9 L7,7 M17,17 L19.1,19.1 M2,12 H5 M19,12 H22 M4.9,19.1 L7,17 M17,7 L19.1,4.9" Stroke="#8B98B0" StrokeThickness="1.9" Fill="Transparent" Width="14" Height="14" Stretch="Uniform" Margin="0,0,11,0"/>
                                    <TextBlock Text="Settings" VerticalAlignment="Center"/>
                                </StackPanel>
                            </Button>
                        </StackPanel>
                    </DockPanel>
                </Border>

                <!-- RIGHT WORKSPACE -->
                <Grid Grid.Column="1" ClipToBounds="True">
                    <Grid.RowDefinitions>
                        <RowDefinition Height="Auto"/>
                        <RowDefinition Height="Auto"/>
                        <RowDefinition Height="Auto"/>
                        <RowDefinition Height="*"/>
                        <RowDefinition Height="Auto"/>
                    </Grid.RowDefinitions>

                    <!-- Subtle GPU-friendly Ambient Star / Snow Drift Layer -->
                    <Canvas x:Name="AmbientCanvas" Grid.Row="0" Grid.RowSpan="5" IsHitTestVisible="False" ClipToBounds="True" Panel.ZIndex="0"/>

                    <!-- Draggable Top Window Chrome Bar -->
                    <Border x:Name="TopDragBar" Grid.Row="0" Background="Transparent" Padding="24,14,14,10">
                        <DockPanel LastChildFill="False">
                            <StackPanel DockPanel.Dock="Left" VerticalAlignment="Center">
                                <TextBlock x:Name="TxtPageTitle" Text="Overview" FontSize="21" FontWeight="Bold" Foreground="#F8FAFC"/>
                                <TextBlock x:Name="TxtPageSub" Text="Adaptive hardware profile and smart optimization presets." FontSize="12" Foreground="#8B98B0" Margin="0,2,0,0"/>
                            </StackPanel>
                            <StackPanel DockPanel.Dock="Right" Orientation="Horizontal" VerticalAlignment="Top">
                                <Button x:Name="BtnRestorePoint" Content="Restore Point" Style="{StaticResource GhostButton}" Margin="0,0,12,0" Padding="12,6" FontSize="11.2"/>
                                <Button x:Name="BtnWinMin" Content="&#x2013;" Style="{StaticResource ChromeButton}" ToolTip="Minimize"/>
                                <Button x:Name="BtnWinMax" Content="&#x25A1;" Style="{StaticResource ChromeButton}" ToolTip="Maximize"/>
                                <Button x:Name="BtnWinClose" Content="&#x00D7;" Style="{StaticResource ChromeCloseButton}" ToolTip="Close"/>
                            </StackPanel>
                        </DockPanel>
                    </Border>

                    <!-- Smart Post-Apply Action Banner (Restart PC OR Restart Explorer) -->
                    <Border x:Name="RestartBanner" Grid.Row="1" Visibility="Collapsed"
                            Background="#1E161B" BorderBrush="#9F1239" BorderThickness="1"
                            CornerRadius="10" Margin="24,0,24,10" Padding="14,9">
                        <DockPanel LastChildFill="False">
                            <StackPanel DockPanel.Dock="Left" Orientation="Horizontal" VerticalAlignment="Center">
                                <Ellipse x:Name="RestartBannerDot" Width="8" Height="8" Fill="#FB7185" Margin="0,0,10,0"/>
                                <TextBlock x:Name="TxtRestartBanner" Text="Restart required for one or more applied tweaks to take full effect." FontSize="12" FontWeight="SemiBold" Foreground="#FFE4E6"/>
                            </StackPanel>
                            <StackPanel DockPanel.Dock="Right" Orientation="Horizontal" VerticalAlignment="Center">
                                <Button x:Name="BtnRestartLater" Content="Later" Style="{StaticResource GhostButton}" Padding="11,4" FontSize="11" Margin="0,0,8,0"/>
                                <Button x:Name="BtnRestartAction" Content="Restart Now" Style="{StaticResource DangerButton}" Padding="12,4" FontSize="11"/>
                            </StackPanel>
                        </DockPanel>
                    </Border>

                    <!-- Shared Search & Filter Bar (visible on tweak category pages) -->
                    <Border x:Name="TweakFilterBar" Grid.Row="2" Visibility="Collapsed" Margin="24,2,24,10">
                        <DockPanel>
                            <StackPanel DockPanel.Dock="Right" Orientation="Horizontal" VerticalAlignment="Center">
                                <Button x:Name="FilterAll" Content="All" Style="{StaticResource FilterChip}" Background="#17223B" BorderBrush="#2563EB" Foreground="#FFFFFF"/>
                                <Button x:Name="FilterRec" Content="Recommended" Style="{StaticResource FilterChip}"/>
                                <Button x:Name="FilterApplied" Content="Applied" Style="{StaticResource FilterChip}"/>
                                <Button x:Name="FilterSkipped" Content="Skipped" Style="{StaticResource FilterChip}" Margin="0"/>
                            </StackPanel>
                            <Border Background="#101520" BorderBrush="#1E2738" BorderThickness="1" CornerRadius="8" Padding="10,6" Margin="0,0,14,0">
                                <Grid>
                                    <TextBlock Text="Search tweaks..." FontSize="12" Foreground="#4B5970" VerticalAlignment="Center" IsHitTestVisible="False">
                                        <TextBlock.Style>
                                            <Style TargetType="TextBlock">
                                                <Setter Property="Visibility" Value="Collapsed"/>
                                                <Style.Triggers>
                                                    <DataTrigger Binding="{Binding Text, ElementName=TxtSearchTweaks}" Value="">
                                                        <Setter Property="Visibility" Value="Visible"/>
                                                    </DataTrigger>
                                                </Style.Triggers>
                                            </Style>
                                        </TextBlock.Style>
                                    </TextBlock>
                                    <TextBox x:Name="TxtSearchTweaks" Background="Transparent" BorderThickness="0" Foreground="#F1F5F9" CaretBrush="#F43F5E" FontSize="12" VerticalAlignment="Center"/>
                                </Grid>
                            </Border>
                        </DockPanel>
                    </Border>

                    <!-- Scrollable Page Content -->
                    <ScrollViewer Grid.Row="3" VerticalScrollBarVisibility="Auto" Padding="24,2,20,12">
                        <StackPanel>
                            <!-- PAGE: BENTO OVERVIEW -->
                            <StackPanel x:Name="PageDashboard" Visibility="Visible">
                                <!-- Row 1: Hero Status + Backup Vault -->
                                <Grid Margin="0,0,0,12">
                                    <Grid.ColumnDefinitions>
                                        <ColumnDefinition Width="1.55*"/>
                                        <ColumnDefinition Width="*"/>
                                    </Grid.ColumnDefinitions>

                                    <Border Grid.Column="0" Style="{StaticResource BentoCard}" Margin="0,0,6,0">
                                        <StackPanel>
                                            <DockPanel LastChildFill="False">
                                                <TextBlock DockPanel.Dock="Left" Text="OPTIMIZATION STATUS" FontSize="10" FontWeight="Bold" Foreground="#64748B" VerticalAlignment="Center"/>
                                                <Button x:Name="BtnRefreshBadges" DockPanel.Dock="Right" Content="Refresh" Style="{StaticResource GhostButton}" Padding="12,4" FontSize="10.5"/>
                                            </DockPanel>
                                            <StackPanel Orientation="Horizontal" Margin="0,8,0,2" VerticalAlignment="Bottom">
                                                <TextBlock x:Name="TxtHeroApplied" Text="--" FontSize="30" FontWeight="Black" Foreground="#FFFFFF"/>
                                                <TextBlock x:Name="TxtHeroTotal" Text=" / 31 tweaks active" FontSize="13.5" Foreground="#8B98B0" VerticalAlignment="Bottom" Margin="4,0,0,6"/>
                                            </StackPanel>
                                            <Border Height="8" Background="#1A2232" CornerRadius="4" Margin="0,8,0,10" ClipToBounds="True">
                                                <Border x:Name="OptProgressFill" HorizontalAlignment="Left" Width="0" CornerRadius="4">
                                                    <Border.Background>
                                                        <LinearGradientBrush StartPoint="0,0" EndPoint="1,0">
                                                            <GradientStop Color="#F43F5E" Offset="0"/>
                                                            <GradientStop Color="#2563EB" Offset="1"/>
                                                        </LinearGradientBrush>
                                                    </Border.Background>
                                                </Border>
                                            </Border>
                                            <DockPanel LastChildFill="False">
                                                <StackPanel DockPanel.Dock="Left">
                                                    <TextBlock x:Name="CardOS" Text="Detecting Windows..." FontSize="12" Foreground="#CBD5E1"/>
                                                    <TextBlock x:Name="CardChassis" Text="Scanning chassis..." FontSize="11" Foreground="#60A5FA" Margin="0,2,0,0"/>
                                                </StackPanel>
                                                <Button x:Name="BtnHeroSkipped" DockPanel.Dock="Right" Content="" Visibility="Collapsed"
                                                        Style="{StaticResource GhostButton}" Padding="10,4" FontSize="10.4" VerticalAlignment="Center"
                                                        Foreground="#FBBF24" BorderBrush="#4A3818"
                                                        ToolTip="View tweaks safely skipped for your hardware"/>
                                            </DockPanel>
                                        </StackPanel>
                                    </Border>

                                    <Border Grid.Column="1" Style="{StaticResource BentoCard}" Margin="6,0,0,0">
                                        <StackPanel>
                                            <DockPanel LastChildFill="False">
                                                <TextBlock DockPanel.Dock="Left" Text="BACKUP VAULT" FontSize="10" FontWeight="Bold" Foreground="#64748B" VerticalAlignment="Center"/>
                                                <Button x:Name="BtnSaveSnapshotDash" DockPanel.Dock="Right" Content="+ Snapshot" Style="{StaticResource GhostButton}" Padding="9,2.5" FontSize="10"/>
                                            </DockPanel>
                                            <TextBlock x:Name="CardBackup" Text="No backup yet" FontSize="22" FontWeight="Bold" Foreground="#FBBF24" Margin="0,8,0,3"/>
                                            <TextBlock x:Name="CardBackupMeta" Text="Original defaults saved automatically before apply." FontSize="11" Foreground="#8B98B0" TextWrapping="Wrap" Margin="0,0,0,12"/>
                                            <StackPanel Orientation="Horizontal">
                                                <Button x:Name="BtnOpenDirDash" Content="Open Folder" Style="{StaticResource GhostButton}" Padding="11,5" FontSize="10.8" Margin="0,0,6,0"/>
                                                <Button x:Name="BtnVerifyBackupDash" Content="Verify Defaults" Style="{StaticResource GhostButton}" Padding="11,5" FontSize="10.8"/>
                                            </StackPanel>
                                        </StackPanel>
                                    </Border>
                                </Grid>

                                <!-- Row 2: 4 Hardware Bento Tiles -->
                                <UniformGrid Columns="4" Margin="0,0,0,14">
                                    <Border Style="{StaticResource BentoCard}" Margin="0,0,6,0" Padding="13">
                                        <StackPanel>
                                            <StackPanel Orientation="Horizontal">
                                                <Ellipse Width="7" Height="7" Fill="#F43F5E" Margin="0,0,6,0"/>
                                                <TextBlock Text="PROCESSOR" FontSize="9.5" FontWeight="Bold" Foreground="#64748B"/>
                                            </StackPanel>
                                            <TextBlock x:Name="CardCPU" Text="..." FontSize="12.5" FontWeight="Bold" Foreground="#F1F5F9" Margin="0,7,0,2" TextTrimming="CharacterEllipsis"/>
                                            <TextBlock x:Name="CardCPUMeta" Text="..." FontSize="11" Foreground="#8B98B0"/>
                                        </StackPanel>
                                    </Border>
                                    <Border Style="{StaticResource BentoCard}" Margin="3,0,3,0" Padding="13">
                                        <StackPanel>
                                            <StackPanel Orientation="Horizontal">
                                                <Ellipse Width="7" Height="7" Fill="#34D399" Margin="0,0,6,0"/>
                                                <TextBlock Text="GRAPHICS" FontSize="9.5" FontWeight="Bold" Foreground="#64748B"/>
                                            </StackPanel>
                                            <TextBlock x:Name="CardGPU" Text="..." FontSize="12.5" FontWeight="Bold" Foreground="#F1F5F9" Margin="0,7,0,2" TextTrimming="CharacterEllipsis"/>
                                            <TextBlock x:Name="CardGPUMeta" Text="..." FontSize="11" Foreground="#8B98B0"/>
                                        </StackPanel>
                                    </Border>
                                    <Border Style="{StaticResource BentoCard}" Margin="3,0,3,0" Padding="13">
                                        <StackPanel>
                                            <StackPanel Orientation="Horizontal">
                                                <Ellipse Width="7" Height="7" Fill="#60A5FA" Margin="0,0,6,0"/>
                                                <TextBlock Text="MEMORY" FontSize="9.5" FontWeight="Bold" Foreground="#64748B"/>
                                            </StackPanel>
                                            <TextBlock x:Name="CardRAM" Text="..." FontSize="15" FontWeight="Bold" Foreground="#F1F5F9" Margin="0,5,0,1"/>
                                            <TextBlock x:Name="CardRAMMeta" Text="..." FontSize="10.4" Foreground="#8B98B0" TextTrimming="CharacterEllipsis"/>
                                        </StackPanel>
                                    </Border>
                                    <Border Style="{StaticResource BentoCard}" Margin="6,0,0,0" Padding="13">
                                        <StackPanel>
                                            <StackPanel Orientation="Horizontal">
                                                <Ellipse Width="7" Height="7" Fill="#FBBF24" Margin="0,0,6,0"/>
                                                <TextBlock Text="OS DRIVE (C:)" FontSize="9.5" FontWeight="Bold" Foreground="#64748B"/>
                                            </StackPanel>
                                            <TextBlock x:Name="CardDrive" Text="..." FontSize="15" FontWeight="Bold" Foreground="#F1F5F9" Margin="0,5,0,1"/>
                                            <TextBlock x:Name="CardDriveMeta" Text="..." FontSize="10.4" Foreground="#8B98B0" TextTrimming="CharacterEllipsis"/>
                                        </StackPanel>
                                    </Border>
                                </UniformGrid>

                                <!-- Row 3: Smart Presets (bottom-aligned buttons) -->
                                <TextBlock Text="SMART PRESETS" FontSize="10" FontWeight="Bold" Foreground="#64748B" Margin="2,4,0,8"/>
                                <UniformGrid Columns="3" Margin="0,0,0,12">
                                    <Border Style="{StaticResource BentoCard}" Margin="0,0,6,0">
                                        <Grid>
                                            <Grid.RowDefinitions>
                                                <RowDefinition Height="Auto"/>
                                                <RowDefinition Height="*"/>
                                                <RowDefinition Height="Auto"/>
                                            </Grid.RowDefinitions>
                                            <TextBlock Grid.Row="0" Text="Adaptive Auto-Profile" FontSize="14.5" FontWeight="Bold" Foreground="#60A5FA"/>
                                            <TextBlock Grid.Row="1" Text="Selects only safe tweaks matched to your Desktop/Laptop, SSD/HDD, RAM, and GPU vendor." FontSize="11.4" Foreground="#8B98B0" TextWrapping="Wrap" Margin="0,6,0,14"/>
                                            <Button Grid.Row="2" x:Name="PresetAuto" Content="Load Auto-Profile" Style="{StaticResource GhostButton}"/>
                                        </Grid>
                                    </Border>
                                    <Border Style="{StaticResource BentoCard}" Margin="3,0,3,0" BorderBrush="#3B2340">
                                        <Grid>
                                            <Grid.RowDefinitions>
                                                <RowDefinition Height="Auto"/>
                                                <RowDefinition Height="*"/>
                                                <RowDefinition Height="Auto"/>
                                            </Grid.RowDefinitions>
                                            <TextBlock Grid.Row="0" Text="Competitive Gaming" FontSize="14.5" FontWeight="Bold" Foreground="#FB7185"/>
                                            <TextBlock Grid.Row="1" Text="GameDVR off, HAGS, Instant Menus, Accessibility off, Privacy cleanup &amp; Adapter power saving off." FontSize="11.4" Foreground="#8B98B0" TextWrapping="Wrap" Margin="0,6,0,14"/>
                                            <Button Grid.Row="2" x:Name="PresetGaming" Content="Load Gaming Preset" Style="{StaticResource PrimaryButton}"/>
                                        </Grid>
                                    </Border>
                                    <Border Style="{StaticResource BentoCard}" Margin="6,0,0,0">
                                        <Grid>
                                            <Grid.RowDefinitions>
                                                <RowDefinition Height="Auto"/>
                                                <RowDefinition Height="*"/>
                                                <RowDefinition Height="Auto"/>
                                            </Grid.RowDefinitions>
                                            <TextBlock Grid.Row="0" Text="Minimal / Safe" FontSize="14.5" FontWeight="Bold" Foreground="#34D399"/>
                                            <TextBlock Grid.Row="1" Text="Lightest touch: Telemetry, Web Search off, Delivery Opt, Driver Block &amp; Instant Menus only." FontSize="11.4" Foreground="#8B98B0" TextWrapping="Wrap" Margin="0,6,0,14"/>
                                            <Button Grid.Row="2" x:Name="PresetMinimal" Content="Load Minimal Preset" Style="{StaticResource GhostButton}"/>
                                        </Grid>
                                    </Border>
                                </UniformGrid>

                                <!-- Row 4: Shareable Custom Profile Import / Export -->
                                <Border Style="{StaticResource BentoCard}" Padding="15,12">
                                    <DockPanel LastChildFill="False">
                                        <StackPanel DockPanel.Dock="Left" VerticalAlignment="Center">
                                            <TextBlock Text="Custom Profile (JSON)" FontSize="13.5" FontWeight="Bold" Foreground="#F1F5F9"/>
                                            <TextBlock Text="Save your current toggle selection to a shareable .json file or import a friend's profile." FontSize="11.2" Foreground="#8B98B0" Margin="0,2,0,0"/>
                                        </StackPanel>
                                        <StackPanel DockPanel.Dock="Right" Orientation="Horizontal" VerticalAlignment="Center">
                                            <Button x:Name="BtnImportProfile" Content="Import Profile" Style="{StaticResource GhostButton}" Margin="0,0,8,0"/>
                                            <Button x:Name="BtnExportProfile" Content="Export Profile" Style="{StaticResource GhostButton}"/>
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
                            <!-- PAGE: NETWORK & DNS -->
                            <StackPanel x:Name="PageNetwork" Visibility="Collapsed">
                                <StackPanel x:Name="NetworkTweaksHost"/>

                                <!-- One-Click DNS Switcher Card -->
                                <Border Style="{StaticResource BentoCard}" Margin="0,8,0,8">
                                    <StackPanel>
                                        <DockPanel LastChildFill="False" Margin="0,0,0,10">
                                            <StackPanel DockPanel.Dock="Left">
                                                <TextBlock Text="One-Click DNS Switcher" FontSize="14" FontWeight="Bold" Foreground="#60A5FA"/>
                                                <TextBlock x:Name="TxtCurrentDns" Text="Active DNS: querying..." FontSize="11.2" Foreground="#8B98B0" Margin="0,2,0,0"/>
                                            </StackPanel>
                                            <Button x:Name="BtnRefreshDns" DockPanel.Dock="Right" Content="Refresh" Style="{StaticResource GhostButton}" Padding="11,4" FontSize="10.8" VerticalAlignment="Center"/>
                                        </DockPanel>
                                        <UniformGrid Columns="4">
                                            <Button x:Name="BtnDnsCloudflare" Content="Cloudflare (1.1.1.1)" Style="{StaticResource GhostButton}" Margin="0,0,6,0" FontSize="11.2"/>
                                            <Button x:Name="BtnDnsGoogle" Content="Google (8.8.8.8)" Style="{StaticResource GhostButton}" Margin="3,0,3,0" FontSize="11.2"/>
                                            <Button x:Name="BtnDnsQuad9" Content="Quad9 (9.9.9.9)" Style="{StaticResource GhostButton}" Margin="3,0,3,0" FontSize="11.2"/>
                                            <Button x:Name="BtnDnsDhcp" Content="Reset to DHCP" Style="{StaticResource GhostButton}" Margin="6,0,0,0" FontSize="11.2"/>
                                        </UniformGrid>
                                    </StackPanel>
                                </Border>

                                <!-- Full Network Reset Card -->
                                <Border Style="{StaticResource BentoCard}" Margin="0,0,0,0">
                                    <DockPanel LastChildFill="False">
                                        <StackPanel DockPanel.Dock="Left" VerticalAlignment="Center" Margin="0,0,12,0">
                                            <TextBlock Text="Full Network Stack Reset (TCP/IP, Winsock, DNS)" FontSize="13.5" FontWeight="Bold" Foreground="#F1F5F9"/>
                                            <TextBlock Text="Briefly disconnects your internet to reset networking. Best used for troubleshooting." FontSize="11.3" Foreground="#8B98B0" Margin="0,2,0,0"/>
                                        </StackPanel>
                                        <Button x:Name="BtnNetReset" DockPanel.Dock="Right" Content="Run Network Reset" Style="{StaticResource DangerButton}" VerticalAlignment="Center"/>
                                    </DockPanel>
                                </Border>
                            </StackPanel>

                            <!-- PAGE: MERGED APPS & DEBLOAT (EXPANDABLE GROUPS + STORE INSPECTOR, NO WIN32) -->
                            <StackPanel x:Name="PageDebloat" Visibility="Collapsed">
                                <Border Style="{StaticResource BentoCard}" Margin="0,0,0,10" Padding="15,12">
                                    <DockPanel LastChildFill="False">
                                        <StackPanel DockPanel.Dock="Left" VerticalAlignment="Center" MaxWidth="540">
                                            <TextBlock Text="Apps &amp; Debloat (Windows Store / Preinstalled)" FontSize="14.5" FontWeight="Bold" Foreground="#F8FAFC"/>
                                            <TextBlock Text="Click any group to expand and toggle individual apps. Keeps Snipping Tool, Camera, Alarms, Sticky Notes, and Media Player. Win32 desktop programs are ignored." FontSize="11.2" Foreground="#8B98B0" TextWrapping="Wrap" Margin="0,2,0,0"/>
                                        </StackPanel>
                                        <StackPanel DockPanel.Dock="Right" Orientation="Horizontal" VerticalAlignment="Center">
                                            <Button x:Name="BtnRescanDebloat" Content="Scan Installed" Style="{StaticResource GhostButton}" Margin="0,0,8,0"/>
                                            <Button x:Name="BtnRunDebloat" Content="Remove Checked" Style="{StaticResource PrimaryButton}"/>
                                        </StackPanel>
                                    </DockPanel>
                                </Border>
                                <StackPanel x:Name="DebloatGroupsHost"/>

                                <Border Style="{StaticResource BentoCard}" Margin="0,12,0,10" Padding="15,12">
                                    <DockPanel LastChildFill="False">
                                        <StackPanel DockPanel.Dock="Left" VerticalAlignment="Center">
                                            <TextBlock Text="All Detected Store / Preinstalled Apps" FontSize="13.5" FontWeight="Bold" Foreground="#60A5FA"/>
                                            <TextBlock Text="Read-only reference with friendly names and descriptions (Win32 apps excluded)." FontSize="11" Foreground="#8B98B0" Margin="0,1.5,0,0"/>
                                        </StackPanel>
                                        <Button x:Name="BtnOpenWinApps" DockPanel.Dock="Right" Content="Windows Apps" Style="{StaticResource GhostButton}" Padding="11,5" FontSize="11" VerticalAlignment="Center"/>
                                    </DockPanel>
                                </Border>
                                <DockPanel Margin="0,0,0,8">
                                    <StackPanel DockPanel.Dock="Right" Orientation="Horizontal" VerticalAlignment="Center">
                                        <Button x:Name="AppFilterAll" Content="All Store" Style="{StaticResource FilterChip}" Background="#17223B" BorderBrush="#2563EB" Foreground="#FFFFFF"/>
                                        <Button x:Name="AppFilterBloat" Content="Bloat &amp; Optional" Style="{StaticResource FilterChip}"/>
                                        <Button x:Name="AppFilterKeep" Content="Keep" Style="{StaticResource FilterChip}" Margin="0"/>
                                    </StackPanel>
                                    <Border Background="#101520" BorderBrush="#1E2738" BorderThickness="1" CornerRadius="8" Padding="10,6" Margin="0,0,12,0">
                                        <Grid>
                                            <TextBlock Text="Filter Store apps..." FontSize="12" Foreground="#4B5970" VerticalAlignment="Center" IsHitTestVisible="False">
                                                <TextBlock.Style>
                                                    <Style TargetType="TextBlock">
                                                        <Setter Property="Visibility" Value="Collapsed"/>
                                                        <Style.Triggers>
                                                            <DataTrigger Binding="{Binding Text, ElementName=TxtFilterApps}" Value="">
                                                                <Setter Property="Visibility" Value="Visible"/>
                                                            </DataTrigger>
                                                        </Style.Triggers>
                                                    </Style>
                                                </TextBlock.Style>
                                            </TextBlock>
                                            <TextBox x:Name="TxtFilterApps" Background="Transparent" BorderThickness="0" Foreground="#F1F5F9" CaretBrush="#F43F5E" FontSize="12" VerticalAlignment="Center"/>
                                        </Grid>
                                    </Border>
                                </DockPanel>
                                <StackPanel x:Name="InstalledAppsHost"/>
                            </StackPanel>

                            <!-- PAGE: STARTUP APPS MANAGER -->
                            <StackPanel x:Name="PageStartup" Visibility="Collapsed">
                                <Border Style="{StaticResource BentoCard}" Margin="0,0,0,10" Padding="15,12">
                                    <DockPanel LastChildFill="False">
                                        <StackPanel DockPanel.Dock="Left" VerticalAlignment="Center" MaxWidth="540">
                                            <TextBlock Text="Startup Apps Manager" FontSize="14.5" FontWeight="Bold" Foreground="#F8FAFC"/>
                                            <TextBlock Text="Toggle HKCU/HKLM Run entries using Windows StartupApproved state (non-destructive, synced with Task Manager)." FontSize="11.4" Foreground="#8B98B0" TextWrapping="Wrap" Margin="0,2,0,0"/>
                                        </StackPanel>
                                        <Button x:Name="BtnRefreshStartup" DockPanel.Dock="Right" Content="Refresh" Style="{StaticResource GhostButton}" VerticalAlignment="Center"/>
                                    </DockPanel>
                                </Border>
                                <Border Background="#101520" BorderBrush="#1E2738" BorderThickness="1" CornerRadius="8" Padding="10,6" Margin="0,0,0,8">
                                    <Grid>
                                        <TextBlock Text="Search startup apps..." FontSize="12" Foreground="#4B5970" VerticalAlignment="Center" IsHitTestVisible="False">
                                            <TextBlock.Style>
                                                <Style TargetType="TextBlock">
                                                    <Setter Property="Visibility" Value="Collapsed"/>
                                                    <Style.Triggers>
                                                        <DataTrigger Binding="{Binding Text, ElementName=TxtSearchStartup}" Value="">
                                                            <Setter Property="Visibility" Value="Visible"/>
                                                        </DataTrigger>
                                                    </Style.Triggers>
                                                </Style>
                                            </TextBlock.Style>
                                        </TextBlock>
                                        <TextBox x:Name="TxtSearchStartup" Background="Transparent" BorderThickness="0" Foreground="#F1F5F9" CaretBrush="#F43F5E" FontSize="12" VerticalAlignment="Center"/>
                                    </Grid>
                                </Border>
                                <StackPanel x:Name="StartupItemsHost"/>
                            </StackPanel>

                            <!-- PAGE: MAINTENANCE -->
                            <StackPanel x:Name="PageFixes" Visibility="Collapsed">
                                <UniformGrid Columns="2" Margin="0,0,0,10">
                                    <Border Style="{StaticResource BentoCard}" Margin="0,0,6,10">
                                        <StackPanel>
                                            <TextBlock Text="Clean Temporary Files" FontSize="14.5" FontWeight="Bold" Foreground="#F1F5F9"/>
                                            <TextBlock Text="Deletes unlocked files inside %TEMP% and C:\Windows\Temp." FontSize="11.5" Foreground="#8B98B0" TextWrapping="Wrap" Margin="0,5,0,12"/>
                                            <Button x:Name="BtnCleanTemp" Content="Clean Temp Files" Style="{StaticResource GhostButton}" HorizontalAlignment="Left"/>
                                        </StackPanel>
                                    </Border>
                                    <Border Style="{StaticResource BentoCard}" Margin="6,0,0,10">
                                        <StackPanel>
                                            <TextBlock Text="System File Checker &amp; DISM" FontSize="14.5" FontWeight="Bold" Foreground="#F1F5F9"/>
                                            <TextBlock Text="Repair corrupted Windows system files or component store." FontSize="11.5" Foreground="#8B98B0" TextWrapping="Wrap" Margin="0,5,0,12"/>
                                            <StackPanel Orientation="Horizontal">
                                                <Button x:Name="BtnSFC" Content="sfc /scannow" Style="{StaticResource GhostButton}" Margin="0,0,6,0"/>
                                                <Button x:Name="BtnDISM" Content="DISM Repair" Style="{StaticResource GhostButton}"/>
                                            </StackPanel>
                                        </StackPanel>
                                    </Border>
                                    <Border Style="{StaticResource BentoCard}" Margin="0,0,6,0">
                                        <StackPanel>
                                            <TextBlock Text="Verify Backed-Up Defaults &amp; Folder" FontSize="14.5" FontWeight="Bold" Foreground="#F1F5F9"/>
                                            <TextBlock Text="Compare current system state against backup_state.json or inspect files in ProgramData." FontSize="11.5" Foreground="#8B98B0" TextWrapping="Wrap" Margin="0,5,0,12"/>
                                            <StackPanel Orientation="Horizontal">
                                                <Button x:Name="BtnVerifyBackup" Content="Verify Defaults" Style="{StaticResource GhostButton}" Margin="0,0,6,0"/>
                                                <Button x:Name="BtnOpenDir" Content="Open Folder" Style="{StaticResource GhostButton}"/>
                                            </StackPanel>
                                        </StackPanel>
                                    </Border>
                                    <Border Style="{StaticResource BentoCard}" Margin="6,0,0,0">
                                        <StackPanel>
                                            <TextBlock Text="Export Anonymized System Specs" FontSize="14.5" FontWeight="Bold" Foreground="#F1F5F9"/>
                                            <TextBlock Text="Copies clean Discord/GitHub Markdown with OS, CPU, GPU, RAM, SSD, and driver info (no PII)." FontSize="11.5" Foreground="#8B98B0" TextWrapping="Wrap" Margin="0,5,0,12"/>
                                            <Button x:Name="BtnExportSpecs" Content="Copy Spec Sheet" Style="{StaticResource PrimaryButton}" HorizontalAlignment="Left"/>
                                        </StackPanel>
                                    </Border>
                                </UniformGrid>

                                <!-- Driver & Windows Update Quick Viewer -->
                                <Border Style="{StaticResource BentoCard}" Margin="0,0,0,10">
                                    <DockPanel LastChildFill="False">
                                        <StackPanel DockPanel.Dock="Left">
                                            <TextBlock Text="Driver &amp; Windows Update Quick Viewer" FontSize="14" FontWeight="Bold" Foreground="#60A5FA"/>
                                            <TextBlock x:Name="TxtDriverSummary" Text="Click Refresh to inspect GPU driver version/date and last Windows Update." FontSize="11.4" Foreground="#CBD5E1" Margin="0,5,0,0" TextWrapping="Wrap"/>
                                        </StackPanel>
                                        <Button x:Name="BtnRefreshDrivers" DockPanel.Dock="Right" Content="Refresh" Style="{StaticResource GhostButton}" VerticalAlignment="Center"/>
                                    </DockPanel>
                                </Border>

                                <!-- Restore Point Manager -->
                                <Border Style="{StaticResource BentoCard}" Margin="0,0,0,10">
                                    <StackPanel>
                                        <DockPanel LastChildFill="False" Margin="0,0,0,8">
                                            <TextBlock DockPanel.Dock="Left" Text="System Restore Point Manager" FontSize="14" FontWeight="Bold" Foreground="#34D399" VerticalAlignment="Center"/>
                                            <StackPanel DockPanel.Dock="Right" Orientation="Horizontal">
                                                <Button x:Name="BtnOpenRstrui" Content="Open Windows Restore" Style="{StaticResource GhostButton}" Padding="11,4" FontSize="10.8" Margin="0,0,6,0"/>
                                                <Button x:Name="BtnRefreshRp" Content="Refresh" Style="{StaticResource GhostButton}" Padding="11,4" FontSize="10.8" Margin="0,0,6,0"/>
                                                <Button x:Name="BtnCreateRpMaint" Content="Create Restore Point" Style="{StaticResource GhostButton}" Padding="11,4" FontSize="10.8"/>
                                            </StackPanel>
                                        </DockPanel>
                                        <TextBox x:Name="TxtRestorePoints"
                                                 Background="#090C12" Foreground="#CBD5E1" BorderBrush="#1E2738" BorderThickness="1"
                                                 FontFamily="Consolas" FontSize="11.2" IsReadOnly="True" TextWrapping="Wrap"
                                                 VerticalScrollBarVisibility="Auto" Height="105" Padding="10"
                                                 Text="Click Refresh to view existing System Restore Points."/>
                                    </StackPanel>
                                </Border>

                                <!-- Backup Snapshot Picker & Restore -->
                                <Border Style="{StaticResource BentoCard}" Margin="0,0,0,10">
                                    <StackPanel>
                                        <DockPanel LastChildFill="False" Margin="0,0,0,8">
                                            <TextBlock DockPanel.Dock="Left" Text="Backup Snapshots" FontSize="14" FontWeight="Bold" Foreground="#FBBF24" VerticalAlignment="Center"/>
                                            <StackPanel DockPanel.Dock="Right" Orientation="Horizontal">
                                                <Button x:Name="BtnRefreshSnapshots" Content="Refresh" Style="{StaticResource GhostButton}" Padding="11,4" FontSize="10.8" Margin="0,0,6,0"/>
                                                <Button x:Name="BtnCreateSnapMaint" Content="+ Snapshot" Style="{StaticResource GhostButton}" Padding="11,4" FontSize="10.8" Margin="0,0,6,0"/>
                                                <Button x:Name="BtnRestoreSelectedSnap" Content="Restore Selected" Style="{StaticResource DangerButton}" Padding="11,4" FontSize="10.8"/>
                                            </StackPanel>
                                        </DockPanel>
                                        <ComboBox x:Name="CmbSnapshots" Style="{StaticResource DarkComboBox}" FontSize="11.5"/>
                                    </StackPanel>
                                </Border>

                                <!-- Read-Only Backup Vault Viewer -->
                                <Border Style="{StaticResource BentoCard}">
                                    <StackPanel>
                                        <DockPanel LastChildFill="False" Margin="0,0,0,8">
                                            <TextBlock DockPanel.Dock="Left" Text="Backup Viewer (Saved vs Current)" FontSize="14" FontWeight="Bold" Foreground="#60A5FA" VerticalAlignment="Center"/>
                                            <StackPanel DockPanel.Dock="Right" Orientation="Horizontal">
                                                <Button x:Name="BtnViewBaseline" Content="View Baseline" Style="{StaticResource GhostButton}" Padding="11,4" FontSize="10.8" Margin="0,0,6,0"/>
                                                <Button x:Name="BtnViewSnapshot" Content="View Selected Snapshot" Style="{StaticResource GhostButton}" Padding="11,4" FontSize="10.8"/>
                                            </StackPanel>
                                        </DockPanel>
                                        <TextBox x:Name="TxtBackupViewer"
                                                 Background="#090C12" Foreground="#CBD5E1" BorderBrush="#1E2738" BorderThickness="1"
                                                 FontFamily="Consolas" FontSize="10.8" IsReadOnly="True" TextWrapping="Wrap"
                                                 VerticalScrollBarVisibility="Auto" Height="150" Padding="10"
                                                 Text="Click 'View Baseline' to compare backup_state.json against your PC's live settings."/>
                                    </StackPanel>
                                </Border>
                            </StackPanel>

                            <!-- PAGE: TESTER LAB -->
                            <StackPanel x:Name="PageTester" Visibility="Collapsed">
                                <UniformGrid Columns="2" Margin="0,0,0,10">
                                    <Border Style="{StaticResource BentoCard}" Margin="0,0,6,8">
                                        <StackPanel>
                                            <TextBlock Text="1. Dry Run Simulation" FontSize="14" FontWeight="Bold" Foreground="#60A5FA"/>
                                            <TextBlock Text="Simulates every tweak against your hardware profile without modifying Windows." FontSize="11.3" Foreground="#8B98B0" TextWrapping="Wrap" Margin="0,4,0,12"/>
                                            <Button x:Name="BtnDryRun" Content="Run Dry Run" Style="{StaticResource GhostButton}" HorizontalAlignment="Left"/>
                                        </StackPanel>
                                    </Border>
                                    <Border Style="{StaticResource BentoCard}" Margin="6,0,0,8">
                                        <StackPanel>
                                            <TextBlock Text="2. Round-Trip Revert Test" FontSize="14" FontWeight="Bold" Foreground="#FB7185"/>
                                            <TextBlock Text="Backs up, applies, verifies target, reverts from backup_state.json, and verifies original state." FontSize="11.3" Foreground="#8B98B0" TextWrapping="Wrap" Margin="0,4,0,12"/>
                                            <Button x:Name="BtnRoundTrip" Content="Run Round-Trip Test" Style="{StaticResource PrimaryButton}" HorizontalAlignment="Left"/>
                                        </StackPanel>
                                    </Border>
                                    <Border Style="{StaticResource BentoCard}" Margin="0,0,6,0">
                                        <StackPanel>
                                            <TextBlock Text="3. Export Anonymized Report" FontSize="14" FontWeight="Bold" Foreground="#34D399"/>
                                            <TextBlock Text="Saves tachyon-test-report.json and copies Discord Markdown (strips usernames, hostnames, serials)." FontSize="11.3" Foreground="#8B98B0" TextWrapping="Wrap" Margin="0,4,0,12"/>
                                            <Button x:Name="BtnExportReport" Content="Export &amp; Copy Report" Style="{StaticResource GhostButton}" HorizontalAlignment="Left"/>
                                        </StackPanel>
                                    </Border>
                                    <Border Style="{StaticResource BentoCard}" Margin="6,0,0,0">
                                        <StackPanel>
                                            <TextBlock Text="4. Windows Sandbox Generator" FontSize="14" FontWeight="Bold" Foreground="#FBBF24"/>
                                            <TextBlock Text="Creates a ready-to-launch .wsb config for safe smoke testing of non-kernel tweaks." FontSize="11.3" Foreground="#8B98B0" TextWrapping="Wrap" Margin="0,4,0,12"/>
                                            <Button x:Name="BtnGenSandbox" Content="Generate .wsb Config" Style="{StaticResource GhostButton}" HorizontalAlignment="Left"/>
                                        </StackPanel>
                                    </Border>
                                </UniformGrid>

                                <Border Style="{StaticResource BentoCard}">
                                    <StackPanel>
                                        <DockPanel LastChildFill="False" Margin="0,0,0,8">
                                            <TextBlock DockPanel.Dock="Left" Text="TESTER CONSOLE OUTPUT" FontSize="10" FontWeight="Bold" Foreground="#60A5FA" VerticalAlignment="Center"/>
                                            <Button x:Name="BtnClearTesterLog" DockPanel.Dock="Right" Content="Clear" Style="{StaticResource GhostButton}" Padding="12,3" FontSize="10.5"/>
                                        </DockPanel>
                                        <TextBox x:Name="TxtTesterLog"
                                                 Background="#090C12"
                                                 Foreground="#E2E8F0"
                                                 BorderBrush="#1E2738"
                                                 BorderThickness="1"
                                                 FontFamily="Consolas"
                                                 FontSize="11.5"
                                                 IsReadOnly="True"
                                                 TextWrapping="Wrap"
                                                 VerticalScrollBarVisibility="Auto"
                                                 AcceptsReturn="True"
                                                 Height="230"
                                                 Padding="11"
                                                 Text="Ready. Run Dry Run to simulate tweaks or toggle tweaks and run Round-Trip Test."/>
                                    </StackPanel>
                                </Border>
                            </StackPanel>

                            <!-- PAGE: IN-APP CONSOLE & DEBUG LOG -->
                            <StackPanel x:Name="PageConsole" Visibility="Collapsed">
                                <Border Style="{StaticResource BentoCard}" Margin="0,0,0,10" Padding="15,12">
                                    <DockPanel LastChildFill="False">
                                        <StackPanel DockPanel.Dock="Left" VerticalAlignment="Center">
                                            <TextBlock Text="In-App Console &amp; Debug Log" FontSize="14.5" FontWeight="Bold" Foreground="#F8FAFC"/>
                                            <TextBlock Text="Live activity, warnings, backup status, and errors captured inside Tachyon (background PowerShell hidden)." FontSize="11.3" Foreground="#8B98B0" Margin="0,2,0,0"/>
                                        </StackPanel>
                                        <StackPanel DockPanel.Dock="Right" Orientation="Horizontal" VerticalAlignment="Center">
                                            <Button x:Name="BtnTogglePsConsole" Content="Show PS Window" Style="{StaticResource GhostButton}" Margin="0,0,6,0" Padding="11,5" FontSize="11"/>
                                            <Button x:Name="BtnCopyConsole" Content="Copy Log" Style="{StaticResource GhostButton}" Margin="0,0,6,0" Padding="11,5" FontSize="11"/>
                                            <Button x:Name="BtnOpenLogFile" Content="Open File" Style="{StaticResource GhostButton}" Margin="0,0,6,0" Padding="11,5" FontSize="11"/>
                                            <Button x:Name="BtnClearConsole" Content="Clear" Style="{StaticResource DangerButton}" Padding="11,5" FontSize="11"/>
                                        </StackPanel>
                                    </DockPanel>
                                </Border>

                                <Border Style="{StaticResource BentoCard}">
                                    <TextBox x:Name="TxtAppConsole"
                                             Background="#090C12"
                                             Foreground="#CBD5E1"
                                             BorderBrush="#1E2738"
                                             BorderThickness="1"
                                             FontFamily="Consolas"
                                             FontSize="11.4"
                                             IsReadOnly="True"
                                             TextWrapping="Wrap"
                                             VerticalScrollBarVisibility="Auto"
                                             AcceptsReturn="True"
                                             Height="460"
                                             Padding="12"
                                             Text=""/>
                                </Border>
                            </StackPanel>

                            <!-- PAGE: OPTIMIZER SETTINGS -->
                            <StackPanel x:Name="PageSettings" Visibility="Collapsed">
                                <!-- Startup & Behavior -->
                                <Border Style="{StaticResource BentoCard}" Margin="0,0,0,10">
                                    <StackPanel>
                                        <TextBlock Text="STARTUP &amp; BEHAVIOR" FontSize="10" FontWeight="Bold" Foreground="#60A5FA" Margin="0,0,0,10"/>

                                        <DockPanel LastChildFill="False" Margin="0,0,0,12">
                                            <StackPanel DockPanel.Dock="Left" VerticalAlignment="Center">
                                                <TextBlock Text="Skip Splash Animation on Launch" FontSize="13" FontWeight="SemiBold" Foreground="#F1F5F9"/>
                                                <TextBlock Text="Opens the main dashboard immediately for faster repeat launches." FontSize="11" Foreground="#8B98B0" Margin="0,1.5,0,0"/>
                                            </StackPanel>
                                            <CheckBox x:Name="ChkSkipSplashPref" DockPanel.Dock="Right" Style="{StaticResource PillToggle}" VerticalAlignment="Center"/>
                                        </DockPanel>

                                        <Border Height="1" Background="#1A2232" Margin="0,0,0,12"/>

                                        <DockPanel LastChildFill="False" Margin="0,0,0,12">
                                            <StackPanel DockPanel.Dock="Left" VerticalAlignment="Center">
                                                <TextBlock Text="Hide Background PowerShell Window on Launch" FontSize="13" FontWeight="SemiBold" Foreground="#F1F5F9"/>
                                                <TextBlock Text="Keeps logs inside the Console Log tab instead of showing the black console window." FontSize="11" Foreground="#8B98B0" Margin="0,1.5,0,0"/>
                                            </StackPanel>
                                            <CheckBox x:Name="ChkHideConsolePref" DockPanel.Dock="Right" Style="{StaticResource PillToggle}" VerticalAlignment="Center"/>
                                        </DockPanel>

                                        <Border Height="1" Background="#1A2232" Margin="0,0,0,12"/>

                                        <DockPanel LastChildFill="False" Margin="0,0,0,12">
                                            <StackPanel DockPanel.Dock="Left" VerticalAlignment="Center">
                                                <TextBlock Text="Auto-Check for GitHub Updates on Launch" FontSize="13" FontWeight="SemiBold" Foreground="#F1F5F9"/>
                                                <TextBlock Text="Read-only check against Hwaanx/Tachyon-Optimizer releases. Turn off for offline use." FontSize="11" Foreground="#8B98B0" Margin="0,1.5,0,0"/>
                                            </StackPanel>
                                            <CheckBox x:Name="ChkAutoUpdatePref" DockPanel.Dock="Right" Style="{StaticResource PillToggle}" VerticalAlignment="Center"/>
                                        </DockPanel>

                                        <Border Height="1" Background="#1A2232" Margin="0,0,0,12"/>

                                        <DockPanel LastChildFill="False">
                                            <StackPanel DockPanel.Dock="Left" VerticalAlignment="Center">
                                                <TextBlock Text="Auto-Scan Store Apps When Opening Apps &amp; Debloat" FontSize="13" FontWeight="SemiBold" Foreground="#F1F5F9"/>
                                                <TextBlock Text="Automatically detects installed preinstalled/Store apps the first time you open the tab." FontSize="11" Foreground="#8B98B0" Margin="0,1.5,0,0"/>
                                            </StackPanel>
                                            <CheckBox x:Name="ChkAutoScanAppsPref" DockPanel.Dock="Right" Style="{StaticResource PillToggle}" VerticalAlignment="Center"/>
                                        </DockPanel>
                                    </StackPanel>
                                </Border>

                                <!-- Apply & Safety Controls -->
                                <Border Style="{StaticResource BentoCard}" Margin="0,0,0,10">
                                    <StackPanel>
                                        <TextBlock Text="APPLY &amp; SAFETY CONTROLS" FontSize="10" FontWeight="Bold" Foreground="#FB7185" Margin="0,0,0,10"/>

                                        <DockPanel LastChildFill="False" Margin="0,0,0,12">
                                            <StackPanel DockPanel.Dock="Left" VerticalAlignment="Center">
                                                <TextBlock Text="Hold-to-Apply Duration" FontSize="13" FontWeight="SemiBold" Foreground="#F1F5F9"/>
                                                <TextBlock Text="Prevents accidental clicks on the Apply button. Set Instant for fast repeat testing." FontSize="11" Foreground="#8B98B0" Margin="0,1.5,0,0"/>
                                            </StackPanel>
                                            <StackPanel DockPanel.Dock="Right" Orientation="Horizontal" VerticalAlignment="Center">
                                                <Button x:Name="BtnHold3s" Content="3s (Safest)" Style="{StaticResource FilterChip}" Background="#17223B" BorderBrush="#2563EB" Foreground="#FFFFFF"/>
                                                <Button x:Name="BtnHold15s" Content="1.5s" Style="{StaticResource FilterChip}"/>
                                                <Button x:Name="BtnHoldInstant" Content="Instant" Style="{StaticResource FilterChip}" Margin="0"/>
                                            </StackPanel>
                                        </DockPanel>

                                        <Border Height="1" Background="#1A2232" Margin="0,0,0,12"/>

                                        <DockPanel LastChildFill="False" Margin="0,0,0,12">
                                            <StackPanel DockPanel.Dock="Left" VerticalAlignment="Center">
                                                <TextBlock Text="Confirm with Diff Preview Before Applying" FontSize="13" FontWeight="SemiBold" Foreground="#F1F5F9"/>
                                                <TextBlock Text="Shows every registry/service change before writing anything to Windows." FontSize="11" Foreground="#8B98B0" Margin="0,1.5,0,0"/>
                                            </StackPanel>
                                            <CheckBox x:Name="ChkShowDiffPref" DockPanel.Dock="Right" Style="{StaticResource PillToggle}" VerticalAlignment="Center"/>
                                        </DockPanel>

                                        <Border Height="1" Background="#1A2232" Margin="0,0,0,12"/>

                                        <DockPanel LastChildFill="False">
                                            <StackPanel DockPanel.Dock="Left" VerticalAlignment="Center">
                                                <TextBlock Text="Auto-Snapshot Before Every Apply" FontSize="13" FontWeight="SemiBold" Foreground="#F1F5F9"/>
                                                <TextBlock Text="Saves a timestamped backup copy in snapshots/ before applying changes (baseline backup is always kept)." FontSize="11" Foreground="#8B98B0" Margin="0,1.5,0,0"/>
                                            </StackPanel>
                                            <CheckBox x:Name="ChkAutoSnapPref" DockPanel.Dock="Right" Style="{StaticResource PillToggle}" VerticalAlignment="Center"/>
                                        </DockPanel>
                                    </StackPanel>
                                </Border>

                                <!-- Logs, Snapshots & Storage -->
                                <Border Style="{StaticResource BentoCard}" Margin="0,0,0,10">
                                    <DockPanel LastChildFill="False">
                                        <StackPanel DockPanel.Dock="Left" VerticalAlignment="Center" MaxWidth="460">
                                            <TextBlock Text="LOGS, SNAPSHOTS &amp; DATA FOLDER" FontSize="10" FontWeight="Bold" Foreground="#FBBF24" Margin="0,0,0,4"/>
                                            <TextBlock x:Name="TxtStorageStats" Text="Scanning %ProgramData%\TachyonOptimizer..." FontSize="11.5" Foreground="#CBD5E1" TextWrapping="Wrap"/>
                                            <TextBlock Text="Clearing logs or snapshots never deletes your baseline backup_state.json." FontSize="10.8" Foreground="#64748B" Margin="0,2,0,0"/>
                                        </StackPanel>
                                        <StackPanel DockPanel.Dock="Right" Orientation="Horizontal" VerticalAlignment="Center">
                                            <Button x:Name="BtnClearLogFile" Content="Clear Log" Style="{StaticResource GhostButton}" Padding="11,5" FontSize="11" Margin="0,0,6,0"/>
                                            <Button x:Name="BtnClearSnapshots" Content="Clear Snapshots" Style="{StaticResource DangerButton}" Padding="11,5" FontSize="11" Margin="0,0,6,0"/>
                                            <Button x:Name="BtnOpenDataDirSettings" Content="Open Folder" Style="{StaticResource GhostButton}" Padding="11,5" FontSize="11"/>
                                        </StackPanel>
                                    </DockPanel>
                                </Border>

                                <!-- About & Integrity -->
                                <Border Style="{StaticResource BentoCard}">
                                    <DockPanel LastChildFill="False">
                                        <StackPanel DockPanel.Dock="Left" VerticalAlignment="Center" MaxWidth="440">
                                            <TextBlock Text="ABOUT &amp; INTEGRITY" FontSize="10" FontWeight="Bold" Foreground="#34D399" Margin="0,0,0,4"/>
                                            <TextBlock x:Name="TxtAboutSummary" Text="Tachyon Optimizer (Pure PowerShell 5.1+ WPF, MIT License)" FontSize="12.5" FontWeight="SemiBold" Foreground="#F1F5F9"/>
                                            <TextBlock Text="Preferences stored in %ProgramData%\TachyonOptimizer\ui_prefs.json. Resetting only restores app settings." FontSize="10.8" Foreground="#8B98B0" TextWrapping="Wrap" Margin="0,2,0,0"/>
                                        </StackPanel>
                                        <StackPanel DockPanel.Dock="Right" Orientation="Horizontal" VerticalAlignment="Center">
                                            <Button x:Name="BtnSettingsGitHub" Content="GitHub" Style="{StaticResource GhostButton}" Padding="10,5" FontSize="11" Margin="0,0,6,0"/>
                                            <Button x:Name="BtnSettingsBug" Content="Report Bug" Style="{StaticResource GhostButton}" Padding="10,5" FontSize="11" Margin="0,0,6,0"/>
                                            <Button x:Name="BtnSettingsSuggest" Content="Suggest Tweak" Style="{StaticResource GhostButton}" Padding="10,5" FontSize="11" Margin="0,0,6,0"/>
                                            <Button x:Name="BtnResetUiPrefs" Content="Reset Settings" Style="{StaticResource DangerButton}" Padding="10,5" FontSize="11"/>
                                        </StackPanel>
                                    </DockPanel>
                                </Border>
                            </StackPanel>
                        </StackPanel>
                    </ScrollViewer>

                    <!-- STICKY BOTTOM ACTION DOCK -->
                    <Border Grid.Row="4" Background="#0C1018" BorderBrush="#1A2232" BorderThickness="0,1,0,0">
                        <StackPanel>
                            <!-- Slim Inline Progress Strip (shown during Apply / Revert) -->
                            <Border x:Name="WorkProgressWrap" Visibility="Collapsed" Height="3" Background="#141B29" ClipToBounds="True">
                                <Border x:Name="WorkProgressFill" HorizontalAlignment="Left" Width="0">
                                    <Border.Background>
                                        <LinearGradientBrush StartPoint="0,0" EndPoint="1,0">
                                            <GradientStop Color="#F43F5E" Offset="0"/>
                                            <GradientStop Color="#2563EB" Offset="1"/>
                                        </LinearGradientBrush>
                                    </Border.Background>
                                </Border>
                            </Border>
                            <DockPanel Margin="24,11">
                            <StackPanel DockPanel.Dock="Right" Orientation="Horizontal" VerticalAlignment="Center">
                                <Button x:Name="BtnQuickConsole" Content="&gt;_ Log" Style="{StaticResource SubtleDockButton}" Margin="0,0,2,0" ToolTip="Open In-App Console"/>
                                <Button x:Name="BtnClearAllTweaks" Content="Reset" Style="{StaticResource SubtleDockButton}" Margin="0,0,8,0" ToolTip="Reset all toggles back to your PC's current state"/>
                                <Border Background="#111827" BorderBrush="#243045" BorderThickness="1" CornerRadius="14" Padding="11,5" Margin="0,0,10,0" VerticalAlignment="Center"
                                        ToolTip="Only changes from your PC's current state are queued. Toggling ON applies; toggling an already-applied tweak OFF reverts from backup_state.json.">
                                    <TextBlock x:Name="TxtSelectedCount" Text="0 pending" FontSize="11.5" FontWeight="SemiBold" Foreground="#93C5FD"/>
                                </Border>
                                <Button x:Name="BtnRevert" Content="Revert Backup" Style="{StaticResource DangerButton}" Margin="0,0,8,0"/>
                                <!-- 3-Second Hold-to-Apply Button with Live Progress Fill -->
                                <Border x:Name="HoldApplyWrap" Width="178" Height="36" CornerRadius="8" Background="#161D2C" BorderBrush="#2A3955" BorderThickness="1" ClipToBounds="True" Cursor="Hand"
                                        ToolTip="Hold for 3 seconds to review and apply pending changes. Release early to cancel.">
                                    <Grid>
                                        <Border x:Name="HoldApplyFill" HorizontalAlignment="Left" Width="0" CornerRadius="7" IsHitTestVisible="False">
                                            <Border.Background>
                                                <LinearGradientBrush StartPoint="0,0" EndPoint="1,0">
                                                    <GradientStop Color="#F43F5E" Offset="0"/>
                                                    <GradientStop Color="#2563EB" Offset="1"/>
                                                </LinearGradientBrush>
                                            </Border.Background>
                                        </Border>
                                        <TextBlock x:Name="TxtHoldApply" Text="HOLD 3s TO APPLY" FontSize="11.6" FontWeight="Bold" Foreground="#F8FAFC" HorizontalAlignment="Center" VerticalAlignment="Center" IsHitTestVisible="False"/>
                                    </Grid>
                                </Border>
                            </StackPanel>
                            <StackPanel Orientation="Horizontal" VerticalAlignment="Center" Margin="0,0,12,0">
                                <Ellipse x:Name="DotStatus" Width="8" Height="8" Fill="#60A5FA" Margin="0,0,9,0"/>
                                <TextBlock x:Name="TxtStatus" Text="Scanning system profile..." FontSize="12" Foreground="#CBD5E1" TextTrimming="CharacterEllipsis"/>
                            </StackPanel>
                        </DockPanel>
                        </StackPanel>
                    </Border>
                </Grid>
            </Grid>

            <!-- NAMED BACKUP SNAPSHOT BAR ABOVE TESTER CONSOLE -->
            <!-- Toast Notification Popup (bottom-right, auto-dismiss) -->
            <Border x:Name="ToastCard"
                    Panel.ZIndex="15"
                    Visibility="Collapsed"
                    HorizontalAlignment="Right"
                    VerticalAlignment="Bottom"
                    Margin="0,0,24,68"
                    MaxWidth="360"
                    Background="#131B2C"
                    BorderBrush="#2563EB"
                    BorderThickness="1"
                    CornerRadius="10"
                    Padding="14,10"
                    IsHitTestVisible="False">
                <StackPanel Orientation="Horizontal">
                    <Ellipse x:Name="ToastDot" Width="8" Height="8" Fill="#34D399" Margin="0,0,10,0" VerticalAlignment="Center"/>
                    <TextBlock x:Name="ToastText" Text="" FontSize="12" FontWeight="SemiBold" Foreground="#F8FAFC" TextWrapping="Wrap" MaxWidth="310"/>
                </StackPanel>
            </Border>

            <!-- Pending Changes Diff Preview Modal -->
            <Grid x:Name="DiffModal" Panel.ZIndex="18" Visibility="Collapsed" Background="#B805070B">
                <Border Width="640" MaxHeight="560" Background="#0E131D" BorderBrush="#26334D" BorderThickness="1" CornerRadius="14" Padding="20" HorizontalAlignment="Center" VerticalAlignment="Center">
                    <StackPanel>
                        <TextBlock Text="Review Pending Changes" FontSize="18" FontWeight="Bold" Foreground="#F8FAFC"/>
                        <TextBlock x:Name="TxtDiffHeader" Text="" FontSize="12" Foreground="#93C5FD" TextWrapping="Wrap" Margin="0,6,0,10"/>
                        <TextBox x:Name="TxtDiffDetails"
                                 Background="#090C12" Foreground="#CBD5E1" BorderBrush="#1E2738" BorderThickness="1"
                                 FontFamily="Consolas" FontSize="10.8" IsReadOnly="True" TextWrapping="Wrap"
                                 VerticalScrollBarVisibility="Auto" Height="310" Padding="11" Margin="0,0,0,14"/>
                        <DockPanel LastChildFill="False">
                            <TextBlock x:Name="TxtDiffWarning" DockPanel.Dock="Left" Text="" FontSize="11" Foreground="#FBBF24" VerticalAlignment="Center" MaxWidth="380" TextWrapping="Wrap"/>
                            <StackPanel DockPanel.Dock="Right" Orientation="Horizontal">
                                <Button x:Name="BtnDiffCancel" Content="Cancel" Style="{StaticResource GhostButton}" Margin="0,0,8,0"/>
                                <Button x:Name="BtnDiffConfirm" Content="Confirm &amp; Apply" Style="{StaticResource PrimaryButton}"/>
                            </StackPanel>
                        </DockPanel>
                    </StackPanel>
                </Border>
            </Grid>

            <!-- Restore Point 3-Choice Prompt Modal -->
            <Grid x:Name="RestorePointModal" Panel.ZIndex="18" Visibility="Collapsed" Background="#B805070B">
                <Border Width="490" Background="#0E131D" BorderBrush="#26334D" BorderThickness="1" CornerRadius="14" Padding="22" HorizontalAlignment="Center" VerticalAlignment="Center">
                    <StackPanel>
                        <TextBlock Text="System Restore Point" FontSize="18" FontWeight="Bold" Foreground="#F8FAFC"/>
                        <TextBlock Text="Choose whether to create a new System Restore Point in the background, or open the Restore Point Manager in Maintenance to view existing points and launch Windows System Restore." FontSize="11.8" Foreground="#94A3B8" TextWrapping="Wrap" Margin="0,7,0,18"/>
                        <StackPanel>
                            <Button x:Name="BtnRpModalCreate" Content="Create Restore Point Now" Style="{StaticResource PrimaryButton}" Margin="0,0,0,8" Padding="14,10"/>
                            <Button x:Name="BtnRpModalOpenMgr" Content="Open Restore Point Manager" Style="{StaticResource GhostButton}" Margin="0,0,0,8" Padding="14,9"/>
                            <Button x:Name="BtnRpModalCancel" Content="Cancel" Style="{StaticResource GhostButton}" Padding="14,8"/>
                        </StackPanel>
                    </StackPanel>
                </Border>
            </Grid>

            <!-- SEAMLESS SINGLE-WINDOW SPLASH OVERLAY -->
            $splashOverlayXml
        </Grid>
    </Border>
</Window>
"@

    $reader = New-Object System.Xml.XmlNodeReader $xaml
    $Window = [Windows.Markup.XamlReader]::Load($reader)

    # Clamp maximized size to work area so frameless window never hides the taskbar
    $Window.MaxHeight = [System.Windows.SystemParameters]::WorkArea.Height + 12
    $Window.MaxWidth  = [System.Windows.SystemParameters]::WorkArea.Width + 12

    $MainContent      = $Window.FindName("MainContent")
    $MainContentScale = $Window.FindName("MainContentScale")
    $WindowFrame      = $Window.FindName("WindowFrame")
    $RestartBanner    = $Window.FindName("RestartBanner")

    # Frameless Window Chrome
    $Window.FindName("TopDragBar").Add_MouseLeftButtonDown({
        param($s, $e)
        if ($e.ClickCount -eq 2) {
            if ($Window.WindowState -eq "Maximized") {
                $Window.WindowState = "Normal"
                $WindowFrame.CornerRadius = New-Object System.Windows.CornerRadius(14)
            } else {
                $Window.WindowState = "Maximized"
                $WindowFrame.CornerRadius = New-Object System.Windows.CornerRadius(0)
            }
        } else {
            try { $Window.DragMove() } catch {}
        }
    })
    $Window.FindName("RailBrandHeader").Add_MouseLeftButtonDown({ try { $Window.DragMove() } catch {} })
    $Window.FindName("BtnWinMin").Add_Click({ $Window.WindowState = "Minimized" })
    $Window.FindName("BtnWinMax").Add_Click({
        if ($Window.WindowState -eq "Maximized") {
            $Window.WindowState = "Normal"
            $WindowFrame.CornerRadius = New-Object System.Windows.CornerRadius(14)
        } else {
            $Window.WindowState = "Maximized"
            $WindowFrame.CornerRadius = New-Object System.Windows.CornerRadius(0)
        }
    })
    $Window.FindName("BtnWinClose").Add_Click({ $Window.Close() })

    # Smart Post-Apply Banner actions (Restart PC OR Restart Explorer)
    $script:BannerMode = "reboot"
    $Window.FindName("BtnRestartLater").Add_Click({ $RestartBanner.Visibility = "Collapsed" })
    $Window.FindName("BtnRestartAction").Add_Click({
        if ($script:BannerMode -eq "explorer") {
            try {
                Stop-Process -Name "explorer" -Force -ErrorAction SilentlyContinue
                Start-Process "explorer.exe"
                $RestartBanner.Visibility = "Collapsed"
                & $showToast "Explorer restarted cleanly." "#34D399"
                & $setStatus "Explorer restarted to apply UI changes." "#34D399"
            } catch {
                & $setStatus "Failed to restart Explorer: $($_.Exception.Message)" "#FB7185"
            }
        } else {
            $ans = [System.Windows.MessageBox]::Show("Restart your PC now to finalize applied tweaks?", "Restart PC", "YesNo", "Question")
            if ($ans -eq "Yes") {
                Restart-Computer -Force
            }
        }
    })

    $NavButtons = @{
        Dashboard   = $Window.FindName("NavDashboard")
        Performance = $Window.FindName("NavPerformance")
        Privacy     = $Window.FindName("NavPrivacy")
        UI          = $Window.FindName("NavUI")
        Network     = $Window.FindName("NavNetwork")
        Debloat     = $Window.FindName("NavDebloat")
        Startup     = $Window.FindName("NavStartup")
        Fixes       = $Window.FindName("NavFixes")
        Tester      = $Window.FindName("NavTester")
        Console     = $Window.FindName("NavConsole")
        Settings    = $Window.FindName("NavSettings")
    }
    $Pages = @{
        Dashboard   = $Window.FindName("PageDashboard")
        Performance = $Window.FindName("PagePerformance")
        Privacy     = $Window.FindName("PagePrivacy")
        UI          = $Window.FindName("PageUI")
        Network     = $Window.FindName("PageNetwork")
        Debloat     = $Window.FindName("PageDebloat")
        Startup     = $Window.FindName("PageStartup")
        Fixes       = $Window.FindName("PageFixes")
        Tester      = $Window.FindName("PageTester")
        Console     = $Window.FindName("PageConsole")
        Settings    = $Window.FindName("PageSettings")
    }
    $CategoryPills = @{
        Performance = $Window.FindName("PillPerf")
        Privacy     = $Window.FindName("PillPrivacy")
        UI          = $Window.FindName("PillUI")
        Network     = $Window.FindName("PillNetwork")
    }
    $CategoryContainers = @{
        Performance = $Window.FindName("PagePerformance")
        Privacy     = $Window.FindName("PagePrivacy")
        UI          = $Window.FindName("PageUI")
        Network     = $Window.FindName("NetworkTweaksHost")
    }

    $TxtPageTitle     = $Window.FindName("TxtPageTitle")
    $TxtPageSub       = $Window.FindName("TxtPageSub")
    $TxtStatus        = $Window.FindName("TxtStatus")
    $DotStatus        = $Window.FindName("DotStatus")
    $TxtSelectedCount = $Window.FindName("TxtSelectedCount")
    $TxtTesterLog       = $Window.FindName("TxtTesterLog")
    $TxtAppConsole      = $Window.FindName("TxtAppConsole")
    $BtnTogglePsConsole = $Window.FindName("BtnTogglePsConsole")
    $AmbientCanvas      = $Window.FindName("AmbientCanvas")
    $TweakFilterBar     = $Window.FindName("TweakFilterBar")
    $TxtSearchTweaks    = $Window.FindName("TxtSearchTweaks")
    $BtnUpdate          = $Window.FindName("BtnUpdateAvailable")

    $FilterButtons = @{
        All         = $Window.FindName("FilterAll")
        Recommended = $Window.FindName("FilterRec")
        Applied     = $Window.FindName("FilterApplied")
        Skipped     = $Window.FindName("FilterSkipped")
    }

    $script:ActiveProfile        = $null
    $script:ActiveFilter         = "All"
    $script:CurrentPage          = "Dashboard"
    $script:LastDryRun           = @()
    $script:LastRoundTrip        = @()
    $script:UpdateUrl            = "https://github.com/Hwaanx/Tachyon-Optimizer/releases"
    $script:ConsoleHidden        = $false
    $script:ConsoleLines         = New-Object System.Collections.ArrayList
    $script:InitialAppliedMap    = @{}
    $script:SuppressToggleEvents = $false
    $script:SnapshotItems        = @()
    $script:RpRunning            = $false
    $script:HoldActive           = $false
    $Checkboxes                  = @{}
    $BadgeWidgets                = @{}
    $RevertButtons               = @{}
    $TweakCards                  = @{}
    $TweakMeta                   = @{}
    $DebloatAppCheckboxes        = @{}

    $script:UiPrefs              = Get-TachyonUiPrefs
    # Shared mutable state bag for .GetNewClosure() callbacks (avoids isolated dynamic module $script: scope bugs)
    $sharedState = @{
        InstalledAppsCache = @()
        InstalledStoreMap  = (New-Object 'System.Collections.Generic.Dictionary[string,object]' ([System.StringComparer]::OrdinalIgnoreCase))
        AppScanRunning     = $false
        RpRunning          = $false
        UpdateUrl          = "https://github.com/Hwaanx/Tachyon-Optimizer/releases"
        UiPrefs            = $script:UiPrefs
    }
    $rowCardStyle = $Window.FindResource("RowCard")
    $BtnRunDebloat = $Window.FindName("BtnRunDebloat")
    $updateDebloatButtonLabel = {
        $checkedCnt = @($DebloatAppCheckboxes.Values | Where-Object { $_.IsEnabled -and $_.IsChecked -eq $true }).Count
        $BtnRunDebloat.Content = if ($checkedCnt -gt 0) { "Remove Checked ($checkedCnt)" } else { "Remove Checked" }
    }

    # Hide background PowerShell console window based on preference (CLI -ShowConsole overrides)
    if (-not $ShowConsole -and $script:UiPrefs.HideConsoleOnLaunch -and (Get-Command -Name Set-TachyonConsoleVisible -ErrorAction SilentlyContinue)) {
        Set-TachyonConsoleVisible -Visible $false
        $script:ConsoleHidden = $true
        $BtnTogglePsConsole.Content = "Show PS Window"
    } elseif ($ShowConsole -or (-not $script:UiPrefs.HideConsoleOnLaunch)) {
        $BtnTogglePsConsole.Content = "Hide PS Window"
    }

    $appendConsole = {
        param([string]$Line, [string]$Level = "INFO")
        $ts = (Get-Date).ToString("HH:mm:ss")
        $formatted = "[$ts][$Level] $Line"
        [void]$script:ConsoleLines.Add($formatted)
        if ($script:ConsoleLines.Count -gt 400) {
            $script:ConsoleLines.RemoveAt(0)
        }
        if ($TxtAppConsole) {
            $TxtAppConsole.Text = ($script:ConsoleLines -join "`r`n")
            $TxtAppConsole.ScrollToEnd()
        }
    }

    $setStatus = {
        param([string]$Msg, [string]$Color = "#CBD5E1")
        $TxtStatus.Text       = $Msg
        $TxtStatus.Foreground = (& $getBrush $Color)
        $DotStatus.Fill       = (& $getBrush $Color)
        $lvl = switch ($Color) {
            "#FB7185" { "ERR" }
            "#FBBF24" { "WARN" }
            "#34D399" { "OK" }
            default   { "INFO" }
        }
        & $appendConsole $Msg $lvl
        $timestamp = (Get-Date).ToString("yyyy-MM-dd HH:mm:ss")
        Initialize-TachyonPaths
        Add-Content -LiteralPath $script:LogFile -Value "[$timestamp][$lvl] $Msg" -ErrorAction SilentlyContinue
    }

    & $appendConsole "Tachyon Optimizer $Version initialized." "INFO"
    if ($script:ConsoleHidden) {
        & $appendConsole "Background PowerShell console hidden (toggle anytime from this tab)." "INFO"
    }
    & $appendConsole "Loaded $(@($Tweaks).Count) declarative tweaks." "INFO"

    $ToastCard  = $Window.FindName("ToastCard")
    $ToastDot   = $Window.FindName("ToastDot")
    $ToastText  = $Window.FindName("ToastText")
    $DiffModal  = $Window.FindName("DiffModal")
    $toastTimer = New-Object System.Windows.Threading.DispatcherTimer
    $toastTimer.Interval = [TimeSpan]::FromMilliseconds(3200)
    $toastTimer.Add_Tick({
        $toastTimer.Stop()
        $ToastCard.Visibility = "Collapsed"
    }.GetNewClosure())

    $showToast = {
        param([string]$Msg, [string]$Color = "#34D399")
        $ToastText.Text          = $Msg
        $ToastDot.Fill           = (& $getBrush $Color)
        $ToastCard.BorderBrush   = (& $getBrush $Color)
        $ToastCard.Visibility    = "Visible"
        $toastTimer.Stop()
        $toastTimer.Start()
    }

    $showBanner = {
        param([string]$Mode) # "reboot" or "explorer"
        $script:BannerMode = $Mode
        if ($Mode -eq "explorer") {
            $RestartBanner.Background  = (& $getBrush "#102032")
            $RestartBanner.BorderBrush = (& $getBrush "#2563EB")
            $Window.FindName("RestartBannerDot").Fill = (& $getBrush "#60A5FA")
            $Window.FindName("TxtRestartBanner").Text = "UI tweaks applied. Restart Explorer to see changes immediately."
            $Window.FindName("TxtRestartBanner").Foreground = (& $getBrush "#DBEAFE")
            $Window.FindName("BtnRestartAction").Content = "Restart Explorer"
        } else {
            $RestartBanner.Background  = (& $getBrush "#1E161B")
            $RestartBanner.BorderBrush = (& $getBrush "#9F1239")
            $Window.FindName("RestartBannerDot").Fill = (& $getBrush "#FB7185")
            $Window.FindName("TxtRestartBanner").Text = "Restart required for one or more applied tweaks to take full effect."
            $Window.FindName("TxtRestartBanner").Foreground = (& $getBrush "#FFE4E6")
            $Window.FindName("BtnRestartAction").Content = "Restart Now"
        }
        $RestartBanner.Visibility = "Visible"
    }

    $getPendingChanges = {
        $toApply  = New-Object System.Collections.ArrayList
        $toRevert = New-Object System.Collections.ArrayList
        foreach ($t in @($Tweaks)) {
            $id = [string]$t.id
            if (-not $Checkboxes.ContainsKey($id)) { continue }
            $isNow = ($Checkboxes[$id].IsChecked -eq $true)
            $wasOn = if ($script:InitialAppliedMap.ContainsKey($id)) { [bool]$script:InitialAppliedMap[$id] } else { $false }
            if ($isNow -and -not $wasOn) {
                [void]$toApply.Add($t)
            } elseif (-not $isNow -and $wasOn) {
                [void]$toRevert.Add($t)
            }
        }
        return [PSCustomObject]@{
            ToApply  = $toApply.ToArray()
            ToRevert = $toRevert.ToArray()
            Total    = ($toApply.Count + $toRevert.Count)
        }
    }

    $updateSelectedCount = {
        $p = & $getPendingChanges
        if ($p.Total -eq 0) {
            $TxtSelectedCount.Text = "0 pending"
            $TxtSelectedCount.Foreground = (& $getBrush "#93C5FD")
        } elseif ($p.ToApply.Count -gt 0 -and $p.ToRevert.Count -gt 0) {
            $TxtSelectedCount.Text = "$($p.Total) pending ($($p.ToApply.Count)+ / $($p.ToRevert.Count)-)"
            $TxtSelectedCount.Foreground = (& $getBrush "#FDE68A")
        } elseif ($p.ToApply.Count -gt 0) {
            $TxtSelectedCount.Text = "$($p.Total) pending (+$($p.ToApply.Count))"
            $TxtSelectedCount.Foreground = (& $getBrush "#FDE68A")
        } else {
            $TxtSelectedCount.Text = "$($p.Total) pending (-$($p.ToRevert.Count))"
            $TxtSelectedCount.Foreground = (& $getBrush "#FCA5A5")
        }
        foreach ($catName in $CategoryPills.Keys) {
            $catTweaks = @($Tweaks | Where-Object { [string]$_.category -eq $catName })
            $catOn = @($catTweaks | Where-Object { $Checkboxes.ContainsKey([string]$_.id) -and $Checkboxes[[string]$_.id].IsChecked -eq $true }).Count
            $CategoryPills[$catName].Text = "$catOn/$($catTweaks.Count)"
        }
    }
    $Window.FindName("BtnClearAllTweaks").Add_Click({
        $script:SuppressToggleEvents = $true
        foreach ($t in @($Tweaks)) {
            $id = [string]$t.id
            if ($Checkboxes.ContainsKey($id)) {
                $wasOn = if ($script:InitialAppliedMap.ContainsKey($id)) { [bool]$script:InitialAppliedMap[$id] } else { $false }
                $Checkboxes[$id].IsChecked = $wasOn
            }
        }
        $script:SuppressToggleEvents = $false
        & $updateSelectedCount
        & $showToast "Reset toggles to current PC state." "#60A5FA"
    })

    $updateBackupCard = {
        $count = Get-BackupItemCount
        $card  = $Window.FindName("CardBackup")
        $meta  = $Window.FindName("CardBackupMeta")
        $snaps = @(Get-NamedBackupSnapshots).Count
        if ($count -gt 0) {
            $card.Text = "$count items saved"
            $card.Foreground = (& $getBrush "#34D399")
            $verTag = if ($script:BackupState.AppVersion) { "v$($script:BackupState.AppVersion)" } else { "baseline" }
            $snapText = if ($snaps -gt 0) { " | $snaps snapshot(s)" } else { "" }
            if ($meta) { $meta.Text = "Original $verTag defaults locked$snapText." }
        } else {
            $card.Text = "No backup yet"
            $card.Foreground = (& $getBrush "#FBBF24")
            if ($meta) { $meta.Text = "Warning: no baseline backup recorded yet." }
        }
    }
    & $updateBackupCard

    $applySearchAndFilter = {
        $query = ([string]$TxtSearchTweaks.Text).Trim()
        foreach ($t in @($Tweaks)) {
            $id = [string]$t.id
            if (-not $TweakCards.ContainsKey($id)) { continue }
            $card = $TweakCards[$id]
            $meta = $TweakMeta[$id]

            $matchesSearch = [string]::IsNullOrEmpty($query) -or
                ([string]$t.title -match [regex]::Escape($query)) -or
                ([string]$t.description -match [regex]::Escape($query))

            $matchesChip = switch ($script:ActiveFilter) {
                "Recommended" { [bool]$meta.IsDefault }
                "Applied"     { [bool]$meta.IsApplied }
                "Skipped"     { [bool]$meta.IsSkipped }
                default       { $true }
            }

            $card.Visibility = if ($matchesSearch -and $matchesChip) { "Visible" } else { "Collapsed" }
        }
    }

    $refreshBadges = {
        if ($null -eq $script:ActiveProfile) { return }
        $appliedTotal = 0
        $allTotal = @($Tweaks).Count
        foreach ($t in @($Tweaks)) {
            $id = [string]$t.id
            if (-not $BadgeWidgets.ContainsKey($id)) { continue }
            $info  = Get-TweakStatusBadge -Tweak $t -Profile $script:ActiveProfile
            $elig  = Get-TweakEligibility -Tweak $t -Profile $script:ActiveProfile
            $state = Test-TweakState -Tweak $t

            if ($info.Text -eq "APPLIED") {
                $appliedTotal++
            }

            $BadgeWidgets[$id].Border.Background = (& $getBrush $info.Bg)
            $BadgeWidgets[$id].Text.Text         = $info.Text
            $BadgeWidgets[$id].Text.Foreground   = (& $getBrush $info.Fg)

            if ($RevertButtons.ContainsKey($id)) {
                $RevertButtons[$id].IsEnabled = Test-TweakHasBackup -Tweak $t
            }

            $TweakMeta[$id] = @{
                IsDefault = [bool]$elig.Default
                IsApplied = [bool]$state.IsApplied
                IsSkipped = ($info.Text -like "SKIP:*")
            }
            $script:InitialAppliedMap[$id] = [bool]$state.IsApplied
        }

        $skippedTotal = @($TweakMeta.Values | Where-Object { $_.IsSkipped }).Count
        $btnHeroSkip = $Window.FindName("BtnHeroSkipped")
        if ($btnHeroSkip) {
            if ($skippedTotal -gt 0) {
                $btnHeroSkip.Content = "$skippedTotal skipped safely $([char]0x2192)"
                $btnHeroSkip.Visibility = "Visible"
            } else {
                $btnHeroSkip.Visibility = "Collapsed"
            }
        }

        $Window.FindName("TxtHeroApplied").Text = "$appliedTotal"
        $Window.FindName("TxtHeroTotal").Text   = " / $allTotal tweaks active"
        $ratio = if ($allTotal -gt 0) { [double]$appliedTotal / [double]$allTotal } else { 0.0 }
        $Window.FindName("OptProgressFill").Width = [Math]::Max(0, [Math]::Round($ratio * 420))
        & $applySearchAndFilter
    }

    # Merged Expandable App Debloat Groups (with per-app toggles, master sync & live count)
    $debloatHost = $Window.FindName("DebloatGroupsHost")
    $toggleStyle = $Window.FindResource("PillToggle")
    $iconChipStyle = $Window.FindResource("IconChipButton")
    $script:InstalledAppsCache = @()
    $script:InstalledStoreMap  = $sharedState.InstalledStoreMap

    $renderDebloatGroups = {
        $debloatHost.Children.Clear()
        $DebloatAppCheckboxes.Clear()
        $cbGetBrush = $getBrush
        $cbUpdateBtn = $updateDebloatButtonLabel
        $hasScanned = ($sharedState.InstalledAppsCache.Count -gt 0)

        foreach ($grp in (Get-TachyonDebloatCatalog)) {
            $grpPatterns = @($grp.Patterns)
            $installedInGrp = 0
            $grpItems = New-Object System.Collections.ArrayList
            foreach ($pat in $grpPatterns) {
                $isInst = $sharedState.InstalledStoreMap.ContainsKey($pat)
                if ($isInst) { $installedInGrp++ }
                $known = Get-TachyonKnownAppInfo -PackageName $pat
                $friendlyTitle = if ($known) {
                    $known.Title
                } elseif ($pat -match '^Microsoft\.([A-Za-z][A-Za-z0-9]+)$') {
                    ($Matches[1] -creplace '([a-z])([A-Z])', '$1 $2')
                } else {
                    $pat
                }
                $friendlyDesc = if ($known) { $known.Desc } else { "Windows Store / preinstalled package." }
                [void]$grpItems.Add([PSCustomObject]@{
                    Pattern     = $pat
                    Title       = $friendlyTitle
                    Description = $friendlyDesc
                    Installed   = $isInst
                })
            }

            $card = New-Object System.Windows.Controls.Border
            $card.Style = $rowCardStyle
            $card.Padding = New-Object System.Windows.Thickness(14, 11, 14, 11)
            $card.Margin = New-Object System.Windows.Thickness(0, 0, 0, 7)

            $outer = New-Object System.Windows.Controls.StackPanel

            $headerDock = New-Object System.Windows.Controls.DockPanel
            $headerDock.Background = (& $getBrush "Transparent")
            $headerDock.Cursor = [System.Windows.Input.Cursors]::Hand

            $chkMaster = New-Object System.Windows.Controls.CheckBox
            $chkMaster.Style = $toggleStyle
            $chkMaster.IsEnabled = ($installedInGrp -gt 0)
            $chkMaster.IsChecked = ($installedInGrp -gt 0 -and [bool]$grp.Default)
            $chkMaster.Margin = New-Object System.Windows.Thickness(0, 0, 14, 0)
            $chkMaster.ToolTip = if ($installedInGrp -gt 0) { "Toggle all $installedInGrp installed app(s) in this group" } else { "No apps from this group are currently installed" }
            [System.Windows.Controls.DockPanel]::SetDock($chkMaster, "Left")
            $headerDock.Children.Add($chkMaster) | Out-Null

            # Colored Icon Badge
            $iconBox = New-Object System.Windows.Controls.Border
            $iconBox.Width = 34
            $iconBox.Height = 34
            $iconBox.CornerRadius = New-Object System.Windows.CornerRadius(8)
            $iconBox.Background = (& $getBrush "#161D2D")
            $iconBox.BorderBrush = (& $getBrush "#243045")
            $iconBox.BorderThickness = New-Object System.Windows.Thickness(1)
            $iconBox.Margin = New-Object System.Windows.Thickness(0, 0, 13, 0)
            $iconBox.VerticalAlignment = "Center"
            [System.Windows.Controls.DockPanel]::SetDock($iconBox, "Left")

            $iconPath = New-Object System.Windows.Shapes.Path
            $iconPath.Data = [System.Windows.Media.Geometry]::Parse($grp.IconPath)
            $iconPath.Stroke = (& $getBrush $grp.Color)
            $iconPath.StrokeThickness = 1.8
            $iconPath.Width = 17
            $iconPath.Height = 17
            $iconPath.Stretch = "Uniform"
            $iconPath.HorizontalAlignment = "Center"
            $iconPath.VerticalAlignment = "Center"
            $iconBox.Child = $iconPath
            $headerDock.Children.Add($iconBox) | Out-Null

            $rightGrp = New-Object System.Windows.Controls.StackPanel
            $rightGrp.Orientation = "Horizontal"
            $rightGrp.VerticalAlignment = "Center"
            [System.Windows.Controls.DockPanel]::SetDock($rightGrp, "Right")

            $countBadge = New-Object System.Windows.Controls.Border
            $countBadge.Background = if ($installedInGrp -gt 0) { (& $getBrush "#2B141C") } else { (& $getBrush "#181F2E") }
            $countBadge.CornerRadius = New-Object System.Windows.CornerRadius(5)
            $countBadge.Padding = New-Object System.Windows.Thickness(8, 3, 8, 3)
            $countBadge.VerticalAlignment = "Center"
            $countBadge.Margin = New-Object System.Windows.Thickness(0, 0, 8, 0)
            $countTxt = New-Object System.Windows.Controls.TextBlock
            $countTxt.Text = if (-not $hasScanned) {
                "$($grpPatterns.Count) apps (scan)"
            } elseif ($installedInGrp -eq 0) {
                "None installed"
            } else {
                "$installedInGrp installed / $($grpPatterns.Count)"
            }
            $countTxt.FontSize = 9.5
            $countTxt.FontWeight = "Bold"
            $countTxt.Foreground = if ($installedInGrp -gt 0) { (& $getBrush "#FB7185") } else { (& $getBrush "#94A3B8") }
            $countBadge.Child = $countTxt
            $rightGrp.Children.Add($countBadge) | Out-Null

            $chevTxt = New-Object System.Windows.Controls.TextBlock
            $chevTxt.Text = [string][char]0x25B6
            $chevTxt.FontSize = 10
            $chevTxt.Foreground = (& $getBrush "#64748B")
            $chevTxt.VerticalAlignment = "Center"
            $chevTxt.Margin = New-Object System.Windows.Thickness(0, 0, 2, 0)
            $rightGrp.Children.Add($chevTxt) | Out-Null
            $headerDock.Children.Add($rightGrp) | Out-Null

            $ts = New-Object System.Windows.Controls.StackPanel
            $ts.VerticalAlignment = "Center"
            $title = New-Object System.Windows.Controls.TextBlock
            $title.Text = [string]$grp.Title
            $title.FontSize = 13
            $title.FontWeight = "SemiBold"
            $title.Foreground = (& $getBrush "#F1F5F9")
            $desc = New-Object System.Windows.Controls.TextBlock
            $desc.Text = [string]$grp.Desc
            $desc.FontSize = 11.1
            $desc.Foreground = (& $getBrush "#8B98B0")
            $desc.TextWrapping = "Wrap"
            $desc.Margin = New-Object System.Windows.Thickness(0, 2, 12, 0)
            $ts.Children.Add($title) | Out-Null
            $ts.Children.Add($desc) | Out-Null
            $headerDock.Children.Add($ts) | Out-Null

            # Expandable child list with individual app toggles
            $childPanel = New-Object System.Windows.Controls.Border
            $childPanel.Visibility = "Collapsed"
            $childPanel.Background = (& $getBrush "#0B0F17")
            $childPanel.BorderBrush = (& $getBrush "#1E2738")
            $childPanel.BorderThickness = New-Object System.Windows.Thickness(1)
            $childPanel.CornerRadius = New-Object System.Windows.CornerRadius(8)
            $childPanel.Padding = New-Object System.Windows.Thickness(10, 6, 10, 6)
            $childPanel.Margin = New-Object System.Windows.Thickness(0, 10, 0, 0)
            $childStack = New-Object System.Windows.Controls.StackPanel

            $groupChildCheckboxes = New-Object System.Collections.ArrayList
            foreach ($appEntry in $grpItems) {
                $row = New-Object System.Windows.Controls.DockPanel
                $row.Margin = New-Object System.Windows.Thickness(0, 5, 0, 5)

                $appChk = New-Object System.Windows.Controls.CheckBox
                $appChk.Style = $toggleStyle
                $appChk.IsEnabled = [bool]$appEntry.Installed
                $appChk.IsChecked = ([bool]$appEntry.Installed -and [bool]$grp.Default)
                $appChk.Margin = New-Object System.Windows.Thickness(0, 0, 12, 0)
                [System.Windows.Controls.DockPanel]::SetDock($appChk, "Left")
                $row.Children.Add($appChk) | Out-Null
                $DebloatAppCheckboxes[$appEntry.Pattern] = $appChk
                if ($appEntry.Installed) {
                    [void]$groupChildCheckboxes.Add($appChk)
                }

                $stBadge = New-Object System.Windows.Controls.Border
                $stBadge.Background = if ($appEntry.Installed) { (& $getBrush "#2B141C") } else { (& $getBrush "#141B29") }
                $stBadge.CornerRadius = New-Object System.Windows.CornerRadius(5)
                $stBadge.Padding = New-Object System.Windows.Thickness(7, 2.5, 7, 2.5)
                $stBadge.VerticalAlignment = "Center"
                [System.Windows.Controls.DockPanel]::SetDock($stBadge, "Right")
                $stTxt = New-Object System.Windows.Controls.TextBlock
                $stTxt.Text = if ($appEntry.Installed) { "INSTALLED" } else { "NOT INSTALLED" }
                $stTxt.FontSize = 8.4
                $stTxt.FontWeight = "Bold"
                $stTxt.Foreground = if ($appEntry.Installed) { (& $getBrush "#FB7185") } else { (& $getBrush "#64748B") }
                $stBadge.Child = $stTxt
                $row.Children.Add($stBadge) | Out-Null

                $appTs = New-Object System.Windows.Controls.StackPanel
                $appTs.VerticalAlignment = "Center"
                $appTitle = New-Object System.Windows.Controls.TextBlock
                $appTitle.Text = $appEntry.Title
                $appTitle.FontSize = 11.8
                $appTitle.FontWeight = "SemiBold"
                $appTitle.Foreground = if ($appEntry.Installed) { (& $getBrush "#E2E8F0") } else { (& $getBrush "#64748B") }
                $appDesc = New-Object System.Windows.Controls.TextBlock
                $appDesc.Text = "$($appEntry.Description) ($($appEntry.Pattern))"
                $appDesc.FontSize = 10.2
                $appDesc.Foreground = (& $getBrush "#64748B")
                $appDesc.TextWrapping = "Wrap"
                $appDesc.Margin = New-Object System.Windows.Thickness(0, 1, 10, 0)
                $appTs.Children.Add($appTitle) | Out-Null
                $appTs.Children.Add($appDesc) | Out-Null
                $row.Children.Add($appTs) | Out-Null

                $childStack.Children.Add($row) | Out-Null
            }
            $childPanel.Child = $childStack

            # Wire master toggle <-> child toggles sync + live Remove Checked (X) count
            $mChkCopy = $chkMaster
            $kidsCopy = $groupChildCheckboxes
            $mChkCopy.Add_Click({
                $want = ($mChkCopy.IsChecked -eq $true)
                foreach ($kc in $kidsCopy) {
                    if ($kc.IsEnabled) { $kc.IsChecked = $want }
                }
                if ($cbUpdateBtn) { & $cbUpdateBtn }
            }.GetNewClosure())
            foreach ($kc in $groupChildCheckboxes) {
                $kc.Add_Click({
                    $anyOn = (@($kidsCopy | Where-Object { $_.IsChecked -eq $true }).Count -gt 0)
                    $mChkCopy.IsChecked = $anyOn
                    if ($cbUpdateBtn) { & $cbUpdateBtn }
                }.GetNewClosure())
            }

            # Clicking header (outside master toggle) expands/collapses group
            $cpCopy   = $childPanel
            $chevCopy = $chevTxt
            $mCopy2   = $chkMaster
            $headerDock.Add_MouseLeftButtonUp({
                param($s, $e)
                if ($mCopy2.IsMouseOver) { return }
                $isOpen = ($cpCopy.Visibility -eq "Visible")
                $cpCopy.Visibility = if ($isOpen) { "Collapsed" } else { "Visible" }
                $chevCopy.Text = if ($isOpen) { [string][char]0x25B6 } else { [string][char]0x25BC }
            }.GetNewClosure())

            $outer.Children.Add($headerDock) | Out-Null
            $outer.Children.Add($childPanel) | Out-Null
            $card.Child = $outer
            $debloatHost.Children.Add($card) | Out-Null
        }
        & $updateDebloatButtonLabel
    }
    & $renderDebloatGroups

    # Startup Apps Loader (with live search + Open File Location)
    $startupHost      = $Window.FindName("StartupItemsHost")
    $TxtSearchStartup = $Window.FindName("TxtSearchStartup")
    $script:StartupCache = @()

    $renderStartupItems = {
        $startupHost.Children.Clear()
        $q = ([string]$TxtSearchStartup.Text).Trim()
        $filtered = @($script:StartupCache | Where-Object {
            [string]::IsNullOrEmpty($q) -or
            ([string]$_.Name -match [regex]::Escape($q)) -or
            ([string]$_.Command -match [regex]::Escape($q))
        })
        if ($filtered.Count -eq 0) {
            $empty = New-Object System.Windows.Controls.TextBlock
            $empty.Text = if ($script:StartupCache.Count -eq 0) { "No HKCU/HKLM Run startup entries found." } else { "No matching startup entries." }
            $empty.Foreground = (& $getBrush "#8B98B0")
            $empty.FontSize = 12
            $empty.Margin = New-Object System.Windows.Thickness(4, 12, 0, 0)
            $startupHost.Children.Add($empty) | Out-Null
            return
        }

        foreach ($item in $filtered) {
            $itemCopy    = $item
            $cbSetStatus = $setStatus
            $exePath     = Resolve-TachyonStartupExePath -Command ([string]$item.Command)
            $card = New-Object System.Windows.Controls.Border
            $card.Background = (& $getBrush "#101520")
            $card.BorderBrush = (& $getBrush "#1E2738")
            $card.BorderThickness = New-Object System.Windows.Thickness(1)
            $card.CornerRadius = New-Object System.Windows.CornerRadius(10)
            $card.Padding = New-Object System.Windows.Thickness(14, 10, 14, 10)
            $card.Margin = New-Object System.Windows.Thickness(0, 0, 0, 6)

            $dock = New-Object System.Windows.Controls.DockPanel

            $chk = New-Object System.Windows.Controls.CheckBox
            $chk.Style = $toggleStyle
            $chk.IsChecked = [bool]$item.Enabled
            $chk.Margin = New-Object System.Windows.Thickness(0, 0, 14, 0)
            [System.Windows.Controls.DockPanel]::SetDock($chk, "Left")

            $chk.Add_Click({
                $wantEnabled = ($chk.IsChecked -eq $true)
                try {
                    [void](Set-TachyonStartupState -Item $itemCopy -Enabled $wantEnabled)
                    $verb = if ($wantEnabled) { "Enabled" } else { "Disabled" }
                    if ($cbSetStatus) { & $cbSetStatus "$verb startup entry '$($itemCopy.Name)'." "#34D399" }
                } catch {
                    $chk.IsChecked = (-not $wantEnabled)
                    if ($cbSetStatus) { & $cbSetStatus "Failed to update '$($itemCopy.Name)': $($_.Exception.Message)" "#FB7185" }
                }
            }.GetNewClosure())
            $dock.Children.Add($chk) | Out-Null

            $rightSt = New-Object System.Windows.Controls.StackPanel
            $rightSt.Orientation = "Horizontal"
            $rightSt.VerticalAlignment = "Center"
            [System.Windows.Controls.DockPanel]::SetDock($rightSt, "Right")

            if ($exePath) {
                $exeCopy = $exePath
                $btnLoc = New-Object System.Windows.Controls.Button
                $btnLoc.Style = $Window.FindResource("GhostButton")
                $btnLoc.Content = "Open Location"
                $btnLoc.Padding = New-Object System.Windows.Thickness(9, 3, 9, 3)
                $btnLoc.FontSize = 10.2
                $btnLoc.Margin = New-Object System.Windows.Thickness(0, 0, 7, 0)
                $btnLoc.ToolTip = $exePath
                $btnLoc.Add_Click({
                    try {
                        if ($exeCopy -and ($exeCopy -notmatch '["\r\n]') -and (Test-Path -LiteralPath $exeCopy -PathType Leaf)) {
                            Start-Process "explorer.exe" -ArgumentList "/select,`"$exeCopy`""
                        }
                    } catch {}
                }.GetNewClosure())
                $rightSt.Children.Add($btnLoc) | Out-Null
            }

            $scopeBadge = New-Object System.Windows.Controls.Border
            $scopeBadge.Background = (& $getBrush "#181F2E")
            $scopeBadge.CornerRadius = New-Object System.Windows.CornerRadius(5)
            $scopeBadge.Padding = New-Object System.Windows.Thickness(8, 3, 8, 3)
            $scopeBadge.VerticalAlignment = "Center"
            $scopeTxt = New-Object System.Windows.Controls.TextBlock
            $scopeTxt.Text = $item.Scope.ToUpperInvariant()
            $scopeTxt.FontSize = 9
            $scopeTxt.FontWeight = "Bold"
            $scopeTxt.Foreground = if ($item.Scope -eq "User") { (& $getBrush "#60A5FA") } else { (& $getBrush "#FBBF24") }
            $scopeBadge.Child = $scopeTxt
            $rightSt.Children.Add($scopeBadge) | Out-Null
            $dock.Children.Add($rightSt) | Out-Null

            $ts = New-Object System.Windows.Controls.StackPanel
            $ts.VerticalAlignment = "Center"
            $nm = New-Object System.Windows.Controls.TextBlock
            $nm.Text = [string]$item.Name
            $nm.FontSize = 12.8
            $nm.FontWeight = "SemiBold"
            $nm.Foreground = (& $getBrush "#F1F5F9")
            $cmd = New-Object System.Windows.Controls.TextBlock
            $cmd.Text = [string]$item.Command
            $cmd.FontSize = 10.6
            $cmd.Foreground = (& $getBrush "#64748B")
            $cmd.TextTrimming = "CharacterEllipsis"
            $cmd.Margin = New-Object System.Windows.Thickness(0, 1, 14, 0)
            $ts.Children.Add($nm) | Out-Null
            $ts.Children.Add($cmd) | Out-Null
            $dock.Children.Add($ts) | Out-Null

            $card.Child = $dock
            $startupHost.Children.Add($card) | Out-Null
        }
    }

    $loadStartupItems = {
        $script:StartupCache = @(Get-TachyonStartupItems)
        & $renderStartupItems
    }
    $TxtSearchStartup.Add_TextChanged({ & $renderStartupItems })

    $refreshDnsText = {
        $Window.FindName("TxtCurrentDns").Text = "Active DNS: $(Get-TachyonCurrentDnsSummary)"
    }

    # Build Tweak Toggle Cards (with Inspect 'i' Drawer + Per-Tweak Revert Button!)
    $populateForProfile = {
        param($DetectedProfile)
        $script:ActiveProfile = $DetectedProfile

        $Window.FindName("CardOS").Text         = "$($DetectedProfile.OSName) (Build $($DetectedProfile.OSBuild))"
        $Window.FindName("CardChassis").Text    = "$($DetectedProfile.Chassis) profile active"
        $cardCpu = $Window.FindName("CardCPU")
        $cardCpu.Text    = $DetectedProfile.CPUName
        $cardCpu.ToolTip = $DetectedProfile.CPUName
        $Window.FindName("CardCPUMeta").Text    = "$($DetectedProfile.CPUVendor) $([char]0x2022) $($DetectedProfile.CPUCores) cores"
        $cardGpu = $Window.FindName("CardGPU")
        $cardGpu.Text    = $DetectedProfile.GPUName
        $cardGpu.ToolTip = $DetectedProfile.GPUName
        $Window.FindName("CardGPUMeta").Text    = "Vendor: $($DetectedProfile.GPUVendor)"
        $Window.FindName("CardRAM").Text        = "$($DetectedProfile.RamGB) GB"
        $ramMeta = $Window.FindName("CardRAMMeta")
        $ramMetaText = if ($DetectedProfile.PSObject.Properties.Name -contains "RamDetails" -and $DetectedProfile.RamDetails) {
            [string]$DetectedProfile.RamDetails
        } elseif ($DetectedProfile.IsLowRam) {
            "Low RAM profile"
        } else {
            "Standard/High RAM"
        }
        $ramMeta.Text    = $ramMetaText
        $ramMeta.ToolTip = $ramMetaText
        $Window.FindName("CardDrive").Text      = $DetectedProfile.DriveType
        $drvMeta = $Window.FindName("CardDriveMeta")
        $drvMetaFull = if ($DetectedProfile.PSObject.Properties.Name -contains "DriveDetails" -and $DetectedProfile.DriveDetails) {
            [string]$DetectedProfile.DriveDetails
        } elseif ($DetectedProfile.IsSSD) {
            "SSD tweaks ready"
        } else {
            "HDD-safe defaults"
        }
        $drvParts = @($drvMetaFull -split '\s*\|\s*')
        $drvMetaShort = if ($drvParts.Count -ge 3) {
            "$($drvParts[1]) | $($drvParts[2])"
        } else {
            $drvMetaFull
        }
        $drvMeta.Text    = $drvMetaShort
        $drvMeta.ToolTip = $drvMetaFull
        $Window.FindName("TxtSideProfile").Text = "$($DetectedProfile.OSName) $([char]0x2022) $($DetectedProfile.Chassis)`n$($DetectedProfile.DriveType) $([char]0x2022) $($DetectedProfile.RamGB)GB $([char]0x2022) $($DetectedProfile.GPUVendor)"

        foreach ($c in $CategoryContainers.Values) { $c.Children.Clear() }
        $Checkboxes.Clear()
        $BadgeWidgets.Clear()
        $RevertButtons.Clear()
        $TweakCards.Clear()
        $TweakMeta.Clear()

        $script:SuppressToggleEvents = $true
        foreach ($t in @($Tweaks)) {
            $tCopy           = $t
            $cbRefreshBadges = $refreshBadges
            $cbSetStatus     = $setStatus
            $cbUpdateCount   = $updateSelectedCount
            $cat = [string]$t.category
            if (-not $CategoryContainers.ContainsKey($cat)) { continue }
            $id = [string]$t.id
            $elig  = Get-TweakEligibility -Tweak $t -Profile $DetectedProfile
            $state = Test-TweakState -Tweak $t
            $script:InitialAppliedMap[$id] = [bool]$state.IsApplied
            $needsReboot = ($t.PSObject.Properties.Name -contains "requiresRestart" -and [bool]$t.requiresRestart)

            $border = New-Object System.Windows.Controls.Border
            $border.Style = $rowCardStyle
            $border.Padding = New-Object System.Windows.Thickness(15, 11, 15, 11)
            $border.Margin = New-Object System.Windows.Thickness(0, 0, 0, 7)

            $outerStack = New-Object System.Windows.Controls.StackPanel
            $dock = New-Object System.Windows.Controls.DockPanel

            # Right controls: Badge + optional Reboot pill + Inspect 'i' + Single Revert
            $rightPanel = New-Object System.Windows.Controls.StackPanel
            $rightPanel.Orientation = "Horizontal"
            $rightPanel.VerticalAlignment = "Center"
            $rightPanel.Margin = New-Object System.Windows.Thickness(10, 0, 0, 0)
            [System.Windows.Controls.DockPanel]::SetDock($rightPanel, "Right")

            if ($needsReboot) {
                $rebBadge = New-Object System.Windows.Controls.Border
                $rebBadge.Background = (& $getBrush "#27171B")
                $rebBadge.CornerRadius = New-Object System.Windows.CornerRadius(5)
                $rebBadge.Padding = New-Object System.Windows.Thickness(7, 3, 7, 3)
                $rebBadge.Margin = New-Object System.Windows.Thickness(0, 0, 6, 0)
                $rebBadge.VerticalAlignment = "Center"
                $rebTxt = New-Object System.Windows.Controls.TextBlock
                $rebTxt.Text = "REBOOT"
                $rebTxt.FontSize = 8.5
                $rebTxt.FontWeight = "Bold"
                $rebTxt.Foreground = (& $getBrush "#FB7185")
                $rebTxt.VerticalAlignment = "Center"
                $rebTxt.HorizontalAlignment = "Center"
                $rebBadge.Child = $rebTxt
                $rightPanel.Children.Add($rebBadge) | Out-Null
            }

            $badgeBorder = New-Object System.Windows.Controls.Border
            $badgeBorder.Background = (& $getBrush "#181F2E")
            $badgeBorder.CornerRadius = New-Object System.Windows.CornerRadius(5)
            $badgeBorder.Padding = New-Object System.Windows.Thickness(8, 3, 8, 3)
            $badgeBorder.VerticalAlignment = "Center"
            $badgeBorder.Margin = New-Object System.Windows.Thickness(0, 0, 6, 0)
            $badgeTxt = New-Object System.Windows.Controls.TextBlock
            $badgeTxt.Text = "..."
            $badgeTxt.FontSize = 9.5
            $badgeTxt.FontWeight = "Bold"
            $badgeTxt.Foreground = (& $getBrush "#94A3B8")
            $badgeBorder.Child = $badgeTxt
            $rightPanel.Children.Add($badgeBorder) | Out-Null

            # Inspect Changes button ('i')
            $btnInfo = New-Object System.Windows.Controls.Button
            $btnInfo.Style = $iconChipStyle
            $btnInfo.Content = "i"
            $btnInfo.ToolTip = "Inspect exact Registry/Service/command changes"
            $btnInfo.Margin = New-Object System.Windows.Thickness(0, 0, 5, 0)
            $rightPanel.Children.Add($btnInfo) | Out-Null

            # Per-Tweak Revert button
            $btnRevOne = New-Object System.Windows.Controls.Button
            $btnRevOne.Style = $iconChipStyle
            $btnRevOne.Content = [string][char]0x21A9
            $btnRevOne.ToolTip = "Revert only this tweak from backup_state.json"
            $btnRevOne.IsEnabled = Test-TweakHasBackup -Tweak $t
            $rightPanel.Children.Add($btnRevOne) | Out-Null

            $dock.Children.Add($rightPanel) | Out-Null

            # Left: Pill Toggle Switch (reflects REAL current PC state - NOT pre-selected preset!)
            $chk = New-Object System.Windows.Controls.CheckBox
            $chk.Style = $toggleStyle
            $chk.IsChecked = [bool]$state.IsApplied
            $chk.IsEnabled = ([bool]$elig.Eligible -or [bool]$state.IsApplied)
            $chk.Margin = New-Object System.Windows.Thickness(0, 0, 14, 0)
            $chk.Add_Checked({ if (-not $script:SuppressToggleEvents) { & $updateSelectedCount } })
            $chk.Add_Unchecked({ if (-not $script:SuppressToggleEvents) { & $updateSelectedCount } })
            [System.Windows.Controls.DockPanel]::SetDock($chk, "Left")
            $dock.Children.Add($chk) | Out-Null

            # Center: Title + Description
            $textStack = New-Object System.Windows.Controls.StackPanel
            $textStack.VerticalAlignment = "Center"
            $title = New-Object System.Windows.Controls.TextBlock
            $title.Text = [string]$t.title
            $title.FontSize = 13
            $title.FontWeight = "SemiBold"
            $title.Foreground = (& $getBrush "#F1F5F9")
            $desc = New-Object System.Windows.Controls.TextBlock
            $desc.Text = [string]$t.description
            $desc.FontSize = 11.1
            $desc.Foreground = (& $getBrush "#8B98B0")
            $desc.TextWrapping = "Wrap"
            $desc.Margin = New-Object System.Windows.Thickness(0, 2, 0, 0)
            $textStack.Children.Add($title) | Out-Null
            $textStack.Children.Add($desc) | Out-Null
            $dock.Children.Add($textStack) | Out-Null

            $outerStack.Children.Add($dock) | Out-Null

            # Collapsible Inspect Drawer
            $inspectDrawer = New-Object System.Windows.Controls.Border
            $inspectDrawer.Visibility = "Collapsed"
            $inspectDrawer.Background = (& $getBrush "#090C12")
            $inspectDrawer.BorderBrush = (& $getBrush "#1E2738")
            $inspectDrawer.BorderThickness = New-Object System.Windows.Thickness(1)
            $inspectDrawer.CornerRadius = New-Object System.Windows.CornerRadius(7)
            $inspectDrawer.Padding = New-Object System.Windows.Thickness(11, 8, 11, 8)
            $inspectDrawer.Margin = New-Object System.Windows.Thickness(54, 10, 0, 0)

            $inspectText = New-Object System.Windows.Controls.TextBlock
            $inspectText.Text = ((Get-TweakActionSummaries -Tweak $t) -join "`r`n")
            $inspectText.FontFamily = New-Object System.Windows.Media.FontFamily("Consolas")
            $inspectText.FontSize = 10.6
            $inspectText.Foreground = (& $getBrush "#93C5FD")
            $inspectText.TextWrapping = "Wrap"
            $inspectDrawer.Child = $inspectText
            $outerStack.Children.Add($inspectDrawer) | Out-Null

            $btnInfo.Add_Click({
                $inspectDrawer.Visibility = if ($inspectDrawer.Visibility -eq "Visible") { "Collapsed" } else { "Visible" }
            }.GetNewClosure())

            $btnRevOne.Add_Click({
                try {
                    $ans = [System.Windows.MessageBox]::Show("Revert only '$($tCopy.title)' to its backed-up original state?", "Revert Single Tweak", "YesNo", "Question")
                    if ($ans -ne "Yes") { return }
                    $res = Restore-SingleTweak -Tweak $tCopy
                    if ($cbRefreshBadges) { & $cbRefreshBadges }
                    if ($cbUpdateCount) { & $cbUpdateCount }
                    if ($res.AllPassed -and $res.Errors.Count -eq 0) {
                        if ($cbSetStatus) { & $cbSetStatus "Reverted and verified '$($tCopy.title)' ($($res.PassedCount)/$($res.TotalChecks))." "#34D399" }
                    } else {
                        if ($cbSetStatus) { & $cbSetStatus "Revert '$($tCopy.title)': $($res.PassedCount)/$($res.TotalChecks) verified." "#FBBF24" }
                    }
                } catch {
                    if ($cbSetStatus) { & $cbSetStatus "Failed to revert '$($tCopy.title)': $($_.Exception.Message)" "#FB7185" }
                }
            }.GetNewClosure())

            $border.Child = $outerStack
            $CategoryContainers[$cat].Children.Add($border) | Out-Null

            $Checkboxes[$id]    = $chk
            $BadgeWidgets[$id]  = @{ Border = $badgeBorder; Text = $badgeTxt }
            $RevertButtons[$id] = $btnRevOne
            $TweakCards[$id]    = $border
        }

        $script:SuppressToggleEvents = $false
        & $updateBackupCard
        & $refreshBadges
        & $updateSelectedCount
        & $refreshDnsText
        & $setStatus "Ready. Baseline backup saved ($(Get-BackupItemCount) items) for $($DetectedProfile.Chassis)." "#60A5FA"
    }

    # Filter chip switching
    $setFilterChip = {
        param([string]$Chip)
        $script:ActiveFilter = $Chip
        foreach ($key in $FilterButtons.Keys) {
            if ($key -eq $Chip) {
                $FilterButtons[$key].Background  = (& $getBrush "#17223B")
                $FilterButtons[$key].BorderBrush = (& $getBrush "#2563EB")
                $FilterButtons[$key].Foreground  = (& $getBrush "#FFFFFF")
            } else {
                $FilterButtons[$key].Background  = (& $getBrush "#101520")
                $FilterButtons[$key].BorderBrush = (& $getBrush "#1E2738")
                $FilterButtons[$key].Foreground  = (& $getBrush "#94A3B8")
            }
        }
        & $applySearchAndFilter
    }
    foreach ($fk in $FilterButtons.Keys) {
        $chipCopy = $fk
        $FilterButtons[$fk].Add_Click({ & $setFilterChip -Chip $chipCopy }.GetNewClosure())
    }
    $TxtSearchTweaks.Add_TextChanged({ & $applySearchAndFilter })

    # Store / Preinstalled Apps Inspector (Read-Only with friendly names & descriptions; Win32 excluded)
    $appsHost = $Window.FindName("InstalledAppsHost")
    $txtFilterApps = $Window.FindName("TxtFilterApps")
    $script:ActiveAppFilter = "All"
    $AppFilterButtons = @{
        All   = $Window.FindName("AppFilterAll")
        Bloat = $Window.FindName("AppFilterBloat")
        Keep  = $Window.FindName("AppFilterKeep")
    }

    $renderInstalledApps = {
        $appsHost.Children.Clear()
        $q = ([string]$txtFilterApps.Text).Trim()
        $filtered = @($sharedState.InstalledAppsCache | Where-Object {
            $appItem = $_
            $matchCat = switch ($script:ActiveAppFilter) {
                "Bloat" { $appItem.Status -in @("BLOAT", "OPTIONAL") }
                "Keep"  { $appItem.Status -eq "KEEP" }
                default { $true }
            }
            $matchQ = [string]::IsNullOrEmpty($q) -or
                ($appItem.DisplayName -match [regex]::Escape($q)) -or
                ($appItem.Description -match [regex]::Escape($q)) -or
                ($appItem.Publisher -match [regex]::Escape($q)) -or
                ($appItem.Name -match [regex]::Escape($q))
            ($matchCat -and $matchQ)
        })
        $shown = $filtered | Select-Object -First 80
        if (@($shown).Count -eq 0) {
            $empty = New-Object System.Windows.Controls.TextBlock
            $empty.Text = if ($sharedState.InstalledAppsCache.Count -eq 0) { "Click 'Scan Installed' to detect Microsoft Store / preinstalled apps (Win32 programs excluded)." } else { "No matching Store apps in this filter." }
            $empty.Foreground = (& $getBrush "#8B98B0")
            $empty.Margin = New-Object System.Windows.Thickness(4, 12, 0, 0)
            $appsHost.Children.Add($empty) | Out-Null
            return
        }
        foreach ($app in $shown) {
            $appCopy = $app
            $cbToast = $showToast
            $card = New-Object System.Windows.Controls.Border
            $card.Background = (& $getBrush "#101520")
            $card.BorderBrush = (& $getBrush "#1E2738")
            $card.BorderThickness = New-Object System.Windows.Thickness(1)
            $card.CornerRadius = New-Object System.Windows.CornerRadius(9)
            $card.Padding = New-Object System.Windows.Thickness(14, 10, 14, 10)
            $card.Margin = New-Object System.Windows.Thickness(0, 0, 0, 6)
            $dock = New-Object System.Windows.Controls.DockPanel

            $right = New-Object System.Windows.Controls.StackPanel
            $right.Orientation = "Horizontal"
            $right.VerticalAlignment = "Center"
            [System.Windows.Controls.DockPanel]::SetDock($right, "Right")

            if ($null -ne $app.SizeMB) {
                $szTxt = New-Object System.Windows.Controls.TextBlock
                $szTxt.Text = "$($app.SizeMB) MB"
                $szTxt.FontSize = 10.5
                $szTxt.Foreground = (& $getBrush "#64748B")
                $szTxt.VerticalAlignment = "Center"
                $szTxt.Margin = New-Object System.Windows.Thickness(0, 0, 10, 0)
                $right.Children.Add($szTxt) | Out-Null
            }

            $badgeText = if ($app.Status) { [string]$app.Status } else { $app.Kind.ToUpperInvariant() }
            $badgeBg = "#181F2E"; $badgeFg = "#CBD5E1"
            switch ($badgeText) {
                "BLOAT"    { $badgeBg = "#2B141C"; $badgeFg = "#FB7185" }
                "OPTIONAL" { $badgeBg = "#2A2012"; $badgeFg = "#FBBF24" }
                "KEEP"     { $badgeBg = "#0E2920"; $badgeFg = "#34D399" }
                "STORE"    { $badgeBg = "#11223E"; $badgeFg = "#60A5FA" }
            }
            $kb = New-Object System.Windows.Controls.Border
            $kb.Background = (& $getBrush $badgeBg)
            $kb.CornerRadius = New-Object System.Windows.CornerRadius(5)
            $kb.Padding = New-Object System.Windows.Thickness(7, 2.5, 7, 2.5)
            $kb.Margin = New-Object System.Windows.Thickness(0, 0, 8, 0)
            $kb.VerticalAlignment = "Center"
            $kbTxt = New-Object System.Windows.Controls.TextBlock
            $kbTxt.Text = $badgeText
            $kbTxt.FontSize = 8.8
            $kbTxt.FontWeight = "Bold"
            $kbTxt.Foreground = (& $getBrush $badgeFg)
            $kbTxt.VerticalAlignment = "Center"
            $kbTxt.HorizontalAlignment = "Center"
            $kb.Child = $kbTxt
            $right.Children.Add($kb) | Out-Null

            $btnCopyPkg = New-Object System.Windows.Controls.Button
            $btnCopyPkg.Style = $Window.FindResource("GhostButton")
            $btnCopyPkg.Content = "Copy ID"
            $btnCopyPkg.Padding = New-Object System.Windows.Thickness(9, 3, 9, 3)
            $btnCopyPkg.FontSize = 10.2
            $btnCopyPkg.Add_Click({
                try {
                    [System.Windows.Clipboard]::SetText([string]$appCopy.Name)
                    if ($cbToast) { & $cbToast "Copied: $($appCopy.Name)" "#60A5FA" }
                } catch {}
            }.GetNewClosure())
            $right.Children.Add($btnCopyPkg) | Out-Null
            $dock.Children.Add($right) | Out-Null

            $ts = New-Object System.Windows.Controls.StackPanel
            $ts.VerticalAlignment = "Center"
            $nm = New-Object System.Windows.Controls.TextBlock
            $nm.Text = [string]$app.DisplayName
            $nm.FontSize = 12.8
            $nm.FontWeight = "SemiBold"
            $nm.Foreground = (& $getBrush "#F1F5F9")
            $nm.TextTrimming = "CharacterEllipsis"
            $ts.Children.Add($nm) | Out-Null

            if ($app.Description) {
                $ds = New-Object System.Windows.Controls.TextBlock
                $ds.Text = [string]$app.Description
                $ds.FontSize = 11
                $ds.Foreground = (& $getBrush "#94A3B8")
                $ds.TextWrapping = "Wrap"
                $ds.Margin = New-Object System.Windows.Thickness(0, 1.5, 10, 0)
                $ts.Children.Add($ds) | Out-Null
            }

            $metaParts = @()
            if ($app.DisplayName -ne $app.Name) { $metaParts += [string]$app.Name }
            if ($app.Publisher) { $metaParts += [string]$app.Publisher }
            if ($app.Version) { $metaParts += "v$($app.Version)" }
            $sub = New-Object System.Windows.Controls.TextBlock
            $sub.Text = ($metaParts -join " | ")
            $sub.FontSize = 9.9
            $sub.Foreground = (& $getBrush "#4F5B70")
            $sub.TextTrimming = "CharacterEllipsis"
            $sub.Margin = New-Object System.Windows.Thickness(0, 2, 0, 0)
            $ts.Children.Add($sub) | Out-Null
            $dock.Children.Add($ts) | Out-Null

            $card.Child = $dock
            $appsHost.Children.Add($card) | Out-Null
        }
    }

    $setAppFilter = {
        param([string]$FilterName)
        $script:ActiveAppFilter = $FilterName
        foreach ($key in $AppFilterButtons.Keys) {
            if ($key -eq $FilterName) {
                $AppFilterButtons[$key].Background  = (& $getBrush "#17223B")
                $AppFilterButtons[$key].BorderBrush = (& $getBrush "#2563EB")
                $AppFilterButtons[$key].Foreground  = (& $getBrush "#FFFFFF")
            } else {
                $AppFilterButtons[$key].Background  = (& $getBrush "#101520")
                $AppFilterButtons[$key].BorderBrush = (& $getBrush "#1E2738")
                $AppFilterButtons[$key].Foreground  = (& $getBrush "#94A3B8")
            }
        }
        & $renderInstalledApps
    }
    foreach ($ak in $AppFilterButtons.Keys) {
        $akCopy = $ak
        $cbSetAppFilter = $setAppFilter
        $AppFilterButtons[$ak].Add_Click({ if ($cbSetAppFilter) { & $cbSetAppFilter -FilterName $akCopy } }.GetNewClosure())
    }
    $BtnRescanDebloat = $Window.FindName("BtnRescanDebloat")
    $appScanState = @{ Rs = $null; Ps = $null; Handle = $null; Timer = $null }
    $scanStoreAppsAndDebloat = {
        param([switch]$ShowDoneToast)
        if ($sharedState.AppScanRunning) { return }
        $sharedState.AppScanRunning = $true
        $BtnRescanDebloat.IsEnabled = $false
        $BtnRescanDebloat.Content = "Scanning..."
        try {
            $knownDef    = ${function:Get-TachyonKnownAppInfo}.ToString()
            $manifestDef = ${function:Get-AppxFriendlyDisplayName}.ToString()
            $scanDef     = ${function:Get-TachyonInstalledApps}.ToString()
            $rs = [runspacefactory]::CreateRunspace()
            $rs.Open()
            $ps = [powershell]::Create()
            $ps.Runspace = $rs
            [void]$ps.AddScript(@"
function Get-TachyonKnownAppInfo { $knownDef }
function Get-AppxFriendlyDisplayName { $manifestDef }
function Get-TachyonInstalledApps { $scanDef }
@(Get-TachyonInstalledApps)
"@)
            $handle = $ps.BeginInvoke()
            $timer = New-Object System.Windows.Threading.DispatcherTimer
            $timer.Interval = [TimeSpan]::FromMilliseconds(150)
            $appScanState.Rs = $rs; $appScanState.Ps = $ps; $appScanState.Handle = $handle; $appScanState.Timer = $timer
            $stateCopy   = $appScanState
            $sharedCopy  = $sharedState
            $btnCopy     = $BtnRescanDebloat
            $cbDebloat   = $renderDebloatGroups
            $cbApps      = $renderInstalledApps
            $cbToast     = $showToast
            $wantToast   = [bool]$ShowDoneToast
            $timer.Add_Tick({
                try {
                    if ($stateCopy.Handle.IsCompleted) {
                        $stateCopy.Timer.Stop()
                        $results = @()
                        try { $results = @($stateCopy.Ps.EndInvoke($stateCopy.Handle)) } catch {}
                        try { $stateCopy.Ps.Dispose(); $stateCopy.Rs.Close(); $stateCopy.Rs.Dispose() } catch {}
                        $sharedCopy.InstalledAppsCache = $results
                        $sharedCopy.InstalledStoreMap.Clear()
                        foreach ($a in $results) {
                            if ($a.Name -and -not $sharedCopy.InstalledStoreMap.ContainsKey([string]$a.Name)) {
                                $sharedCopy.InstalledStoreMap[[string]$a.Name] = $a
                            }
                        }
                        $sharedCopy.AppScanRunning = $false
                        $btnCopy.IsEnabled = $true
                        $btnCopy.Content = "Scan Installed"
                        if ($cbDebloat) { & $cbDebloat }
                        if ($cbApps) { & $cbApps }
                        if ($wantToast -and $cbToast) {
                            $bloatCount = @($results | Where-Object { $_.Status -in @("BLOAT","OPTIONAL") }).Count
                            & $cbToast "Scanned $($results.Count) Store apps ($bloatCount bloat/optional)." "#60A5FA"
                        }
                    }
                } catch {
                    try { $stateCopy.Timer.Stop() } catch {}
                    $sharedCopy.AppScanRunning = $false
                    $btnCopy.IsEnabled = $true
                    $btnCopy.Content = "Scan Installed"
                }
            }.GetNewClosure())
            $timer.Start()
        } catch {
            $sharedState.AppScanRunning = $false
            $BtnRescanDebloat.IsEnabled = $true
            $BtnRescanDebloat.Content = "Scan Installed"
            $results = @(Get-TachyonInstalledApps)
            $sharedState.InstalledAppsCache = $results
            $script:InstalledAppsCache = $results
            $sharedState.InstalledStoreMap.Clear()
            foreach ($a in $results) {
                if ($a.Name -and -not $sharedState.InstalledStoreMap.ContainsKey([string]$a.Name)) {
                    $sharedState.InstalledStoreMap[[string]$a.Name] = $a
                }
            }
            & $renderDebloatGroups
            & $renderInstalledApps
        }
    }
    $Window.Add_Closed({
        try { if ($appScanState.Timer) { $appScanState.Timer.Stop() } } catch {}
        try { if ($appScanState.Ps) { $appScanState.Ps.Dispose() } } catch {}
        try { if ($appScanState.Rs) { $appScanState.Rs.Close(); $appScanState.Rs.Dispose() } } catch {}
    })
    $BtnRescanDebloat.Add_Click({
        & $scanStoreAppsAndDebloat -ShowDoneToast
    })
    $Window.FindName("BtnOpenWinApps").Add_Click({
        try { Start-Process "ms-settings:appsfeatures" } catch {}
    })
    $txtFilterApps.Add_TextChanged({ & $renderInstalledApps })

    # Backup Snapshots Picker & Persistent Skip Splash Preference
    $CmbSnapshots = $Window.FindName("CmbSnapshots")
    $refreshSnapshotsCombo = {
        $CmbSnapshots.Items.Clear()
        $script:SnapshotItems = @(Get-NamedBackupSnapshots)
        if ($script:SnapshotItems.Count -eq 0) {
            [void]$CmbSnapshots.Items.Add("(No snapshots saved yet)")
            $CmbSnapshots.SelectedIndex = 0
            $CmbSnapshots.IsEnabled = $false
        } else {
            foreach ($s in $script:SnapshotItems) {
                [void]$CmbSnapshots.Items.Add("$($s.Name)  |  $($s.Date)  |  $($s.SizeKB) KB")
            }
            $CmbSnapshots.SelectedIndex = 0
            $CmbSnapshots.IsEnabled = $true
        }
    }
    # Optimizer Settings Tab (persisted in ui_prefs.json)
    $ChkSkipSplashPref   = $Window.FindName("ChkSkipSplashPref")
    $ChkHideConsolePref  = $Window.FindName("ChkHideConsolePref")
    $ChkAutoUpdatePref   = $Window.FindName("ChkAutoUpdatePref")
    $ChkAutoScanAppsPref = $Window.FindName("ChkAutoScanAppsPref")
    $ChkShowDiffPref     = $Window.FindName("ChkShowDiffPref")
    $ChkAutoSnapPref     = $Window.FindName("ChkAutoSnapPref")
    $HoldPresetButtons = @{
        "3"   = $Window.FindName("BtnHold3s")
        "1.5" = $Window.FindName("BtnHold15s")
        "0"   = $Window.FindName("BtnHoldInstant")
    }
    $Window.FindName("TxtAboutSummary").Text = "Tachyon Optimizer $Version  |  $(@($Tweaks).Count) tweaks  |  Pure PowerShell 5.1+ WPF (MIT)"

    $refreshStorageStats = {
        $logKb = 0.0
        try {
            if (Test-Path -LiteralPath $script:LogFile -ErrorAction Stop) {
                $logKb = [Math]::Round((Get-Item -LiteralPath $script:LogFile).Length / 1KB, 1)
            }
        } catch {}
        $snaps = @(Get-NamedBackupSnapshots)
        $snapKb = 0.0
        foreach ($s in $snaps) { $snapKb += [double]$s.SizeKB }
        $snapKb = [Math]::Round($snapKb, 1)
        $Window.FindName("TxtStorageStats").Text = "Log file: $logKb KB  |  Snapshots: $($snaps.Count) ($snapKb KB)  |  Location: %ProgramData%\TachyonOptimizer"
    }

    $HoldApplyWrap = $Window.FindName("HoldApplyWrap")
    $HoldApplyFill = $Window.FindName("HoldApplyFill")
    $TxtHoldApply  = $Window.FindName("TxtHoldApply")
    $getHoldIdleLabel = {
        $sec = [double]$script:UiPrefs.HoldApplySeconds
        if ($sec -le 0.0) { return "APPLY CHANGES" }
        if ($sec -eq 1.5) { return "HOLD 1.5s TO APPLY" }
        return "HOLD 3s TO APPLY"
    }
    $syncHoldPresetChips = {
        $activeKey = if ([double]$script:UiPrefs.HoldApplySeconds -le 0.0) { "0" } elseif ([double]$script:UiPrefs.HoldApplySeconds -le 1.5) { "1.5" } else { "3" }
        foreach ($k in $HoldPresetButtons.Keys) {
            if ($k -eq $activeKey) {
                $HoldPresetButtons[$k].Background  = (& $getBrush "#17223B")
                $HoldPresetButtons[$k].BorderBrush = (& $getBrush "#2563EB")
                $HoldPresetButtons[$k].Foreground  = (& $getBrush "#FFFFFF")
            } else {
                $HoldPresetButtons[$k].Background  = (& $getBrush "#101520")
                $HoldPresetButtons[$k].BorderBrush = (& $getBrush "#1E2738")
                $HoldPresetButtons[$k].Foreground  = (& $getBrush "#94A3B8")
            }
        }
        $TxtHoldApply.Text = (& $getHoldIdleLabel)
    }
    $syncSettingsControls = {
        $ChkSkipSplashPref.IsChecked   = [bool]$script:UiPrefs.SkipSplash
        $ChkHideConsolePref.IsChecked  = [bool]$script:UiPrefs.HideConsoleOnLaunch
        $ChkAutoUpdatePref.IsChecked   = [bool]$script:UiPrefs.AutoCheckUpdates
        $ChkAutoScanAppsPref.IsChecked = [bool]$script:UiPrefs.AutoScanStoreApps
        $ChkShowDiffPref.IsChecked     = [bool]$script:UiPrefs.ShowDiffBeforeApply
        $ChkAutoSnapPref.IsChecked     = [bool]$script:UiPrefs.AutoSnapshotOnApply
        & $syncHoldPresetChips
    }
    & $syncSettingsControls

    $saveUiPrefsToast = {
        param([string]$OkMsg)
        if (Save-TachyonUiPrefs -Prefs $script:UiPrefs) {
            & $showToast $OkMsg "#34D399"
            & $setStatus $OkMsg "#34D399"
        } else {
            & $showToast "Could not save ui_prefs.json (check permissions)." "#FBBF24"
        }
    }

    $ChkSkipSplashPref.Add_Click({
        $script:UiPrefs.SkipSplash = ($ChkSkipSplashPref.IsChecked -eq $true)
        $msg = if ($script:UiPrefs.SkipSplash) { "Splash animation will be skipped on next launch." } else { "Splash animation enabled for next launch." }
        & $saveUiPrefsToast $msg
    })
    $ChkHideConsolePref.Add_Click({
        $script:UiPrefs.HideConsoleOnLaunch = ($ChkHideConsolePref.IsChecked -eq $true)
        $msg = if ($script:UiPrefs.HideConsoleOnLaunch) { "PowerShell console will start hidden next launch." } else { "PowerShell console will start visible next launch." }
        & $saveUiPrefsToast $msg
    })
    $ChkAutoUpdatePref.Add_Click({
        $script:UiPrefs.AutoCheckUpdates = ($ChkAutoUpdatePref.IsChecked -eq $true)
        $msg = if ($script:UiPrefs.AutoCheckUpdates) { "Auto-update check enabled for next launch." } else { "Auto-update check disabled." }
        & $saveUiPrefsToast $msg
    })
    $ChkAutoScanAppsPref.Add_Click({
        $script:UiPrefs.AutoScanStoreApps = ($ChkAutoScanAppsPref.IsChecked -eq $true)
        $msg = if ($script:UiPrefs.AutoScanStoreApps) { "Store apps will auto-scan when opening Apps & Debloat." } else { "Store app auto-scan disabled (click Scan Installed manually)." }
        & $saveUiPrefsToast $msg
    })
    $ChkShowDiffPref.Add_Click({
        $script:UiPrefs.ShowDiffBeforeApply = ($ChkShowDiffPref.IsChecked -eq $true)
        $msg = if ($script:UiPrefs.ShowDiffBeforeApply) { "Diff preview modal enabled before apply." } else { "Diff preview modal skipped (applies directly)." }
        & $saveUiPrefsToast $msg
    })
    $ChkAutoSnapPref.Add_Click({
        $script:UiPrefs.AutoSnapshotOnApply = ($ChkAutoSnapPref.IsChecked -eq $true)
        $msg = if ($script:UiPrefs.AutoSnapshotOnApply) { "Auto-snapshot before apply enabled." } else { "Auto-snapshot before apply disabled." }
        & $saveUiPrefsToast $msg
    })
    foreach ($hk in $HoldPresetButtons.Keys) {
        $secVal     = [double]$hk
        $prefsCopy  = $sharedState.UiPrefs
        $cbSync     = $syncHoldPresetChips
        $cbSave     = $saveUiPrefsToast
        $HoldPresetButtons[$hk].Add_Click({
            $prefsCopy.HoldApplySeconds = $secVal
            if ($cbSync) { & $cbSync }
            $label = if ($secVal -le 0.0) { "Instant" } else { "${secVal}s" }
            if ($cbSave) { & $cbSave "Hold-to-Apply set to $label." }
        }.GetNewClosure())
    }
    $Window.FindName("BtnClearLogFile").Add_Click({
        Initialize-TachyonPaths
        try {
            if (Test-Path -LiteralPath $script:LogFile) {
                Clear-Content -LiteralPath $script:LogFile -ErrorAction Stop
            }
            $script:ConsoleLines.Clear()
            $TxtAppConsole.Text = ""
            & $refreshStorageStats
            & $showToast "Cleared tachyon.log." "#34D399"
        } catch {
            & $showToast "Could not clear log file." "#FBBF24"
        }
    })
    $Window.FindName("BtnClearSnapshots").Add_Click({
        $snaps = @(Get-NamedBackupSnapshots)
        if ($snaps.Count -eq 0) {
            & $showToast "No snapshots to clear." "#60A5FA"
            return
        }
        $ans = [System.Windows.MessageBox]::Show("Delete $($snaps.Count) saved snapshot file(s)? Your baseline backup_state.json will NOT be deleted.", "Clear Snapshots", "YesNo", "Warning")
        if ($ans -ne "Yes") { return }
        $resolvedDir = [System.IO.Path]::GetFullPath($script:SnapshotDir)
        foreach ($s in $snaps) {
            try {
                $resolvedPath = [System.IO.Path]::GetFullPath($s.Path)
                if ($resolvedPath.StartsWith($resolvedDir, [System.StringComparison]::OrdinalIgnoreCase)) {
                    Remove-Item -LiteralPath $resolvedPath -Force -ErrorAction SilentlyContinue
                }
            } catch {}
        }
        & $updateBackupCard
        & $refreshSnapshotsCombo
        & $refreshStorageStats
        & $showToast "Cleared $($snaps.Count) snapshot(s)." "#34D399"
    })
    $Window.FindName("BtnOpenDataDirSettings").Add_Click({
        Initialize-TachyonPaths
        try { Start-Process "explorer.exe" -ArgumentList "`"$($script:TachyonDataDir)`"" } catch {}
    })
    $Window.FindName("BtnSettingsGitHub").Add_Click({
        try { Start-Process "https://github.com/Hwaanx/Tachyon-Optimizer" } catch {}
    })
    $Window.FindName("BtnSettingsBug").Add_Click({
        try { Start-Process "https://github.com/Hwaanx/Tachyon-Optimizer/issues/new?template=tester_report.yml" } catch {}
    })
    $Window.FindName("BtnSettingsSuggest").Add_Click({
        try { Start-Process "https://github.com/Hwaanx/Tachyon-Optimizer/issues/new?template=tweak_submission.yml" } catch {}
    })
    $Window.FindName("BtnResetUiPrefs").Add_Click({
        $ans = [System.Windows.MessageBox]::Show("Reset all optimizer preferences in ui_prefs.json back to defaults? (Does not touch backups or Windows tweaks.)", "Reset Settings", "YesNo", "Question")
        if ($ans -ne "Yes") { return }
        [void](Reset-TachyonUiPrefs)
        $def = New-DefaultTachyonUiPrefs
        $script:UiPrefs.SkipSplash          = $def.SkipSplash
        $script:UiPrefs.HideConsoleOnLaunch = $def.HideConsoleOnLaunch
        $script:UiPrefs.AutoCheckUpdates    = $def.AutoCheckUpdates
        $script:UiPrefs.HoldApplySeconds    = $def.HoldApplySeconds
        $script:UiPrefs.AutoSnapshotOnApply = $def.AutoSnapshotOnApply
        $script:UiPrefs.ShowDiffBeforeApply = $def.ShowDiffBeforeApply
        $script:UiPrefs.AutoScanStoreApps   = $def.AutoScanStoreApps
        & $syncSettingsControls
        & $showToast "Optimizer settings reset to defaults." "#34D399"
        & $setStatus "Optimizer settings reset to defaults." "#34D399"
    })

    # Maintenance Toolkit helpers (Drivers/Updates, Restore Points, Verify Defaults, Spec Export)
    $refreshDriversView = {
        $di = Get-TachyonDriverUpdateInfo
        $Window.FindName("TxtDriverSummary").Text = "GPU: $($di.GpuName)  |  Driver: $($di.GpuDriverVer) ($($di.GpuDriverDate))`r`nLast Windows Update: $($di.LastHotFixId)  |  Installed: $($di.LastUpdateDate)"
        return $di
    }
    $refreshRestorePointsView = {
        $pts = @(Get-TachyonRestorePoints)
        $box = $Window.FindName("TxtRestorePoints")
        if ($pts.Count -eq 0) {
            $box.Text = "No restore points found (or System Protection is disabled / requires Administrator)."
        } else {
            $box.Text = (($pts | ForEach-Object { "#{0}  |  {1}  |  {2}" -f $_.SequenceNumber, $_.Created, $_.Description }) -join "`r`n")
        }
    }
    $verifyBackupAction = {
        if (-not (Test-Path -LiteralPath $script:BackupFile)) {
            & $showToast "No backup_state.json found yet." "#FBBF24"
            & $setStatus "Safety check: backup_state.json is missing." "#FBBF24"
            return
        }
        $ver = Verify-RevertState -All
        if ($ver.AllPassed) {
            & $showToast "All $($ver.TotalChecks) backed-up defaults match." "#34D399"
            & $setStatus "Verify defaults: $($ver.PassedCount)/$($ver.TotalChecks) match original backup." "#34D399"
        } else {
            & $showToast "$($ver.PassedCount)/$($ver.TotalChecks) match defaults ($($ver.FailedCount) changed)." "#60A5FA"
            & $setStatus "Verify defaults: $($ver.PassedCount)/$($ver.TotalChecks) original, $($ver.FailedCount) currently modified." "#60A5FA"
        }
    }

    # Navigation switching
    $PageMeta = @{
        Dashboard   = @("Overview", "Adaptive hardware profile, smart presets, and custom JSON profiles.")
        Performance = @("Performance & Power", "CPU scheduling, GPU HAGS, GameDVR, timers, and adaptive storage tweaks.")
        Privacy     = @("Privacy & Telemetry", "Block ads, web search lag, telemetry services, and unwanted driver overwrites.")
        UI          = @("UI & Explorer", "Snappier menus, raw mouse input, Widgets/Copilot, and Explorer polish.")
        Network     = @("Network & DNS", "Adapter power saving, optional LSO/throttling, and one-click DNS switcher.")
        Debloat     = @("Apps & Debloat", "Expand groups to toggle individual Store apps, or inspect all preinstalled apps (Win32 ignored).")
        Startup     = @("Startup Apps", "Non-destructive HKCU/HKLM startup control synced with Windows Task Manager.")
        Fixes       = @("Maintenance & Fixes", "Temp cleanup, SFC/DISM, restore points, and backup snapshots.")
        Tester      = @("Tester Lab", "Dry-Run simulation, Round-Trip revert verification, anonymized reports, and Sandbox configs.")
        Console     = @("Console Log", "Live in-app debug output and background PowerShell window controls.")
        Settings    = @("Optimizer Settings", "Preferences for splash animation, safety holds, updates, logs, and app behavior.")
    }

    $showPage = {
        param([string]$Name)
        $script:CurrentPage = $Name
        foreach ($k in $Pages.Keys) {
            $Pages[$k].Visibility = if ($k -eq $Name) { "Visible" } else { "Collapsed" }
            $NavButtons[$k].Tag   = if ($k -eq $Name) { "Active" } else { $null }
        }
        $TweakFilterBar.Visibility = if ($Name -in @("Performance","Privacy","UI","Network")) { "Visible" } else { "Collapsed" }
        $TxtPageTitle.Text = $PageMeta[$Name][0]
        $TxtPageSub.Text   = $PageMeta[$Name][1]
        if ($Name -eq "Startup") { & $loadStartupItems }
        if ($Name -eq "Network") { & $refreshDnsText }
        if ($Name -eq "Debloat" -and $sharedState.UiPrefs.AutoScanStoreApps -and $sharedState.InstalledAppsCache.Count -eq 0) { & $scanStoreAppsAndDebloat }
        if ($Name -eq "Fixes") { & $refreshSnapshotsCombo }
        if ($Name -eq "Settings") { & $refreshStorageStats }
    }
    foreach ($k in $NavButtons.Keys) {
        $keyCopy = $k
        $NavButtons[$k].Add_Click({ & $showPage -Name $keyCopy }.GetNewClosure())
    }

    # Smart Presets (keep already-applied tweaks ON; only delta queues in pending)
    $Window.FindName("PresetAuto").Add_Click({
        if ($null -eq $script:ActiveProfile) { return }
        $script:SuppressToggleEvents = $true
        foreach ($t in @($Tweaks)) {
            $id = [string]$t.id
            $elig = Get-TweakEligibility -Tweak $t -Profile $script:ActiveProfile
            $wasOn = if ($script:InitialAppliedMap.ContainsKey($id)) { [bool]$script:InitialAppliedMap[$id] } else { $false }
            if ($Checkboxes[$id].IsEnabled) {
                $Checkboxes[$id].IsChecked = ([bool]$elig.Default -or $wasOn)
            }
        }
        $script:SuppressToggleEvents = $false
        & $updateSelectedCount
        $p = & $getPendingChanges
        & $setStatus "Loaded Adaptive Auto-Profile ($($p.Total) pending change(s))." "#60A5FA"
        & $showToast "Auto-Profile loaded: $($p.Total) pending change(s)." "#60A5FA"
    })
    $Window.FindName("PresetGaming").Add_Click({
        if ($null -eq $script:ActiveProfile) { return }
        $script:SuppressToggleEvents = $true
        foreach ($t in @($Tweaks)) {
            $id = [string]$t.id
            $inPreset = Test-TweakIsInPreset -Tweak $t -PresetName "gaming" -Profile $script:ActiveProfile
            $wasOn = if ($script:InitialAppliedMap.ContainsKey($id)) { [bool]$script:InitialAppliedMap[$id] } else { $false }
            if ($Checkboxes[$id].IsEnabled) {
                $Checkboxes[$id].IsChecked = ($inPreset -or $wasOn)
            }
        }
        $script:SuppressToggleEvents = $false
        & $updateSelectedCount
        $p = & $getPendingChanges
        & $setStatus "Loaded Competitive Gaming preset ($($p.Total) pending change(s))." "#FB7185"
        & $showToast "Gaming preset loaded: $($p.Total) pending change(s)." "#FB7185"
    })
    $Window.FindName("PresetMinimal").Add_Click({
        if ($null -eq $script:ActiveProfile) { return }
        $script:SuppressToggleEvents = $true
        foreach ($t in @($Tweaks)) {
            $id = [string]$t.id
            $inPreset = Test-TweakIsInPreset -Tweak $t -PresetName "minimal" -Profile $script:ActiveProfile
            $wasOn = if ($script:InitialAppliedMap.ContainsKey($id)) { [bool]$script:InitialAppliedMap[$id] } else { $false }
            if ($Checkboxes[$id].IsEnabled) {
                $Checkboxes[$id].IsChecked = ($inPreset -or $wasOn)
            }
        }
        $script:SuppressToggleEvents = $false
        & $updateSelectedCount
        $p = & $getPendingChanges
        & $setStatus "Loaded Minimal / Safe preset ($($p.Total) pending change(s))." "#34D399"
        & $showToast "Minimal preset loaded: $($p.Total) pending change(s)." "#34D399"
    })

    # Custom Profile Import / Export
    $Window.FindName("BtnExportProfile").Add_Click({
        $selectedIds = @($Tweaks | Where-Object { $Checkboxes[[string]$_.id].IsChecked -eq $true } | ForEach-Object { [string]$_.id })
        $dlg = New-Object Microsoft.Win32.SaveFileDialog
        $dlg.Filter = "Tachyon Profile (*.json)|*.json"
        $dlg.FileName = "tachyon-profile.json"
        if ($dlg.ShowDialog() -eq $true) {
            [void](Export-TachyonProfile -OutputPath $dlg.FileName -SelectedTweakIds $selectedIds -Version ($Version.TrimStart('v')))
            & $setStatus "Exported $($selectedIds.Count) tweaks to $($dlg.FileName)" "#34D399"
        }
    })
    $Window.FindName("BtnImportProfile").Add_Click({
        $dlg = New-Object Microsoft.Win32.OpenFileDialog
        $dlg.Filter = "Tachyon Profile (*.json)|*.json"
        if ($dlg.ShowDialog() -eq $true) {
            try {
                $prof = Import-TachyonProfile -InputPath $dlg.FileName
                $matched = 0
                $script:SuppressToggleEvents = $true
                foreach ($t in @($Tweaks)) {
                    $id = [string]$t.id
                    $chk = $Checkboxes[$id]
                    if ($chk.IsEnabled) {
                        $hit = ($prof.TweakIds -contains $id)
                        $chk.IsChecked = $hit
                        if ($hit) { $matched++ }
                    }
                }
                $script:SuppressToggleEvents = $false
                & $updateSelectedCount
                $p = & $getPendingChanges
                & $setStatus "Imported profile '$($prof.Name)' ($matched on, $($p.Total) pending change(s))." "#60A5FA"
            } catch {
                & $setStatus "Import failed: $($_.Exception.Message)" "#FB7185"
            }
        }
    })

    $Window.FindName("BtnRefreshBadges").Add_Click({
        & $refreshBadges
        & $updateSelectedCount
        & $setStatus "Refreshed live tweak status badges." "#60A5FA"
    })
    $Window.FindName("BtnHeroSkipped").Add_Click({
        & $showPage -Name "Performance"
        & $setFilterChip -Chip "Skipped"
        & $showToast "Showing tweaks skipped safely for your hardware." "#FBBF24"
    })

    # Inline Work Progress Bar helper (keeps UI responsive during multi-tweak Apply / Revert)
    $WorkProgressWrap = $Window.FindName("WorkProgressWrap")
    $WorkProgressFill = $Window.FindName("WorkProgressFill")
    $setWorkProgress = {
        param([int]$Current, [int]$Total, [string]$Label)
        $WorkProgressWrap.Visibility = "Visible"
        $maxW = if ($WorkProgressWrap.ActualWidth -gt 40) { [double]$WorkProgressWrap.ActualWidth } else { 960.0 }
        $pct = if ($Total -gt 0) { [Math]::Min(1.0, [double]$Current / [double]$Total) } else { 0.0 }
        $WorkProgressFill.Width = $pct * $maxW
        $TxtStatus.Text = $Label
        $TxtStatus.Foreground = (& $getBrush "#60A5FA")
        $DotStatus.Fill = (& $getBrush "#60A5FA")
        try {
            [System.Windows.Threading.Dispatcher]::CurrentDispatcher.Invoke([Action]{}, [System.Windows.Threading.DispatcherPriority]::Background)
        } catch {}
    }
    $hideWorkProgress = {
        $WorkProgressWrap.Visibility = "Collapsed"
        $WorkProgressFill.Width = 0
    }

    # Configurable Hold-to-Apply (3s / 1.5s / Instant) -> optional Diff Preview -> optional Auto-Snapshot
    $script:PendingToApply  = @()
    $script:PendingToRevert = @()
    $holdSw        = New-Object System.Diagnostics.Stopwatch
    $holdTimer     = New-Object System.Windows.Threading.DispatcherTimer
    $holdTimer.Interval = [TimeSpan]::FromMilliseconds(20)
    $holdMaxWidth   = 176.0

    $executePendingChanges = {
        $toApply  = @($script:PendingToApply)
        $toRevert = @($script:PendingToRevert)
        if ($toApply.Count -eq 0 -and $toRevert.Count -eq 0) { return }
        Initialize-TachyonPaths
        if ($script:UiPrefs.AutoSnapshotOnApply) {
            try {
                $snap = Save-NamedBackupSnapshot -Name "auto-preapply" -SourceBackupPath $script:BackupFile -SnapshotDirectory $script:SnapshotDir -Tweaks $Tweaks -AppVersion ($Version.TrimStart('v'))
                & $appendConsole "Auto-snapshot saved before apply: $($snap.Name)" "INFO"
            } catch {}
        }
        $applied = 0
        $reverted = 0
        $needsReboot = $false
        $uiOnly = $true
        $errs = @()
        $totalOps = $toApply.Count + $toRevert.Count
        $opIdx = 0
        foreach ($t in $toApply) {
            $opIdx++
            & $setWorkProgress $opIdx $totalOps "Applying $opIdx/$totalOps`: $($t.title)..."
            try {
                [void](Apply-Tweak -Tweak $t)
                $applied++
                if ([string]$t.category -ne "UI") { $uiOnly = $false }
                if ($t.PSObject.Properties.Name -contains "requiresRestart" -and [bool]$t.requiresRestart) {
                    $needsReboot = $true
                }
            } catch {
                $errs += "Apply $($t.title): $($_.Exception.Message)"
            }
        }
        foreach ($t in $toRevert) {
            $opIdx++
            & $setWorkProgress $opIdx $totalOps "Reverting $opIdx/$totalOps`: $($t.title)..."
            try {
                $r = Restore-SingleTweak -Tweak $t
                $reverted++
                if ([string]$t.category -ne "UI") { $uiOnly = $false }
                if ($t.PSObject.Properties.Name -contains "requiresRestart" -and [bool]$t.requiresRestart) {
                    $needsReboot = $true
                }
                if ($r.Errors -and $r.Errors.Count -gt 0) {
                    $errs += "Revert $($t.title): $($r.Errors -join '; ')"
                }
            } catch {
                $errs += "Revert $($t.title): $($_.Exception.Message)"
            }
        }
        & $hideWorkProgress
        Save-BackupState
        & $updateBackupCard
        & $refreshBadges
        & $updateSelectedCount
        $changedCount = $applied + $reverted
        if ($needsReboot) {
            & $showBanner "reboot"
        } elseif ($uiOnly -and $changedCount -gt 0) {
            & $showBanner "explorer"
        }
        $summaryParts = @()
        if ($toApply.Count -gt 0)  { $summaryParts += "applied $applied/$($toApply.Count)" }
        if ($toRevert.Count -gt 0) { $summaryParts += "reverted $reverted/$($toRevert.Count)" }
        $summaryText = ($summaryParts -join ", ")
        if ($errs.Count -eq 0) {
            $msg = "Done: $summaryText. Backup synced."
            & $setStatus $msg "#34D399"
            & $showToast $msg "#34D399"
        } else {
            & $setStatus "Finished ($summaryText) with $($errs.Count) error(s). Check Console Log." "#FBBF24"
            & $showToast "Finished with $($errs.Count) error(s)." "#FBBF24"
        }
    }

    $triggerApplyPending = {
        $p = & $getPendingChanges
        if ($p.Total -eq 0) {
            & $setStatus "No pending changes to apply." "#60A5FA"
            & $showToast "No pending changes to apply." "#60A5FA"
            return
        }
        $script:PendingToApply  = @($p.ToApply)
        $script:PendingToRevert = @($p.ToRevert)
        if (-not $script:UiPrefs.ShowDiffBeforeApply) {
            & $executePendingChanges
            return
        }
        $diff = Get-TachyonPendingDiffSummary -ToApply $script:PendingToApply -ToRevert $script:PendingToRevert
        $Window.FindName("TxtDiffHeader").Text  = $diff.Header
        $Window.FindName("TxtDiffDetails").Text = $diff.DetailsText
        $warn = ""
        if (-not (Test-Path -LiteralPath $script:BackupFile)) {
            $warn = "Warning: backup_state.json is missing. Original values will be saved before applying."
        }
        $Window.FindName("TxtDiffWarning").Text = $warn
        $DiffModal.Visibility = "Visible"
    }

    $resetHoldVisual = {
        $holdTimer.Stop()
        $holdSw.Reset()
        $script:HoldActive = $false
        $HoldApplyFill.Width = 0
        $TxtHoldApply.Text = (& $getHoldIdleLabel)
        try { if ($HoldApplyWrap.IsMouseCaptured) { $HoldApplyWrap.ReleaseMouseCapture() } } catch {}
    }

    $holdTimer.Add_Tick({
        if (-not $script:HoldActive) { return }
        $targetMs = [Math]::Max(1.0, ([double]$script:UiPrefs.HoldApplySeconds * 1000.0))
        $elapsed = $holdSw.Elapsed.TotalMilliseconds
        $pct = [Math]::Min(1.0, $elapsed / $targetMs)
        $HoldApplyFill.Width = $pct * $holdMaxWidth
        $rem = [Math]::Max(0.0, ($targetMs - $elapsed) / 1000.0)
        $TxtHoldApply.Text = "HOLD {0:0.0}s..." -f $rem
        if ($elapsed -ge $targetMs) {
            & $resetHoldVisual
            & $triggerApplyPending
        }
    })

    $HoldApplyWrap.Add_MouseLeftButtonDown({
        if ($null -eq $script:ActiveProfile) { return }
        $p = & $getPendingChanges
        if ($p.Total -eq 0) {
            & $showToast "No pending changes to apply." "#60A5FA"
            return
        }
        $sec = [double]$script:UiPrefs.HoldApplySeconds
        if ($sec -le 0.0) {
            & $triggerApplyPending
            return
        }
        $script:HoldActive = $true
        $holdSw.Restart()
        $TxtHoldApply.Text = "HOLD {0:0.0}s..." -f $sec
        try { [void]$HoldApplyWrap.CaptureMouse() } catch {}
        $holdTimer.Start()
    })
    $cancelHold = {
        if (-not $script:HoldActive) { return }
        $elapsed = $holdSw.Elapsed.TotalMilliseconds
        $sec = [double]$script:UiPrefs.HoldApplySeconds
        & $resetHoldVisual
        if ($elapsed -lt 450) {
            & $showToast "Hold for ${sec}s to apply changes (adjustable in Settings)." "#FBBF24"
        }
    }
    $HoldApplyWrap.Add_MouseLeftButtonUp($cancelHold)
    $HoldApplyWrap.Add_MouseLeave($cancelHold)

    $Window.FindName("BtnDiffCancel").Add_Click({
        $DiffModal.Visibility = "Collapsed"
    })
    $Window.FindName("BtnDiffConfirm").Add_Click({
        $DiffModal.Visibility = "Collapsed"
        & $executePendingChanges
    })

    # Async System Restore Point helper (Bug #7 fix - never freezes WPF UI thread)
    $BtnRestorePointTop = $Window.FindName("BtnRestorePoint")
    $BtnCreateRpMaint   = $Window.FindName("BtnCreateRpMaint")
    $rpState = @{ Rs = $null; Ps = $null; Handle = $null; Timer = $null }
    $startAsyncRestorePoint = {
        param([string]$Description)
        if ($sharedState.RpRunning) {
            & $showToast "Restore point creation already in progress..." "#FBBF24"
            return
        }
        $sharedState.RpRunning = $true
        $BtnRestorePointTop.IsEnabled = $false
        $BtnCreateRpMaint.IsEnabled   = $false
        $BtnCreateRpMaint.Content     = "Creating..."
        & $setStatus "Creating System Restore Point '$Description' in background..." "#60A5FA"
        & $showToast "Creating Restore Point in background..." "#60A5FA"
        try {
            $rs = [runspacefactory]::CreateRunspace()
            $rs.Open()
            $ps = [powershell]::Create()
            $ps.Runspace = $rs
            [void]$ps.AddScript(@"
param([string]`$Desc)
try {
    Enable-ComputerRestore -Drive "C:\" -ErrorAction SilentlyContinue
    Checkpoint-Computer -Description `$Desc -RestorePointType "MODIFY_SETTINGS" -ErrorAction Stop
    [PSCustomObject]@{ Ok = `$true; Message = "System Restore Point '`$Desc' created." }
} catch {
    [PSCustomObject]@{ Ok = `$false; Message = "Restore point failed: " + `$_.Exception.Message }
}
"@)
            [void]$ps.AddParameter("Desc", $Description)
            $handle = $ps.BeginInvoke()
            $timer = New-Object System.Windows.Threading.DispatcherTimer
            $timer.Interval = [TimeSpan]::FromMilliseconds(250)
            $rpState.Rs = $rs; $rpState.Ps = $ps; $rpState.Handle = $handle; $rpState.Timer = $timer
            $rpStateCopy  = $rpState
            $sharedCopy   = $sharedState
            $btnTopCopy   = $BtnRestorePointTop
            $btnMaintCopy = $BtnCreateRpMaint
            $cbSetStatus  = $setStatus
            $cbShowToast  = $showToast
            $cbRefreshRp  = $refreshRestorePointsView
            $timer.Add_Tick({
                try {
                    if ($rpStateCopy.Handle.IsCompleted) {
                        $rpStateCopy.Timer.Stop()
                        $result = $null
                        try { $result = $rpStateCopy.Ps.EndInvoke($rpStateCopy.Handle) | Select-Object -First 1 } catch {}
                        try { $rpStateCopy.Ps.Dispose(); $rpStateCopy.Rs.Close(); $rpStateCopy.Rs.Dispose() } catch {}
                        $sharedCopy.RpRunning   = $false
                        $btnTopCopy.IsEnabled   = $true
                        $btnMaintCopy.IsEnabled = $true
                        $btnMaintCopy.Content   = "Create Restore Point"
                        if ($result -and $result.Ok) {
                            if ($cbSetStatus) { & $cbSetStatus $result.Message "#34D399" }
                            if ($cbShowToast) { & $cbShowToast "Restore point created!" "#34D399" }
                            if ($cbRefreshRp) { & $cbRefreshRp }
                        } else {
                            $errMsg = if ($result) { $result.Message } else { "Restore point unavailable (24h limit or System Protection off)." }
                            if ($cbSetStatus) { & $cbSetStatus $errMsg "#FBBF24" }
                            if ($cbShowToast) { & $cbShowToast "Restore point unavailable (check log)." "#FBBF24" }
                        }
                    }
                } catch {
                    try { $rpStateCopy.Timer.Stop() } catch {}
                    $sharedCopy.RpRunning   = $false
                    $btnTopCopy.IsEnabled   = $true
                    $btnMaintCopy.IsEnabled = $true
                    $btnMaintCopy.Content   = "Create Restore Point"
                }
            }.GetNewClosure())
            $timer.Start()
        } catch {
            $sharedState.RpRunning = $false
            $BtnRestorePointTop.IsEnabled = $true
            $BtnCreateRpMaint.IsEnabled   = $true
            $BtnCreateRpMaint.Content     = "Create Restore Point"
            & $setStatus "Could not start background restore point: $($_.Exception.Message)" "#FB7185"
        }
    }
    $Window.Add_Closed({
        try { if ($rpState.Timer) { $rpState.Timer.Stop() } } catch {}
        try { if ($rpState.Ps) { $rpState.Ps.Dispose() } } catch {}
        try { if ($rpState.Rs) { $rpState.Rs.Close(); $rpState.Rs.Dispose() } } catch {}
    })

    # Top-bar Restore Point button: open 3-choice prompt modal (Create / Open Manager / Cancel)
    $RestorePointModal = $Window.FindName("RestorePointModal")
    $BtnRestorePointTop.Add_Click({
        $RestorePointModal.Visibility = "Visible"
    })
    $Window.FindName("BtnRpModalCancel").Add_Click({
        $RestorePointModal.Visibility = "Collapsed"
    })
    $Window.FindName("BtnRpModalOpenMgr").Add_Click({
        $RestorePointModal.Visibility = "Collapsed"
        & $showPage -Name "Fixes"
        & $showToast "Opened Restore Point Manager." "#60A5FA"
    })
    $Window.FindName("BtnRpModalCreate").Add_Click({
        $RestorePointModal.Visibility = "Collapsed"
        & $showPage -Name "Fixes"
        & $startAsyncRestorePoint "Tachyon_Optimizer_PreTweak"
    })
    $Window.FindName("BtnOpenRstrui").Add_Click({
        try {
            Start-Process "rstrui.exe"
            & $setStatus "Opened Windows System Restore (rstrui.exe)." "#60A5FA"
        } catch {
            & $setStatus "Could not launch Windows System Restore: $($_.Exception.Message)" "#FB7185"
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

        & $setWorkProgress 1 2 "Reverting all backed-up settings..."
        $rev = Restore-TachyonBackup -All
        & $setWorkProgress 2 2 "Verifying restored original values..."
        $ver = Verify-RevertState -All
        & $hideWorkProgress
        & $refreshBadges
        & $updateSelectedCount
        if ($ver.AllPassed -and $rev.Success) {
            $RestartBanner.Visibility = "Visible"
            & $setStatus "Reverted and verified $($ver.PassedCount)/$($ver.TotalChecks) settings. Restart recommended." "#34D399"
        } else {
            & $setStatus "Revert finished: $($ver.PassedCount)/$($ver.TotalChecks) verified ($($ver.FailedCount) mismatch)." "#FBBF24"
        }
    })

    # DNS Switcher buttons
    $setDnsHandler = {
        param([string]$PresetId)
        try {
            $res = Set-TachyonDnsPreset -PresetId $PresetId
            & $refreshDnsText
            & $setStatus "DNS set to $($res.Preset) on: $($res.Adapters -join ', ')" "#34D399"
        } catch {
            & $setStatus "DNS change failed: $($_.Exception.Message)" "#FB7185"
        }
    }
    $Window.FindName("BtnDnsCloudflare").Add_Click({ & $setDnsHandler "cloudflare" })
    $Window.FindName("BtnDnsGoogle").Add_Click({ & $setDnsHandler "google" })
    $Window.FindName("BtnDnsQuad9").Add_Click({ & $setDnsHandler "quad9" })
    $Window.FindName("BtnDnsDhcp").Add_Click({ & $setDnsHandler "dhcp" })
    $Window.FindName("BtnRefreshDns").Add_Click({ & $refreshDnsText })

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
        $RestartBanner.Visibility = "Visible"
        & $setStatus "Network stack reset completed. Restart PC to finalize." "#34D399"
    })

    # Interactive Per-App Debloat Execution
    $Window.FindName("BtnRunDebloat").Add_Click({
        $pkgNames = @($DebloatAppCheckboxes.Keys | Where-Object { $DebloatAppCheckboxes[$_].IsEnabled -and $DebloatAppCheckboxes[$_].IsChecked -eq $true })
        if ($pkgNames.Count -eq 0) {
            & $setStatus "No installed apps checked to remove." "#FBBF24"
            & $showToast "No installed apps checked (click Scan Installed first)." "#FBBF24"
            return
        }
        $res = [System.Windows.MessageBox]::Show("Remove $($pkgNames.Count) checked Store app package(s)? (Keeps Snipping Tool, Camera, Alarms, Sticky Notes, Media Player.)", "Confirm Debloat", "YesNo", "Warning")
        if ($res -ne "Yes") { return }
        $out = Invoke-TachyonDebloatPackages -PackageNames $pkgNames
        & $scanStoreAppsAndDebloat
        & $setStatus "Debloat finished: removed $($out.RemovedCount) installed package(s)." "#34D399"
        & $showToast "Removed $($out.RemovedCount) package(s)." "#34D399"
    })

    # Startup Refresh
    $Window.FindName("BtnRefreshStartup").Add_Click({
        & $loadStartupItems
        & $setStatus "Refreshed startup apps list." "#60A5FA"
    })

    # Named Backup Snapshot, Verify Defaults, Spec Export, Drivers & Restore Points
    $Window.FindName("BtnSaveSnapshotDash").Add_Click({
        Initialize-TachyonPaths
        $snap = Save-NamedBackupSnapshot -Name "manual" -SourceBackupPath $script:BackupFile -SnapshotDirectory $script:SnapshotDir -Tweaks $Tweaks -AppVersion ($Version.TrimStart('v'))
        & $updateBackupCard
        & $refreshSnapshotsCombo
        & $setStatus "Saved named snapshot: $($snap.Name)" "#34D399"
        & $showToast "Snapshot saved: $($snap.Name)" "#34D399"
    })
    $Window.FindName("BtnVerifyBackup").Add_Click($verifyBackupAction)
    $Window.FindName("BtnVerifyBackupDash").Add_Click($verifyBackupAction)
    $Window.FindName("BtnRefreshDrivers").Add_Click({
        [void](& $refreshDriversView)
        & $showToast "Driver & Windows Update info refreshed." "#60A5FA"
    })
    $Window.FindName("BtnRefreshRp").Add_Click({
        & $refreshRestorePointsView
        & $showToast "Restore points refreshed." "#60A5FA"
    })
    $Window.FindName("BtnCreateRpMaint").Add_Click({
        & $startAsyncRestorePoint "Tachyon_Optimizer_Manual"
    })
    # Backup Vault Viewer (Saved vs Current)
    $TxtBackupViewer = $Window.FindName("TxtBackupViewer")
    $Window.FindName("BtnViewBaseline").Add_Click({
        $TxtBackupViewer.Text = Format-TachyonBackupViewerReport -Path $script:BackupFile -Label "Baseline backup_state.json"
        & $showToast "Loaded baseline backup comparison." "#60A5FA"
    })
    $Window.FindName("BtnViewSnapshot").Add_Click({
        $idx = $CmbSnapshots.SelectedIndex
        if ($script:SnapshotItems.Count -eq 0 -or $idx -lt 0 -or $idx -ge $script:SnapshotItems.Count) {
            $TxtBackupViewer.Text = "No snapshots saved yet. Click '+ Snapshot' to create one."
            & $showToast "No snapshot selected." "#FBBF24"
            return
        }
        $snap = $script:SnapshotItems[$idx]
        $TxtBackupViewer.Text = Format-TachyonBackupViewerReport -Path $snap.Path -Label "Snapshot: $($snap.Name)"
        & $showToast "Loaded snapshot '$($snap.Name)'." "#60A5FA"
    })

    $Window.FindName("BtnRefreshSnapshots").Add_Click({
        & $refreshSnapshotsCombo
        & $showToast "Found $($script:SnapshotItems.Count) snapshot(s)." "#60A5FA"
    })
    $Window.FindName("BtnCreateSnapMaint").Add_Click({
        Initialize-TachyonPaths
        $snap = Save-NamedBackupSnapshot -Name "manual" -SourceBackupPath $script:BackupFile -SnapshotDirectory $script:SnapshotDir -Tweaks $Tweaks -AppVersion ($Version.TrimStart('v'))
        & $updateBackupCard
        & $refreshSnapshotsCombo
        & $setStatus "Saved named snapshot: $($snap.Name)" "#34D399"
        & $showToast "Snapshot saved: $($snap.Name)" "#34D399"
    })
    $Window.FindName("BtnRestoreSelectedSnap").Add_Click({
        $idx = $CmbSnapshots.SelectedIndex
        if ($script:SnapshotItems.Count -eq 0 -or $idx -lt 0 -or $idx -ge $script:SnapshotItems.Count) {
            & $showToast "No snapshot selected." "#FBBF24"
            return
        }
        $snap = $script:SnapshotItems[$idx]
        $ans = [System.Windows.MessageBox]::Show("Restore system settings from snapshot '$($snap.Name)' ($($snap.Date))?", "Restore Backup Snapshot", "YesNo", "Question")
        if ($ans -ne "Yes") { return }
        try {
            $res = Restore-FromNamedSnapshot -SnapshotPath $snap.Path -SnapshotDirectory $script:SnapshotDir
            & $refreshBadges
            & $updateSelectedCount
            if ($res.AllPassed) {
                & $showBanner "reboot"
                & $setStatus "Restored snapshot '$($snap.Name)' ($($res.PassedCount)/$($res.TotalChecks) verified)." "#34D399"
                & $showToast "Snapshot restored & verified!" "#34D399"
            } else {
                & $setStatus "Restored snapshot '$($snap.Name)': $($res.PassedCount)/$($res.TotalChecks) verified ($($res.FailedCount) mismatch)." "#FBBF24"
                & $showToast "Restored with $($res.FailedCount) mismatch(es)." "#FBBF24"
            }
        } catch {
            & $setStatus "Snapshot restore failed: $($_.Exception.Message)" "#FB7185"
            & $showToast "Snapshot restore failed." "#FB7185"
        }
    })
    $Window.FindName("BtnExportSpecs").Add_Click({
        if ($null -eq $script:ActiveProfile) { return }
        $di = & $refreshDriversView
        $spec = New-TachyonSystemSpecReport -Profile $script:ActiveProfile -Version ($Version.TrimStart('v')) -DriverInfo $di
        try {
            [System.Windows.Clipboard]::SetText($spec)
            & $showToast "Copied anonymized system spec sheet!" "#34D399"
            & $setStatus "Copied anonymized system spec sheet to clipboard." "#34D399"
        } catch {
            & $setStatus "Clipboard unavailable." "#FBBF24"
        }
    })

    # Built-in GitHub Issue Template links (strictly repo-scoped)
    $Window.FindName("BtnLinkBug").Add_Click({
        try { Start-Process "https://github.com/Hwaanx/Tachyon-Optimizer/issues/new?template=tester_report.yml" } catch {}
    })
    $Window.FindName("BtnLinkSuggest").Add_Click({
        try { Start-Process "https://github.com/Hwaanx/Tachyon-Optimizer/issues/new?template=tweak_submission.yml" } catch {}
    })

    # Maintenance
    $Window.FindName("BtnCleanTemp").Add_Click({
        Remove-Item -Path "$env:TEMP\*" -Recurse -Force -ErrorAction SilentlyContinue
        Remove-Item -Path "C:\Windows\Temp\*" -Recurse -Force -ErrorAction SilentlyContinue
        & $setStatus "Temporary files cleaned (in-use files skipped)." "#34D399"
    })
    $Window.FindName("BtnSFC").Add_Click({
        Start-Process "cmd.exe" -ArgumentList "/k sfc /scannow"
        & $setStatus "Launched SFC scan in a new window." "#60A5FA"
    })
    $Window.FindName("BtnDISM").Add_Click({
        Start-Process "cmd.exe" -ArgumentList "/k DISM /Online /Cleanup-Image /RestoreHealth"
        & $setStatus "Launched DISM repair in a new window." "#60A5FA"
    })
    $openDataDir = {
        Initialize-TachyonPaths
        Start-Process "explorer.exe" -ArgumentList "`"$($script:TachyonDataDir)`""
    }
    $Window.FindName("BtnOpenDir").Add_Click($openDataDir)
    $Window.FindName("BtnOpenDirDash").Add_Click($openDataDir)

    # Tester Lab
    $Window.FindName("BtnDryRun").Add_Click({
        if ($null -eq $script:ActiveProfile) { return }
        $script:LastDryRun = Invoke-TachyonDryRun -Tweaks $Tweaks -Profile $script:ActiveProfile
        $TxtTesterLog.Text = (($script:LastDryRun | ForEach-Object { $_.Summary }) -join "`r`n")
        $wouldApply = @($script:LastDryRun | Where-Object { $_.Verdict -eq "WOULD APPLY" }).Count
        $wouldSkip  = @($script:LastDryRun | Where-Object { $_.Verdict -eq "WOULD SKIP" }).Count
        & $setStatus "Dry Run complete: $wouldApply would apply, $wouldSkip would skip." "#60A5FA"
    })
    $Window.FindName("BtnRoundTrip").Add_Click({
        if ($null -eq $script:ActiveProfile) { return }
        $selected = @($Tweaks | Where-Object { $Checkboxes[[string]$_.id].IsChecked -eq $true })
        if ($selected.Count -eq 0) {
            & $setStatus "Enable at least one tweak first to run Round-Trip Test." "#FBBF24"
            return
        }
        $res = [System.Windows.MessageBox]::Show(
            "Round-Trip Test will temporarily apply $($selected.Count) toggled tweak(s), verify target state, revert them from backup_state.json, and verify every original value matches.`n`nContinue?",
            "Tachyon Round-Trip Test", "YesNo", "Question"
        )
        if ($res -ne "Yes") { return }

        Initialize-TachyonPaths
        # Forced safety snapshot before running Round-Trip Test in Tester Lab
        $snap = Save-NamedBackupSnapshot -Name "tester-lab-pretest" -SourceBackupPath $script:BackupFile -SnapshotDirectory $script:SnapshotDir -Tweaks $Tweaks -AppVersion ($Version.TrimStart('v'))
        & $updateBackupCard
        & $appendConsole "Forced pre-test snapshot saved: $($snap.Path)" "INFO"

        $script:LastRoundTrip = Invoke-TachyonRoundTripTest -Tweaks $selected -BackupPath $script:BackupFile
        $TxtTesterLog.Text = (($script:LastRoundTrip | ForEach-Object { $_.Summary }) -join "`r`n")
        $passed = @($script:LastRoundTrip | Where-Object { $_.Passed }).Count
        $failed = @($script:LastRoundTrip | Where-Object { -not $_.Passed }).Count
        & $refreshBadges
        if ($failed -eq 0) {
            & $setStatus "Round-Trip Test passed: $passed/$($selected.Count) tweaks cleanly reverted & verified." "#34D399"
        } else {
            & $setStatus "Round-Trip Test finished: $passed passed, $failed failed. Check console output." "#FB7185"
        }
    })
    $Window.FindName("BtnExportReport").Add_Click({
        if ($null -eq $script:ActiveProfile) { return }
        if (@($script:LastDryRun).Count -eq 0 -and @($script:LastRoundTrip).Count -eq 0) {
            $script:LastDryRun = Invoke-TachyonDryRun -Tweaks $Tweaks -Profile $script:ActiveProfile
        }
        Initialize-TachyonPaths
        $reportFile = Join-Path $script:TachyonDataDir "tachyon-test-report.json"
        $report = New-TachyonTestReport `
            -Profile $script:ActiveProfile `
            -DryRunResults $script:LastDryRun `
            -RoundTripResults $script:LastRoundTrip `
            -Version ($Version.TrimStart('v')) `
            -OutputJsonPath $reportFile
        try {
            [System.Windows.Clipboard]::SetText($report.Markdown)
            $clipMsg = "Copied anonymized Markdown to clipboard!"
        } catch {
            $clipMsg = "Saved report (clipboard unavailable)."
        }
        $TxtTesterLog.Text = $report.Markdown
        & $setStatus "$clipMsg JSON saved to $reportFile" "#34D399"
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
    $Window.FindName("BtnClearTesterLog").Add_Click({ $TxtTesterLog.Text = "" })

    # In-App Console & Debug Log handlers
    $Window.FindName("BtnQuickConsole").Add_Click({ & $showPage -Name "Console" })
    $Window.FindName("BtnCopyConsole").Add_Click({
        try {
            [System.Windows.Clipboard]::SetText([string]$TxtAppConsole.Text)
            & $setStatus "Copied in-app console log to clipboard." "#34D399"
        } catch {
            & $setStatus "Clipboard unavailable." "#FBBF24"
        }
    })
    $Window.FindName("BtnOpenLogFile").Add_Click({
        Initialize-TachyonPaths
        if (Test-Path -LiteralPath $script:LogFile) {
            try { Start-Process "notepad.exe" -ArgumentList "`"$($script:LogFile)`"" } catch {}
        } else {
            & $setStatus "Log file not created yet." "#FBBF24"
        }
    })
    $Window.FindName("BtnClearConsole").Add_Click({
        $script:ConsoleLines.Clear()
        $TxtAppConsole.Text = ""
    })
    $BtnTogglePsConsole.Add_Click({
        if (Get-Command -Name Set-TachyonConsoleVisible -ErrorAction SilentlyContinue) {
            $script:ConsoleHidden = (-not $script:ConsoleHidden)
            Set-TachyonConsoleVisible -Visible (-not $script:ConsoleHidden)
            $BtnTogglePsConsole.Content = if ($script:ConsoleHidden) { "Show PS Window" } else { "Hide PS Window" }
            $stateMsg = if ($script:ConsoleHidden) { "hidden" } else { "shown" }
            & $appendConsole "PowerShell console window $stateMsg." "INFO"
        }
    })

    # Restore hidden console cleanly on exit so interactive shells are never orphaned
    $Window.Add_Closed({
        if ($script:ConsoleHidden -and (Get-Command -Name Set-TachyonConsoleVisible -ErrorAction SilentlyContinue)) {
            Set-TachyonConsoleVisible -Visible $true
        }
    })

    # Lightweight GPU-friendly Ambient Star / Snow Drift Animation
    $ambientTimer = $null
    if ($AmbientCanvas) {
        $rand = New-Object System.Random
        $starBrushes = @(
            (New-Object System.Windows.Media.SolidColorBrush ([System.Windows.Media.Color]::FromArgb(120, 255, 255, 255))),
            (New-Object System.Windows.Media.SolidColorBrush ([System.Windows.Media.Color]::FromArgb(105, 147, 197, 253))),
            (New-Object System.Windows.Media.SolidColorBrush ([System.Windows.Media.Color]::FromArgb(95, 251, 113, 133)))
        )
        foreach ($b in $starBrushes) { $b.Freeze() }

        $starParticles = New-Object System.Collections.ArrayList
        $initW = 974.0
        $initH = 780.0
        for ($i = 0; $i -lt 36; $i++) {
            $sz = 1.6 + ($rand.NextDouble() * 2.4)
            $el = New-Object System.Windows.Shapes.Ellipse
            $el.Width = $sz
            $el.Height = $sz
            $el.Fill = $starBrushes[$i % $starBrushes.Count]
            $el.IsHitTestVisible = $false

            $x = $rand.NextDouble() * $initW
            $y = $rand.NextDouble() * $initH
            $tt = New-Object System.Windows.Media.TranslateTransform($x, $y)
            $el.RenderTransform = $tt
            [void]$AmbientCanvas.Children.Add($el)
            [void]$starParticles.Add([PSCustomObject]@{
                X         = $x
                Y         = $y
                SpeedY    = 0.35 + ($rand.NextDouble() * 0.95)
                SpeedX    = 0.08 + ($rand.NextDouble() * 0.24)
                WobbleAmp = 0.2 + ($rand.NextDouble() * 0.35)
                Phase     = $rand.NextDouble() * [Math]::PI * 2.0
                Transform = $tt
            })
        }

        $ambientTick = @{ n = 0.0 }
        $ambientTimer = New-Object System.Windows.Threading.DispatcherTimer
        $ambientTimer.Interval = [TimeSpan]::FromMilliseconds(33)
        $ambientTimer.Add_Tick({
            $ambientTick.n += 0.04
            $cw = if ($AmbientCanvas.ActualWidth -gt 50) { [double]$AmbientCanvas.ActualWidth } else { 974.0 }
            $ch = if ($AmbientCanvas.ActualHeight -gt 50) { [double]$AmbientCanvas.ActualHeight } else { 780.0 }
            for ($j = 0; $j -lt $starParticles.Count; $j++) {
                $p = $starParticles[$j]
                $p.Y += $p.SpeedY
                $p.X += $p.SpeedX + ([Math]::Sin($ambientTick.n + $p.Phase) * $p.WobbleAmp)
                if ($p.Y -gt ($ch + 4)) {
                    $p.Y = -4.0
                    $p.X = (($j * 97 + [int]($ambientTick.n * 31)) % [int][Math]::Max(1, $cw))
                }
                if ($p.X -gt ($cw + 4)) { $p.X = -4.0 }
                elseif ($p.X -lt -4) { $p.X = $cw + 4 }
                $p.Transform.X = $p.X
                $p.Transform.Y = $p.Y
            }
        }.GetNewClosure())
        $Window.Add_Loaded({ try { $ambientTimer.Start() } catch {} }.GetNewClosure())
        $Window.Add_Closed({ try { $ambientTimer.Stop() } catch {} }.GetNewClosure())
    }

    # Async read-only GitHub update check
    $BtnUpdate.Add_Click({
        if ($sharedState.UpdateUrl -match '^https://github\.com/Hwaanx/Tachyon-Optimizer(?:/|$)') {
            try { Start-Process $sharedState.UpdateUrl } catch {}
        }
    })
    $updState = @{ Done = $false; Rs = $null; Ps = $null; Handle = $null; Timer = $null }
    if ($script:UiPrefs.AutoCheckUpdates) {
        try {
            $cmpDef = ${function:Compare-TachyonVersion}.ToString()
            $chkDef = ${function:Get-TachyonLatestReleaseInfo}.ToString()
            $uRs = [runspacefactory]::CreateRunspace()
            $uRs.Open()
            $uPs = [powershell]::Create()
            $uPs.Runspace = $uRs
            $verNum = $Version.TrimStart('v')
            [void]$uPs.AddScript(@"
param([string]`$CurrentVer)
function Compare-TachyonVersion { $cmpDef }
function Get-TachyonLatestReleaseInfo { $chkDef }
Get-TachyonLatestReleaseInfo -CurrentVersion `$CurrentVer
"@)
            [void]$uPs.AddParameter("CurrentVer", $verNum)
            $uHandle = $uPs.BeginInvoke()

            $uTimer = New-Object System.Windows.Threading.DispatcherTimer
            $uTimer.Interval = [TimeSpan]::FromMilliseconds(400)
            $updState.Rs = $uRs; $updState.Ps = $uPs; $updState.Handle = $uHandle; $updState.Timer = $uTimer
            $sharedCopy = $sharedState
            $updCopy    = $updState
            $btnUpdCopy = $BtnUpdate
            $uTimer.Add_Tick({
                try {
                    if (-not $updCopy.Done -and $updCopy.Handle.IsCompleted) {
                        $updCopy.Done = $true
                        $updCopy.Timer.Stop()
                        try {
                            $info = $updCopy.Ps.EndInvoke($updCopy.Handle) | Select-Object -First 1
                            if ($info -and $info.Available) {
                                $sharedCopy.UpdateUrl  = [string]$info.Url
                                $btnUpdCopy.Content    = "Update $($info.LatestTag) Available"
                                $btnUpdCopy.Visibility = "Visible"
                            }
                        } catch {}
                        try { $updCopy.Ps.Dispose(); $updCopy.Rs.Close(); $updCopy.Rs.Dispose() } catch {}
                    }
                } catch {
                    try { $updCopy.Timer.Stop() } catch {}
                }
            }.GetNewClosure())
            $Window.Add_Closed({
                try { $updState.Timer.Stop() } catch {}
                if (-not $updState.Done) {
                    try { $updState.Ps.Dispose(); $updState.Rs.Close(); $updState.Rs.Dispose() } catch {}
                }
            }.GetNewClosure())
            $uTimer.Start()
        } catch {}
    }

    # Wire seamless single-window splash overlay OR populate immediately for -NoSplash
    if ($null -ne $Profile) {
        & $populateForProfile $Profile
        $overlay = $Window.FindName("SplashOverlay")
        $overlay.Visibility       = "Collapsed"
        $overlay.IsHitTestVisible = $false
        $MainContent.Opacity      = 1.0
        $MainContentScale.ScaleX  = 1.0
        $MainContentScale.ScaleY  = 1.0
    } else {
        Initialize-TachyonPaths
        [void](Initialize-TachyonSplashOverlay `
            -Window $Window `
            -MainContent $MainContent `
            -MainContentScale $MainContentScale `
            -OnProfileReady $populateForProfile `
            -Tweaks $Tweaks `
            -BackupFile $script:BackupFile `
            -AppVersion ($Version.TrimStart('v')) `
            -NoSplash:$NoSplash)
    }

    [void]$Window.ShowDialog()
}
