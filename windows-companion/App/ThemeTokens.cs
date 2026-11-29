using System;
using System.Windows;
using System.Windows.Media;
using Microsoft.Win32;
using Windows.UI.ViewManagement;

namespace AgentVault.Companion.Windows;

internal static class ThemeTokens
{
    internal const int TrayPlate = 0x181F29;
    internal const int TrayReady = 0x90E1A9;
    internal const int TrayLocked = 0x9BCCFF;
    internal const int TrayWaiting = 0xFFC65C;
    internal const int TrayDown = 0xD1DAE4;

    public static bool Apply(Application app, ThemeMode mode)
    {
        app.ThemeMode = mode;
        var highContrast = SystemParameters.HighContrast;
        var dark = mode == ThemeMode.Dark || (mode == ThemeMode.System && Registry.GetValue(
            @"HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Themes\Personalize", "AppsUseLightTheme", 1) is 0);
        var accent = new UISettings().GetColorValue(UIColorType.Accent);
        var accentColor = Color.FromArgb(accent.A, accent.R, accent.G, accent.B);
        var resources = new ResourceDictionary
        {
            ["FlyoutSurface"] = highContrast ? SystemColors.WindowBrush : Brush(dark ? 0x20242B : 0xF5F7FA),
            ["FlyoutText"] = highContrast ? SystemColors.WindowTextBrush : Brush(dark ? 0xF0F3F8 : 0x1D2733),
            ["FlyoutCard"] = highContrast ? SystemColors.ControlBrush : Brush(dark ? 0x2C333E : 0xE8EEF6),
            ["FlyoutOutline"] = highContrast ? SystemColors.WindowTextBrush : Brush(dark ? 0x505967 : 0xCBD6E3),
            ["FlyoutAccent"] = highContrast ? SystemColors.HighlightBrush : new SolidColorBrush(accentColor),
            ["FlyoutDanger"] = highContrast ? SystemColors.ControlBrush : Brush(dark ? 0x512630 : 0xFCE6E6),
            ["FlyoutDangerText"] = highContrast ? SystemColors.ControlTextBrush : Brush(dark ? 0xFFB7BF : 0x871A2A),
            ["FlyoutDangerBorder"] = highContrast ? SystemColors.ControlTextBrush : Brush(dark ? 0xA65C64 : 0xD9969D)
        };
        if (tokens is not null) app.Resources.MergedDictionaries.Remove(tokens);
        app.Resources.MergedDictionaries.Add(resources);
        tokens = resources;
        return dark;
    }

    private static ResourceDictionary? tokens;
    private static SolidColorBrush Brush(int rgb) => new(Color.FromRgb((byte)(rgb >> 16), (byte)(rgb >> 8), (byte)rgb));
}
