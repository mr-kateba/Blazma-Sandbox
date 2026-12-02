using Avalonia;
using Avalonia.Media;
using Avalonia.Styling;
using Blazma.Core.Settings;
using CoreTheme = Blazma.Core.Settings.ThemeVariant;

namespace Blazma.App.Services;

/// <summary>
/// Applies appearance settings by replacing the token brushes: the Nakhla ink-and-yellow
/// palette in Dark (default) or Light. Settings saved by older versions as "Midnight" show
/// as Dark, and the old accent choices all map to the one Nakhla yellow.
/// </summary>
public sealed class ThemeService
{
    private sealed record Palette(string Bg, string Sidebar, string Panel, string PanelHover, string Field, string Rule, string RuleStrong,
        string Text, string Muted, string Faint, string Outline, string Hover, string Ok, string OkSoft, string Warn, string WarnSoft,
        string Danger, string DangerSoft, string Critical, string CriticalSoft, string WarnRim, string DangerRim);

    private static readonly Palette Dark = new("#0B0B0C", "#0B0B0C", "#141416", "#1C1C1F", "#0B0B0C", "#2B2B2F", "#3A3A40",
        "#F3F3F0", "#A6A6A0", "#6E6E69", "#3A3A40", "#232327", "#4CC38A", "#12241B", "#FF9F1A", "#2A1E0C", "#FF5A4E", "#2C1513", "#FF5A4E", "#2C1513",
        "#6B4A12", "#6B2A26");

    private static readonly Palette Light = new("#F3F3F0", "#F3F3F0", "#FFFFFF", "#F7F7F4", "#FFFFFF", "#DEDED8", "#C9C9C2",
        "#0B0B0C", "#55554F", "#7A7A73", "#C9C9C2", "#EBEBE6", "#11804F", "#E3F2EA", "#B86200", "#FBEFDF", "#C9372C", "#FAE6E4", "#C9372C", "#FAE6E4",
        "#E8C9A0", "#EBB8B2");

    /// <summary>Nakhla yellow. The accent setting is kept in the settings file for older versions but no longer changes the colour.</summary>
    public static Color AccentOf(AccentColor accent) => Color.Parse("#F5C518");

    public void Apply(AppearanceSettings settings)
    {
        var app = Application.Current;
        if (app is null) return;
        var r = app.Resources;
        var light = settings.Theme == CoreTheme.Light;
        var p = light ? Light : Dark;
        app.RequestedThemeVariant = light ? Avalonia.Styling.ThemeVariant.Light : Avalonia.Styling.ThemeVariant.Dark;

        void Set(string key, string hex) => r[key] = new SolidColorBrush(Color.Parse(hex));
        Set("BgBrush", p.Bg); Set("SidebarBrush", p.Sidebar); Set("PanelBrush", p.Panel); Set("PanelHoverBrush", p.PanelHover);
        Set("FieldBrush", p.Field); Set("RuleBrush", p.Rule); Set("RuleStrongBrush", p.RuleStrong); Set("TextBrush", p.Text);
        Set("MutedBrush", p.Muted); Set("FaintBrush", p.Faint); Set("OutlineBrush", p.Outline); Set("HoverBrush", p.Hover);
        Set("OkBrush", p.Ok); Set("OkSoftBrush", p.OkSoft); Set("WarnBrush", p.Warn); Set("WarnSoftBrush", p.WarnSoft);
        Set("DangerBrush", p.Danger); Set("DangerSoftBrush", p.DangerSoft); Set("CriticalBrush", p.Critical); Set("CriticalSoftBrush", p.CriticalSoft);
        Set("WarnRimBrush", p.WarnRim); Set("DangerRimBrush", p.DangerRim); Set("InfoBrush", p.Muted);

        // Fluent control surfaces that should follow the Nakhla palette instead of their defaults.
        foreach (var key in new[] { "ExpanderHeaderBackground", "ExpanderHeaderBackgroundPointerOver", "ExpanderHeaderBackgroundPressed", "ExpanderContentBackground" })
            Set(key, key == "ExpanderHeaderBackgroundPointerOver" ? p.PanelHover : p.Panel);
        foreach (var key in new[] { "ExpanderHeaderBorderBrush", "ExpanderContentBorderBrush", "ExpanderHeaderBorderBrushPointerOver" })
            Set(key, p.Rule);
        Set("ComboBoxDropDownBackground", p.Panel);
        Set("DemoBgBrush", p.Panel);
        Set("DemoBorderBrush", p.RuleStrong);
        Set("DemoTextBrush", light ? "#7A5C00" : "#F5C518");
        Set("FlyoutPresenterBackground", p.Panel);

        // Yellow is only ever a fill; on light surfaces accent-coloured text uses the dark gold.
        Set("AccentBrush", "#F5C518");
        Set("AccentHoverBrush", "#FFD43B");
        Set("AccentRimBrush", "#F5C518");
        Set("OnAccentBrush", "#0B0B0C");
        Set("AccentTextBrush", light ? "#7A5C00" : "#F5C518");
        Set("AccentSoftBrush", light ? "#F7F1DA" : "#1C1C1F");
        var accent = AccentOf(settings.Accent);
        r["SystemAccentColor"] = accent;
        r["SystemAccentColorLight1"] = Color.Parse("#FFD43B");
        r["SystemAccentColorLight2"] = Color.Parse("#FFD43B");
        r["SystemAccentColorLight3"] = Color.Parse("#FFE07A");
        r["SystemAccentColorDark1"] = Color.Parse("#D9AE12");
        r["SystemAccentColorDark2"] = Color.Parse("#B8930C");
        r["SystemAccentColorDark3"] = Color.Parse("#7A5C00");

        var compact = settings.Density == Density.Compact;
        r["CardPadding"] = compact ? new Thickness(14, 11) : new Thickness(18, 16);
        r["CardRadius"] = new CornerRadius(4);
    }
}
