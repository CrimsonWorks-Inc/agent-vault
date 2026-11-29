using System;
using System.Collections.Generic;
using System.IO;
using System.Windows;
using System.Windows.Automation;
using System.Windows.Automation.Peers;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using Forms = System.Windows.Forms;

namespace AgentVault.Companion.Windows;

internal sealed class Flyout : Window
{
    private readonly StackPanel content = new();
    private readonly TextBlock heading = new() { FontSize = 19, FontWeight = FontWeights.SemiBold, TextWrapping = TextWrapping.Wrap };
    private readonly TextBlock feedback = new() { TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 6, 0, 0) };
    private readonly HashSet<string> expanded = new();
    private string? rendered;

    public event Action<VaultAction>? Invoked;
    public event Action<bool>? SetNotifications;
    public event Action<bool>? SetStartAtLogin;
    public event Action? OpenNotificationSettings;

    public Flyout()
    {
        Title = "agent-vault companion";
        ShowInTaskbar = false;
        WindowStyle = WindowStyle.ToolWindow;
        ResizeMode = ResizeMode.NoResize;
        Topmost = true;
        Width = 420;
        MaxHeight = 620;
        SizeToContent = SizeToContent.Height;
        FontSize = 13;
        SetResourceReference(BackgroundProperty, "FlyoutBackground");
        SetResourceReference(ForegroundProperty, "FlyoutForeground");
        var root = new DockPanel();
        DockPanel.SetDock(heading, Dock.Top);
        heading.Margin = new Thickness(0, 0, 0, 10);
        AutomationProperties.SetHeadingLevel(heading, AutomationHeadingLevel.Level1);
        root.Children.Add(heading);
        DockPanel.SetDock(feedback, Dock.Bottom);
        AutomationProperties.SetLiveSetting(feedback, AutomationLiveSetting.Polite);
        root.Children.Add(feedback);
        root.Children.Add(new ScrollViewer { Content = content, VerticalScrollBarVisibility = ScrollBarVisibility.Auto });
        var frame = new Border { Padding = new Thickness(16, 12, 16, 12), Child = root };
        frame.SetResourceReference(Border.BackgroundProperty, "FlyoutBackground");
        Content = frame;
        PreviewKeyDown += (_, args) =>
        {
            if (args.Key != System.Windows.Input.Key.Escape) return;
            args.Handled = true;
            Hide();
        };
        Closing += (_, args) =>
        {
            args.Cancel = true;
            Hide();
        };
    }

    public void Paint(Snapshot state, bool notifications, bool startAtLogin, bool blocked)
    {
        ApplyTheme();
        var rows = Menu.Rows(state, DateTimeOffset.UtcNow);
        var signature = System.Text.Json.JsonSerializer.Serialize(new { state.Heading, rows, state.Agents, notifications, startAtLogin, blocked });
        if (signature == rendered) return;
        rendered = signature;
        heading.Text = state.Heading;
        content.Children.Clear();
        foreach (var row in rows) Add(content, row, true);

        var settings = new StackPanel { Margin = new Thickness(8, 4, 0, 4) };
        settings.Children.Add(Check("Show notifications", notifications, on => SetNotifications?.Invoke(on)));
        if (notifications && blocked)
            settings.Children.Add(Button("Open Windows notification settings…", () => OpenNotificationSettings?.Invoke()));
        settings.Children.Add(Check("Start at login", startAtLogin, on => SetStartAtLogin?.Invoke(on)));
        settings.Children.Add(Button("Open the vault…", () => Invoked?.Invoke(new(ActionKind.OpenVault))));
        if (state.Agents.Length > 0)
        {
            var links = new StackPanel();
            foreach (var agent in state.Agents)
                Add(links, agent.Connected ? new($"{agent.Name} · connected")
                    : new($"Connect {agent.Name}", new(ActionKind.Connect, agent.Id)), false);
            settings.Children.Add(Expandable("Connect agents", "Connect agents", links));
        }

        content.Children.Add(new Separator());
        content.Children.Add(Expandable("Settings", "Settings", settings));
        var bar = new WrapPanel();
        bar.Children.Add(Button("Refresh", () => Invoked?.Invoke(new(ActionKind.Refresh))));
        bar.Children.Add(Button("Quit companion", () => Invoked?.Invoke(new(ActionKind.Quit))));
        content.Children.Add(bar);
    }

    private void ApplyTheme()
    {
        var dark = !SystemParameters.HighContrast && Microsoft.Win32.Registry.GetValue(
            @"HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Themes\Personalize",
            "AppsUseLightTheme", 1) is 0;
        Resources["FlyoutBackground"] = dark ? new SolidColorBrush(Color.FromRgb(31, 32, 36)) : SystemColors.WindowBrush;
        Resources["FlyoutForeground"] = dark ? Brushes.WhiteSmoke : SystemColors.WindowTextBrush;
    }

    public void Tell(string message)
    {
        feedback.Text = message;
        if (UIElementAutomationPeer.FromElement(feedback) is { } peer)
            peer.RaiseAutomationEvent(AutomationEvents.LiveRegionChanged);
    }

    public void OpenNearTray()
    {
        var mouse = Forms.Cursor.Position;
        var screen = Forms.Screen.FromPoint(mouse);
        MaxHeight = Math.Min(620, SystemParameters.WorkArea.Height);
        Show();
        UpdateLayout();
        var source = PresentationSource.FromVisual(this);
        if (source?.CompositionTarget is { } target)
        {
            var scale = target.TransformToDevice;
            var width = (int)Math.Ceiling(ActualWidth * scale.M11);
            var height = (int)Math.Ceiling(ActualHeight * scale.M22);
            var area = screen.WorkingArea;
            var left = Math.Clamp(mouse.X - width / 2, area.Left, Math.Max(area.Left, area.Right - width));
            var top = Math.Clamp(mouse.Y - height - 8, area.Top, Math.Max(area.Top, area.Bottom - height));
            _ = SetWindowPos(new System.Windows.Interop.WindowInteropHelper(this).Handle, IntPtr.Zero,
                left, top, 0, 0, 0x15); // preserve size, Z-order and activation
        }
        Activate();
        if (!IsKeyboardFocusWithin)
            MoveFocus(new TraversalRequest(FocusNavigationDirection.First));
    }

    public void SavePreview(string path)
    {
        var widget = (FrameworkElement)Content;
        widget.Measure(new Size(Width - 16, 620));
        widget.Arrange(new Rect(0, 0, Width - 16, Math.Min(620, widget.DesiredSize.Height)));
        SaveImage(widget, path, Background);
    }

    public void ExpandRequestForPreview(string id) => expanded.Add($"{ActionKind.Review}/{id}");

    internal static void SaveImage(FrameworkElement widget, string path, Brush? background = null)
    {
        var image = new RenderTargetBitmap((int)Math.Ceiling(widget.ActualWidth),
            (int)Math.Ceiling(widget.ActualHeight), 96, 96, PixelFormats.Pbgra32);
        var canvas = new DrawingVisual();
        using (var context = canvas.RenderOpen())
        {
            var bounds = new Rect(0, 0, widget.ActualWidth, widget.ActualHeight);
            context.DrawRectangle(background ?? SystemColors.WindowBrush, null, bounds);
            context.DrawRectangle(new VisualBrush(widget), null, bounds);
        }
        image.Render(canvas);
        var encoder = new PngBitmapEncoder();
        encoder.Frames.Add(BitmapFrame.Create(image));
        using var file = File.Create(path);
        encoder.Save(file);
    }

    private void Add(Panel panel, MenuRow row, bool section)
    {
        if (row.Action is { } action)
        {
            panel.Children.Add(Button(row.Label, () => Invoked?.Invoke(action)));
            return;
        }
        var label = new TextBlock { Text = row.Label, TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 4, 0, 3) };
        if (section)
        {
            label.FontWeight = FontWeights.SemiBold;
            AutomationProperties.SetHeadingLevel(label, AutomationHeadingLevel.Level2);
        }
        if (row.Children is not { Count: > 0 } children)
        {
            panel.Children.Add(label);
            return;
        }

        var nested = new StackPanel { Margin = new Thickness(10, 0, 0, 3) };
        foreach (var item in children) Add(nested, item, false);
        if (section)
        {
            panel.Children.Add(label);
            panel.Children.Add(nested);
        }
        else
        {
            var detailAction = children[^1].Action;
            var key = detailAction?.Value is { } id ? $"{detailAction.Kind}/{id}" : row.Label;
            panel.Children.Add(Expandable(label, key, nested, row.Label));
        }
    }

    private Expander Expandable(object header, string key, Panel body, string? accessibleName = null)
    {
        var expander = new Expander { Header = header, Content = body, IsExpanded = expanded.Contains(key),
            Margin = new Thickness(0, 3, 0, 3) };
        expander.SetResourceReference(Control.ForegroundProperty, "FlyoutForeground");
        AutomationProperties.SetName(expander, accessibleName ?? key);
        expander.Expanded += (_, args) => { if (args.Source == expander) expanded.Add(key); };
        expander.Collapsed += (_, args) => { if (args.Source == expander) expanded.Remove(key); };
        return expander;
    }

    private static Button Button(string label, Action onClick)
    {
        var button = new Button
        {
            Content = new TextBlock { Text = label, TextWrapping = TextWrapping.Wrap },
            HorizontalAlignment = HorizontalAlignment.Left,
            Padding = new Thickness(8, 4, 8, 4),
            Margin = new Thickness(0, 3, 6, 3)
        };
        AutomationProperties.SetName(button, label);
        button.SetResourceReference(Control.ForegroundProperty, SystemColors.ControlTextBrushKey);
        button.Click += (_, _) => onClick();
        return button;
    }

    private static CheckBox Check(string label, bool value, Action<bool> change)
    {
        var control = new CheckBox { Content = label, IsChecked = value, Margin = new Thickness(0, 5, 0, 5) };
        control.SetResourceReference(Control.ForegroundProperty, "FlyoutForeground");
        control.Click += (_, _) => change(control.IsChecked == true);
        return control;
    }

    [System.Runtime.InteropServices.DllImport("user32.dll")]
    private static extern bool SetWindowPos(IntPtr window, IntPtr insertAfter, int x, int y, int w, int h, uint flags);
}
