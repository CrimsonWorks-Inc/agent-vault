using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Automation;
using System.Windows.Automation.Peers;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Interop;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using System.Windows.Shell;
using Forms = System.Windows.Forms;

namespace AgentVault.Companion.Windows;

internal sealed class Flyout : Window
{
    private readonly TextBlock status = Text("");
    private readonly TextBlock feedback = Text("");
    private readonly TextBlock activity = Text("");
    private readonly TextBlock title = Text("");
    private readonly StackPanel cards = new();
    private readonly ScrollViewer scroller;
    private readonly Grid footer = new();
    private readonly Button vault;
    private readonly Button lockButton;
    private readonly Button panic;
    private readonly Button back;
    private readonly Button settings;
    private List<(string Id, TextBlock Label, FrameworkElement Element)> displayed = [];
    private Snapshot state = new();
    private bool notifications, login, blocked;
    private string page = "";
    private string? detail;
    private IntPtr previousForeground;
    private readonly Dictionary<string, string> pageFocus = new();
    private (VaultAction Action, string Title, string Text)? confirmation;
    private FrameworkElement? confirmationTrigger;

    public event Action<VaultAction>? Invoked;
    public event Action<bool>? SetNotifications;
    public event Action<bool>? SetStartAtLogin;
    public event Action? OpenNotificationSettings;

    public Flyout()
    {
        Title = "agent-vault companion";
        ShowInTaskbar = false;
        WindowStyle = WindowStyle.None;
        WindowStartupLocation = WindowStartupLocation.Manual;
        ResizeMode = ResizeMode.NoResize;
        Topmost = true;
        Width = 414;
        Height = 536;
        FontSize = 14;
        SetResourceReference(BackgroundProperty, "FlyoutSurface");
        SetResourceReference(ForegroundProperty, "FlyoutText");
        WindowChrome.SetWindowChrome(this, new WindowChrome { CaptionHeight = 0, ResizeBorderThickness = new Thickness(0) });
        SourceInitialized += (_, _) => UpdateFrameTheme();

        var layout = new Grid { Margin = new Thickness(16, 14, 16, 14) };
        foreach (var height in new[] { GridLength.Auto, GridLength.Auto, GridLength.Auto, GridLength.Auto,
                     new GridLength(1, GridUnitType.Star), GridLength.Auto })
            layout.RowDefinitions.Add(new RowDefinition { Height = height });

        var header = new Grid { Margin = new Thickness(0, 0, 0, 10) };
        header.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        header.ColumnDefinitions.Add(new ColumnDefinition());
        header.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        var mark = new Border { Width = 34, Height = 34, CornerRadius = new CornerRadius(9),
            Margin = new Thickness(0, 2, 10, 0), VerticalAlignment = VerticalAlignment.Top };
        mark.SetResourceReference(Border.BackgroundProperty, "FlyoutAccent");
        var source = new BitmapImage(new Uri("pack://application:,,,/agent-vault-companion;component/Mark.png"));
        mark.Child = new RectangleImage(source);
        header.Children.Add(mark);
        var identity = new StackPanel();
        var brand = Text("agent-vault");
        brand.FontSize = 18;
        brand.FontWeight = FontWeights.SemiBold;
        identity.Children.Add(brand);
        status.FontSize = 12;
        identity.Children.Add(status);
        Grid.SetColumn(identity, 1);
        header.Children.Add(identity);
        var tools = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Top };
        foreach (var row in Menu.Utilities.Where(row => row.Action?.Kind != ActionKind.Quit))
        {
            var action = row.Action!;
            var glyph = action.Kind switch { ActionKind.Refresh => "\uE72C", ActionKind.Settings => "\uE713", _ => "\uE8BB" };
            var button = Button(row.Label, () =>
            {
                if (action.Kind == ActionKind.Settings) Navigate("Settings");
                else Invoked?.Invoke(action);
            }, glyph);
            tools.Children.Add(button);
        }
        tools.Children.Add(Button("Close", Dismiss, "\uE8BB"));
        settings = (Button)tools.Children[0];
        Grid.SetColumn(tools, 2);
        header.Children.Add(tools);
        layout.Children.Add(header);

        foreach (var banner in new[] { feedback, activity })
        {
            banner.Margin = new Thickness(0, 0, 0, 7);
            banner.Visibility = Visibility.Collapsed;
            AutomationProperties.SetLiveSetting(banner, AutomationLiveSetting.Polite);
            Grid.SetRow(banner, banner == feedback ? 1 : 2);
            layout.Children.Add(banner);
        }
        feedback.MaxHeight = 82;
        feedback.TextTrimming = TextTrimming.CharacterEllipsis;
        var navigation = new DockPanel { Margin = new Thickness(0, 0, 0, 6) };
        back = Button("Back", GoBack);
        back.Margin = new Thickness(0, 0, 9, 0);
        DockPanel.SetDock(back, Dock.Left);
        navigation.Children.Add(back);
        title.FontWeight = FontWeights.SemiBold;
        title.VerticalAlignment = VerticalAlignment.Center;
        AutomationProperties.SetHeadingLevel(title, AutomationHeadingLevel.Level1);
        navigation.Children.Add(title);
        Grid.SetRow(navigation, 3);
        layout.Children.Add(navigation);

        scroller = new ScrollViewer { Content = cards, VerticalScrollBarVisibility = ScrollBarVisibility.Auto };
        Grid.SetRow(scroller, 4);
        layout.Children.Add(scroller);

        footer.Margin = new Thickness(0, 10, 0, 0);
        footer.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        footer.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        footer.ColumnDefinitions.Add(new ColumnDefinition());
        footer.ColumnDefinitions.Add(new ColumnDefinition());
        vault = Button("Open the vault…", () => Invoked?.Invoke(new(ActionKind.OpenVault)));
        lockButton = Button("Lock the vault", () => Invoked?.Invoke(new(state.Status?.Locked == true ? ActionKind.Unlock : ActionKind.Lock)));
        Grid.SetColumn(lockButton, 1);
        panic = Button("Panic: revoke everything…", () => Invoked?.Invoke(new(ActionKind.Panic)));
        panic.SetResourceReference(Control.ForegroundProperty, "FlyoutDangerText");
        panic.SetResourceReference(Control.BackgroundProperty, "FlyoutDanger");
        panic.SetResourceReference(Control.BorderBrushProperty, "FlyoutDangerBorder");
        panic.Margin = new Thickness(0, 7, 0, 0);
        vault.Margin = new Thickness(0, 0, 4, 0);
        lockButton.Margin = new Thickness(4, 0, 0, 0);
        foreach (var button in new[] { vault, lockButton, panic })
            button.HorizontalContentAlignment = HorizontalAlignment.Center;
        Grid.SetColumnSpan(panic, 2);
        Grid.SetRow(panic, 1);
        footer.Children.Add(vault);
        footer.Children.Add(lockButton);
        footer.Children.Add(panic);
        Grid.SetRow(footer, 5);
        layout.Children.Add(footer);

        var frame = new Border { CornerRadius = new CornerRadius(12), BorderThickness = new Thickness(1), Child = layout };
        frame.SetResourceReference(Border.BackgroundProperty, "FlyoutSurface");
        frame.SetResourceReference(Border.BorderBrushProperty, "FlyoutOutline");
        Content = frame;
        PreviewKeyDown += (_, args) =>
        {
            if (args.Key != System.Windows.Input.Key.Escape) return;
            args.Handled = true;
            if (confirmation is not null) CancelConfirmation();
            else
            {
                Dismiss();
                TaskbarPlacement.RestoreFocus(previousForeground);
            }
        };
        Deactivated += (_, _) =>
        {
            if (confirmation is not null || !IsVisible) return;
            lastLightDismiss = Environment.TickCount64;
            Dismiss();
        };
        Closing += (_, args) => { args.Cancel = true; Dismiss(); };
    }

    private sealed class RectangleImage(ImageSource source) : System.Windows.Shapes.Shape
    {
        protected override Geometry DefiningGeometry => new RectangleGeometry(new Rect(5, 5, 24, 24));
        protected override void OnRender(DrawingContext context)
        {
            var mask = new ImageBrush(source);
            context.PushOpacityMask(mask);
            context.DrawRectangle(Brushes.White, null, new Rect(5, 5, 24, 24));
            context.Pop();
        }
    }

    public void Paint(Snapshot snapshot, bool showNotifications, bool startAtLogin, bool notificationsBlocked)
    {
        state = snapshot;
        notifications = showNotifications;
        login = startAtLogin;
        blocked = notificationsBlocked;
        status.Text = state.Reach == Reach.Up && state.Status is { } value
            ? $"{value.Version}  ·  {(value.Locked ? "Locked" : "Unlocked")}" : state.Heading;
        status.SetResourceReference(TextBlock.ForegroundProperty, state.TrayState == TrayState.Ready ? "FlyoutAccent" : "FlyoutText");
        lockButton.IsEnabled = state.Reach == Reach.Up;
        panic.IsEnabled = state.Reach == Reach.Up;
        SetLabel(lockButton, state.Status?.Locked == true ? "Unlock in the vault…" : "Lock the vault");
        RenderRows();
    }

    public void Confirm(VaultAction action, string heading, string body)
    {
        confirmationTrigger = Keyboard.FocusedElement as FrameworkElement;
        confirmation = (action, heading, body);
        RenderRows();
        ((FrameworkElement)((Border)cards.Children[0]).Child).MoveFocus(
            new TraversalRequest(FocusNavigationDirection.First));
    }

    private void CancelConfirmation()
    {
        var trigger = confirmationTrigger;
        confirmationTrigger = null;
        confirmation = null;
        RenderRows();
        if (trigger?.Tag is string id) FocusRow(id);
        else if (trigger is null || !trigger.Focus()) panic.Focus();
    }

    public bool CloseForTrayClick()
    {
        if (IsVisible) { Dismiss(); return true; }
        var closed = lastLightDismiss;
        lastLightDismiss = null;
        return closed is { } timestamp && Environment.TickCount64 - timestamp < 300;
    }

    private long? lastLightDismiss;

    private void Dismiss()
    {
        Hide();
        confirmation = null;
        confirmationTrigger = null;
        page = "";
        detail = null;
        pageFocus.Clear();
    }

    private void Navigate(string destination, string? item = null)
    {
        if (Keyboard.FocusedElement is FrameworkElement { Tag: string focused })
            pageFocus[detail ?? page] = focused;
        page = destination;
        detail = item;
        scroller.ScrollToTop();
        RenderRows();
        back.Focus();
    }

    private void GoBack()
    {
        if (confirmation is not null) { CancelConfirmation(); return; }
        if (detail is not null) detail = null;
        else page = "";
        scroller.ScrollToTop();
        RenderRows();
        if (pageFocus.TryGetValue(detail ?? page, out var focused)) FocusRow(focused);
        else settings.Focus();
    }

    private record Row(string Id, string Label, Action? Invoke = null, bool? Check = null, bool Destructive = false,
        bool DrillIn = false);

    private void RenderRows()
    {
        var rows = GetRows();
        back.Visibility = page.Length > 0 || confirmation is not null ? Visibility.Visible : Visibility.Collapsed;
        if (rows.Select(row => row.Id).SequenceEqual(displayed.Select(row => row.Id)))
        {
            for (var i = 0; i < rows.Count; i++)
            {
                var label = displayed[i].Label;
                label.Text = rows[i].Label;
                var element = displayed[i].Element;
                AutomationProperties.SetName(element, rows[i].Label);
                if (element is CheckBox check) check.IsChecked = rows[i].Check;
            }
            return;
        }
        var focus = (Keyboard.FocusedElement as FrameworkElement)?.Tag as string;
        displayed = [];
        cards.Children.Clear();
        foreach (var row in rows)
        {
            FrameworkElement child;
            var label = Text(row.Label);
            if (row.Check is { } isChecked)
            {
                var check = new CheckBox { Content = label, IsChecked = isChecked };
                check.Click += (_, _) => row.Invoke?.Invoke();
                child = check;
            }
            else if (row.Invoke is not null)
            {
                var button = Button(row.Label, row.Invoke);
                button.Content = row.DrillIn ? DrillIn(label) : label;
                if (row.DrillIn)
                {
                    button.HorizontalContentAlignment = HorizontalAlignment.Stretch;
                    button.Background = Brushes.Transparent;
                    button.BorderBrush = Brushes.Transparent;
                }
                if (row.Destructive)
                {
                    button.SetResourceReference(Control.BackgroundProperty, "FlyoutDanger");
                    button.SetResourceReference(Control.ForegroundProperty, "FlyoutDangerText");
                }
                child = button;
            }
            else child = label;
            child.Tag = row.Id;
            AutomationProperties.SetName(child, row.Label);
            var card = new Border { Child = child, CornerRadius = new CornerRadius(10),
                Padding = row.Invoke is null ? new Thickness(12, 8, 12, 8) : new Thickness(4),
                Margin = new Thickness(0, 0, 5, 5) };
            card.SetResourceReference(Border.BackgroundProperty, "FlyoutCard");
            cards.Children.Add(card);
            displayed.Add((row.Id, label, child));
        }
        if (focus is not null) FocusRow(focus);
    }

    private static DockPanel DrillIn(TextBlock label)
    {
        var arrow = Text("›");
        arrow.FontSize = 18;
        arrow.Margin = new Thickness(10, -3, 0, 0);
        DockPanel.SetDock(arrow, Dock.Right);
        var content = new DockPanel();
        content.Children.Add(arrow);
        content.Children.Add(label);
        return content;
    }

    private void FocusRow(string id)
    {
        foreach (Border card in cards.Children)
            if (card.Child is FrameworkElement { Tag: string tag } control && tag == id)
            {
                control.Focus();
                return;
            }
    }

    private List<Row> GetRows()
    {
        if (confirmation is { } confirm)
        {
            title.Text = confirm.Title;
            return [new($"confirm/message/{confirm.Action.Kind}/{confirm.Action.Value}", confirm.Text), new("confirm/cancel", "Cancel", CancelConfirmation),
                new("confirm/accept", confirm.Action.Kind switch
                {
                    ActionKind.Panic => "Revoke everything",
                    ActionKind.Revoke => "Revoke session",
                    _ => "Stop this key"
                }, () =>
                {
                    confirmationTrigger = null;
                    confirmation = null;
                    RenderRows();
                    if (confirm.Action.Kind == ActionKind.Panic) panic.Focus();
                    else back.Focus();
                    Invoked?.Invoke(confirm.Action with { Confirmed = true });
                }, Destructive: true)];
        }

        title.Text = page.Length == 0 ? "Vault overview" : page;
        var output = new List<Row>();
        if (page == "Settings")
        {
            output.Add(new("settings/notifications", "Show notifications", () => SetNotifications?.Invoke(!notifications), notifications));
            if (notifications && blocked) output.Add(new("settings/windows", "Open Windows notification settings…", () => OpenNotificationSettings?.Invoke()));
            output.Add(new("settings/login", "Start at login", () => SetStartAtLogin?.Invoke(!login), login));
            if (state.CliPath is { } executable) output.Add(new("settings/path", $"CLI path: {Model.Clean(executable, 240)}"));
            foreach (var agent in state.Agents)
                output.Add(agent.Connected ? new($"agent/connected/{agent.Id}", $"{agent.Name} · connected")
                    : new($"agent/{agent.Id}", $"Connect {agent.Name}", () => Invoked?.Invoke(new(ActionKind.Connect, agent.Id))));
            output.Add(new("settings/quit", "Quit companion", () => Invoked?.Invoke(new(ActionKind.Quit))));
            return output;
        }

        var menu = Menu.Rows(state, DateTimeOffset.UtcNow);
        var sections = menu.Where(row => row.Action is null).Take(3).ToArray();
        var names = new[] { "Waiting", "Sessions", "Keys" };
        var index = Array.IndexOf(names, page);
        if (state.Reach != Reach.Up || index < 0)
        {
            if (state.Reach == Reach.Up)
                for (var i = 0; i < sections.Length; i++)
                {
                    var name = names[i];
                    var summary = name switch
                    {
                        "Waiting" when state.Pending is { } pending => $"Waiting  ·  {Model.Count(pending.Length, "request")}",
                        "Sessions" when state.Sessions is { } live => $"Sessions  ·  {live.Length} open",
                        "Keys" when state.Keys is { } keys => $"Keys  ·  {keys.Length} stored",
                        _ => sections[i].Label
                    };
                    if (name == "Keys" && state.Keys?.Count(key => key.Stopped || key.Health == Health.Problem || key.Expiring) is > 0 and var problems)
                        summary += problems == 1 ? "  ·  1 needs attention" : $"  ·  {problems} need attention";
                    output.Add(new($"section/{name}", summary, () => Navigate(name), DrillIn: true));
                }
            foreach (var row in menu.Where(row => state.Reach != Reach.Up || row.Action?.Kind is ActionKind.StartSession or ActionKind.AddKey or ActionKind.TestKeys))
                output.Add(ToRow(row, "overview", output.Count));
            return output;
        }

        var section = sections[index];
        if (detail is not null && section.Children?.FirstOrDefault(row => ItemKey(row) == detail) is { } selected)
        {
            title.Text = selected.Label;
            foreach (var row in selected.Children!) output.Add(ToRow(row, detail, output.Count));
        }
        else if (section.Children is { Count: > 0 } children)
        {
            foreach (var item in children)
            {
                var id = ItemKey(item);
                output.Add(new(id, item.Label, () => Navigate(page, id), DrillIn: true));
            }
        }
        else output.Add(new($"empty/{page}", section.Label));
        return output;
    }

    private static string ItemKey(MenuRow row) =>
        $"{row.Children![^1].Action!.Kind}/{row.Children[^1].Action!.Value}";

    private Row ToRow(MenuRow row, string scope, int index) => row.Action is { } action
        ? new($"{scope}/{action.Kind}/{action.Value}", row.Label, () => Invoked?.Invoke(action))
        : new($"{scope}/text/{index}", row.Label);

    public void Tell(string message) => Banner(feedback, message);
    public void ShowActivity(string message) => Banner(activity, message);

    private static void Banner(TextBlock element, string value)
    {
        element.Text = value;
        element.ToolTip = value.Length == 0 ? null : value;
        element.Visibility = value.Length == 0 ? Visibility.Collapsed : Visibility.Visible;
        UIElementAutomationPeer.FromElement(element)?.RaiseAutomationEvent(AutomationEvents.LiveRegionChanged);
    }

    public void OpenNearTray()
    {
        if (!IsVisible)
        {
            lastLightDismiss = null;
            previousForeground = TaskbarPlacement.Foreground();
            var (area, edge, scale) = TaskbarPlacement.Anchor();
            Height = Math.Min(536, (area.Height - 24) / scale);
            Width = Math.Min(414, (area.Width - 24) / scale);
            var gap = (int)Math.Ceiling(12 * scale);
            var w = (int)Math.Ceiling(Width * scale);
            var h = (int)Math.Ceiling(Height * scale);
            var x = edge == 0 ? area.Left + gap : area.Right - w - gap;
            var y = edge == 1 ? area.Top + gap : area.Bottom - h - gap;
            Left = x / scale;
            Top = y / scale;
            var handle = new WindowInteropHelper(this).EnsureHandle();
            TaskbarPlacement.Position(handle, x, y, w, h);
            Show();
        }
        Activate();
        if (!IsKeyboardFocusWithin) settings.Focus();
    }

    public void UpdateFrameTheme()
    {
        var handle = new WindowInteropHelper(this).Handle;
        if (handle != IntPtr.Zero) TaskbarPlacement.Frame(handle, (Application.Current.Resources["FlyoutSurface"] as SolidColorBrush)?.Color.R < 128);
    }

#if COMPANION_PREVIEW
    public void SavePreview(string output)
    {
        ShowActivated = false;
        Left = -10000;
        Top = -10000;
        Show();
        UpdateLayout();
        var bounds = footer.TransformToAncestor(this).TransformBounds(new Rect(footer.RenderSize));
        if (!new Rect(RenderSize).Contains(bounds) || panic.ActualHeight < 25 || !panic.IsVisible)
            throw new InvalidOperationException("The full footer must fit in the flyout.");
        SaveImage(this, output);
        Hide();
    }

    internal static void SaveImage(FrameworkElement widget, string path)
    {
        var bitmap = new RenderTargetBitmap((int)Math.Ceiling(widget.ActualWidth), (int)Math.Ceiling(widget.ActualHeight),
            96, 96, PixelFormats.Pbgra32);
        bitmap.Render(widget);
        var png = new PngBitmapEncoder();
        png.Frames.Add(BitmapFrame.Create(bitmap));
        using var file = File.Create(path);
        png.Save(file);
    }
#endif

    private static TextBlock Text(string text) => new() { Text = text, TextWrapping = TextWrapping.Wrap };

    private static Button Button(string name, Action click, string? glyph = null)
    {
        var label = Text(glyph ?? name);
        if (glyph is not null) label.FontFamily = new FontFamily("Segoe Fluent Icons");
        var button = new Button { Content = label, HorizontalContentAlignment = glyph is null ? HorizontalAlignment.Left : HorizontalAlignment.Center,
            HorizontalAlignment = HorizontalAlignment.Stretch,
            Padding = glyph is null ? new Thickness(10, 7, 10, 7) : new Thickness(7), MinHeight = 30, ToolTip = name };
        AutomationProperties.SetName(button, name);
        button.Click += (_, _) => click();
        return button;
    }

    private static void SetLabel(Button button, string value)
    {
        ((TextBlock)button.Content).Text = value;
        AutomationProperties.SetName(button, value);
        button.ToolTip = value;
    }
}

internal static class TaskbarPlacement
{
    public static (System.Drawing.Rectangle Area, uint Edge, double Scale) Anchor()
    {
        var bar = new AppBar { Size = Marshal.SizeOf<AppBar>() };
        var hasBar = SHAppBarMessage(5, ref bar) != 0;
        var point = new System.Drawing.Point(bar.Bounds.Left, bar.Bounds.Top);
        var screen = hasBar ? Forms.Screen.FromPoint(point) : Forms.Screen.PrimaryScreen!;
        var monitor = MonitorFromPoint(new NativePoint { X = screen.Bounds.Left + screen.Bounds.Width / 2,
            Y = screen.Bounds.Top + screen.Bounds.Height / 2 }, 2);
        var scale = GetDpiForMonitor(monitor, 0, out var dpi, out _) == 0 ? dpi / 96.0 : 1;
        return (screen.WorkingArea, hasBar ? bar.Edge : 3, scale);
    }

    public static void Position(IntPtr handle, int x, int y, int width, int height) =>
        _ = SetWindowPos(handle, IntPtr.Zero, x, y, width, height, 0x14);

    public static IntPtr Foreground() => GetForegroundWindow();
    public static void RestoreFocus(IntPtr handle)
    {
        if (handle != IntPtr.Zero) _ = SetForegroundWindow(handle);
    }

    public static void Frame(IntPtr handle, bool dark)
    {
        var immersive = dark ? 1 : 0;
        var corner = 2;
        var backdrop = 3;
        _ = DwmSetWindowAttribute(handle, 20, ref immersive, sizeof(int));
        _ = DwmSetWindowAttribute(handle, 33, ref corner, sizeof(int));
        _ = DwmSetWindowAttribute(handle, 38, ref backdrop, sizeof(int));
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct AppBar
    {
        public int Size;
        public IntPtr Handle;
        public uint Callback, Edge;
        public NativeRect Bounds;
        public IntPtr Parameter;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct NativeRect { public int Left, Top, Right, Bottom; }
    [StructLayout(LayoutKind.Sequential)]
    private struct NativePoint { public int X, Y; }

    [DllImport("shell32.dll")] private static extern nuint SHAppBarMessage(uint command, ref AppBar bar);
    [DllImport("user32.dll")] private static extern IntPtr MonitorFromPoint(NativePoint point, uint flags);
    [DllImport("shcore.dll")] private static extern int GetDpiForMonitor(IntPtr monitor, int kind, out uint x, out uint y);
    [DllImport("user32.dll")] private static extern bool SetWindowPos(IntPtr window, IntPtr insertAfter, int x, int y, int w, int h, uint flags);
    [DllImport("user32.dll")] private static extern IntPtr GetForegroundWindow();
    [DllImport("user32.dll")] private static extern bool SetForegroundWindow(IntPtr window);
    [DllImport("dwmapi.dll")] private static extern int DwmSetWindowAttribute(IntPtr window, int attribute, ref int value, int size);
}
