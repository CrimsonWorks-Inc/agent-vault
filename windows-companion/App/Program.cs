using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.Drawing;
using System.Drawing.Imaging;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security;
using System.Threading;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Threading;
using Microsoft.Win32;
using Forms = System.Windows.Forms;

namespace AgentVault.Companion.Windows;

internal static class Program
{
    [STAThread]
    private static int Main(string[] args)
    {
        var app = new Application { ShutdownMode = ShutdownMode.OnExplicitShutdown };
#if COMPANION_PREVIEW
        if (args is ["--render-previews", _] or ["--render-previews", _, "--try-native-toast"])
        {
            Preview.Render(app, args[1], args.Length == 3);
            return 0;
        }
#endif
        ThemeTokens.Apply(app, ThemeMode.System);
        using var open = new EventWaitHandle(false, EventResetMode.AutoReset,
            @"Local\com.iolitelabs.agentvault.companion.open");
        using var mutex = new Mutex(true, @"Local\com.iolitelabs.agentvault.companion", out var first);
        if (!first)
        {
            if (args is ["--smoke-tray"]) return 1;
            if (!args.Contains("--toast-activated")) open.Set();
            return 0;
        }
        using var companion = new TrayCompanion(app);
        var activation = ThreadPool.RegisterWaitForSingleObject(open,
            (_, _) => app.Dispatcher.BeginInvoke(companion.OpenFlyout), null, Timeout.Infinite, false);
        app.Exit += (_, _) => activation.Unregister(null);
        app.Startup += (_, _) => companion.Start();
        if (args is ["--smoke-tray"])
        {
            app.Startup += (_, _) => companion.SmokeTestTray();
        }
        return app.Run();
    }
}

internal sealed class TrayCompanion : IDisposable
{
    private readonly Application app;
    private readonly Forms.NotifyIcon tray = new();
    private readonly Flyout flyout = new();
    private readonly Cli cli = new();
    private readonly Notices notices = new();
    private readonly CancellationTokenSource lifetime = new();
    private readonly DispatcherTimer timer = new() { Interval = TimeSpan.FromSeconds(15) };
    private readonly Toasts toasts;
    private readonly Dictionary<(TrayState State, int Count, int Size), Icon> icons = new();
    private readonly Forms.ContextMenuStrip trayMenu = new();
    private Snapshot snapshot = new();
    private bool refreshing;
    private bool refreshAgain;
    private CancellationTokenSource? webOpen;
    private readonly SemaphoreSlim brakes = new(1);
    private bool checking, changing;
    private int braking;

    public TrayCompanion(Application app)
    {
        this.app = app;
        toasts = new Toasts(() => app.Dispatcher.BeginInvoke(OpenFlyout));
        UpdateIcon();
        SystemEvents.UserPreferenceChanged += PreferenceChanged;
        tray.Text = snapshot.Tooltip;
        // The native tray context menu also provides a keyboard route from Win+B.
        trayMenu.Items.Add("Open agent-vault companion", null, (_, _) => OpenFlyout());
        trayMenu.Items.Add("Quit companion", null, (_, _) => app.Shutdown());
        tray.ContextMenuStrip = trayMenu;
        tray.MouseClick += (_, args) =>
        {
            if (args.Button != Forms.MouseButtons.Left) return;
            if (!flyout.CloseForTrayClick()) OpenFlyout();
        };
        flyout.Invoked += Perform;
        flyout.SetNotifications += on => SaveSetting(() => Settings.Notifications = on);
        flyout.SetStartAtLogin += on => SaveSetting(() => Settings.StartAtLogin = on);
        flyout.OpenNotificationSettings += () => SaveSetting(() => Settings.Open("ms-settings:notifications"));
        timer.Tick += (_, _) => RequestRefresh();
    }

    public void Start()
    {
        try { Settings.RepairStartupPath(); }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or SecurityException)
        { flyout.Tell(error.Message); }
        tray.Visible = true;
        timer.Start();
        _ = Watch();
        RequestRefresh();
    }

    internal void SmokeTestTray()
    {
        var attempts = 0;
        var smoke = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(250) };
        smoke.Tick += (_, _) =>
        {
            if (TrayRegistration.Exists(tray))
            {
                smoke.Stop();
                tray.Visible = false;
                app.Shutdown(TrayRegistration.Exists(tray) ? 1 : 0);
            }
            else if (++attempts >= 20)
            {
                smoke.Stop();
                app.Shutdown(1);
            }
        };
        smoke.Start();
    }

    private async Task Watch()
    {
        try
        {
            await cli.Watch(() => app.Dispatcher.BeginInvoke(RequestRefresh), lifetime.Token);
        }
        catch (OperationCanceledException) when (lifetime.IsCancellationRequested) { }
    }

    internal void OpenFlyout()
    {
        Paint();
        flyout.OpenNearTray();
        RequestRefresh();
    }

    private async void RequestRefresh()
    {
        refreshAgain = true;
        if (refreshing) return;
        refreshing = true;
        try
        {
            while (refreshAgain)
            {
                refreshAgain = false;
                var next = await cli.ReadSnapshot(lifetime.Token);
                foreach (var notice in notices.Compare(snapshot, next, DateTimeOffset.UtcNow))
                    if (Settings.Notifications) toasts.Post(notice);
                snapshot = next;
                UpdateIcon();
                tray.Text = Model.Clean(next.Tooltip, 63);
                if (flyout.IsVisible) Paint();
            }
        }
        catch (OperationCanceledException) when (lifetime.IsCancellationRequested) { }
        finally { refreshing = false; }
    }

    private void Paint() => flyout.Paint(snapshot, Settings.Notifications, Settings.StartAtLogin, toasts.Blocked);

    private async void Perform(VaultAction action)
    {
        if (action.Kind == ActionKind.Refresh) { RequestRefresh(); return; }
        if (action.Kind == ActionKind.Quit) { app.Shutdown(); return; }
        if (action.Kind == ActionKind.Install)
        {
            SaveSetting(() => Settings.Open("https://github.com/CrimsonWorks-Inc/agent-vault/releases"));
            return;
        }
        if (action.Kind == ActionKind.Panic) webOpen?.Cancel();
        if (!action.Confirmed && action.Confirmation(snapshot) is { } confirm)
        {
            flyout.Confirm(action, confirm.Title, confirm.Text);
            return;
        }
        if (action.WebRoute is not null)
        {
            await OpenWeb(action);
            return;
        }

        var brake = action.Kind is ActionKind.Panic or ActionKind.Lock or ActionKind.Revoke;
        var check = action.Kind is ActionKind.TestKey or ActionKind.TestKeys;
        if (check && checking) { flyout.Tell("Still checking keys…"); return; }
        if (!brake && !check && changing) { flyout.Tell("Another vault action is still running."); return; }
        if (brake) braking++;
        else if (check) checking = true;
        else changing = true;
        ShowActivity();
        var entered = false;
        string[] ended = [];
        try
        {
            if (brake)
            {
                await brakes.WaitAsync(lifetime.Token);
                entered = true;
            }
            var before = snapshot;
            ended = action.Kind switch
            {
                ActionKind.Revoke when action.Value is { } id => [id],
                ActionKind.Panic => before.Sessions?.Select(s => s.Id).ToArray() ?? [],
                _ => []
            };
            notices.EndedByUser(ended);
            var reply = await cli.Act(action, lifetime.Token);
            if (reply.Error is not null) notices.NotEnded(ended);
            flyout.Tell(reply.Error ?? action.Success(before, reply.Data));
            RequestRefresh();
        }
        catch (OperationCanceledException) when (lifetime.IsCancellationRequested) { notices.NotEnded(ended); }
        finally
        {
            if (entered) brakes.Release();
            if (brake) braking--;
            else if (check) checking = false;
            else changing = false;
            ShowActivity();
        }
    }

    private async Task OpenWeb(VaultAction action)
    {
        if (webOpen is not null) { flyout.Tell("The vault is still opening…"); return; }
        if (braking > 0) { flyout.Tell("Wait for the vault action to finish before opening the vault."); return; }
        using var pending = CancellationTokenSource.CreateLinkedTokenSource(lifetime.Token);
        webOpen = pending;
        ShowActivity();
        try
        {
            var error = await cli.OpenWeb(action, Listeners.OwnedBy, Settings.Open, pending.Token, lifetime.Token);
            flyout.Tell(error ?? "");
        }
        catch (OperationCanceledException) when (pending.IsCancellationRequested) { }
        catch (Win32Exception) { flyout.Tell("Windows could not open the browser."); }
        finally
        {
            webOpen = null;
            ShowActivity();
        }
    }

    private void ShowActivity()
    {
        var activity = new List<string>();
        if (braking > 0) activity.Add(braking > 1 ? "Vault actions queued…" : "Updating the vault…");
        if (checking) activity.Add("Still checking keys…");
        if (changing) activity.Add("Working…");
        if (webOpen is not null) activity.Add("Opening the vault…");
        flyout.ShowActivity(string.Join("  ", activity));
    }

    private void PreferenceChanged(object sender, UserPreferenceChangedEventArgs args) =>
        app.Dispatcher.BeginInvoke(() =>
        {
            ThemeTokens.Apply(app, ThemeMode.System);
            flyout.UpdateFrameTheme();
            UpdateIcon();
            if (flyout.IsVisible) Paint();
        });

    private void UpdateIcon()
    {
        var count = snapshot.TrayState == TrayState.Waiting ? Math.Min(snapshot.Pending?.Length ?? 0, 10) : 0;
        var scale = TaskbarPlacement.Anchor().Scale;
        var size = scale <= 1 ? 16 : scale <= 1.25 ? 20 : scale <= 1.5 ? 24 : 32;
        var id = (snapshot.TrayState, count, size);
        if (!icons.TryGetValue(id, out var icon)) icons.Add(id, icon = MakeIcon(id.Item1, count, size));
        tray.Icon = icon;
    }

    private void SaveSetting(Action save)
    {
        try { save(); flyout.Tell(""); }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or SecurityException or Win32Exception)
        { flyout.Tell(error is IOException ? Model.Clean(error.Message, 160) : "Windows could not save that setting."); }
        Paint();
    }

    private static Icon MakeIcon(TrayState state, int count, int size)
    {
        var resource = Application.GetResourceStream(new Uri("/agent-vault-companion;component/Mark.png", UriKind.Relative));
        using var stream = resource.Stream;
        using var mark = new Bitmap(stream);
        using var bitmap = new Bitmap(size, size, PixelFormat.Format32bppArgb);
        using var graphics = Graphics.FromImage(bitmap);
        graphics.ScaleTransform(size / 32f, size / 32f);
        graphics.SmoothingMode = System.Drawing.Drawing2D.SmoothingMode.AntiAlias;
        // A light mark on a dark tile remains readable on either taskbar theme.
        using var tile = new SolidBrush(Rgb(ThemeTokens.TrayPlate));
        graphics.FillEllipse(tile, 0, 0, 29, 29);
        using var matrix = new ImageAttributes();
        matrix.SetColorMatrix(new ColorMatrix { Matrix00 = 0, Matrix11 = 0, Matrix22 = 0,
            Matrix40 = 1, Matrix41 = 1, Matrix42 = 1 });
        graphics.DrawImage(mark, new Rectangle(3, 3, 23, 23), 0, 0, mark.Width, mark.Height, GraphicsUnit.Pixel, matrix);

        using var status = new SolidBrush(state switch
        {
            TrayState.Ready => Rgb(ThemeTokens.TrayReady),
            TrayState.Locked => Rgb(ThemeTokens.TrayLocked),
            TrayState.Waiting => Rgb(ThemeTokens.TrayWaiting),
            _ => Rgb(ThemeTokens.TrayDown)
        });
        graphics.FillEllipse(tile, 14, 14, 18, 18);
        graphics.FillEllipse(status, 15, 15, 17, 17);
        using var ink = new SolidBrush(Rgb(ThemeTokens.TrayPlate));
        using var pen = new Pen(ink, 2);
        if (state == TrayState.Locked)
        {
            graphics.DrawArc(pen, 20, 18, 7, 8, 180, 180);
            graphics.FillRectangle(ink, 19, 22, 9, 7);
        }
        else if (state == TrayState.Ready) graphics.DrawLines(pen, [new System.Drawing.Point(19, 23), new(22, 27), new(28, 20)]);
        else
        {
            var badge = state == TrayState.Unreachable ? "!" : count == 10 ? "+" : count == 0 ? "?" : count.ToString();
            using var font = new System.Drawing.Font("Segoe UI", 13, System.Drawing.FontStyle.Bold, GraphicsUnit.Pixel);
            using var alignment = new StringFormat { Alignment = StringAlignment.Center, LineAlignment = StringAlignment.Center };
            graphics.DrawString(badge, font, ink, new RectangleF(15, 15, 17, 17), alignment);
        }
        var handle = bitmap.GetHicon();
        using var temp = Icon.FromHandle(handle);
        try { return (Icon)temp.Clone(); }
        finally { _ = DestroyIcon(handle); }
    }

    private static Color Rgb(int rgb) => Color.FromArgb(255, (rgb >> 16) & 255, (rgb >> 8) & 255, rgb & 255);

    public void Dispose()
    {
        timer.Stop();
        lifetime.Cancel();
        tray.Dispose();
        trayMenu.Dispose();
        SystemEvents.UserPreferenceChanged -= PreferenceChanged;
        foreach (var icon in icons.Values) icon.Dispose();
        cli.Dispose();
        toasts.Dispose();
        lifetime.Dispose();
    }

    [DllImport("user32.dll")]
    private static extern bool DestroyIcon(IntPtr icon);
}

#if COMPANION_PREVIEW
internal static class Preview
{
    public static void Render(Application app, string directory, bool tryNative)
    {
        Directory.CreateDirectory(directory);
        var now = DateTimeOffset.UtcNow;
        var state = new Snapshot(Reach.Up, new Status("0.7.0", false))
        {
            Pending = [new("sr_example", "session", now.AddMinutes(-2),
                [new("Keys", "example-key"), new("Methods", "GET"), new("Paths", "/v1/models"), new("Ends", "after 1 h")], [], null)],
            Sessions = [new("s_example", "Read models", ["example-key"], now.AddHours(3), false, "Agents can only read")],
            Keys = [new("example-key", "OpenAI", Health.Ok, false, false),
                new("expired-key", "Other service", Health.Problem, false, false)]
        };
        foreach (var (mode, name) in new[] { (ThemeMode.Light, "light"), (ThemeMode.Dark, "dark") })
        {
            ThemeTokens.Apply(app, mode);
            var flyout = new Flyout();
            flyout.Paint(state, true, false, false);
            flyout.SavePreview(Path.Combine(directory, $"flyout-{name}.png"));
        }

        var notice = new Notices().Compare(new(), state, now).Single();
        var xml = Toasts.Payload(notice);
        File.WriteAllText(Path.Combine(directory, "toast.xml"), xml.GetXml());
        var preview = new StackPanel
        {
            Background = System.Windows.SystemColors.WindowBrush,
            Margin = new Thickness(16),
            Children =
            {
                new TextBlock { Text = "agent-vault", FontSize = 12, Margin = new Thickness(0, 0, 0, 9) },
                new TextBlock { Text = notice.Title, FontSize = 16, FontWeight = FontWeights.SemiBold, TextWrapping = TextWrapping.Wrap },
                new TextBlock { Text = notice.Body, FontSize = 13, TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 5, 0, 0) }
            }
        };
        preview.Measure(new System.Windows.Size(380, 250));
        preview.Arrange(new Rect(0, 0, 380, preview.DesiredSize.Height));
        Flyout.SaveImage(preview, Path.Combine(directory, "toast-preview.png"));
        if (tryNative) NativeToastPreview.TryCapture(notice, directory);
    }
}
#endif
