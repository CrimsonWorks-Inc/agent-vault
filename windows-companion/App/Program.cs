using System;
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
using Forms = System.Windows.Forms;

namespace AgentVault.Companion.Windows;

internal static class Program
{
    [STAThread]
    private static void Main(string[] args)
    {
        var app = new Application { ShutdownMode = ShutdownMode.OnExplicitShutdown };
        if (args is ["--render-previews", _] or ["--render-previews", _, "--try-native-toast"])
        {
            Preview.Render(args[1], args.Length == 3);
            return;
        }
        using var mutex = new Mutex(true, @"Local\com.iolitelabs.agentvault.companion", out var first);
        if (!first) return;
        using var companion = new TrayCompanion(app);
        app.Startup += (_, _) => companion.Start();
        if (args is ["--smoke-tray"])
        {
            var smoke = new DispatcherTimer { Interval = TimeSpan.FromSeconds(1) };
            smoke.Tick += (_, _) =>
            {
                smoke.Stop();
                app.Shutdown();
            };
            smoke.Start();
        }
        app.Run();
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
    private readonly Icon[] icons;
    private readonly Forms.ContextMenuStrip trayMenu = new();
    private Snapshot snapshot = new();
    private bool refreshing;
    private bool refreshAgain;
    private bool acting;

    public TrayCompanion(Application app)
    {
        this.app = app;
        toasts = new Toasts(() => app.Dispatcher.BeginInvoke(OpenFlyout));
        icons = Enum.GetValues<TrayState>().Select(MakeIcon).ToArray();
        tray.Icon = icons[(int)snapshot.TrayState];
        tray.Text = snapshot.Tooltip;
        // The native tray context menu also provides a keyboard route from Win+B.
        trayMenu.Items.Add("Open agent-vault companion", null, (_, _) => OpenFlyout());
        trayMenu.Items.Add("Quit companion", null, (_, _) => app.Shutdown());
        tray.ContextMenuStrip = trayMenu;
        tray.MouseClick += (_, args) =>
        {
            if (args.Button != Forms.MouseButtons.Left) return;
            if (flyout.IsVisible) flyout.Hide();
            else OpenFlyout();
        };
        flyout.Invoked += Perform;
        flyout.SetNotifications += on => SaveSetting(() => Settings.Notifications = on);
        flyout.SetStartAtLogin += on => SaveSetting(() => Settings.StartAtLogin = on);
        flyout.OpenNotificationSettings += () => SaveSetting(() => Settings.Open("ms-settings:notifications"));
        timer.Tick += (_, _) => RequestRefresh();
    }

    public void Start()
    {
        tray.Visible = true;
        timer.Start();
        _ = Watch();
        RequestRefresh();
    }

    private async Task Watch()
    {
        try
        {
            await cli.Watch(() => app.Dispatcher.BeginInvoke(RequestRefresh), lifetime.Token);
        }
        catch (OperationCanceledException) when (lifetime.IsCancellationRequested) { }
    }

    private void OpenFlyout()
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
                tray.Icon = icons[(int)next.TrayState];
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
        if (acting) return;
        acting = true;
        try
        {
            if (action.Confirmation(snapshot) is { } confirm &&
                MessageBox.Show(flyout, confirm.Text, confirm.Title, MessageBoxButton.OKCancel,
                    MessageBoxImage.Warning, MessageBoxResult.Cancel) != MessageBoxResult.OK)
                return;
            if (action.WebRoute is not null)
            {
                flyout.Tell("Opening the vault…");
                var opened = await cli.OpenWeb(action, Listeners.OwnedBy, Settings.Open, lifetime.Token);
                flyout.Tell(opened ? "" : "Could not open the vault.");
                return;
            }
            var ended = action.Kind switch
            {
                ActionKind.Revoke when action.Value is { } id => new[] { id },
                ActionKind.Panic => snapshot.Sessions?.Select(s => s.Id).ToArray() ?? [],
                _ => []
            };
            notices.EndedByUser(ended);
            flyout.Tell("Working…");
            var data = await cli.Act(action, lifetime.Token);
            var ok = data.ValueKind != System.Text.Json.JsonValueKind.Undefined;
            if (!ok) notices.NotEnded(ended);
            flyout.Tell(ok ? action.Success(snapshot, data) : "That did not work. Check that agent-vault is answering.");
            RequestRefresh();
        }
        catch (OperationCanceledException) when (lifetime.IsCancellationRequested) { }
        catch (Win32Exception) { flyout.Tell("Could not open the vault."); }
        finally { acting = false; }
    }

    private void SaveSetting(Action save)
    {
        try { save(); flyout.Tell(""); }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or SecurityException or Win32Exception)
        { flyout.Tell("That did not work."); }
        Paint();
    }

    private static Icon MakeIcon(TrayState state)
    {
        var resource = Application.GetResourceStream(new Uri("/agent-vault-companion;component/Mark.png", UriKind.Relative));
        using var stream = resource.Stream;
        using var mark = new Bitmap(stream);
        using var bitmap = new Bitmap(32, 32, PixelFormat.Format32bppArgb);
        using var graphics = Graphics.FromImage(bitmap);
        graphics.SmoothingMode = System.Drawing.Drawing2D.SmoothingMode.AntiAlias;
        // A light mark on a dark tile remains readable on either taskbar theme.
        using var tile = new SolidBrush(Color.FromArgb(24, 31, 41));
        graphics.FillEllipse(tile, 0, 0, 29, 29);
        using var matrix = new ImageAttributes();
        matrix.SetColorMatrix(new ColorMatrix { Matrix00 = 0, Matrix11 = 0, Matrix22 = 0,
            Matrix40 = 1, Matrix41 = 1, Matrix42 = 1 });
        graphics.DrawImage(mark, new Rectangle(3, 3, 23, 23), 0, 0, mark.Width, mark.Height, GraphicsUnit.Pixel, matrix);

        using var status = new SolidBrush(state switch
        {
            TrayState.Ready => Color.FromArgb(100, 218, 150),
            TrayState.Locked => Color.FromArgb(114, 183, 255),
            TrayState.Waiting => Color.FromArgb(255, 190, 78),
            _ => Color.FromArgb(193, 201, 211)
        });
        graphics.FillEllipse(tile, 18, 18, 14, 14);
        graphics.FillEllipse(status, 20, 20, 10, 10);
        var handle = bitmap.GetHicon();
        using var temp = Icon.FromHandle(handle);
        try { return (Icon)temp.Clone(); }
        finally { _ = DestroyIcon(handle); }
    }

    public void Dispose()
    {
        timer.Stop();
        lifetime.Cancel();
        tray.Dispose();
        trayMenu.Dispose();
        foreach (var icon in icons) icon.Dispose();
        toasts.Dispose();
        lifetime.Dispose();
    }

    [DllImport("user32.dll")]
    private static extern bool DestroyIcon(IntPtr icon);
}

internal static class Preview
{
    public static void Render(string directory, bool tryNative)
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
        var flyout = new Flyout();
        flyout.ExpandRequestForPreview("sr_example");
        flyout.Paint(state, true, false, false);
        flyout.SavePreview(Path.Combine(directory, "flyout.png"));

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
