#if COMPANION_PREVIEW
using System;
using System.Drawing;
using System.Drawing.Imaging;
using System.IO;
using System.Windows.Automation;
using System.Windows.Threading;

namespace AgentVault.Companion.Windows;

// The runner may have no interactive notification surface. Save a native
// capture only when UI Automation finds the exact sample title in the shell.
internal static class NativeToastPreview
{
    public static void TryCapture(Notice notice, string directory)
    {
        if (!Environment.UserInteractive)
        {
            Record(directory, "Windows did not provide an interactive desktop.");
            return;
        }
        using var toast = new Toasts(() => { });
        if (toast.Post(notice) is { } problem)
        {
            Record(directory, problem);
            return;
        }
        var frame = new DispatcherFrame();
        var timer = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(500) };
        var attempts = 0;
        timer.Tick += (_, _) =>
        {
            try
            {
                if (Capture(notice.Title, directory))
                {
                    frame.Continue = false;
                    return;
                }
            }
            catch (Exception error) when (error is ElementNotAvailableException or System.ComponentModel.Win32Exception
                or System.Runtime.InteropServices.COMException) { }
            if (++attempts >= 12)
            {
                Record(directory, "The Windows shell did not expose the sample toast to UI Automation. " +
                    (toast.AvailabilityProblem ?? "Notifications were enabled."));
                frame.Continue = false;
            }
        };
        timer.Start();
        Dispatcher.PushFrame(frame);
        timer.Stop();
    }

    private static bool Capture(string title, string directory)
    {
        var root = AutomationElement.RootElement;
        var name = new PropertyCondition(AutomationElement.NameProperty, title);
        // The shell can host the banner in Explorer or ShellExperienceHost.
        foreach (AutomationElement window in root.FindAll(TreeScope.Children, Condition.TrueCondition))
        {
            if (window.Current.ProcessId == Environment.ProcessId) continue;
            if (window.FindFirst(TreeScope.Descendants, name) is not { } label) continue;
            var area = label.Current.BoundingRectangle;
            if (area.IsEmpty) continue;
            for (var owner = TreeWalker.ControlViewWalker.GetParent(label); owner is not null;
                 owner = TreeWalker.ControlViewWalker.GetParent(owner))
            {
                var bounds = owner.Current.BoundingRectangle;
                if (bounds.IsEmpty || bounds.Width > 640 || bounds.Height > 420) break;
                if (bounds.Width >= 200 && bounds.Height >= 65) area = bounds;
            }
            if (area.Height < 65) continue;
            var rectangle = Rectangle.Round(new RectangleF((float)area.X, (float)area.Y, (float)area.Width, (float)area.Height));
            using var bitmap = new Bitmap(rectangle.Width, rectangle.Height);
            using var graphics = Graphics.FromImage(bitmap);
            graphics.CopyFromScreen(rectangle.Location, Point.Empty, rectangle.Size);
            bitmap.Save(Path.Combine(directory, "toast-native.png"), ImageFormat.Png);
            return true;
        }
        return false;
    }

    private static void Record(string directory, string reason) =>
        File.WriteAllText(Path.Combine(directory, "toast-native-status.txt"), reason + Environment.NewLine);
}
#endif
