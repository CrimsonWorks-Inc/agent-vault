using System.ComponentModel;
using System.Diagnostics;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace AgentVault.Companion;

public sealed partial class Cli
{
    private static readonly TimeSpan Timeout = TimeSpan.FromSeconds(10);

    public static string? FindExecutable()
    {
        var programFiles = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
        if (Path.IsPathFullyQualified(programFiles))
        {
            var installed = Path.Combine(programFiles, "agent-vault", "bin", "agent-vault.exe");
            if (File.Exists(installed)) return installed;
        }

        foreach (var entry in (Environment.GetEnvironmentVariable("PATH") ?? "").Split(Path.PathSeparator))
        {
            var directory = entry.Trim().Trim('"');
            if (!Path.IsPathFullyQualified(directory)) continue;
            var candidate = Path.Combine(directory, "agent-vault.exe");
            if (File.Exists(candidate)) return candidate;
        }
        return null;
    }

    public async Task<Snapshot> ReadSnapshot(CancellationToken cancellation)
    {
        var executable = FindExecutable();
        if (executable is null) return new(Reach.Missing);
        var status = Model.ReadStatus(await Run(executable, ["status"], cancellation));
        if (status is null) return new(Reach.Down);
        var pending = Run(executable, ["approvals"], cancellation);
        var sessions = Run(executable, ["session", "list"], cancellation);
        var keys = Run(executable, ["cred", "list"], cancellation);
        var agents = ReadAgents(executable, cancellation);
        await Task.WhenAll(pending, sessions, keys, agents);
        return new(Reach.Up, status)
        {
            Pending = Model.ReadPending(pending.Result),
            Sessions = Model.ReadSessions(sessions.Result, DateTimeOffset.UtcNow),
            Keys = Model.ReadKeys(keys.Result),
            Agents = agents.Result
        };
    }

    private static async Task<Agent[]> ReadAgents(string executable, CancellationToken cancellation)
    {
        var profile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        var installed = VaultAction.Agents.Where(agent => Directory.Exists(Path.Combine(profile,
            agent.Id == "claude-code" ? ".claude" : "." + agent.Id)));
        var probes = installed.Select(async agent =>
        {
            var data = await Run(executable, ["mcp", "install", "--agent", agent.Id, "--scope", "user", "--print"], cancellation);
            return agent with { Connected = data.Flag("unchanged") };
        });
        return await Task.WhenAll(probes);
    }

    public async Task<JsonElement> Act(VaultAction action, CancellationToken cancellation)
    {
        var executable = FindExecutable();
        return executable is not null && action.Arguments is { } args
            ? await Run(executable, args, cancellation) : default;
    }

    private static async Task<JsonElement> Run(string executable, string[] arguments, CancellationToken cancellation)
    {
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellation);
        deadline.CancelAfter(arguments is ["cred", "test", ..] ? TimeSpan.FromMinutes(2) : Timeout);
        using var process = Start(executable, arguments);
        if (process is null) return default;
        using var stop = deadline.Token.Register(() => Stop(process));
        var errors = process.StandardError.BaseStream.CopyToAsync(Stream.Null, deadline.Token);
        try
        {
            var output = await process.StandardOutput.ReadToEndAsync(deadline.Token);
            await Task.WhenAll(errors, process.WaitForExitAsync(deadline.Token));
            return ReadEnvelope(output);
        }
        catch (OperationCanceledException) when (!cancellation.IsCancellationRequested)
        {
            return default;
        }
    }

    public async Task Watch(Action refresh, CancellationToken cancellation)
    {
        while (!cancellation.IsCancellationRequested)
        {
            var executable = FindExecutable();
            using (var process = executable is null ? null : Start(executable, ["watch", "--no-notify"]))
            {
                if (process is not null)
                {
                    using var stop = cancellation.Register(() => Stop(process));
                    var errors = process.StandardError.BaseStream.CopyToAsync(Stream.Null, cancellation);
                    while (await process.StandardOutput.ReadLineAsync(cancellation) is { } line)
                        if (Parse(line).ValueKind == JsonValueKind.Object) refresh();
                    await errors;
                    refresh();
                }
            }
            await Task.Delay(TimeSpan.FromSeconds(3), cancellation);
        }
    }

    public async Task<bool> OpenWeb(VaultAction action, Func<Uri, int, bool> ownsPort,
        Action<string> launch, CancellationToken cancellation)
    {
        if (action.WebRoute is not { } route || FindExecutable() is not { } executable) return false;
        using var process = Start(executable, ["ui", "--no-open"]);
        if (process is null) return false;
        using var stop = cancellation.Register(() => Stop(process));
        var errors = process.StandardError.BaseStream.CopyToAsync(Stream.Null, cancellation);
        var opened = false;
        try
        {
            using (var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellation))
            {
                deadline.CancelAfter(Timeout);
                while (await process.StandardOutput.ReadLineAsync(deadline.Token) is { } line)
                {
                    var parsed = Parse(line);
                    if (parsed.ValueKind != JsonValueKind.Object) continue;
                    var url = parsed.At("data").String("url") ?? parsed.String("url");
                    if (CheckedLink(url) is not { } link || !ownsPort(link, process.Id)) break;
                    launch(link.OriginalString + route);
                    opened = true;
                    break;
                }
            }
            if (opened)
            {
                await process.StandardOutput.BaseStream.CopyToAsync(Stream.Null, cancellation);
                await errors;
            }
        }
        catch (OperationCanceledException) when (!cancellation.IsCancellationRequested) { }
        finally
        {
            if (!opened) Stop(process);
        }
        return opened;
    }

    [GeneratedRegex(@"\Ahttp://localhost:[0-9]{1,5}/\?t=[A-Za-z0-9_.~-]+\z", RegexOptions.CultureInvariant)]
    private static partial Regex LinkPattern();

    public static Uri? CheckedLink(string? url) => url is not null && LinkPattern().IsMatch(url) &&
        Uri.TryCreate(url, UriKind.Absolute, out var uri) && uri.Port != 0 ? uri : null;

    public static JsonElement ReadEnvelope(string output)
    {
        var root = Parse(output);
        return root.Flag("ok") ? root.At("data") is { ValueKind: not JsonValueKind.Undefined } data
            ? data : JsonSerializer.SerializeToElement<object?>(null) : default;
    }

    private static JsonElement Parse(string output)
    {
        try
        {
            using var document = JsonDocument.Parse(output);
            return document.RootElement.Clone();
        }
        catch (JsonException) { return default; }
    }

    private static Process? Start(string executable, string[] arguments)
    {
        var info = new ProcessStartInfo(executable)
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            WorkingDirectory = Path.GetDirectoryName(executable),
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            StandardOutputEncoding = Encoding.UTF8
        };
        foreach (var argument in arguments) info.ArgumentList.Add(argument);
        info.ArgumentList.Add("--json");
        try
        {
            var process = Process.Start(info);
            process?.StandardInput.Close();
            return process;
        }
        catch (Win32Exception) { return null; }
    }

    private static void Stop(Process process)
    {
        try { if (!process.HasExited) process.Kill(); }
        catch (InvalidOperationException) { }
        catch (Win32Exception) { }
    }
}
