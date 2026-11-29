using System.ComponentModel;
using System.Diagnostics;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace AgentVault.Companion;

public record CliReply(JsonElement Data = default, string? Error = null);

public sealed partial class Cli : IDisposable
{
    private static readonly TimeSpan Timeout = TimeSpan.FromSeconds(10);
    private Process? webServer;
    private Task? webServerExit;

    private readonly ChildJob? job = OperatingSystem.IsWindows() ? new ChildJob() : null;

    public void Dispose() => job?.Dispose();

    private static (string? Path, Reach Reach, string? Reason) FindExecutable()
    {
        var programFiles = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
        if (ProcessPolicy.LocalPath(programFiles))
        {
            var installed = Path.Combine(programFiles, "agent-vault", "bin", "agent-vault.exe");
            if (File.Exists(installed)) return Check(installed);
        }

        foreach (var entry in (Environment.GetEnvironmentVariable("PATH") ?? "").Split(Path.PathSeparator))
        {
            var directory = entry.Trim().Trim('"');
            if (!ProcessPolicy.LocalPath(directory)) continue;
            var candidate = Path.Combine(directory, "agent-vault.exe");
            if (File.Exists(candidate)) return Check(candidate);
        }
        return (null, Reach.Missing, null);

        static (string, Reach, string?) Check(string path)
        {
            var problem = OperatingSystem.IsWindows() ? ProcessPolicy.InstallTrustProblem(path)
                : "The Windows path could not be verified.";
            return (path, problem is null ? Reach.Up : Reach.Untrusted, problem);
        }
    }

    public async Task<Snapshot> ReadSnapshot(CancellationToken cancellation)
    {
        var (executable, reach, reason) = FindExecutable();
        if (executable is null || reach == Reach.Untrusted) return new(reach) { CliPath = executable, Reason = reason };
        var reply = await Run(executable, ["status"], cancellation);
        var status = Model.ReadStatus(reply.Data);
        if (status is null) return new(Reach.Down) { CliPath = executable, Reason = reply.Error };
        var pending = Run(executable, ["approvals"], cancellation);
        var sessions = Run(executable, ["session", "list"], cancellation);
        var keys = Run(executable, ["cred", "list"], cancellation);
        var agents = ReadAgents(executable, cancellation);
        await Task.WhenAll(pending, sessions, keys, agents);
        return new(Reach.Up, status)
        {
            CliPath = executable,
            Pending = Model.ReadPending(pending.Result.Data),
            Sessions = Model.ReadSessions(sessions.Result.Data, DateTimeOffset.UtcNow),
            Keys = Model.ReadKeys(keys.Result.Data),
            Agents = agents.Result
        };
    }

    private async Task<Agent[]> ReadAgents(string executable, CancellationToken cancellation)
    {
        var profile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        var installed = VaultAction.Agents.Where(agent => Directory.Exists(Path.Combine(profile,
            agent.Id == "claude-code" ? ".claude" : "." + agent.Id)));
        var probes = installed.Select(async agent =>
        {
            var data = await Run(executable, ["mcp", "install", "--agent", agent.Id, "--scope", "user", "--print"], cancellation);
            return agent with { Connected = data.Data.Flag("unchanged") };
        });
        return await Task.WhenAll(probes);
    }

    public async Task<CliReply> Act(VaultAction action, CancellationToken cancellation)
    {
        var (executable, reach, _) = FindExecutable();
        return executable is not null && reach == Reach.Up && action.Arguments is { } args
            ? await Run(executable, args, cancellation) : new(Error: InstallError(reach));
    }

    private async Task<CliReply> Run(string executable, string[] arguments, CancellationToken cancellation)
    {
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellation);
        deadline.CancelAfter(arguments is ["cred", "test", ..] ? TimeSpan.FromMinutes(2) : Timeout);
        using var process = Start(executable, arguments);
        if (process is null) return new(Error: "Could not start agent-vault.");
        using var stop = deadline.Token.Register(() => Stop(process));
        var errors = process.StandardError.BaseStream.CopyToAsync(Stream.Null, deadline.Token);
        try
        {
            var output = await process.StandardOutput.ReadToEndAsync(deadline.Token);
            await Task.WhenAll(errors, process.WaitForExitAsync(deadline.Token));
            return ReadReply(output);
        }
        catch (OperationCanceledException) when (!cancellation.IsCancellationRequested)
        {
            return new(Error: "agent-vault took too long to answer.");
        }
        catch (IOException)
        {
            Stop(process);
            return new(Error: "Could not read the answer from agent-vault.");
        }
    }

    public async Task Watch(Action refresh, CancellationToken cancellation)
    {
        while (!cancellation.IsCancellationRequested)
        {
            var (executable, reach, _) = FindExecutable();
            using (var process = executable is null || reach != Reach.Up ? null : Start(executable, ["watch", "--no-notify"]))
            {
                if (process is not null)
                {
                    using var stop = cancellation.Register(() => Stop(process));
                    var errors = process.StandardError.BaseStream.CopyToAsync(Stream.Null, cancellation);
                    try
                    {
                        await foreach (var line in StreamLines.Read(process.StandardOutput, cancellation))
                            if (line is not null && Parse(line).ValueKind == JsonValueKind.Object) refresh();
                    }
                    catch (IOException) when (!cancellation.IsCancellationRequested) { }
                    finally { Stop(process); }
                    try { await errors; }
                    catch (IOException) when (!cancellation.IsCancellationRequested) { }
                    refresh();
                }
            }
            await Task.Delay(TimeSpan.FromSeconds(3), cancellation);
        }
    }

    public async Task<string?> OpenWeb(VaultAction action, Func<Uri, int, bool> ownsPort,
        Action<string> launch, CancellationToken cancellation, CancellationToken lifetime)
    {
        var (executable, reach, _) = FindExecutable();
        if (action.WebRoute is not { } route || executable is null || reach != Reach.Up) return InstallError(reach);
        if (webServer is { } previous)
        {
            Stop(previous);
            if (webServerExit is { } exit) await exit;
            webServer = null;
            webServerExit = null;
        }
        var process = Start(executable, ["ui", "--no-open"]);
        if (process is null) return "Could not start the vault UI.";
        var stop = cancellation.Register(() => Stop(process));
        var errors = process.StandardError.BaseStream.CopyToAsync(Stream.Null, lifetime);
        try
        {
            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellation);
            deadline.CancelAfter(Timeout);
            var (link, error) = await ReadWebReply(process.StandardOutput, deadline.Token);
            cancellation.ThrowIfCancellationRequested();
            if (link is null) return error ?? "The vault UI gave an unexpected link.";
            if (!ownsPort(link, process.Id)) return $"Another program may be holding port {link.Port}. The vault link was not opened.";
            launch(link.OriginalString + route);
            stop.Dispose();
            webServer = process;
            webServerExit = DrainWebServer(process, errors, lifetime.Register(() => Stop(process)), lifetime);
            return null;
        }
        catch (OperationCanceledException) when (!cancellation.IsCancellationRequested) { return "The vault UI took too long to start."; }
        catch (IOException) { return "Could not read the vault UI link."; }
        finally
        {
            if (webServer != process)
            {
                using (process)
                using (stop)
                {
                    Stop(process);
                    try { await errors; }
                    catch (IOException) { }
                    catch (OperationCanceledException) when (cancellation.IsCancellationRequested) { }
                }
            }
        }
    }

    internal static async Task<Uri?> ReadWebLink(TextReader reader, CancellationToken cancellation) =>
        (await ReadWebReply(reader, cancellation)).Link;

    private static async Task<(Uri? Link, string? Error)> ReadWebReply(TextReader reader, CancellationToken cancellation)
    {
        var output = new StringBuilder();
        var length = 0;
        await foreach (var line in StreamLines.Read(reader, cancellation))
        {
            if (line is null) break;
            length += Encoding.UTF8.GetByteCount(line) + 1;
            if (length > StreamLines.Limit) break;
            output.AppendLine(line);
            var parsed = Parse(output.ToString());
            if (parsed.ValueKind != JsonValueKind.Object) continue;
            if (parsed.At("ok").ValueKind == JsonValueKind.False) return (null, ErrorMessage(parsed));
            return (CheckedLink(parsed.At("data").String("url") ?? parsed.String("url")), null);
        }
        return (null, null);
    }

    private static async Task DrainWebServer(Process process, Task errors,
        CancellationTokenRegistration stop, CancellationToken cancellation)
    {
        using (process)
        using (stop)
        {
            try
            {
                await process.StandardOutput.BaseStream.CopyToAsync(Stream.Null, cancellation);
                await errors;
                await process.WaitForExitAsync(cancellation);
            }
            catch (OperationCanceledException) when (cancellation.IsCancellationRequested) { }
            catch (IOException) { Stop(process); }
        }
    }

    [GeneratedRegex(@"\Ahttp://localhost:[0-9]{1,5}/\?t=[A-Za-z0-9_.~-]+\z", RegexOptions.CultureInvariant)]
    private static partial Regex LinkPattern();

    public static Uri? CheckedLink(string? url) => url is not null && LinkPattern().IsMatch(url) &&
        Uri.TryCreate(url, UriKind.Absolute, out var uri) && uri.Port != 0 ? uri : null;

    public static JsonElement ReadEnvelope(string output) => ReadReply(output).Data;

    internal static CliReply ReadReply(string output)
    {
        var root = Parse(output);
        if (!root.Flag("ok")) return new(Error: ErrorMessage(root));
        var data = root.At("data");
        return new(data.ValueKind == JsonValueKind.Undefined ? JsonSerializer.SerializeToElement<object?>(null) : data);
    }

    private static string ErrorMessage(JsonElement root)
    {
        var message = root.At("error").String("message");
        var line = message?.Split(['\r', '\n', '\u2028', '\u2029'], 2)[0];
        return line is not null && Model.Clean(line, 160) is { Length: > 0 } clean
            ? clean : "agent-vault gave no readable answer.";
    }

    private static string InstallError(Reach reach) => reach == Reach.Untrusted
        ? "This agent-vault install cannot be trusted" : "agent-vault is not set up on this computer.";

    private static JsonElement Parse(string output)
    {
        try
        {
            using var document = JsonDocument.Parse(output);
            return document.RootElement.Clone();
        }
        catch (JsonException) { return default; }
    }

    private Process? Start(string executable, string[] arguments)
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
        ProcessPolicy.ApplyEnvironment(info);
        foreach (var argument in arguments) info.ArgumentList.Add(argument);
        info.ArgumentList.Add("--json");
        try
        {
            var process = Process.Start(info);
            if (process is null) return null;
            if (job is not null && !job.Add(process))
            {
                Stop(process);
                process.Dispose();
                return null;
            }
            process.StandardInput.Close();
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
