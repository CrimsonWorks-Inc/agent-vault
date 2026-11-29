using System.Text.Json;

namespace AgentVault.Companion;

public enum ActionKind
{
    Review, OpenVault, Unlock, AddKey, StartSession, ReleaseKey, ReplaceKey,
    Revoke, StopKey, TestKeys, TestKey, Connect, Lock, Panic, Refresh, Quit, Install, Settings
}

public record VaultAction(ActionKind Kind, string? Value = null, bool Confirmed = false)
{
    public static IReadOnlyList<Agent> Agents { get; } = Array.AsReadOnly(new Agent[]
    {
        new("claude-code", "Claude Code"), new("codex", "Codex"),
        new("cursor", "Cursor"), new("gemini", "Gemini CLI")
    });

    public string[]? Arguments => Kind switch
    {
        ActionKind.Revoke when Model.SafeId(Value) => ["session", "revoke", Value!],
        ActionKind.StopKey when Model.SafeId(Value) =>
            ["cred", "quarantine", Value!, "--reason", "stopped from the agent-vault companion"],
        ActionKind.TestKeys => ["cred", "test", "--all"],
        ActionKind.TestKey when Model.SafeId(Value) => ["cred", "test", Value!],
        ActionKind.Connect when Agents.Any(agent => agent.Id == Value) =>
            ["mcp", "install", "--agent", Value!, "--scope", "user"],
        ActionKind.Lock => ["lock"],
        ActionKind.Panic => ["panic", "--reason", "panic from the agent-vault companion"],
        _ => null
    };

    public string? WebRoute => Kind switch
    {
        ActionKind.Review when Model.SafeId(Value) => $"#approvals/{Value}",
        ActionKind.Unlock => "#settings",
        ActionKind.AddKey or ActionKind.ReplaceKey => "#credentials",
        ActionKind.ReleaseKey => "#containment",
        ActionKind.StartSession => "#sessions/new",
        ActionKind.OpenVault => "",
        _ => null
    };

    public (string Title, string Text)? Confirmation(Snapshot snapshot) => Kind switch
    {
        ActionKind.Revoke => ("Revoke this session?",
            $"“{snapshot.Sessions?.FirstOrDefault(s => s.Id == Value)?.Label ?? Model.Clean(Value ?? "", 32)}” ends now. Any agent using it loses access straight away."),
        ActionKind.StopKey => ("Stop all use of this key?",
            $"Agents lose “{Model.Clean(Value ?? "", 40)}” immediately, in every session. Allowing it again needs your confirmation in the vault."),
        ActionKind.Panic => ("Revoke everything?",
            "Every session ends and every waiting request is denied. Agents lose all access until you open a new session."),
        _ => null
    };

    public string Success(Snapshot snapshot, JsonElement data) => Kind switch
    {
        ActionKind.Revoke => $"Revoked “{snapshot.Sessions?.FirstOrDefault(s => s.Id == Value)?.Label ?? Model.Clean(Value ?? "", 32)}”.",
        ActionKind.Panic => "Every session is revoked and everything waiting was denied.",
        ActionKind.Connect when Agents.FirstOrDefault(agent => agent.Id == Value) is { } agent =>
            $"{agent.Name} is connected. Restart {agent.Name} so it picks up the vault.",
        ActionKind.TestKeys => KeyChecks.Report(data.At("results").Rows()),
        ActionKind.TestKey when Model.SafeId(Value) => KeyChecks.Report([data], Value),
        _ => "Done."
    };
}

internal static class KeyChecks
{
    private enum Result { Passed, Failed, Untestable, Stopped, Limited }

    public static string Report(JsonElement[] rows, string? single = null)
    {
        var groups = new Dictionary<Result, List<string>>();
        foreach (var row in rows)
        {
            var slug = single ?? row.String("slug");
            if (!Model.SafeId(slug)) continue;
            var result = row.Flag("ok") ? Result.Passed : row.String("rule") == "no_probe" ? Result.Untestable
                : row.String("error") switch
                {
                    "AV_QUARANTINED" => Result.Stopped,
                    "AV_QUOTA_EXCEEDED" => Result.Limited,
                    _ => Result.Failed
                };
            if (!groups.TryGetValue(result, out var keys)) groups[result] = keys = [];
            keys.Add(Model.Clean(slug!, 40));
        }
        var passed = groups.GetValueOrDefault(Result.Passed)?.Count ?? 0;
        var tested = passed + (groups.GetValueOrDefault(Result.Failed)?.Count ?? 0);
        var lines = new List<string> { tested == 0 ? "No key could be checked."
            : $"{passed} of {Model.Count(tested, "checked key")} passed." };
        Add(Result.Failed, "Failed: ", ". A failed key may have expired or been revoked.");
        Add(Result.Untestable, "No automatic check exists for: ");
        Add(Result.Stopped, "Stopped, so not checked: ");
        Add(Result.Limited, "Not checked this time (the vault limits how often): ");
        return string.Join('\n', lines);

        void Add(Result result, string prefix, string suffix = ".")
        {
            if (groups.TryGetValue(result, out var keys)) lines.Add(prefix + string.Join(", ", keys) + suffix);
        }
    }
}

public record MenuRow(string Label, VaultAction? Action = null, IReadOnlyList<MenuRow>? Children = null);

public static class Menu
{
    public static IReadOnlyList<MenuRow> Rows(Snapshot state, DateTimeOffset now)
    {
        var rows = new List<MenuRow>();
        if (state.Reach != Reach.Up)
        {
            if (state.Reason is { } reason) rows.Add(new(reason));
            if (state.Reach == Reach.Down)
                rows.Add(new("Check that the agent-vault service is running in Windows Services, then choose Refresh."));
            if (state.Reach == Reach.Untrusted && state.CliPath is { } path)
                rows.Add(new(Model.Clean(path, 240)));
            if (state.Reach is Reach.Missing or Reach.Untrusted)
                rows.Add(Item("Set up agent-vault…", ActionKind.Install));
            return rows;
        }

        rows.Add(new(state.Pending switch
        {
            null => "Couldn't check what is waiting",
            { Length: 0 } => "Nothing waiting for you",
            var pending => $"Waiting for you ({pending.Length})"
        }, Children: state.Pending?.Select(item => Request(item, now)).ToArray()));

        rows.Add(new(state.Sessions switch
        {
            null => "Couldn't read open sessions",
            { Length: 0 } => "No open sessions: agents cannot use any key",
            var sessions => $"Open sessions ({sessions.Length}): what agents can use now"
        }, Children: state.Sessions?.Select(session => SessionRow(session, now)).ToArray()));

        rows.Add(Item("Start a session in the vault…", ActionKind.StartSession));
        rows.Add(new(state.Keys switch
        {
            null => "Couldn't read your keys",
            { Length: 0 } => "No keys stored yet",
            var keys => $"Keys ({keys.Length})"
        }, Children: state.Keys?.Select(key => KeyRow(key, state)).ToArray()));
        rows.Add(Item("Add a key in the vault…", ActionKind.AddKey));
        if (state.Keys is { Length: > 0 }) rows.Add(Item("Check that all keys still work", ActionKind.TestKeys));
        rows.Add(Item("Open the vault…", ActionKind.OpenVault));
        rows.Add(state.Status?.Locked == true ? Item("Unlock in the vault…", ActionKind.Unlock)
            : Item("Lock the vault", ActionKind.Lock));
        rows.Add(Item("Panic: revoke everything…", ActionKind.Panic));
        return rows;
    }

    public static IReadOnlyList<MenuRow> Utilities { get; } = Array.AsReadOnly(new[]
    {
        Item("Settings", ActionKind.Settings), Item("Refresh", ActionKind.Refresh),
        Item("Quit companion", ActionKind.Quit)
    });

    private static MenuRow Request(Pending item, DateTimeOffset now)
    {
        var label = item.Kind switch
        {
            "session" => "An agent is asking for access",
            "request" => "An agent wants to make a change",
            "credential" => "An agent wants you to add a key",
            _ => "Something needs your decision"
        };
        if (item.Created is { } created) label += $" ({Model.Ago(created, now)})";
        var details = item.Facts.Select(fact => new MenuRow($"{fact.Label}: {fact.Value}")).ToList();
        details.AddRange(item.Hosts.Select(host => new MenuRow($"Host: {host}")));
        details.Add(Item("Review in the vault…", ActionKind.Review, item.Id));
        return new($"{label}: review…", Children: details);
    }

    private static MenuRow SessionRow(Session session, DateTimeOffset now)
    {
        var ends = session.Infinite ? "no expiry" : session.Expiry is { } expiry
            ? Model.Until(expiry, now) : "expiry unknown";
        var keys = session.Keys.Length == 0 ? "No keys listed" : $"Keys: {string.Join(", ", session.Keys)}";
        return new($"{session.Label} · {Model.Count(session.Keys.Length, "key")} · {ends}", Children:
        [
            new(keys), new(session.Mode), Item("Revoke this session…", ActionKind.Revoke, session.Id)
        ]);
    }

    private static MenuRow KeyRow(Key key, Snapshot snapshot)
    {
        var (tail, detail) = key switch
        {
            { Stopped: true } => ("stopped", "Stopped: no agent can use this key"),
            { Health: Health.Problem } => ("last check failed", "The last check of this key failed"),
            { Expiring: true } => ("expires soon", "This key expires soon"),
            _ when snapshot.Sessions?.Any(session => session.Keys.Contains(Model.Clean(key.Slug, 32))) == true =>
                ("in use", "In use by an open session"),
            { Health: Health.Ok } => ("ready", "Working at its last check"),
            _ => ("not checked yet", "Not checked yet")
        };
        return new($"{Model.Clean(key.Slug, 40)} · {key.Service} · {tail}", Children:
        [
            new(detail),
            Item("Replace this key's value in the vault…", ActionKind.ReplaceKey, key.Slug),
            ..key.Stopped
                ? new[] { Item("Allow this key again in the vault…", ActionKind.ReleaseKey, key.Slug) }
                : new[] { Item("Check this key", ActionKind.TestKey, key.Slug),
                    Item("Stop all use of this key…", ActionKind.StopKey, key.Slug) }
        ]);
    }

    private static MenuRow Item(string label, ActionKind kind, string? value = null) => new(label, new(kind, value));
}
