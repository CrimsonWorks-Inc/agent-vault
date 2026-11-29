namespace AgentVault.Companion;

public record Notice(string Title, string Body, string? Hint = null);

public sealed class Notices
{
    private HashSet<string> seen = [];
    private readonly HashSet<string> warned = [];
    private readonly HashSet<string> quiet = [];

    public void EndedByUser(IEnumerable<string> ids) => quiet.UnionWith(ids);
    public void NotEnded(IEnumerable<string> ids) => quiet.ExceptWith(ids);

    public IReadOnlyList<Notice> Compare(Snapshot previous, Snapshot next, DateTimeOffset now)
    {
        var result = new List<Notice>();
        if (next.Reach != Reach.Up)
        {
            if (previous.Reach == Reach.Up && next.Reach == Reach.Down)
                result.Add(new("Lost contact with agent-vault", "What the companion shows may be out of date. It keeps trying."));
            return result;
        }

        if (previous.Reach == Reach.Down)
            result.Add(new("Back in contact with agent-vault", "What the companion shows is up to date again."));
        if (next.Pending is { } pending)
        {
            var fresh = pending.Where(item => !seen.Contains(item.Id)).ToArray();
            seen = pending.Select(item => item.Id).ToHashSet();
            if (fresh.Length > 0) result.Add(Waiting(fresh));
        }
        if (previous.Status?.Locked == false && next.Status?.Locked == true)
            result.Add(new("Vault locked", "Agents cannot use any key until you unlock it."));

        if (next.Sessions is { } sessions)
        {
            var live = sessions.Select(session => session.Id).ToHashSet();
            if (previous.Reach == Reach.Up && previous.Sessions is { } old)
            {
                foreach (var session in old.Where(session => !live.Contains(session.Id)))
                    if (!quiet.Remove(session.Id))
                        result.Add(new("Session ended", $"“{session.Label}” has ended. Agents can no longer use it."));
            }
            foreach (var session in sessions)
            {
                if (session.Infinite || session.Expiry is not { } expiry) continue;
                var seconds = (expiry - now).TotalSeconds;
                if (seconds is > 0 and <= 600 && warned.Add(session.Id))
                {
                    var minutes = Math.Max(1, ((int)seconds + 59) / 60);
                    result.Add(new("Session ending soon", $"“{session.Label}” ends in about {minutes} min. Agents using it lose access then."));
                }
            }
            warned.IntersectWith(live);
            quiet.IntersectWith(live);
        }

        if (previous.Reach == Reach.Up && previous.Keys is { } before && next.Keys is { } keys)
        {
            foreach (var key in keys)
            {
                var old = before.FirstOrDefault(item => item.Slug == key.Slug);
                if (old is null) continue;
                var slug = Model.Clean(key.Slug, 40);
                if (!old.Stopped && key.Stopped)
                    result.Add(new($"Key stopped: {slug}", "No agent can use it."));
                else if (old.Health == Health.Ok && key.Health == Health.Problem)
                    result.Add(new($"Key check failed: {slug}", "It may have expired or been revoked."));
            }
        }
        return result;
    }

    private static Notice Waiting(Pending[] items)
    {
        const string look = "Open the tray icon";
        if (items.Length == 1)
        {
            var item = items[0];
            var title = item.Kind switch
            {
                "session" => item.Get("Keys") is { } keys ? $"An agent asks for access to {keys}" : "An agent asks for access",
                "credential" => item.Slug is { } slug ? $"An agent proposes a key: {slug}" : "An agent proposes a key",
                "request" => "An agent's change is waiting for you",
                _ => "Something needs your decision"
            };
            var how = item.Kind == "credential" ? "to check the host and type the key" : "to review it";
            var hint = $"{look} {how}.";
            return new(title, string.Join('\n', new[] { Detail(item), hint }.OfType<string>()), hint);
        }
        var lines = items.Take(3).Select(Line).ToList();
        if (items.Length > 3) lines[^1] += $" · and {items.Length - 3} more";
        var review = $"{look} to review them.";
        lines.Add(review);
        return new($"{items.Length} things are waiting for your decision", string.Join('\n', lines), review);
    }

    private static string? Hosts(Pending item) => item.Hosts.Length == 0 ? null : Model.Clean(string.Join(", ", item.Hosts), 80);

    private static string? Detail(Pending item)
    {
        if (item.Kind == "session")
        {
            var ends = item.Get("Ends");
            var parts = new[] { item.Get("Methods"), item.Get("Paths"),
                ends is null ? null : ends.StartsWith("never", StringComparison.Ordinal) ? "never ends" : $"ends {ends}" }
                .OfType<string>().ToArray();
            return parts.Length == 0 ? null : string.Join(" · ", parts);
        }
        if (item.Kind == "credential")
        {
            var to = Hosts(item) is { } hosts ? $"It would be sent only to {hosts}."
                : "Check where it would be sent before you add it.";
            return item.Get("Service") is { } service && service != "Another service" ? $"{service} key. {to}" : to;
        }
        return item.Kind == "request" && item.Get("Would send") is { } what ? $"Would send: {what}" : null;
    }

    private static string Line(Pending item) => item.Kind switch
    {
        "session" => item.Get("Keys") is { } keys ? $"Access to {keys}" : "Access request",
        "credential" => (item.Slug is { } slug ? $"Key {slug}" : "A key") +
            (Hosts(item) is { } hosts ? $" for {hosts}" : ""),
        "request" => item.Get("Would send") is { } what ? $"Change: {Model.Clean(what, 60)}" : "A change",
        _ => "Something else"
    };
}
