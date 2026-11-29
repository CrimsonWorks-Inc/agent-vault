using System.Globalization;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace AgentVault.Companion;

public enum Reach { Loading, Missing, Untrusted, Down, Up }
public enum Health { Unknown, Ok, Problem }
public enum TrayState { Unreachable, Ready, Locked, Waiting }
public record Status(string Version, bool Locked);
public record Session(string Id, string Label, string[] Keys, DateTimeOffset? Expiry, bool Infinite, string Mode);
public record Fact(string Label, string Value);
public record Pending(string Id, string Kind, DateTimeOffset? Created, Fact[] Facts, string[] Hosts, string? Slug)
{
    public string? Get(string label) => Facts.FirstOrDefault(fact => fact.Label == label)?.Value;
}
public record Key(string Slug, string Service, Health Health, bool Stopped, bool Expiring);
public record Agent(string Id, string Name, bool Connected = false);
public record Snapshot(Reach Reach = Reach.Loading, Status? Status = null)
{
    public string? CliPath { get; init; }
    public string? Reason { get; init; }
    public Pending[]? Pending { get; init; }
    public Session[]? Sessions { get; init; }
    public Key[]? Keys { get; init; }
    public Agent[] Agents { get; init; } = [];
    public TrayState TrayState => Reach != Reach.Up ? TrayState.Unreachable
        : Pending is null or { Length: > 0 } ? TrayState.Waiting
        : Status?.Locked == true ? TrayState.Locked : TrayState.Ready;
    public string Heading => Reach switch
    {
        Reach.Up when Status is { } status =>
            $"agent-vault {status.Version} · {(status.Locked ? "Locked" : "Unlocked")}",
        Reach.Missing => "agent-vault is not set up on this computer",
        Reach.Untrusted => "This agent-vault install cannot be trusted",
        Reach.Down => "agent-vault is not answering",
        _ => "Checking agent-vault…"
    };
    public string Tooltip => Reach == Reach.Up
        ? Pending switch
        {
            null => "agent-vault: couldn't check what is waiting",
            { Length: > 0 } => $"agent-vault: {Pending.Length} waiting for you",
            _ => Status?.Locked == true ? "agent-vault: locked" : "agent-vault: unlocked"
        }
        : Heading;
}

public static partial class Model
{
    [GeneratedRegex(@"\A[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}\z", RegexOptions.CultureInvariant)]
    private static partial Regex IdPattern();
    [GeneratedRegex(@"\A[A-Za-z0-9:][A-Za-z0-9.:-]{0,252}\z", RegexOptions.CultureInvariant)]
    private static partial Regex HostPattern();
    public static bool SafeId(string? value) => value is not null && IdPattern().IsMatch(value);
    public static string Clean(string value, int length)
    {
        var result = new StringBuilder();
        foreach (var rune in value.EnumerateRunes())
        {
            if (Rune.GetUnicodeCategory(rune) is not (UnicodeCategory.Control or UnicodeCategory.LineSeparator or UnicodeCategory.ParagraphSeparator) &&
                rune.Value is not (0x061c or 0x200e or 0x200f or
                    >= 0x202a and <= 0x202e or >= 0x2066 and <= 0x2069 or 0x200b or 0x200c or 0x2060 or 0xfeff or >= 0xe0000 and <= 0xe007f or 0xfffe or 0xffff))
                result.Append(rune.ToString());
        }
        var text = result.ToString().Trim();
        var elements = StringInfo.ParseCombiningCharacters(text);
        return elements.Length <= length ? text : text[..elements[Math.Max(0, length - 1)]] + "…";
    }

    public static Status? ReadStatus(JsonElement data) => data.String("daemon_version") is { } version
        ? new(Clean(version, 20), data.Flag("locked")) : null;

    public static Session[]? ReadSessions(JsonElement data, DateTimeOffset now) =>
        ReadRows(data, row =>
        {
            var id = row.String("id");
            var infinite = row.Flag("infinite");
            var expiry = row.Date("expires_at");
            if (!SafeId(id) || row.String("state") != "active" || (!infinite && expiry <= now))
                return null;
            var grants = row.At("creds").Rows();
            var label = Clean(row.String("label") ?? "", 32);
            return new Session(id!, label.Length > 0 ? label : Clean(id!, 32),
                grants.Select(grant => grant.String("slug")).OfType<string>().Select(key => Clean(key, 32)).ToArray(),
                expiry, infinite, Mode(grants));
        });

    private static string Mode(JsonElement[] grants)
    {
        if (grants.Length == 0) return "Access details unknown";
        var writes = grants.Where(grant =>
        {
            var methods = grant.At("methods").Rows();
            return methods.Length == 0 || methods.Any(method => method.Text() is not ("GET" or "HEAD" or "OPTIONS"));
        }).Select(grant => grant.String("approval")).ToArray();
        if (writes.Length == 0) return "Agents can only read";
        if (writes.Contains("auto")) return "Agents can make changes without asking";
        if (writes.Contains("first-use")) return "Agents ask you once, then make changes";
        if (writes.All(mode => mode is "on-write" or "each")) return "Agents ask you before every change";
        return "Access details unknown";
    }

    public static Pending[]? ReadPending(JsonElement data) => ReadRows(data, row =>
    {
        var id = row.String("id");
        if (!SafeId(id)) return null;
        var kind = row.String("kind") ?? "";
        var proposal = row.At("proposal");
        var slug = kind == "credential" ? proposal.String("slug") : null;
        string[] hosts = [];
        if (kind == "credential")
        {
            var recorded = row.At("hosts").Rows().Select(host => host.Text()).ToArray();
            if (recorded.All(host => host is not null && HostPattern().IsMatch(host)))
                hosts = recorded.OfType<string>().ToArray();
        }
        var facts = new List<Fact>();
        void Add(string label, string? value)
        {
            if (!string.IsNullOrEmpty(value)) facts.Add(new(label, value));
        }

        switch (kind)
        {
            case "session":
                Add("Keys", List(proposal.At("creds")) ?? List(proposal.At("cred")));
                Add("Methods", List(proposal.At("methods")));
                Add("Paths", List(proposal.At("paths")));
                Add("Ends", proposal.Flag("infinite") ? "never (asked for no expiry)" :
                    proposal.At("ttl_hours").Number() is { } hours ? $"after {hours} h" : null);
                if (proposal.At("budget").Number() is { } budget) Add("Requests", $"up to {budget}");
                if (proposal.At("uses").Number() is { } uses) Add("Uses", $"up to {uses}");
                Add("Asks you", proposal.String("approval") switch
                {
                    "auto" => "never (changes without asking)",
                    "first-use" => "once, then not again",
                    "on-write" or "each" => "before every change",
                    { } other => Clean(other, 20),
                    _ => null
                });
                if (proposal.ValueKind == JsonValueKind.Object)
                {
                    var other = proposal.EnumerateObject().Count(field => field.Name is not
                        ("creds" or "cred" or "methods" or "paths" or "infinite" or "ttl_hours" or
                         "budget" or "uses" or "approval" or "label"));
                    if (other > 0) Add("Also", $"{Count(other, "more setting")}; the vault page shows them");
                }
                break;
            case "credential":
                Add("Name", slug is null ? null : Clean(slug, 40));
                if (proposal.String("kind") is { } service)
                    Add("Service", service == "http" ? "Another service" : KnownService(service) ?? Clean(service, 30));
                break;
            case "request":
                if (row.String("headline") is { } headline) Add("Would send", Clean(headline, 120));
                var preview = row.At("preview");
                var body = preview.At("body");
                var type = preview.String("content_type") ?? body.String("kind");
                if (type is not null && body.At("bytes").Number() is { } bytes)
                    Add("Body", $"{Clean(type, 40)} · {bytes} bytes");
                break;
        }

        return new Pending(id!, kind, row.Date("created_at"), facts.ToArray(), hosts,
            SafeId(slug) ? Clean(slug!, 40) : null);
    });

    public static Key[]? ReadKeys(JsonElement data) => ReadRows(data, row =>
    {
        var slug = row.String("slug");
        if (!SafeId(slug)) return null;
        var health = row.At("health").String("status") switch
        {
            "ok" => Health.Ok,
            null => Health.Unknown,
            _ => Health.Problem
        };
        var host = Clean(row.At("connector").String("host") ?? "", 40);
        var service = KnownService(row.String("kind")) ?? (host.Length > 0 ? host : "Other service");
        return new Key(slug!, service,
            health, row.At("quarantine").Present(), row.At("expiry_warning").Present());
    });

    private static T[]? ReadRows<T>(JsonElement data, Func<JsonElement, T?> read) where T : class =>
        data.ValueKind == JsonValueKind.Array ? data.Rows().Select(read).OfType<T>().ToArray() : null;

    private static string? List(JsonElement element) => element.Text() is { } text ? Clean(text, 80)
        : element.Rows() is { Length: > 0 } rows
            ? Clean(string.Join(", ", rows.Select(row => row.Text() ?? row.Number()).OfType<string>()), 80) : null;

    private static string? KnownService(string? kind) => kind switch
    {
        "anthropic" => "Anthropic",
        "openai" => "OpenAI",
        "google-genai" => "Google Gemini",
        "github" => "GitHub",
        "slack" => "Slack",
        _ => null
    };

    public static string Count(int count, string noun) => $"{count} {noun}{(count == 1 ? "" : "s")}";
    public static string Ago(DateTimeOffset time, DateTimeOffset now)
    {
        var seconds = (long)(now - time).TotalSeconds;
        return seconds < 60 ? "just now" : seconds < 3600 ? $"{seconds / 60} min ago" : $"{seconds / 3600} h ago";
    }

    public static string Until(DateTimeOffset time, DateTimeOffset now)
    {
        var seconds = (long)(time - now).TotalSeconds;
        return seconds switch
        {
            <= 0 => "ending now",
            < 3600 => $"ends in {(seconds + 59) / 60}m",
            < 86400 => $"ends in {seconds / 3600}h {seconds % 3600 / 60}m",
            _ => $"ends in {seconds / 86400}d"
        };
    }
}

internal static class Json
{
    public static JsonElement At(this JsonElement row, string name) =>
        row.ValueKind == JsonValueKind.Object && row.TryGetProperty(name, out var element) ? element : default;
    public static string? Text(this JsonElement element) =>
        element.ValueKind == JsonValueKind.String ? element.GetString() : null;
    public static string? Number(this JsonElement element) =>
        element.ValueKind == JsonValueKind.Number ? element.GetRawText() : null;
    public static string? String(this JsonElement element, string name) => element.At(name).Text();
    public static bool Flag(this JsonElement element, string name) => element.At(name).ValueKind == JsonValueKind.True;
    public static bool Present(this JsonElement element) => element.ValueKind is not (JsonValueKind.Undefined or JsonValueKind.Null);
    public static DateTimeOffset? Date(this JsonElement element, string name) =>
        element.At(name) is { ValueKind: JsonValueKind.String } date && date.TryGetDateTimeOffset(out var time) ? time : null;
    public static JsonElement[] Rows(this JsonElement element) =>
        element.ValueKind == JsonValueKind.Array ? element.EnumerateArray().ToArray() : [];
}
