using AgentVault.Companion;

namespace Tests;

public class ParityTests
{
    private static readonly DateTimeOffset Now = DateTimeOffset.Parse("2026-11-20T12:00:00Z");

    // Derived from desktop/Tests/CompanionCoreTests, with the CLI JSON envelope.
    private const string PendingFixture = """
        {"ok":true,"data":[
          {"id":"sr_1","kind":"session","created_at":"2026-11-20T11:58:00Z",
           "claim":"TRUST ME","headline":"AGENT TEXT","proposal":{"creds":["openai-api"],"methods":["GET"],"paths":["/v1/models"],"ttl_hours":1}},
          {"id":"cp_1","kind":"credential","claim":"TRUST ME","hosts":["api.example.test","uploads.example.test"],
           "proposal":{"slug":"example","kind":"github"}},
          {"id":"ap_2","kind":"request","claim":"TRUST ME","headline":"POST /repos/example/issues",
           "preview":{"content_type":"application/json","body":{"bytes":42}}}]}
        """;

    private static Snapshot Busy()
    {
        var status = Model.ReadStatus(Cli.ReadEnvelope("""{"ok":true,"data":{"daemon_version":"0.4.0","locked":false}}"""));
        return new(Reach.Up, status)
        {
            Pending = Model.ReadPending(Cli.ReadEnvelope(PendingFixture)),
            Sessions = Model.ReadSessions(Cli.ReadEnvelope("""
                {"ok":true,"data":[
                  {"id":"s1","label":"keys-models","state":"active","expires_at":"2026-11-20T15:12:00Z",
                   "creds":[{"slug":"openai-api","approval":"auto","methods":["GET","POST"]}]},
                  {"id":"expired","state":"active","expires_at":"2026-11-20T11:58:00Z"},
                  {"id":"revoked","state":"revoked","infinite":true}]}
                """), Now),
            Keys = Model.ReadKeys(Cli.ReadEnvelope("""
                {"ok":true,"data":[
                  {"slug":"openai-api","kind":"openai","health":{"status":"ok"},"quarantine":null},
                  {"slug":"anthropic-api","kind":"anthropic","health":{"status":"error"},"quarantine":null},
                  {"slug":"hf","kind":"http","connector":{"host":"huggingface.co"},"health":null,"quarantine":{"reason":"x"}}]}
                """))
        };
    }

    [Fact]
    public void EveryActionIsHeldToTheUnprovenAllowlist()
    {
        var forbidden = new HashSet<string> {
            "approve", "deny", "create", "save", "add", "rm", "rotate", "release", "unlock", "passphrase", "env", "exec", "ph"
        };
        var expected = new HashSet<ActionKind> { ActionKind.Revoke, ActionKind.StopKey, ActionKind.TestKeys,
            ActionKind.TestKey, ActionKind.Connect, ActionKind.Lock, ActionKind.Panic };
        var found = new HashSet<ActionKind>();
        foreach (var kind in Enum.GetValues<ActionKind>())
        foreach (var value in new string?[] { null, "s1", "code.key", "--help", "codex", "bad value", "s1\n" })
        {
            var args = new VaultAction(kind, value).Arguments;
            if (args is null) continue;
            found.Add(kind);
            Assert.DoesNotContain(args, forbidden.Contains);
            Assert.True(args is ["session", "revoke", _] or ["cred", "quarantine", _, "--reason", _]
                or ["cred", "test", _] or ["mcp", "install", "--agent", _, "--scope", "user"]
                or ["lock"] or ["panic", "--reason", _]);
        }
        Assert.True(found.SetEquals(expected));
        Assert.Null(new VaultAction(ActionKind.Revoke, "--help").Arguments);
        Assert.Null(new VaultAction(ActionKind.Connect, "fake").Arguments);
        Assert.NotNull(new VaultAction(ActionKind.Panic).Confirmation(Busy()));
        Assert.Equal("#approvals/sr_1", new VaultAction(ActionKind.Review, "sr_1").WebRoute);
        Assert.Equal("#settings", new VaultAction(ActionKind.Unlock).WebRoute);
    }

    [Fact]
    public void StatusAndSectionsUseVaultOrderAndExcludeExpiredSessions()
    {
        var snapshot = Busy();
        Assert.Equal("agent-vault 0.4.0 · Unlocked", snapshot.Heading);
        Assert.Equal(TrayState.Waiting, snapshot.TrayState);
        Assert.Equal(TrayState.Ready, (snapshot with { Pending = [] }).TrayState);
        Assert.Equal(TrayState.Locked, (snapshot with { Pending = [], Status = new("0.4.0", true) }).TrayState);
        Assert.Equal(TrayState.Unreachable, new Snapshot(Reach.Down).TrayState);
        var session = Assert.Single(snapshot.Sessions!);
        Assert.Equal("Agents can make changes without asking", session.Mode);
        Assert.Equal(new[] { "sr_1", "cp_1", "ap_2" }, snapshot.Pending!.Select(item => item.Id));
        Assert.Equal(Health.Problem, snapshot.Keys![1].Health);
        Assert.True(snapshot.Keys![2].Stopped);
        var rows = Menu.Rows(snapshot, Now);
        Assert.StartsWith("Waiting for you", rows[0].Label);
        Assert.StartsWith("Open sessions", rows[1].Label);
        Assert.StartsWith("Keys", rows[3].Label);
        Assert.DoesNotContain("TRUST ME", System.Text.Json.JsonSerializer.Serialize(rows));
        Assert.DoesNotContain("AGENT TEXT", System.Text.Json.JsonSerializer.Serialize(rows));
        Assert.Null(Model.ReadPending(Cli.ReadEnvelope("""{"ok":false,"error":"locked"}""")));
    }

    [Theory]
    [InlineData(0, "An agent asks for access to openai-api", "GET · /v1/models · ends after 1 h")]
    [InlineData(1, "An agent proposes a key: example", "GitHub key. It would be sent only to api.example.test, uploads.example.test.")]
    [InlineData(2, "An agent's change is waiting for you", "Would send: POST /repos/example/issues")]
    public void SingleRequestTitlesAndRecordedFacts(int index, string title, string body)
    {
        var busy = Busy();
        var notices = new Notices();
        var snapshot = busy with { Pending = [busy.Pending![index]] };
        var notice = Assert.Single(notices.Compare(new(), snapshot, Now));
        Assert.Equal(title, notice.Title);
        Assert.StartsWith(body + "\nOpen the tray icon", notice.Body);
        Assert.DoesNotContain("TRUST ME", notice.Body);
        Assert.Empty(notices.Compare(snapshot, snapshot with { Pending = null }, Now));
        Assert.Empty(notices.Compare(snapshot with { Pending = null }, snapshot, Now));
    }

    [Fact]
    public void MultipleRequestsUseOneLineEach()
    {
        var notice = Assert.Single(new Notices().Compare(new(), Busy(), Now));
        Assert.Equal("3 things are waiting for your decision", notice.Title);
        Assert.Equal(new[] { "Access to openai-api", "Key example for api.example.test, uploads.example.test",
            "Change: POST /repos/example/issues", "Open the tray icon to review them." }, notice.Body.Split('\n'));
    }

    [Fact]
    public void StatusTransitionsSessionExpiryAndKeyProblemsAreAnnouncedOnce()
    {
        var ready = Busy() with { Pending = [] };
        var session = ready.Sessions![0] with { Expiry = Now.AddMinutes(4) };
        var next = ready with { Sessions = [session], Status = new("0.4.0", true),
            Keys = [ready.Keys![0] with { Health = Health.Problem }, ready.Keys![1] with { Stopped = true }] };
        var notices = new Notices();
        Assert.Equal(new[] { "Vault locked", "Session ending soon", "Key check failed: openai-api", "Key stopped: anthropic-api" },
            notices.Compare(ready, next, Now).Select(notice => notice.Title));
        Assert.Empty(notices.Compare(next, next, Now));
        Assert.Equal("Session ended", Assert.Single(notices.Compare(next, next with { Sessions = [] }, Now)).Title);
        var down = new Snapshot(Reach.Down);
        Assert.Equal("Lost contact with agent-vault", Assert.Single(notices.Compare(ready, down, Now)).Title);
        Assert.Equal("Back in contact with agent-vault", Assert.Single(notices.Compare(down, ready, Now)).Title);
        notices.EndedByUser([session.Id]);
        Assert.Empty(notices.Compare(next, next with { Sessions = [] }, Now));
    }

    [Theory]
    [InlineData(" \u202Eabc\n\u0001\u2066d\u061c ", 8, "abcd")]
    [InlineData("👩‍💻👩‍💻abcd", 3, "👩‍💻👩‍💻…")]
    [InlineData("long label", 4, "lon…")]
    public void LabelsStripControlsAndBidiAndShortenByGrapheme(string value, int length, string expected)
        => Assert.Equal(expected, Model.Clean(value, length));

    [Theory]
    [InlineData("http://localhost:7412/?t=sample-only", true)]
    [InlineData("http://localhost:0/?t=sample-only", false)]
    [InlineData("http://localhost:99999/?t=sample-only", false)]
    [InlineData("http://localhost:7412/?t=sample-only#other", false)]
    [InlineData("http://localhost:7412/?t=sample-only&more=1", false)]
    [InlineData("http://localhost.example:7412/?t=sample-only", false)]
    public void OnlyExpectedSingleUseLinksAreOpened(string value, bool allowed)
        => Assert.Equal(allowed, Cli.CheckedLink(value) is not null);

    [Fact]
    public async Task WebLinkReadsTheCliPrettyPrintedEnvelope()
    {
        using var reader = new StringReader("""
            {
              "data": {
                "port": 7412,
                "url": "http://localhost:7412/?t=fixture-only"
              },
              "ok": true
            }
            """);
        var link = await Cli.ReadWebLink(reader, CancellationToken.None);
        Assert.Equal("http://localhost:7412/?t=fixture-only", link?.OriginalString);
    }

    [Fact]
    public void ProbeResultsUseOnlyFixedWording()
    {
        var data = Cli.ReadEnvelope("""
            {"ok":true,"data":{"results":[
              {"slug":"ready","ok":true},
              {"slug":"stopped","ok":false,"error":"AV_QUARANTINED"},
              {"slug":"failed","ok":false,"error":"agent-supplied string"}]}}
            """);
        var report = new VaultAction(ActionKind.TestKeys).Success(Busy(), data);
        Assert.Contains("1 of 2 checked keys passed.", report);
        Assert.Contains("Stopped, so not checked: stopped.", report);
        Assert.Contains("Failed: failed.", report);
        Assert.DoesNotContain("agent-supplied string", report);
    }
}
