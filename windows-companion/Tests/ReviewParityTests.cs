using System.Buffers.Binary;
using System.Diagnostics;
using System.Security.AccessControl;
using System.Text.Json;
using AgentVault.Companion;

namespace Tests;

public class ReviewParityTests
{
    private static readonly DateTimeOffset Now = DateTimeOffset.Parse("2026-11-20T12:00:00Z");
    private static Snapshot Ready() => new(Reach.Up, new Status("0.4.0", false)) { Pending = [], Sessions = [], Keys = [] };
    private static JsonElement Json(string value) => JsonDocument.Parse(value).RootElement.Clone();

    [Fact]
    public void ChildProcessesGetAFixedEnvironment()
    {
        var info = new ProcessStartInfo("agent-vault.exe");
        foreach (var key in new[] { "AV_PIPE", "AGENT_VAULT_DIR", "AGENT_VAULT_TOKEN", "HOME", "RUST_LOG",
                     "PATH", "ProgramFiles", "ProgramData", "LOCALAPPDATA", "USERPROFILE", "SystemRoot", "DOTNET_STARTUP_HOOKS" })
            info.Environment[key] = "injected";
        ProcessPolicy.ApplyEnvironment(info);
        Assert.Equal(new[] { "APPDATA", "LOCALAPPDATA", "PATH", "ProgramData", "ProgramFiles", "SystemRoot",
            "TEMP", "TMP", "USERNAME", "USERPROFILE", "windir" }, info.Environment.Keys.Order(StringComparer.OrdinalIgnoreCase));
        Assert.DoesNotContain("injected", info.Environment.Values);
        var windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        Assert.Equal(string.Join(Path.PathSeparator, Path.Combine(windows, "System32"), windows), info.Environment["PATH"]);
        Assert.Equal(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), info.Environment["LOCALAPPDATA"]);
        Assert.Equal(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), info.Environment["ProgramData"]);
    }

    [Fact]
    public void AnInstallTheUserCouldWriteIsRefused()
    {
        if (!OperatingSystem.IsWindows()) return;
        using var directory = new TempDirectory();
        var executable = Path.Combine(directory.FullName, "agent-vault.exe");
        File.WriteAllText(executable, "test only");
        Assert.NotNull(ProcessPolicy.InstallTrustProblem(executable));

        var permissions = new FileSecurity();
        permissions.SetSecurityDescriptorSddlForm("O:BAG:SYD:(A;;FA;;;SY)(A;;FA;;;BA)(A;;FRFX;;;BU)");
        Assert.Null(ProcessPolicy.AclTrustProblem(permissions));
        permissions.SetSecurityDescriptorSddlForm("O:BAG:SYD:(A;;FA;;;SY)(A;;FA;;;BA)(A;;FW;;;AU)");
        Assert.Contains("Authenticated Users", ProcessPolicy.AclTrustProblem(permissions));
        permissions.SetSecurityDescriptorSddlForm("O:BUG:SYD:(A;;FA;;;SY)(A;;FR;;;BU)");
        Assert.Contains("owner (Users)", ProcessPolicy.AclTrustProblem(permissions));
    }

    private sealed class TempDirectory : IDisposable
    {
        private readonly DirectoryInfo directory = Directory.CreateTempSubdirectory("agent-vault-acl-");
        public string FullName => directory.FullName;
        public void Dispose() => directory.Delete(recursive: true);
    }

    [Fact]
    public void UntrustedInstallShowsTheReasonBeforeOfferingSetup()
    {
        var state = new Snapshot(Reach.Untrusted)
        {
            CliPath = @"C:\Program Files\agent-vault\bin\agent-vault.exe",
            Reason = "A permission entry allows Users to write or replace this item."
        };
        var rows = Menu.Rows(state, Now);
        Assert.Equal(state.Reason, rows[0].Label);
        Assert.Equal(state.CliPath, rows[1].Label);
        Assert.Equal(ActionKind.Install, rows[2].Action?.Kind);
    }

    [Fact]
    public void ClosingTheJobTerminatesItsChild()
    {
        if (!OperatingSystem.IsWindows()) return;
        var system = Environment.GetFolderPath(Environment.SpecialFolder.System);
        var shell = Path.Combine(system, "WindowsPowerShell", "v1.0", "powershell.exe");
        var info = new ProcessStartInfo(shell) { UseShellExecute = false, CreateNoWindow = true };
        foreach (var argument in new[] { "-NoProfile", "-NonInteractive", "-Command", "Start-Sleep -Seconds 30" })
            info.ArgumentList.Add(argument);
        ProcessPolicy.ApplyEnvironment(info);
        using var child = Process.Start(info)!;
        try
        {
            using (var job = new ChildJob())
                Assert.True(job.Add(child));
            Assert.True(child.WaitForExit(5000), "Closing the job should stop a running child.");
        }
        finally
        {
            if (!child.HasExited) child.Kill(entireProcessTree: true);
        }
    }

    [Fact]
    public void AProposedKeyCarriesItsNameAndOnlyUnchangedHosts()
    {
        var pending = Assert.Single(Model.ReadPending(Json("""
            [{"id":"credp","kind":"credential","hosts":["safe.example","bad host\u202e"],
               "proposal":{"slug":"proposed","kind":"http"}}]
            """))!);
        Assert.Equal("proposed", pending.Slug);
        Assert.Equal("proposed", pending.Get("Name"));
        Assert.Empty(pending.Hosts);
        var notice = Assert.Single(new Notices().Compare(new(), Ready() with { Pending = [pending] }, Now));
        Assert.DoesNotContain("safe.example", notice.Body);
        Assert.Contains("Check where it would be sent", notice.Body);
    }

    [Fact]
    public void UnsafeIdsAreNeverOffered()
    {
        Assert.Empty(Model.ReadPending(Json("""
            [{"id":"bad id; rm -rf"},{"id":"../x"}]
            """))!);
        Assert.Empty(Model.ReadKeys(Json("""
            [{"slug":"a b"},{"slug":"--all"}]
            """))!);
        Assert.Empty(Model.ReadSessions(Json("""
            [{"id":"../x","state":"active"}]
            """), Now)!);
        Assert.False(Model.SafeId("-x"));
        Assert.False(Model.SafeId(".hidden"));
        Assert.Null(new VaultAction(ActionKind.StopKey, "--all").Arguments);
    }

    [Theory]
    [InlineData("""[{"methods":["GET"]}]""", "Agents can only read")]
    [InlineData("""[{"methods":["POST"],"approval":"on-write"}]""", "Agents ask you before every change")]
    [InlineData("""[{"methods":["POST"],"approval":"on-write"},{"methods":["POST"],"approval":"auto"}]""", "Agents can make changes without asking")]
    [InlineData("""[{"approval":"auto"}]""", "Agents can make changes without asking")]
    [InlineData("""[{"methods":["POST"],"approval":"unknown"}]""", "Access details unknown")]
    [InlineData("""[{"methods":["POST"],"approval":"first-use"}]""", "Agents ask you once, then make changes")]
    public void SessionModeNeverUnderstatesAccess(string grants, string mode)
    {
        var session = Assert.Single(Model.ReadSessions(Json("[{\"id\":\"s1\",\"state\":\"active\",\"creds\":" + grants + "}]"), Now)!);
        Assert.Equal(mode, session.Mode);
    }

    [Fact]
    public void AFailedReadIsNeverShownAsAnEmptyList()
    {
        var unread = Ready() with { Pending = null, Sessions = null, Keys = null };
        var rows = Menu.Rows(unread, Now).Select(row => row.Label).ToArray();
        Assert.Contains("Couldn't check what is waiting", rows);
        Assert.Contains("Couldn't read open sessions", rows);
        Assert.Contains("Couldn't read your keys", rows);
        Assert.Equal(TrayState.Waiting, unread.TrayState);
    }

    [Fact]
    public void UnreadSessionsAreNotEndedAndFailedRevocationRestoresNotices()
    {
        var notices = new Notices();
        var session = new Session("s1", "Testing", [], Now.AddHours(2), false, "");
        var open = Ready() with { Sessions = [session] };
        var unread = open with { Sessions = null };
        Assert.Empty(notices.Compare(open, unread, Now));
        Assert.Empty(notices.Compare(unread, Ready(), Now));
        notices.EndedByUser([session.Id]);
        notices.NotEnded([session.Id]);
        Assert.Equal("Session ended", Assert.Single(notices.Compare(open, Ready(), Now)).Title);
    }

    [Fact]
    public void OnlyNewlyWaitingItemsAreAnnouncedAndNoNoticeIncludesAgentTextOrIds()
    {
        var pending = Model.ReadPending(Json("""
            [{"id":"sr_internal_1","kind":"session","claim":"untrusted claim","agent_reason_untrusted":"untrusted reason",
              "headline":"untrusted headline","proposal":{"creds":["github"]}},
             {"id":"ap_internal_2","kind":"request","claim":"untrusted claim",
              "agent_reason_untrusted":"untrusted reason","headline":"POST /issues"}]
            """))!;
        var memo = new Notices();
        var initial = Ready() with { Pending = [pending[0]] };
        var both = initial with { Pending = pending };
        var first = Assert.Single(memo.Compare(new(), initial, Now));
        var second = Assert.Single(memo.Compare(initial, both, Now));
        Assert.StartsWith("An agent asks", first.Title);
        Assert.Equal("An agent's change is waiting for you", second.Title);
        Assert.Empty(memo.Compare(both, both, Now));
        foreach (var text in new[] { first.Title, first.Body, second.Title, second.Body })
        {
            Assert.DoesNotContain("untrusted", text);
            Assert.DoesNotContain("internal", text);
        }
    }

    [Fact]
    public void ExistingLockExpiredSessionAndExistingKeyProblemAreNotNews()
    {
        var snapshot = Ready() with
        {
            Status = new("0.4.0", true),
            Sessions = [new("expired", "Expired", [], Now.AddSeconds(-1), false, "")],
            Keys = [new("failed-key", "Other service", Health.Problem, false, false)]
        };
        Assert.Empty(new Notices().Compare(new(), snapshot, Now));
    }

    [Fact]
    public void KeyChecksReportSkippedLimitedAndNoCheckedKeys()
    {
        var data = Json("""
            {"results":[{"slug":"unsupported","rule":"no_probe"},{"slug":"limited","error":"AV_QUOTA_EXCEEDED"},
                        {"slug":"--all","ok":true}]}
            """);
        var report = new VaultAction(ActionKind.TestKeys).Success(Ready(), data);
        Assert.StartsWith("No key could be checked.", report);
        Assert.Contains("No automatic check exists for: unsupported.", report);
        Assert.Contains("Not checked this time (the vault limits how often): limited.", report);
        Assert.DoesNotContain("--all", report);
    }

    [Fact]
    public void LockedStoppedAndUnreachableMenusOfferTheRightActions()
    {
        var snapshot = Ready() with { Status = new("0.4.0", true), Keys = [new("stopped", "GitHub", Health.Ok, true, false)] };
        var actions = AllActions(Menu.Rows(snapshot, Now)).Select(action => action.Kind).ToArray();
        Assert.Contains(ActionKind.Unlock, actions);
        Assert.DoesNotContain(ActionKind.Lock, actions);
        Assert.Contains(ActionKind.ReleaseKey, actions);
        Assert.DoesNotContain(ActionKind.StopKey, actions);
        Assert.DoesNotContain(ActionKind.TestKey, actions);
        var down = new Snapshot(Reach.Down) { Reason = "The daemon is stopped." };
        Assert.Contains(Menu.Rows(down, Now), item => item.Label == down.Reason);
        Assert.Equal(new[] { ActionKind.Settings, ActionKind.Refresh, ActionKind.Quit },
            AllActions(Menu.Utilities).Select(action => action.Kind));
    }

    private static IEnumerable<VaultAction> AllActions(IEnumerable<MenuRow> rows) => rows.SelectMany(row =>
        row.Action is { } action ? new[] { action } : AllActions(row.Children ?? []));

    [Theory]
    [InlineData(ActionKind.Review, "sr_1", "#approvals/sr_1")]
    [InlineData(ActionKind.AddKey, null, "#credentials")]
    [InlineData(ActionKind.ReplaceKey, "key", "#credentials")]
    [InlineData(ActionKind.ReleaseKey, "key", "#containment")]
    [InlineData(ActionKind.StartSession, null, "#sessions/new")]
    [InlineData(ActionKind.OpenVault, null, "")]
    [InlineData(ActionKind.Unlock, null, "#settings")]
    public void WebRoutes(ActionKind kind, string? value, string route) =>
        Assert.Equal(route, new VaultAction(kind, value).WebRoute);

    [Fact]
    public void TimesReadNaturally()
    {
        Assert.Equal("ends in 5m", Model.Until(Now.AddMinutes(5), Now));
        Assert.Equal("ends in 3h 12m", Model.Until(Now.AddMinutes(192), Now));
        Assert.Equal("just now", Model.Ago(Now.AddSeconds(-10), Now));
        Assert.Equal("7 min ago", Model.Ago(Now.AddMinutes(-7), Now));
        Assert.Equal("1 key", Model.Count(1, "key"));
        Assert.Equal("3 keys", Model.Count(3, "key"));
    }

    [Fact]
    public async Task LongLinesAreSkippedNotHeld()
    {
        var multibyte = string.Concat(Enumerable.Repeat("🙂", StreamLines.Limit / 4));
        using var reader = new StringReader("first\r\n" + new string('x', StreamLines.Limit + 1) +
            "\nnext\n" + multibyte + "x\n" + multibyte + "\nlast");
        var lines = new List<string?>();
        await foreach (var line in StreamLines.Read(reader)) lines.Add(line);
        Assert.Equal(new string?[] { "first", null, "next", null, multibyte, "last" }, lines);
    }

    [Theory]
    [InlineData(false, 24, 8, 20)]
    [InlineData(true, 56, 20, 52)]
    public void ListenerTableRejectsForeignOwnersAndTruncatedRows(bool ipv6, int stride, int portOffset, int processOffset)
    {
        var bytes = new byte[4 + stride * 2];
        BinaryPrimitives.WriteInt32LittleEndian(bytes, 2);
        BinaryPrimitives.WriteUInt16BigEndian(bytes.AsSpan(4 + portOffset), 7412);
        BinaryPrimitives.WriteInt32LittleEndian(bytes.AsSpan(4 + processOffset), 23);
        var found = false;
        Assert.True(ListenerTable.Check(bytes, ipv6, 7412, 23, ref found));
        Assert.True(found);
        BinaryPrimitives.WriteUInt16BigEndian(bytes.AsSpan(4 + stride + portOffset), 7412);
        BinaryPrimitives.WriteInt32LittleEndian(bytes.AsSpan(4 + stride + processOffset), 24);
        Assert.False(ListenerTable.Check(bytes, ipv6, 7412, 23, ref found));
        Assert.False(ListenerTable.Check(bytes.AsSpan(0, bytes.Length - 1), ipv6, 7412, 23, ref found));
    }

    [Fact]
    public void LabelsStripSeparatorsAndErrorMessagesUseTheFirstCleanLine()
    {
        Assert.Equal("abcd", Model.Clean("a\u2028b\u2029c\u2060d", 20));
        var reply = Cli.ReadReply("""{"ok":false,"error":{"message":"The vault is \u202elocked\nsecond line"}}""");
        Assert.Equal("The vault is locked", reply.Error);
    }
}
