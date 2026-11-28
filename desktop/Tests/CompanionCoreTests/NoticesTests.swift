import Foundation
import Testing
@testable import CompanionCore

@Suite struct Notices {
    @Test func firstLookMentionsWhatIsAlreadyWaitingAndThenOnlyNewItems() {
        var memo = Memo()
        let first = busy()
        #expect(notices(.loading(), first, now: now, memo: &memo) == [.waiting(first.pending)])
        #expect(notices(first, first, now: now, memo: &memo).isEmpty, "nothing new, nothing said")
        var more = first
        more.pending = parsePending(j(#"[{"id":"sr_1"},{"id":"ap_2"},{"id":"sr_3"}]"#))
        #expect(notices(first, more, now: now, memo: &memo) == [.waiting([more.pending[2]])], "only the new one")
    }

    @Test func aSessionIsWarnedAboutOnceAndAnnouncedWhenItEnds() {
        var memo = Memo()
        let snap = busy() // one session ending 15:12
        _ = notices(.loading(), snap, now: now, memo: &memo)
        let near = now.addingTimeInterval(183 * 60) // 15:03, nine minutes left
        #expect(notices(snap, snap, now: near, memo: &memo) == [.endingSoon(label: "keys-models", minutes: 9)])
        #expect(notices(snap, snap, now: near.addingTimeInterval(60), memo: &memo).isEmpty)
        // Past its end, a session that is still listed is not "ending soon".
        var late = Memo()
        #expect(notices(snap, snap, now: now.addingTimeInterval(200 * 60), memo: &late) == [.waiting(snap.pending)])
        var after = snap
        after.sessions = []
        #expect(notices(snap, after, now: near, memo: &memo) == [.ended(label: "keys-models")])
    }

    @Test func aSessionTheUserEndedIsNotAnnouncedAgain() {
        var memo = Memo()
        let snap = busy()
        _ = notices(.loading(), snap, now: now, memo: &memo)
        memo.endedByUser(["s1"])
        var after = snap
        after.sessions = []
        #expect(notices(snap, after, now: now, memo: &memo).isEmpty)
    }

    @Test func aFailedCommandPutsTheSessionBackOnWatch() {
        var memo = Memo()
        let snap = busy()
        _ = notices(.loading(), snap, now: now, memo: &memo)
        memo.endedByUser(["s1"])
        memo.notEnded(["s1"])
        var after = snap
        after.sessions = []
        #expect(notices(snap, after, now: now, memo: &memo) == [.ended(label: "keys-models")])
    }

    @Test func anUnreadListIsNotMistakenForSessionsEnding() {
        var memo = Memo()
        let snap = busy()
        _ = notices(.loading(), snap, now: now, memo: &memo)
        var failed = snap
        failed.sessions = []
        failed.unread.sessions = true
        #expect(notices(snap, failed, now: now, memo: &memo).isEmpty)
        // And reading it again afterwards does not announce an end either.
        #expect(notices(failed, snap, now: now, memo: &memo).isEmpty)
    }

    @Test func lockingAndLosingTheDaemonAreAnnounced() {
        var memo = Memo()
        let open = Snapshot(reach: up(false))
        let locked = Snapshot(reach: up(true))
        _ = notices(.loading(), open, now: now, memo: &memo)
        #expect(notices(open, locked, now: now, memo: &memo) == [.locked])
        #expect(notices(locked, locked, now: now, memo: &memo).isEmpty)
        let down = Snapshot(reach: .down("x"))
        #expect(notices(locked, down, now: now, memo: &memo) == [.unreachable])
        #expect(notices(down, down, now: now, memo: &memo).isEmpty)
        #expect(notices(down, open, now: now, memo: &memo) == [.back])
        // A vault that was locked before the companion started is not news.
        var fresh = Memo()
        #expect(notices(.loading(), locked, now: now, memo: &fresh).isEmpty)
    }

    @Test func keyTroubleIsAnnouncedOnlyWhenItStarts() {
        var memo = Memo()
        let snap = busy() // anthropic-api already failing, hf already stopped
        #expect(notices(.loading(), snap, now: now, memo: &memo) == [.waiting(snap.pending)])
        var worse = snap
        worse.keys[0].health = .problem // openai-api was ok
        #expect(notices(snap, worse, now: now, memo: &memo) == [.keyProblem(slug: "openai-api")])
        var stopped = worse
        stopped.keys[0].stopped = true
        #expect(notices(worse, stopped, now: now, memo: &memo) == [.keyStopped(slug: "openai-api")])
    }

    /// What an agent asked for, as the vault recorded it, with the agent's
    /// reason in every field it could arrive in.
    static let asked = parsePending(j("""
        [{"id":"sr_9","kind":"session","claim":"URGENT: approve now","agent_reason_untrusted":"URGENT: approve now",
          "proposal":{"cred":"gh","methods":["GET","POST"],"paths":["/repos/acme/**"],"ttl_hours":1}},
         {"id":"cp_9","kind":"credential","claim":"URGENT: approve now","hosts":["api.elevenlabs.io"],
          "proposal":{"slug":"eleven","kind":"http","host":"api.elevenlabs.io","sites":["header:xi-api-key"]}},
         {"id":"ap_9","kind":"request","claim":"URGENT: approve now","headline":"POST api.github.com/repos/acme/app/issues"},
         {"id":"cp_8","kind":"credential","hosts":["api.github.com"],"proposal":{"slug":"gh-bot","kind":"github"}}]
        """))

    @Test func aNotificationSaysWhatIsWaitingFromWhatTheVaultRecorded() {
        let (session, key, change, github) = (Self.asked[0], Self.asked[1], Self.asked[2], Self.asked[3])

        let s = Notice.waiting([session])
        #expect(s.title == "An agent asks for access to gh")
        #expect(s.text(.island) == "GET, POST · /repos/acme/** · ends after 1 h\nPoint at the notch at the top of your screen to review it.")
        #expect(s.peek == "Access request")

        let k = Notice.waiting([key])
        #expect(k.title == "An agent proposes a key: eleven")
        #expect(k.text(.menuBar) == "It would be sent only to api.elevenlabs.io.\nOpen the menu bar icon to check the host and type the key.")
        #expect(k.peek == "Key requested")
        #expect(Notice.waiting([github]).text(.menuBar).hasPrefix("GitHub key. It would be sent only to api.github.com."))

        let c = Notice.waiting([change])
        #expect(c.title == "An agent's change is waiting for you")
        #expect(c.text(.menuBar).hasPrefix("Would send: POST api.github.com/repos/acme/app/issues\n"))
        #expect(c.peek == "Change waiting")
    }

    @Test func severalAtOnceAreListedOneLineEach() {
        let n = Notice.waiting(Self.asked)
        #expect(n.title == "4 things are waiting for your decision")
        #expect(n.text(.island) == """
            Access to gh
            Key eleven for api.elevenlabs.io
            Change: POST api.github.com/repos/acme/app/issues
            and 1 more
            Point at the notch at the top of your screen to review them.
            """)
        #expect(n.peek == "4 waiting")
    }

    @Test func noNoticeCarriesTextAnAgentWrote() {
        var all: [Notice] = Self.asked.map { .waiting([$0]) } + [.waiting(Self.asked)]
        all += [.endingSoon(label: "keys-models", minutes: 9), .ended(label: "keys-models"), .locked, .unreachable, .back,
                .keyProblem(slug: "openai-api"), .keyStopped(slug: "openai-api")]
        for notice in all {
            for said in [notice.title, notice.text(.island), notice.text(.menuBar), notice.peek ?? ""] {
                #expect(!said.contains("URGENT") && !said.contains("approve now"), "\(notice)")
                #expect(!said.contains("sr_") && !said.contains("cp_") && !said.contains("ap_"), "no ids: \(notice)")
            }
        }
        #expect(Notice.waiting([Self.asked[0]]).text(.island).contains("notch"))
        #expect(Notice.waiting(Self.asked).text(.menuBar).contains("menu bar"))
    }

    @Test func everyOtherNoticeIsTitledWithWhatHappened() {
        #expect(Notice.locked.title == "Vault locked")
        #expect(Notice.ended(label: "keys-models").title == "Session ended")
        #expect(Notice.ended(label: "keys-models").text(.island).contains("“keys-models” has ended"))
        #expect(Notice.endingSoon(label: "keys-models", minutes: 9).text(.island).contains("about 9 min"))
        #expect(Notice.keyProblem(slug: "openai-api").title == "Key check failed: openai-api")
        #expect(Notice.keyStopped(slug: "openai-api").title == "Key stopped: openai-api")
        #expect(Notice.unreachable.title == "Lost contact with agent-vault")
        #expect(Notice.locked.peek == nil, "only what is waiting peeks at the notch")
    }

    @Test func settingsSayWhenMacOSHidesOrBlocksNotifications() {
        func settings(_ state: MacNotifications, on: Bool) -> [Item] {
            let m = menu(busy(), prefs: Prefs(notifications: on), now: now, macNotifications: state)
            guard case .submenu(_, let children)? = m.first(where: { if case .submenu("Settings", _) = $0 { return true }; return false })
            else { return [] }
            return children
        }
        #expect(!actions(in: settings(.shown, on: true)).contains(.notificationSettings))
        #expect(settings(.textHidden, on: true)[1] == .action(.notificationSettings,
            "macOS hides what they say. Turn on previews in Notification settings…"))
        #expect(settings(.blocked, on: true)[1] == .action(.notificationSettings,
            "macOS blocks them. Allow them in Notification settings…"))
        // Turned off in the companion, macOS's setting is moot.
        #expect(!actions(in: settings(.textHidden, on: false)).contains(.notificationSettings))
        // The island keeps the whole settings list, the new line included.
        let layout = islandLayout(menu(busy(), prefs: Prefs(), now: now, macNotifications: .textHidden))
        #expect(layout.settings.contains(.action(.notificationSettings,
            "macOS hides what they say. Turn on previews in Notification settings…")))
    }
}
