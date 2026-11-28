import Foundation

// What deserves a notification, worked out by comparing two snapshots. Pure,
// like the model, so the rules are tested rather than watched.
//
// A notice says what happened: its title names the event, its body the facts
// the vault recorded (which key, which hosts, which methods and paths). Never
// the agent's stated reason: that is a claim, and a notification would make
// it look like the vault's own words.

public enum Notice: Equatable {
    /// What has started waiting since the last look.
    case waiting([Pending])
    case endingSoon(label: String, minutes: Int)
    case ended(label: String)
    case locked
    case unreachable
    case back
    case keyProblem(slug: String)
    case keyStopped(slug: String)

    /// The notification's title: what happened, in a few words.
    public var title: String {
        switch self {
        case .waiting(let items):
            return items.count == 1 ? waitingTitle(items[0]) : "\(items.count) things are waiting for your decision"
        case .endingSoon: return "Session ending soon"
        case .ended: return "Session ended"
        case .locked: return "Vault locked"
        case .unreachable: return "Lost contact with agent-vault"
        case .back: return "Back in contact with agent-vault"
        case .keyProblem(let slug): return "Key check failed: \(slug)"
        case .keyStopped(let slug): return "Key stopped: \(slug)"
        }
    }

    /// The notification's body: the details, then where to act on them.
    public func text(_ placement: Placement) -> String {
        let look = placement == .island
            ? "Point at the notch at the top of your screen"
            : "Open the menu bar icon"
        switch self {
        case .waiting(let items) where items.count == 1:
            let p = items[0]
            let how = p.kind == "credential" ? "to check the host and type the key" : "to review it"
            return [waitingDetail(p), "\(look) \(how)."].compactMap { $0 }.joined(separator: "\n")
        case .waiting(let items):
            var lines = items.prefix(3).map(waitingLine)
            if items.count > 3 { lines.append("and \(items.count - 3) more") }
            lines.append("\(look) to review them.")
            return lines.joined(separator: "\n")
        case .endingSoon(let label, let minutes):
            return "“\(label)” ends in about \(minutes) min. Agents using it lose access then."
        case .ended(let label):
            return "“\(label)” has ended. Agents can no longer use it."
        case .locked:
            return "Agents cannot use any key until you unlock it."
        // Only what the companion knows: it lost contact. Whether agents are
        // affected depends on why, which it cannot tell from here.
        case .unreachable:
            return "What the companion shows may be out of date. It keeps trying."
        case .back:
            return "What the companion shows is up to date again."
        case .keyProblem:
            return "It may have expired or been revoked."
        case .keyStopped:
            return "No agent can use it."
        }
    }

    /// The island's brief word for it at the notch, for what is waiting.
    public var peek: String? {
        guard case .waiting(let items) = self else { return nil }
        guard items.count == 1 else { return "\(items.count) waiting" }
        switch items[0].kind {
        case "session": return "Access request"
        case "credential": return "Key requested"
        case "request": return "Change waiting"
        default: return "Agent waiting"
        }
    }
}

private func fact(_ p: Pending, _ label: String) -> String? {
    p.facts.first(where: { $0.label == label })?.value
}

private func hostList(_ p: Pending) -> String? {
    p.hosts.isEmpty ? nil : cleanText(p.hosts.joined(separator: ", "), 80)
}

/// One item's title, when it is the only thing new.
func waitingTitle(_ p: Pending) -> String {
    switch p.kind {
    case "session":
        return fact(p, "Keys").map { "An agent asks for access to \($0)" } ?? "An agent asks for access"
    case "credential":
        return p.slug.map { "An agent proposes a key: \($0)" } ?? "An agent proposes a key"
    case "request":
        return "An agent's change is waiting for you"
    default:
        return "Something needs your decision"
    }
}

/// One item's details, as the vault recorded them.
func waitingDetail(_ p: Pending) -> String? {
    switch p.kind {
    case "session":
        let ends = fact(p, "Ends").map { $0.hasPrefix("never") ? "never ends" : "ends \($0)" }
        let bits = [fact(p, "Methods"), fact(p, "Paths"), ends].compactMap { $0 }
        return bits.isEmpty ? nil : bits.joined(separator: " · ")
    case "credential":
        let to = hostList(p).map { "It would be sent only to \($0)." }
            ?? "Check where it would be sent before you add it."
        // A provider's name says something; "another service" does not.
        let generic = keyKinds.first(where: { $0.kind == "http" })?.name
        if let service = fact(p, "Service"), service != generic { return "\(service) key. \(to)" }
        return to
    case "request":
        return fact(p, "Would send").map { "Would send: \($0)" }
    default:
        return nil
    }
}

/// One item in a list of several.
func waitingLine(_ p: Pending) -> String {
    switch p.kind {
    case "session":
        return fact(p, "Keys").map { "Access to \($0)" } ?? "Access request"
    case "credential":
        let name = p.slug.map { "Key \($0)" } ?? "A key"
        return hostList(p).map { "\(name) for \($0)" } ?? name
    case "request":
        return fact(p, "Would send").map { "Change: \(cleanText($0, 60))" } ?? "A change"
    default:
        return "Something else"
    }
}

/// What the companion remembers between refreshes so nothing is said twice.
public struct Memo {
    /// Pending ids already announced. `nil` until the first look.
    var seen: Set<String>?
    /// Sessions already given their "ending soon" warning.
    var warned: Set<String> = []
    /// Sessions the user just ended from the companion: their end needs no notice.
    var quiet: Set<String> = []

    public init() {}

    /// The user ended these themselves and was already told.
    public mutating func endedByUser<S: Sequence>(_ ids: S) where S.Element == String {
        quiet.formUnion(ids)
    }

    /// The command failed, so these sessions are still running after all.
    public mutating func notEnded(_ ids: [String]) {
        quiet.subtract(ids)
    }
}

public func notices(_ prev: Snapshot, _ next: Snapshot, now: Date, memo: inout Memo) -> [Notice] {
    var out: [Notice] = []
    let wasUp = prev.reach.isUp
    guard case .up(let status) = next.reach else {
        if wasUp && next.reach.isDown {
            out.append(.unreachable)
        }
        return out
    }
    if prev.reach.isDown {
        out.append(.back)
    }

    // Requests waiting. On the first look, mention whatever is already there.
    if !next.unread.pending {
        let ids = Set(next.pending.map(\.id))
        let fresh = next.pending.filter { !(memo.seen?.contains($0.id) ?? false) }
        memo.seen = ids
        if !fresh.isEmpty {
            out.append(.waiting(fresh))
        }
    }

    if case .up(let before) = prev.reach, !before.locked, status.locked {
        out.append(.locked)
    }

    if !next.unread.sessions {
        // Ended: there before, gone now. Only when both lists were really read.
        if wasUp && !prev.unread.sessions {
            for s in prev.sessions where next.session(s.id) == nil {
                if memo.quiet.remove(s.id) == nil {
                    out.append(.ended(label: s.label))
                }
            }
        }
        // Ending soon: once per session.
        for s in next.sessions {
            guard !s.infinite, let end = s.expiresAt else { continue }
            let left = end.timeIntervalSince(now)
            if left <= 0 { continue } // already over: the next refresh reports it as ended
            if left <= Double(endingSoonMinutes * 60) && memo.warned.insert(s.id).inserted {
                out.append(.endingSoon(label: s.label, minutes: max(1, (Int(left.rounded(.down)) + 59) / 60)))
            }
        }
        memo.warned = memo.warned.filter { next.session($0) != nil }
        memo.quiet = memo.quiet.filter { next.session($0) != nil }
    }

    // Keys: only changes seen while running. A key that was already failing
    // when the companion started is shown in the list, not announced.
    if wasUp && !prev.unread.keys && !next.unread.keys {
        for k in next.keys {
            guard let before = prev.keys.first(where: { $0.slug == k.slug }) else { continue }
            if !before.stopped && k.stopped {
                out.append(.keyStopped(slug: k.slug))
            } else if before.health == .ok && k.health == .problem {
                out.append(.keyProblem(slug: k.slug))
            }
        }
    }
    return out
}
