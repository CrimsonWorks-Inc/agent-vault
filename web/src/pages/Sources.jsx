// Sources: keep credentials in step with a store the owner already keeps
// keys in, read by the daemon on its own. 1Password is the one kind today
// (components/sources/kinds.jsx). No JS source: new with sources
// (docs/design/1password-source.md, "Control API (daemon)").
//
// The page holds no logic of its own: the daemon reads each source and
// decides what a sync may change; the page shows what it did. No key reaches
// this page.

import { useCallback, useState } from 'react'
import { useApiQuery, useSlowCache } from '../hooks/useApi.js'
import { useVault } from '../hooks/useVault.js'
import { Button } from '../components/ui/Button.jsx'
import { Card } from '../components/ui/Card.jsx'
import { Notice } from '../components/ui/Notice.jsx'
import { PageHeader } from '../components/ui/PageHeader.jsx'
import { Skeleton } from '../components/ui/Skeleton.jsx'
import { Cmd } from '../components/docs/Prose.jsx'
import { AddSourceCard } from '../components/sources/AddSourceCard.jsx'
import { SourceCard } from '../components/sources/SourceCard.jsx'
import { SOURCE_KINDS } from '../components/sources/kinds.jsx'

/** The sources, the last sync, and what the daemon found to set each kind up. */
export async function loadSources(api) {
  const listed = await api.get('sources')
  return {
    sources: Array.isArray(listed?.sources) ? listed.sources : [],
    sync: listed?.sync ?? null,
    setup: listed?.setup ?? null,
  }
}

export function Sources() {
  const slow = useSlowCache()
  const vault = useVault()
  const cli = vault.context.cli
  const q = useApiQuery((a) => loadSources(a), [])
  // The id of the source getting new settings, if any.
  const [renewing, setRenewing] = useState(null)

  const changed = useCallback(() => { setRenewing(null); q.reload() }, [q])
  const synced = useCallback(() => { slow.clear(); q.reload(); vault.refresh() }, [q, slow, vault])
  // A first sync runs as a source is added, so it may have made credentials.
  const added = useCallback(() => { setRenewing(null); synced() }, [synced])
  const locked = vault.locked === true
  const sources = q.data?.sources ?? []
  // The daemon keeps one source of each kind, so offer only the kinds not set up yet.
  const addable = SOURCE_KINDS.filter((k) => !sources.some((s) => s.kind === k.kind))

  return (
    <>
      <PageHeader
        eyebrow="Vault"
        title="Sources"
        description="Keep credentials in step with a password manager you already use. The daemon reads it on its own, every 15 minutes, and adds, updates and takes over credentials. Changes to where a key goes wait for you, and no key ever reaches this page."
      />
      <div className="grid gap-4 lg:grid-cols-[minmax(0,2fr)_minmax(0,1fr)] lg:items-start">
        <div className="min-w-0 space-y-4">
          {locked && (
            <Notice tone="warn" title="The vault is locked.">
              A source&apos;s token is sealed with the vault, so no source can be read until it is unlocked.
            </Notice>
          )}
          {q.error && !q.data && (
            <Notice tone="crit" title="Could not read the sources." actions={<Button size="sm" onClick={q.reload}>Try again</Button>}>
              {q.error.message}
            </Notice>
          )}
          {q.data === undefined && q.loading && (
            <div role="status" aria-label="Loading the sources" className="space-y-3 rounded-card border border-line bg-surface p-5">
              <Skeleton className="w-1/3" /><Skeleton className="w-2/3" /><Skeleton className="w-1/2" />
            </div>
          )}
          {q.data && sources.map((s) => (renewing === s.id
            ? <AddSourceCard key={s.id} source={s} onAdded={added} onCancel={() => setRenewing(null)} />
            : (
              <SourceCard
                key={s.id}
                source={s}
                sync={q.data.sync}
                onNewSettings={() => setRenewing(s.id)}
                onRemoved={changed}
                onSynced={synced}
              />
            )))}
          {q.data && addable.length > 0 && <AddSourceCard kinds={addable} setup={q.data.setup} onRecheck={q.reload} onAdded={added} />}
        </div>
        <div className="min-w-0 space-y-4">
          {SOURCE_KINDS.map((k) => k.Help && <k.Help key={k.kind} />)}
          <Card eyebrow="Command line" title="The same, from a terminal">
            <Cmd code={SOURCE_KINDS.map((k) => k.cli(cli)).join('\n')} caption="Set one up. A token is read from the terminal, never the command line, and it syncs from then on." />
            <Cmd code={`${cli} source list\n${cli} source sync`} caption="What each did last, and what needs you; or sync now." />
          </Card>
        </div>
      </div>
    </>
  )
}
