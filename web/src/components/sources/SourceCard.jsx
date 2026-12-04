import { useState } from 'react'
import { ArrowPathIcon } from '@heroicons/react/16/solid'
import { useApi } from '../../hooks/useApi.js'
import { useToast } from '../../hooks/useToast.js'
import { ago, plural, stamp } from '../../lib/format.js'
import { cleanLine, cleanText } from '../../lib/text.js'
import { Button } from '../ui/Button.jsx'
import { Card } from '../ui/Card.jsx'
import { ConfirmDialog } from '../ui/ConfirmDialog.jsx'
import { KeyValue } from '../ui/KeyValue.jsx'
import { Notice } from '../ui/Notice.jsx'
import { UntrustedText } from '../ui/UntrustedText.jsx'
import { sourceKind } from './kinds.jsx'
import { lastSyncLine, madeSlugs, syncToast } from './sourceText.js'

const when = (iso) => (iso ? `${stamp(iso)} (${ago(iso)})` : 'never')

/**
 * A source as the daemon describes it: never its token. Its kind says how to
 * name it and what else to show. Removing it needs no signature, as revoking
 * a session does: it only narrows, and the credentials it made stay as
 * ordinary credentials. Syncing now needs none either: it does only what the
 * owner agreed to when adding the source.
 */
export function SourceCard({ source, sync, onNewSettings, onRemoved, onSynced }) {
  const api = useApi()
  const toast = useToast()
  const [confirming, setConfirming] = useState(false)
  const [busy, setBusy] = useState(false)
  const [syncing, setSyncing] = useState(false)
  const k = sourceKind(source.kind)
  const made = madeSlugs(source)
  const waiting = Array.isArray(sync?.last?.needs_you) ? sync.last.needs_you : []
  const failed = Array.isArray(sync?.last?.results) ? sync.last.results.filter((r) => r.outcome === 'failed') : []
  const item = `the ${k.label} item`

  const remove = async () => {
    setBusy(true)
    try {
      await api.post('sources/remove', {})
      toast(`Removed the ${k.label} source. Its credentials stay.`, { tone: 'ok' })
      setConfirming(false)
      onRemoved?.()
    } catch (e) {
      toast(e?.message || String(e), { tone: 'crit' })
    } finally {
      setBusy(false)
    }
  }

  const syncNow = async () => {
    setSyncing(true)
    try {
      const synced = await api.post('sources/sync', {})
      const anyFailed = (synced?.results || []).some((r) => r.outcome === 'failed')
      toast(`Synced: ${syncToast(synced)}`, { tone: anyFailed ? 'warn' : 'ok' })
      onSynced?.()
    } catch (e) {
      toast(e?.message || String(e), { tone: 'crit' })
    } finally {
      setSyncing(false)
    }
  }

  const rows = [
    ...k.details(source),
    ['token set', when(source.token_set_at)],
    ['last read', when(source.last_checked_at)],
    ['made', made.length ? made.join(', ') : 'nothing yet'],
    ['sync', `every ${sync?.every_minutes ?? 15} minutes`],
    ['last sync', sync?.last ? `${stamp(sync.last.at)}: ${lastSyncLine(sync.last)}` : 'not yet'],
  ]

  return (
    <Card
      eyebrow={k.label}
      title={k.name(source)}
      footer={(
        <div className="flex flex-wrap gap-2">
          <Button size="sm" variant="primary" icon={ArrowPathIcon} loading={syncing} onClick={syncNow}>Sync now</Button>
          {k.Form && <Button size="sm" onClick={onNewSettings}>{k.newSettings}</Button>}
          <Button size="sm" variant="danger" onClick={() => setConfirming(true)}>Remove</Button>
        </div>
      )}
    >
      <KeyValue rows={rows} />
      {waiting.length > 0 && (
        <Notice tone="warn" title={`${plural(waiting.length, 'item')} need${waiting.length === 1 ? 's' : ''} you`} className="mt-4">
          <p className="mb-2">A sync never changes where a key goes. Fix these in {k.label}, or remove the credential so it is added again.</p>
          <ul className="space-y-1">
            {waiting.map((r) => (
              <li key={r.item_id}>
                {r.slug ? <span className="font-mono">{cleanLine(r.slug)}</span> : <UntrustedText text={r.title} source={item} />}{' '}
                <UntrustedText text={r.detail} source={item} />
              </li>
            ))}
          </ul>
        </Notice>
      )}
      {failed.length > 0 && (
        <Notice tone="crit" title={`${plural(failed.length, 'item')} failed in the last sync`} className="mt-4">
          <ul className="space-y-1">
            {failed.map((r) => (
              <li key={r.item_id || r.slug}>
                <span className="font-mono">{cleanLine(r.slug)}</span>{' '}
                <span className="text-muted">{cleanText(r.detail)}</span>
              </li>
            ))}
          </ul>
        </Notice>
      )}
      <ConfirmDialog
        open={confirming}
        title={`Remove the ${k.label} source?`}
        body="agent-vault forgets its token and stops reading it. The credentials it made stay, as ordinary credentials, and keep working."
        confirmLabel="Remove"
        danger
        busy={busy}
        onConfirm={remove}
        onCancel={() => setConfirming(false)}
      />
    </Card>
  )
}
