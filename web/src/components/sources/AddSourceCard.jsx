import { useState } from 'react'
import { useApi } from '../../hooks/useApi.js'
import { useToast } from '../../hooks/useToast.js'
import { cleanLine } from '../../lib/text.js'
import { Card } from '../ui/Card.jsx'
import { Field } from '../ui/Field.jsx'
import { Select } from '../ui/Select.jsx'
import { SOURCE_KINDS, sourceKind } from './kinds.jsx'
import { syncToast } from './sourceText.js'

/**
 * Add a source of one of `kinds`, or, given `source`, give it new settings.
 * This card picks the kind and runs the first sync once the source is saved;
 * the kind's own form holds its fields and asks for the signature. `setup`
 * is what the daemon found for each kind (GET /v1/sources), and `onRecheck`
 * reads it again.
 */
export function AddSourceCard({ kinds = SOURCE_KINDS, source = null, setup = null, onRecheck, onAdded, onCancel }) {
  const api = useApi()
  const toast = useToast()
  const [kind, setKind] = useState(source?.kind ?? kinds[0]?.kind)
  const k = sourceKind(kind)

  const saved = async (added) => {
    const name = k.name(added)
    // The first sync now, so the credentials are there at once.
    try {
      const synced = await api.post('sources/sync', {})
      const failed = (synced?.results || []).some((r) => r.outcome === 'failed')
      toast(`Reading from ${name}: ${syncToast(synced)}`, { tone: failed ? 'warn' : 'ok' })
    } catch (e) {
      toast(`Added ${name}, but the first sync failed: ${cleanLine(e?.message || String(e))}`, { tone: 'warn' })
    }
    onAdded?.()
  }

  const Form = k.Form
  return (
    <Card
      title={source ? k.newSettingsTitle : 'Add a source'}
      description={source ? undefined : 'Where your keys already live. Once it is added, the daemon reads it on its own.'}
    >
      {!source && (
        <div className="mb-4 grid gap-4 sm:grid-cols-2">
          <Field label="Kind" hint={k.summary}>
            <Select value={kind} onChange={setKind} options={kinds.map((x) => ({ value: x.kind, label: x.label }))} />
          </Field>
        </div>
      )}
      {Form && <Form key={kind} source={source} setup={setup?.[kind] ?? null} onRecheck={onRecheck} onSaved={saved} onCancel={onCancel} />}
    </Card>
  )
}
