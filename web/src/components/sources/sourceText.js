// The Sources page's words, kept apart from the JSX so they can be tested on
// their own. What a sync did is the daemon's to say; this only puts it in
// words. No JS source: new with 1Password sources
// (docs/design/1password-source.md).

import { cleanLine } from '../../lib/text.js'

/** The slugs the source made, from its record. */
export function madeSlugs(source) {
  return Object.values(source?.items || {})
    .map((i) => cleanLine(i?.slug))
    .filter(Boolean)
    .sort()
}

/** "2 added, 1 adopted; 1 needs you", or that nothing needed changing. */
export function syncToast(synced) {
  const results = Array.isArray(synced?.results) ? synced.results : []
  const by = {}
  for (const r of results) by[r.outcome] = (by[r.outcome] || 0) + 1
  const parts = ['added', 'updated', 'adopted', 'unchanged', 'failed'].filter((k) => by[k]).map((k) => `${by[k]} ${k}`)
  const waiting = Array.isArray(synced?.needs_you) ? synced.needs_you.length : 0
  const done = parts.length ? parts.join(', ') : 'everything was already in step'
  return waiting ? `${done}; ${waiting} need${waiting === 1 ? 's' : ''} you` : done
}

/** When the last sync ran and what it did, for the source card. */
export function lastSyncLine(last) {
  if (!last) return 'not yet'
  if (last.error) return `failed: ${cleanLine(last.error)}`
  return syncToast(last)
}
