import { describe, expect, it } from 'vitest'
import { lastSyncLine, madeSlugs, syncToast } from './sourceText.js'

describe('source text', () => {
  it('says what a sync did', () => {
    const synced = { results: [{ outcome: 'added' }, { outcome: 'added' }, { outcome: 'updated' }], needs_you: [{}] }
    expect(syncToast(synced)).toBe('2 added, 1 updated; 1 needs you')
    expect(syncToast({ results: [], needs_you: [] })).toBe('everything was already in step')
    expect(lastSyncLine(null)).toBe('not yet')
    expect(lastSyncLine({ error: 'op took longer than 30s' })).toBe('failed: op took longer than 30s')
  })

  it('names made credentials without controls or bidi', () => {
    expect(madeSlugs({ items: { x: { slug: 'zed' }, y: { slug: `alpha${String.fromCharCode(0x202e)}` } } })).toEqual(['alpha', 'zed'])
    expect(madeSlugs(null)).toEqual([])
  })
})
