import { describe, expect, it, vi } from 'vitest'
import { act, configure, fireEvent, screen, waitFor, within } from '@testing-library/react'
import { fakeServer, renderWith } from '../test/harness.jsx'
import { CHALLENGE, Enrolled, callsTo, challengeOf } from './fixtures.pages-a.jsx'
import { Sources } from './Sources.jsx'

// Whole pages over a fake server: generous when the machine is busy.
vi.setConfig({ testTimeout: 30000 })
configure({ asyncUtilTimeout: 5000 })

const click = async (el) => { await act(async () => { fireEvent.click(el) }) }
const type = (el, value) => fireEvent.change(el, { target: { value } })
const enrolled = (server) => waitFor(() => expect(callsTo(server, 'GET', 'presence/state').length).toBeGreaterThan(0))

/** Not a real token: the shape only. */
const TOKEN = 'ops_FAKEPAGETOKENnotreal0011223344'
const SOURCE = {
  id: 'src_1', kind: '1password', vault_id: 'vaultid01', vault_name: 'agent-vault', op_path: '/usr/bin/op',
  created_at: '2026-11-30T10:00:00.000Z', token_set_at: '2026-11-30T10:00:00.000Z',
  last_checked_at: '2026-11-30T11:00:00.000Z', items: { old1: { cred_id: 'cred_1', slug: 'old-key', version: 3 } },
}
const SYNCED = {
  at: '2026-11-30T11:00:00.000Z', trigger: 'now',
  results: [
    { item_id: 'add1', slug: 'lab-ha', outcome: 'added', detail: '' },
    { item_id: 'rep1', slug: 'ha', outcome: 'adopted', detail: '' },
  ],
  needs_you: [{ item_id: 'rep2', title: 'Loose key', slug: '', detail: 'no hostname or URL' }],
}
const listed = (sources, last = null) => ({ sources, sync: { every_minutes: 15, last } })
const INSTALL = {
  how: 'Install it for the whole machine, from an elevated PowerShell:',
  command: 'winget install AgileBits.1Password.CLI --scope machine',
  url: 'https://www.1password.dev/cli/get-started',
}

function routes(over = {}) {
  return {
    'GET presence/state': { enrolled: true, rpId: 'localhost' },
    'POST presence/challenge': CHALLENGE,
    'GET sources': listed([SOURCE], SYNCED),
    ...over,
  }
}

describe('Sources', () => {
  it('no source: the form signs source.add over the token digest, the token goes only to the daemon, and it syncs at once', async () => {
    let added = false
    const server = fakeServer(routes({
      'GET sources': () => (added ? listed([SOURCE], SYNCED) : listed([])),
      'POST sources': () => { added = true; return SOURCE },
      'POST sources/sync': SYNCED,
    }))
    renderWith(<Enrolled><Sources /></Enrolled>, { server })
    expect(await screen.findByRole('heading', { name: 'Add a source' })).toBeTruthy()
    // 1Password is the one kind today, so it is already picked.
    expect(screen.getByText('One 1Password vault, read with a read-only service account.')).toBeTruthy()
    await enrolled(server)
    type(screen.getByPlaceholderText('agent-vault'), 'agent-vault')
    type(screen.getByPlaceholderText('full path to op'), '/usr/bin/op')
    type(screen.getByLabelText('Service-account token'), TOKEN)
    await click(screen.getByRole('button', { name: 'Add source' }))

    const op = await challengeOf(server)
    expect(op).toEqual({ op: 'source.add', kind: '1password', vault: 'agent-vault', op_path: '/usr/bin/op', value_sha256: op.value_sha256 })
    expect(op.value_sha256).toMatch(/^[0-9a-f]{64}$/)
    await waitFor(() => expect(callsTo(server, 'POST', 'sources')).toHaveLength(1))
    const sent = callsTo(server, 'POST', 'sources')[0].body
    expect(sent.value).toBe(TOKEN)
    expect(sent.presence).toBeTruthy()
    // The token is in that one body and nowhere else.
    const elsewhere = server.calls.filter((c) => !(c.method === 'POST' && c.path === 'sources'))
    expect(JSON.stringify(elsewhere)).not.toContain(TOKEN)
    // The first sync runs at once, with no second confirmation.
    await waitFor(() => expect(callsTo(server, 'POST', 'sources/sync')).toHaveLength(1))
    expect(callsTo(server, 'POST', 'presence/challenge')).toHaveLength(1)
    expect(await screen.findByText('Reading from agent-vault: 1 added, 1 adopted; 1 needs you')).toBeTruthy()
    expect(await screen.findByText('old-key')).toBeTruthy()
  })

  it('a first sync that fails says so, and the source is still added', async () => {
    let added = false
    const server = fakeServer(routes({
      'GET sources': () => (added ? listed([SOURCE]) : listed([])),
      'POST sources': () => { added = true; return SOURCE },
      'POST sources/sync': { __status: 502, body: { error: 'op took longer than 30s' } },
    }))
    renderWith(<Enrolled><Sources /></Enrolled>, { server })
    await screen.findByRole('heading', { name: 'Add a source' })
    await enrolled(server)
    type(screen.getByPlaceholderText('agent-vault'), 'agent-vault')
    type(screen.getByPlaceholderText('full path to op'), '/usr/bin/op')
    type(screen.getByLabelText('Service-account token'), TOKEN)
    await click(screen.getByRole('button', { name: 'Add source' }))
    expect(await screen.findByText(/Added agent-vault, but the first sync failed: .*30s/)).toBeTruthy()
    expect(await screen.findByRole('heading', { name: 'agent-vault' })).toBeTruthy()
  })

  it('the source shows its last sync and what needs you, and syncs now without a signature', async () => {
    const server = fakeServer(routes({ 'POST sources/sync': { ...SYNCED, results: [] } }))
    renderWith(<Enrolled><Sources /></Enrolled>, { server })
    expect(await screen.findByRole('heading', { name: 'agent-vault' })).toBeTruthy()
    expect(screen.getByText('/usr/bin/op')).toBeTruthy()
    expect(screen.getByText('every 15 minutes')).toBeTruthy()
    // Every kind is set up, so there is nothing to add.
    expect(screen.queryByRole('heading', { name: 'Add a source' })).toBeNull()
    expect(screen.getByText(/1 added, 1 adopted; 1 needs you/)).toBeTruthy()
    expect(screen.getByText('1 item needs you')).toBeTruthy()
    expect(screen.getByText('no hostname or URL')).toBeTruthy()
    // What a 1Password item says is never shown as the page's own words.
    expect(screen.getByText('Loose key').closest('[data-untrusted]')).toBeTruthy()
    expect(screen.getByText('no hostname or URL').closest('[data-untrusted]')).toBeTruthy()
    await click(screen.getByRole('button', { name: 'Sync now' }))
    await waitFor(() => expect(callsTo(server, 'POST', 'sources/sync')).toHaveLength(1))
    expect(callsTo(server, 'POST', 'presence/challenge')).toHaveLength(0)
    expect(await screen.findByText('Synced: everything was already in step; 1 needs you')).toBeTruthy()
  })

  it('says which items failed in the last sync, and why', async () => {
    const failed = { item_id: 'f1', slug: 'stripe', outcome: 'failed', detail: 'could not read it: op took longer than 30s' }
    const server = fakeServer(routes({ 'GET sources': listed([SOURCE], { ...SYNCED, results: [failed], needs_you: [] }) }))
    renderWith(<Enrolled><Sources /></Enrolled>, { server })
    expect(await screen.findByText('1 item failed in the last sync')).toBeTruthy()
    expect(screen.getByText('stripe')).toBeTruthy()
    expect(screen.getByText('could not read it: op took longer than 30s')).toBeTruthy()
  })

  it('a token that is not a service-account token is refused before anything is signed', async () => {
    const server = fakeServer(routes({ 'GET sources': listed([]) }))
    renderWith(<Enrolled><Sources /></Enrolled>, { server })
    await screen.findByRole('heading', { name: 'Add a source' })
    type(screen.getByPlaceholderText('agent-vault'), 'agent-vault')
    type(screen.getByPlaceholderText('full path to op'), '/usr/bin/op')
    type(screen.getByLabelText('Service-account token'), 'hunter2')
    await click(screen.getByRole('button', { name: 'Add source' }))
    expect(await screen.findByText(/not a 1Password service-account token/)).toBeTruthy()
    expect(callsTo(server, 'POST', 'presence/challenge')).toHaveLength(0)
    expect(callsTo(server, 'POST', 'sources')).toHaveLength(0)
  })

  it('Remove asks first, needs no signature, and says the credentials stay', async () => {
    let removed = false
    const server = fakeServer(routes({
      'GET sources': () => listed(removed ? [] : [SOURCE]),
      'POST sources/remove': () => { removed = true; return { removed: true } },
    }))
    renderWith(<Enrolled><Sources /></Enrolled>, { server })
    await click(await screen.findByRole('button', { name: 'Remove' }))
    const dialog = await screen.findByRole('dialog')
    expect(dialog.textContent).toContain('The credentials it made stay')
    await click(within(dialog).getByRole('button', { name: 'Remove' }))
    await waitFor(() => expect(callsTo(server, 'POST', 'sources/remove')).toHaveLength(1))
    expect(callsTo(server, 'POST', 'presence/challenge')).toHaveLength(0)
    expect(await screen.findByRole('heading', { name: 'Add a source' })).toBeTruthy()
  })

  it('a source of a kind this page does not know still shows, with its sync and Remove', async () => {
    const other = { id: 'src_2', kind: 'otherkind', token_set_at: '2026-11-30T10:00:00.000Z', items: {} }
    const server = fakeServer(routes({ 'GET sources': listed([other], SYNCED) }))
    renderWith(<Enrolled><Sources /></Enrolled>, { server })
    expect(await screen.findByRole('heading', { name: 'src_2' })).toBeTruthy()
    expect(screen.getByText('otherkind')).toBeTruthy()
    expect(screen.getByText(/1 added, 1 adopted; 1 needs you/)).toBeTruthy()
    expect(screen.getByRole('button', { name: 'Remove' })).toBeTruthy()
    // No settings form for a kind it doesn't know, and 1Password can still be added.
    expect(screen.queryByRole('button', { name: 'New token' })).toBeNull()
    expect(screen.getByRole('heading', { name: 'Add a source' })).toBeTruthy()
  })

  it('the op the daemon found is filled in, and signed as the path it will run', async () => {
    const server = fakeServer(routes({
      'GET sources': { ...listed([]), setup: { '1password': { op: { path: '/usr/bin/op', problem: null, install: INSTALL } } } },
      'POST sources': SOURCE,
      'POST sources/sync': SYNCED,
    }))
    renderWith(<Enrolled><Sources /></Enrolled>, { server })
    const path = await screen.findByPlaceholderText('full path to op')
    expect(path.value).toBe('/usr/bin/op')
    expect(screen.getByText(/Found where 1Password installs it/)).toBeTruthy()
    expect(screen.queryByText('The 1Password CLI (op) is not installed.')).toBeNull()
    await enrolled(server)
    type(screen.getByPlaceholderText('agent-vault'), 'agent-vault')
    type(screen.getByLabelText('Service-account token'), TOKEN)
    await click(screen.getByRole('button', { name: 'Add source' }))
    expect((await challengeOf(server)).op_path).toBe('/usr/bin/op')
  })

  it('no op: says how to install it, and Check again picks it up once it is there', async () => {
    let installed = false
    const op = () => (installed
      ? { path: '/usr/bin/op', problem: null, install: INSTALL }
      : { path: null, problem: null, install: INSTALL })
    const server = fakeServer(routes({ 'GET sources': () => ({ ...listed([]), setup: { '1password': { op: op() } } }) }))
    renderWith(<Enrolled><Sources /></Enrolled>, { server })
    expect(await screen.findByText('The 1Password CLI (op) is not installed.')).toBeTruthy()
    expect(screen.getByText(INSTALL.how)).toBeTruthy()
    expect(screen.getByText(INSTALL.command)).toBeTruthy()
    expect(screen.getByText(INSTALL.url)).toBeTruthy()
    expect(screen.getByPlaceholderText('full path to op').value).toBe('')
    installed = true
    await click(screen.getByRole('button', { name: 'Check again' }))
    await waitFor(() => expect(screen.getByPlaceholderText('full path to op').value).toBe('/usr/bin/op'))
    expect(screen.queryByText('The 1Password CLI (op) is not installed.')).toBeNull()
  })

  it('an op the daemon refuses is not filled in, and says why', async () => {
    const problem = 'refusing to run /usr/local/bin/op: its group or other users may write to it'
    const server = fakeServer(routes({
      'GET sources': { ...listed([]), setup: { '1password': { op: { path: null, problem, install: INSTALL } } } },
    }))
    renderWith(<Enrolled><Sources /></Enrolled>, { server })
    expect(await screen.findByText('The 1Password CLI (op) that is installed can’t be used.')).toBeTruthy()
    expect(screen.getByText(problem)).toBeTruthy()
    expect(screen.getByPlaceholderText('full path to op').value).toBe('')
  })

  it('the command line card uses the server\'s cli name', async () => {
    const server = fakeServer(routes())
    renderWith(<Enrolled><Sources /></Enrolled>, { server, vault: { context: { cli: 'av' } } })
    expect(await screen.findByText('av source add 1password --vault agent-vault')).toBeTruthy()
  })
})
