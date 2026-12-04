import { useEffect, useState } from 'react'
import { useApi } from '../../hooks/useApi.js'
import { usePresence } from '../../hooks/usePresence.js'
import { cleanLine } from '../../lib/text.js'
import { Button } from '../ui/Button.jsx'
import { CodeBlock } from '../ui/CodeBlock.jsx'
import { Field } from '../ui/Field.jsx'
import { GatedButton } from '../ui/GatedButton.jsx'
import { Input } from '../ui/Input.jsx'
import { Notice } from '../ui/Notice.jsx'

/**
 * No `op` where 1Password installs it, or one the daemon refuses: why, and
 * how to install it for the whole machine, from the daemon (it knows the
 * system). Installing needs an administrator, so it is the owner's step.
 */
function InstallOp({ op, onRecheck }) {
  const install = op.install ?? {}
  const command = cleanLine(install.command ?? '')
  const url = cleanLine(install.url ?? '')
  return (
    <Notice
      tone="warn"
      className="sm:col-span-2"
      title={op.problem ? 'The 1Password CLI (op) that is installed can’t be used.' : 'The 1Password CLI (op) is not installed.'}
      actions={onRecheck && <Button size="sm" onClick={onRecheck}>Check again</Button>}
    >
      {op.problem && <p className="mb-2 break-words">{cleanLine(op.problem)}</p>}
      {install.how && <p className="mb-2">{cleanLine(install.how)}</p>}
      {command && <CodeBlock code={command} label="Copy the install command" className="mb-2" />}
      {url && <p className="break-words">1Password&apos;s guide: <CodeBlock inline code={url} /></p>}
      <p className="mt-2">Then check again, or give the full path to an op installed elsewhere.</p>
    </Notice>
  )
}

/**
 * The 1Password source's settings: which vault, which `op`, and the
 * service-account token. The token is write-only, as a credential's value
 * is: it stays in this form until it is sent, goes straight to the daemon,
 * is bound into the signature by its digest (source.add, value_sha256), and
 * is cleared after it is stored and when the form goes away. The daemon asks
 * for a fresh signature every time: this decides who can feed keys into the
 * vault, and that the source then syncs without asking again.
 */
export function OnePasswordForm({ source = null, setup = null, onRecheck, onSaved, onCancel }) {
  const api = useApi()
  const presence = usePresence()
  // The `op` the daemon found where 1Password's installers put it, and that
  // passed its check; else how to install one (GET /v1/sources, setup).
  const found = cleanLine(setup?.op?.path ?? '')
  const [vault, setVault] = useState(source ? cleanLine(source.vault_name) : '')
  const [opPath, setOpPath] = useState(source ? cleanLine(source.op_path) : found)
  const [token, setToken] = useState('')
  useEffect(() => () => setToken(''), [])
  // Installed while the form was open, then Check again.
  useEffect(() => { if (found) setOpPath((p) => p || found) }, [found])

  const body = () => ({ kind: '1password', vault: vault.trim(), op_path: opPath.trim(), value: token.trim() })
  const operation = () => {
    const b = body()
    if (!b.vault || !b.op_path || !b.value) throw new Error('The vault, the path to op and the token are all required')
    if (!b.value.startsWith('ops_')) throw new Error('That is not a 1Password service-account token: they start ops_')
    return presence.operationFor('source.add', b)
  }

  return (
    <>
      <p className="mb-4 text-sm text-muted">
        Use a 1Password service account that can only read one vault made for agent-vault. The token goes straight to the
        daemon and is never sent back to this page.
      </p>
      <div className="grid gap-4 sm:grid-cols-2">
        <Field label="1Password vault" hint="Its name, as 1Password shows it.">
          <Input mono placeholder="agent-vault" autoComplete="off" value={vault} onChange={(e) => setVault(e.target.value)} />
        </Field>
        <Field
          label="The 1Password CLI (op)"
          hint={found && opPath.trim() === found
            ? 'Found where 1Password installs it, and it passes the daemon’s check. It is checked again before every run.'
            : 'Installed for the whole machine. The daemon checks who owns it and who can change it before every run.'}
        >
          <Input mono placeholder="full path to op" autoComplete="off" value={opPath} onChange={(e) => setOpPath(e.target.value)} />
        </Field>
        {!source && !found && setup?.op && <InstallOp op={setup.op} onRecheck={onRecheck} />}
        <Field label="Service-account token" className="sm:col-span-2">
          <Input
            type="password"
            mono
            autoComplete="new-password"
            placeholder="ops_…  it is not echoed and never returned"
            value={token}
            onChange={(e) => setToken(e.target.value)}
          />
        </Field>
        <p className="text-sm text-muted sm:col-span-2">
          Every 15 minutes, new items are added, edited keys are applied, and credentials already here under the same name
          and with the same key are taken over, with no step from you. Anyone who can change items in that 1Password vault can do the same.
          Changes to where a key goes wait for you.
        </p>
      </div>
      <div className="mt-4 flex flex-wrap gap-2">
        <GatedButton
          variant="primary"
          label={`read credentials from the 1Password vault ${vault.trim()} and keep them in step`}
          operation={operation}
          send={(proof) => api.post('sources', { ...body(), presence: proof })}
          onDone={async (added) => {
            setToken('')
            await onSaved?.(added)
          }}
        >
          {source ? 'Save the new token' : 'Add source'}
        </GatedButton>
        {onCancel && <Button onClick={() => { setToken(''); onCancel() }}>Cancel</Button>}
      </div>
    </>
  )
}
