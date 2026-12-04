// The kinds of source the Sources page knows how to show and set up. The
// daemon decides everything a source does; an entry here only says how to
// show one of that kind, and holds its settings form. A new kind of source
// is a new entry. No JS source: new with sources
// (docs/design/1password-source.md).

import { cleanLine } from '../../lib/text.js'
import { Card } from '../ui/Card.jsx'
import { KeyValue } from '../ui/KeyValue.jsx'
import { OnePasswordForm } from './OnePasswordForm.jsx'

function OnePasswordHelp() {
  return (
    <Card eyebrow="1Password" title="How items become credentials">
      <p className="mb-3 text-sm text-muted">
        Everything comes from the item&apos;s own fields. Its title only names the credential; it never decides where a key may go.
      </p>
      <KeyValue
        mono={false}
        rows={[
          ['the key', 'the credential field, else the password'],
          ['where it goes', 'the hostname field, else the website: a known service, or a plain host'],
          ['name', 'from the title when first added, then fixed'],
        ]}
      />
      <p className="mt-3 text-sm text-muted">
        A new key rotates the credential in place, and sessions keep working. A credential that is already here with the
        same name, host and key is taken over. A change of kind, host or scheme is never made on its own.
      </p>
    </Card>
  )
}

/**
 * Each kind: its `label`, a one-line `summary`, its settings `Form`, the
 * source's `name` and kind-specific `details` for its card, the button and
 * title for new settings, the `cli` line that sets one up, and its `Help`.
 */
export const SOURCE_KINDS = [
  {
    kind: '1password',
    label: '1Password',
    summary: 'One 1Password vault, read with a read-only service account.',
    Form: OnePasswordForm,
    name: (s) => cleanLine(s?.vault_name) || 'the vault',
    details: (s) => [['vault id', cleanLine(s.vault_id)], ['op', cleanLine(s.op_path)]],
    newSettings: 'New token',
    newSettingsTitle: 'Give the 1Password source a new token',
    cli: (cli) => `${cli} source add 1password --vault agent-vault`,
    Help: OnePasswordHelp,
  },
]

/**
 * The entry for a kind. A kind this page doesn't know (from a newer daemon)
 * is still shown, plainly, with no settings form.
 */
export function sourceKind(kind) {
  return SOURCE_KINDS.find((k) => k.kind === kind) ?? {
    kind,
    label: cleanLine(kind) || 'unknown',
    name: (s) => cleanLine(s?.id) || 'a source',
    details: () => [],
  }
}
