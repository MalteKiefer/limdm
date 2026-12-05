import { fireEvent, render, screen } from '@testing-library/react'
import { useState } from 'react'
import { describe, expect, it } from 'vitest'
import { loadCatalogs } from '../i18n/catalog'
import { setPrefs } from '../lib/prefs'
import { diffRows } from './diff'
import { parseJSON } from './jsoneditor'
import { SchemaForm, validate, type JSONSchema } from './schemaform'
import { Field } from './form'
import { RequestApp, requestTitle } from './requestapp'

setPrefs({ locale: 'en' })

const firewall: JSONSchema = {
  type: 'object',
  additionalProperties: false,
  required: ['enforce'],
  properties: {
    enforce: { type: 'boolean' },
    port: { type: 'integer', minimum: 1, maximum: 65535 },
    allow: { type: 'array', items: { type: 'string', pattern: '^\\d+/(tcp|udp)$', 'x-patternHint': 'port/protocol' } },
  },
}

describe('schema form validation', () => {
  it('maps errors to JSON pointers with readable messages', () => {
    const e = validate(firewall, { port: 0, allow: ['22/tcp', 'ssh'], extra: 1 })
    expect(e['/enforce']).toBe('Required')
    expect(e['/port']).toBe('At least 1')
    expect(e['/allow/1']).toBe('port/protocol')
  })
  it('passes a valid payload', () => {
    expect(validate(firewall, { enforce: true, allow: ['22/tcp'] })).toEqual({})
  })
})

describe('json editor', () => {
  it('names line and column of a syntax error', () => {
    const r = parseJSON('{\n  "a": 1,\n  "b": }')
    expect(r.ok).toBe(false)
    if (!r.ok) expect(r.line).toBe(3)
  })
})

describe('diff', () => {
  it('numbers old and new lines', () => {
    const rows = diffRows('a\nb\nc\n', 'a\nB\nc\n')
    expect(rows.map((r) => r.kind).join('')).toBe(' -+ ')
    expect(rows[2]).toEqual({ kind: '+', text: 'B', b: 2 })
  })
})

describe('field', () => {
  it('wires label, help and error for assistive technology', () => {
    render(
      <Field label="Name" help="Shown in lists" error="Must not be empty" required>
        {({ id, describedBy, invalid }) => <input id={id} aria-describedby={describedBy} aria-invalid={invalid} />}
      </Field>,
    )
    const input = screen.getByLabelText(/Name/)
    expect(input.getAttribute('aria-invalid')).toBe('true')
    const ids = input.getAttribute('aria-describedby')!.split(' ')
    expect(ids.map((i) => document.getElementById(i)?.textContent)).toEqual(['Shown in lists', ' Must not be empty'])
  })
})

describe('map editor', () => {
  it('keeps both rows while a key is typed equal to another', () => {
    const schema: JSONSchema = { type: 'object', properties: { labels: { type: 'object', additionalProperties: { type: 'string' } } } }
    let last: Record<string, unknown> = {}
    function Host() {
      const [v, setV] = useState<Record<string, unknown>>({ labels: { a: 'x', ab: 'y' } })
      const change = (n: Record<string, unknown>) => {
        last = n
        setV(n)
      }
      return <SchemaForm schema={schema} value={v} onChange={change} errors={{}} />
    }
    render(<Host />)
    const second = () => screen.getAllByRole('textbox')[2] as HTMLInputElement
    fireEvent.change(second(), { target: { value: 'a' } })
    expect(screen.getAllByText('Duplicate key')).toHaveLength(2)
    fireEvent.change(second(), { target: { value: 'ac' } })
    expect(last.labels).toEqual({ a: 'x', ac: 'y' })
  })
})

describe('layout of long content', () => {
  it('breaks long timeline titles and wraps card header actions', async () => {
    const { Timeline } = await import('./timeline')
    const { Card } = await import('./ui')
    const long = 'management tunnel limdm0: policy rule 42 (from all fwmark 0x1092 lookup 4242) removed'
    render(<Timeline label="events" items={[{ id: 1, at: 0, title: long }]} />)
    expect(screen.getByText(long).className).toContain('[overflow-wrap:anywhere]')
    expect(screen.getByText(long).className).toContain('min-w-0')
    render(<Card title="Peers" id="c" action={<button type="button">Create admin peer</button>}>x</Card>)
    expect(screen.getByRole('heading', { name: 'Peers' }).closest('header')?.className).toContain('flex-wrap')
  })
})

describe('request app', () => {
  const base = { id: 7, flatpak: 'org.test.App', remote: 'flathub', status: 'pending', meta_state: '', meta_name: '', meta_summary: '', meta_developer: '', meta_icon: false }
  it('shows Flathub data, flags the device name only when it differs', async () => {
    await loadCatalogs('config')
    const { container } = render(<RequestApp r={{ ...base, meta_state: 'found', meta_name: 'Real App', meta_developer: 'ACME', meta_summary: 'Does things', meta_icon: true }} name="Fake App" deviceId="d 1" />)
    expect(screen.getByText('Real App')).toBeTruthy()
    expect(screen.getByText('verified on Flathub')).toBeTruthy()
    expect(screen.getByText('by ACME')).toBeTruthy()
    expect(screen.getByText('name sent by the device: Fake App')).toBeTruthy()
    expect(container.querySelector('img')?.getAttribute('src')).toBe('/devices/d%201/requests/7/icon')
  })
  it('flags apps Flathub does not know and other remotes', () => {
    render(<RequestApp r={{ ...base, meta_state: 'not_found' }} name="Fake App" deviceId="d1" />)
    expect(screen.getByText('not found on Flathub')).toBeTruthy()
    // the device sent name is untrusted: the Flatpak ID is the title
    expect(screen.getByText('org.test.App')).toBeTruthy()
    expect(screen.queryByText('Fake App')).toBeNull()
    expect(screen.getByText('name sent by the device: Fake App')).toBeTruthy()
    render(<RequestApp r={{ ...base, remote: 'corp', meta_state: 'unchecked' }} name="Corp" deviceId="d1" />)
    expect(screen.getByText('not checked (corp)')).toBeTruthy()
  })
  it('never titles a request outside the catalog with the device sent name', () => {
    expect(requestTitle({ ...base, app: '', app_name: 'Firefox' })).toBe('org.test.App')
    expect(requestTitle({ ...base, meta_state: 'found', meta_name: 'Real App', app: '', app_name: 'Firefox' })).toBe('Real App')
    expect(requestTitle({ ...base, app: 'firefox', app_name: 'Firefox' })).toBe('Firefox')
  })
  it('shows the pending lookup and errors for open requests only', () => {
    render(<RequestApp r={base} name="A" deviceId="d1" />)
    expect(screen.getByText('Flathub lookup pending')).toBeTruthy()
    render(<RequestApp r={{ ...base, meta_state: 'error' }} name="B" deviceId="d1" />)
    expect(screen.getByText('Flathub not reachable, will retry')).toBeTruthy()
    render(<RequestApp r={{ ...base, status: 'approved' }} name="C" deviceId="d1" />)
    render(<RequestApp r={{ ...base, status: 'denied', meta_state: 'error' }} name="D" deviceId="d1" />)
    expect(screen.getAllByText('Flathub lookup pending')).toHaveLength(1)
    expect(screen.getAllByText('Flathub not reachable, will retry')).toHaveLength(1)
  })
})
