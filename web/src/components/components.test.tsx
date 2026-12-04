import { fireEvent, render, screen } from '@testing-library/react'
import { useState } from 'react'
import { describe, expect, it } from 'vitest'
import { setPrefs } from '../lib/prefs'
import { diffRows } from './diff'
import { parseJSON } from './jsoneditor'
import { SchemaForm, validate, type JSONSchema } from './schemaform'
import { Field } from './form'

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
