import { expect, mock, test } from 'claude-code/testing'

import { tagHeaders } from './register'

const DETAIL = {
  session: 'sess-1',
  held: 2,
  findings: [
    {
      key: 'k1', rule: 'alpha', value: 'FAKE-ALPHA-SECRET-1234', on_timeout: 'mask', hits: 1,
      agents: ['main'], decision: null, decided_by: null, seconds_left: 120,
      sources: [{ kind: 'tool_result', tool: 'Bash', tool_input: '{"command":"cat notes.txt"}',
                  message_index: 1, before: 'line ', after: ' end' }],
    },
    {
      key: 'k2', rule: 'beta', value: 'FAKE-2', on_timeout: 'block', hits: 1,
      agents: ['main'], decision: 'allow', decided_by: 'user', seconds_left: 0, sources: [],
    },
  ],
}

const TWO = {
  ...DETAIL,
  findings: [
    ...DETAIL.findings,
    { key: 'k3', rule: 'gamma', value: 'Fake Gamma Token', on_timeout: 'block', hits: 1, agents: ['subagent'],
      decision: null, decided_by: null, seconds_left: 200, sources: [] },
  ],
}

const PANE = {
  plugin: 'airlock', component: 'Pane', requestId: 'airlock',
  props: { title: 'airlock', isFocused: false, bodyColumns: 80, placement: 'dock',
           scroll: { offset: 0, bodyRows: 40 }, view: {} },
} as const

const BAND = {
  plugin: 'airlock', component: 'AbovePrompt',
  props: { hasSurvey: false, isCollapsed: false, isWorking: false, maxRows: 10, bodyColumns: 80,
           scroll: { offset: 0, bodyRows: 10 }, view: {} },
} as const

type Posted = { url: string; body: unknown; headers?: Record<string, string> }
let opens: any[] = []
let gets: any[] = []

function engine(on: any, opts: { airlock?: boolean; detail?: unknown; fail?: () => boolean } = {}) {
  const posted: Posted[] = []
  opens = []
  gets = []
  on('command.register', () => ({ value: { command: 'airlock' } }))
  on('ui.open', (_: any, e: any) => { opens.push(e); return { value: { isPlaced: true } } })
  on('ui.status', () => ({ value: {} }))
  on('ui.toast', () => ({ value: {} }))
  on('session.start', (_: any, e: any) => ({ cwd: e.cwd }))
  on('session.id', () => ({ value: 'sess-1' }))
  on('env.get', (_: any, e: any) => {
    if (opts.airlock === false) return { value: undefined }
    const vals: Record<string, string> = { AIRLOCK_SESSION: '1', AIRLOCK_CONTROL_TOKEN: 'tok-0123456789abcdef' }
    return { value: vals[e.name] }
  })
  on('http.fetch', (_: any, e: any) => {
    if (opts.fail?.()) throw new Error('connection refused')
    if (e.init?.method === 'POST') {
      posted.push({ url: e.url, body: JSON.parse(e.init.body), headers: e.init.headers })
      return { value: { status: 200, ok: true, headers: {}, text: '{"applied":1}' } }
    }
    gets.push(e)
    const detail = opts.detail === undefined ? DETAIL : opts.detail
    return detail === null
      ? { value: { status: 404, ok: false, headers: {}, text: '{"error":"not_found"}' } }
      : { value: { status: 200, ok: true, headers: {}, text: JSON.stringify(detail) } }
  })
  return posted
}

async function start($: any, on: any) {
  const clock = mock.clock(on)
  await $.session.start({ cwd: '/', surface: 'terminal', isInteractive: true })
  await clock.advance(1100)
  return clock
}

test('pane lists pending findings with full value', async ($, on) => {
  engine(on)
  await start($, on)
  const ui = await $.ui.mount({ ...PANE, surface: 'terminal' })
  expect((await ui.find({ type: 'Text', text: /FAKE-ALPHA-SECRET-1234/ }))?.text).toContain('FAKE-ALPHA-SECRET-1234')
  expect((await ui.find({ type: 'Text', text: /tool result · Bash/ }))?.text).toContain('cat notes.txt')
  expect((await ui.find({ type: 'Text', text: /If you don't decide: mask in 120 s/ }))?.text).toContain('agent: main')
  await ui.unmount()
})

test('send all posts the keys it showed', async ($, on) => {
  const posted = engine(on, { detail: TWO })
  await start($, on)
  const ui = await $.ui.mount({ ...PANE, surface: 'terminal' })
  await $.ui.press({ plugin: 'airlock', key: 'all-allow' })
  // the keys it showed, never {"all": ...}: an item arriving after the last poll must not be decided unseen
  expect(posted.map(p => [p.url, p.body])).toEqual([
    ['http://127.0.0.1:8446/api/v1/sessions/sess-1/decisions', { decisions: { k1: 'allow', k3: 'allow' } }],
  ])
  await ui.unmount()
})

test('per-item mask posts one key', async ($, on) => {
  const posted = engine(on)
  await start($, on)
  const ui = await $.ui.mount({ ...PANE, surface: 'terminal' })
  await $.ui.press({ plugin: 'airlock', key: 'k1-mask' })
  expect(posted[0]?.body).toEqual({ decisions: { k1: 'mask' } })
  await ui.unmount()
})

test('pane shows unavailable state', async ($, on) => {
  let failing = false
  engine(on, { fail: () => failing })
  const clock = await start($, on)
  failing = true
  await clock.advance(1100)
  const band = await $.ui.mount({ ...BAND, surface: 'terminal' })
  expect((await band.find({ type: 'Text', text: /airlock unavailable/ }))?.text).toContain('unavailable')
  await band.unmount()
})

test('silent when not an airlock session', async ($, on) => {
  on('ui.render', ($: any, e: any) => {
    const { Text } = $.ui.resolve(e)
    return <Text>engine</Text>
  })
  engine(on, { airlock: false })
  await start($, on)
  const band = await $.ui.mount({ ...BAND, surface: 'terminal' })
  expect((await band.find({ type: 'Text' }))?.text).toBe('engine')
  await band.unmount()
})

test('band hidden when nothing pending', async ($, on) => {
  on('ui.render', ($: any, e: any) => {
    const { Text } = $.ui.resolve(e)
    return <Text>engine</Text>
  })
  engine(on, { detail: null })
  await start($, on)
  const band = await $.ui.mount({ ...BAND, surface: 'terminal' })
  expect((await band.find({ type: 'Text' }))?.text).toBe('engine')
  await band.unmount()
})

test('band shows held count', async ($, on) => {
  engine(on)
  await start($, on)
  const band = await $.ui.mount({ ...BAND, surface: 'terminal' })
  expect((await band.find({ type: 'Text', text: /held/ }))?.text).toContain('1 item held')
  await band.unmount()
})

test('fetch hook tags only configured hosts', () => {
  expect(tagHeaders('https://api.anthropic.com/v1/messages', { a: 'b' }, 'sess-1'))
    .toEqual({ a: 'b', 'x-airlock-session': 'sess-1' })
  expect(tagHeaders('https://example.com/v1/messages', { a: 'b' }, 'sess-1')).toEqual({ a: 'b' })
})

test('decided items sit collapsed below the pending ones', async ($, on) => {
  engine(on)
  await start($, on)
  const ui = await $.ui.mount({ ...PANE, surface: 'terminal' })
  expect((await ui.find({ type: 'Text', text: /Needs your decision/ }))?.text).toContain('1 item')
  expect((await ui.find({ type: 'Text', text: /Decided this session/ }))?.text).toContain('(1)')
  expect(await ui.find({ type: 'Text', text: /FAKE-2/ })).toBeUndefined()
  await ui.unmount()
})

test('showing decided items lists them compactly and allows a change', async ($, on) => {
  const posted = engine(on)
  await start($, on)
  const ui = await $.ui.mount({ ...PANE, surface: 'terminal' })
  await $.ui.press({ plugin: 'airlock', key: 'decided-toggle' })
  expect((await ui.find({ type: 'Text', text: /FAKE-2/ }))?.text).toContain('→ sent as-is (by you)')
  await $.ui.press({ plugin: 'airlock', key: 'k2-mask' })
  expect(posted[0]?.body).toEqual({ decisions: { k2: 'mask' } })
  await ui.unmount()
})

test('says so when nothing is waiting', async ($, on) => {
  engine(on, { detail: { ...DETAIL, held: 0, findings: [DETAIL.findings[1]!] } })
  await start($, on)
  const ui = await $.ui.mount({ ...PANE, surface: 'terminal' })
  expect((await ui.find({ type: 'Text', text: /Nothing is waiting/ }))?.text).toBeDefined()
  expect(await ui.find({ type: 'Button', key: 'all-allow' } as any)).toBeUndefined()
  await ui.unmount()
})

test('show/hide is a bracketed button with hotkey d', async ($, on) => {
  engine(on)
  await start($, on)
  const ui = await $.ui.mount({ ...PANE, surface: 'terminal' })
  const toggle = await ui.find({ type: 'Button', key: 'decided-toggle' } as any)
  expect(toggle?.props.hotkey).toBe('d')
  expect(toggle?.props.plain).toBeUndefined()
  await ui.unmount()
})

test('decide-all buttons have hotkeys a, m and b', async ($, on) => {
  engine(on, { detail: TWO })
  await start($, on)
  const ui = await $.ui.mount({ ...PANE, surface: 'terminal' })
  const keys = []
  for (const d of ['allow', 'mask', 'block']) keys.push((await ui.find({ type: 'Button', key: `all-${d}` } as any))?.props.hotkey)
  expect(keys).toEqual(['a', 'm', 'b'])
  await ui.unmount()
})

test('/airlock opens the pane with the keyboard in it', async ($, on) => {
  on('command.run', () => ({ text: 'engine' }))
  engine(on)
  await start($, on)
  opens = []
  await $.command.run({ command: 'airlock', args: '', origin: { kind: 'composer' } } as any)
  expect(opens.at(-1)).toMatchObject({ id: 'airlock', focus: true })
})

test('band Review opens the pane with the keyboard in it', async ($, on) => {
  engine(on)
  await start($, on)
  opens = []
  const band = await $.ui.mount({ ...BAND, surface: 'terminal' })
  await $.ui.press({ plugin: 'airlock', key: 'band-open' })
  expect(opens.at(-1)).toMatchObject({ id: 'airlock', focus: true })
  await band.unmount()
})

test('opening by itself for a new item does not take the keyboard', async ($, on) => {
  engine(on)
  await start($, on)
  const auto = opens.find(o => o.id === 'airlock')
  expect(auto).toBeDefined()
  expect(auto.focus).toBeUndefined()
})

test('one pending item: no decide-all row, its own buttons carry a/m/b', async ($, on) => {
  engine(on)
  await start($, on)
  const ui = await $.ui.mount({ ...PANE, surface: 'terminal' })
  expect(await ui.find({ type: 'Button', key: 'all-allow' } as any)).toBeUndefined()
  expect(await ui.find({ type: 'Text', text: /For all/ })).toBeUndefined()
  expect((await ui.find({ type: 'Button', key: 'k1-allow' } as any))?.props.hotkey).toBe('a')
  expect((await ui.find({ type: 'Button', key: 'k1-block' } as any))?.props.hotkey).toBe('b')
  await ui.unmount()
})

test('two pending items: labelled decide-all row, numbered items without hotkeys', async ($, on) => {
  engine(on, { detail: TWO })
  await start($, on)
  const ui = await $.ui.mount({ ...PANE, surface: 'terminal' })
  expect((await ui.find({ type: 'Text', text: /For all/ }))?.text).toContain('For all 2 items')
  expect((await ui.find({ type: 'Text', text: /Needs your decision/ }))?.text).toContain('2 items')
  expect((await ui.find({ type: 'Text', text: /^2\./ }))?.text).toContain('gamma')
  expect((await ui.find({ type: 'Button', key: 'k1-allow' } as any))?.props.hotkey).toBeUndefined()
  await ui.unmount()
})

test('the pane does not show a count of held API calls', async ($, on) => {
  engine(on, { detail: TWO })
  await start($, on)
  const ui = await $.ui.mount({ ...PANE, surface: 'terminal' })
  expect(await ui.find({ type: 'Text', text: /requests/ })).toBeUndefined()
  await ui.unmount()
})

test('every call to airlock carries the access token', async ($, on) => {
  const posted = engine(on)
  await start($, on)
  const ui = await $.ui.mount({ ...PANE, surface: 'terminal' })
  await $.ui.press({ plugin: 'airlock', key: 'k1-mask' })
  expect(gets.length).toBeGreaterThan(0)
  for (const g of gets) expect(g.init?.headers?.['X-Airlock-Token']).toBe('tok-0123456789abcdef')
  expect(posted[0]?.headers?.['X-Airlock-Token']).toBe('tok-0123456789abcdef')
  await ui.unmount()
})
