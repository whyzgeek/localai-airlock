import { atom, read, update } from 'claude-code'
import type { EngineInterface, Register } from 'claude-code'

import type { Finding, SessionDetail } from '../types'

const PANE = 'airlock'
const HOSTS = ['api.anthropic.com']
const LABELS = [
  ['Send as-is', 'allow'],
  ['Mask', 'mask'],
  ['Block', 'block'],
] as const
// One-key shortcuts while the pane has the keyboard (Ctrl+X Tab, a click, or /airlock).
const ALL_HOTKEYS = { allow: 'a', mask: 'm', block: 'b' } as const
const RULE = '─'.repeat(24)

const snapshot = atom({ plugin: 'airlock', key: 'snapshot' } as const, null)
const down = atom({ plugin: 'airlock', key: 'down' } as const, false)
const seenUp = atom({ plugin: 'airlock', key: 'seenUp' } as const, false)
const showDecided = atom({ plugin: 'airlock', key: 'showDecided' } as const, false)

const OUTCOME = { allow: 'sent as-is', mask: 'masked', block: 'blocked' } as const
const BY = { user: 'by you', timeout: 'on timeout' } as const

/** Adds the session tag to engine requests bound for the configured hosts. */
export function tagHeaders(url: string, headers: Record<string, string>, session: string): Record<string, string> {
  let host = ''
  try {
    host = new URL(url).hostname.toLowerCase()
  } catch {
    return headers
  }
  return HOSTS.includes(host) ? { ...headers, 'x-airlock-session': session } : headers
}

const pending = (detail: SessionDetail | null): Finding[] =>
  (detail?.findings ?? []).filter(f => f.decision === null)

const latest = (f: Finding) => f.sources[f.sources.length - 1]

const sourceLine = (f: Finding): string => {
  const s = f.sources[f.sources.length - 1]
  if (!s) return ''
  return [s.kind.replace('_', ' '), s.tool, s.tool_input].filter(Boolean).join(' · ')
}

type State = { enabled: boolean; session: string; base: string; token: string; opened: boolean; toasted: Set<string> }

// Module state starts over on every reload, as register and session.start run again.
const S: State = { enabled: false, session: '', base: 'http://127.0.0.1:8446', token: '', opened: false, toasted: new Set() }

async function poll($: EngineInterface): Promise<void> {
  try {
    const r = await $.http.fetch(`${S.base}/api/v1/sessions/${encodeURIComponent(S.session)}`, {
      headers: { 'X-Airlock-Token': S.token },
      timeoutMs: 3000,
    })
    const detail: SessionDetail | null = r.status === 200 ? JSON.parse(r.text) : null
    await update($, snapshot, () => detail)
    await update($, down, () => false)
    await update($, seenUp, () => true)
    const waiting = pending(detail)
    $.ui.status(waiting.length ? `airlock: ${waiting.length} held` : undefined)
    for (const f of waiting) {
      if (!S.toasted.has(f.key)) {
        S.toasted.add(f.key)
        $.ui.toast(`airlock is holding a request: ${f.rule}`)
      }
    }
    if (waiting.length && !S.opened) {
      S.opened = true
      void $.ui.open({ id: PANE, title: 'airlock' })
    }
    if (!waiting.length) S.opened = false
  } catch {
    await update($, down, () => true)
    if (await read($, seenUp)) $.ui.status('airlock unavailable')
  }
}

async function decide($: EngineInterface, body: unknown): Promise<void> {
  try {
    await $.http.fetch(`${S.base}/api/v1/sessions/${encodeURIComponent(S.session)}/decisions`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Airlock-Client': '1', 'X-Airlock-Token': S.token },
      body: JSON.stringify(body),
      timeoutMs: 3000,
    })
  } finally {
    await poll($)
  }
}

export const register: Register = on => {
  on('session.start', async ($, e, next) => {
    S.enabled = (await $.env.get('AIRLOCK_SESSION')) === '1'
    if (!S.enabled) return next(e)
    S.token = (await $.env.get('AIRLOCK_CONTROL_TOKEN')) ?? ''
    const port = await $.env.get('AIRLOCK_CONTROL_PORT')
    if (port && /^\d+$/.test(port)) S.base = `http://127.0.0.1:${port}`
    S.session = await $.session.id()
    await $.command.register({ name: 'airlock', description: 'Show requests airlock is holding' })
    $.clock.every(1000, () => poll($))
    return next(e)
  })

  on('command.run', { command: 'airlock' }, async $ => {
    await $.ui.open({ id: PANE, title: 'airlock', focus: true })
    return { text: 'airlock pane opened (Esc returns to the prompt).' }
  })

  on('http.fetch', async ($, e, next) => {
    if (!S.enabled || next.origin.plugin !== 'engine' || !S.session) return next(e)
    try {
      const headers = tagHeaders(e.url, { ...((e.init?.headers as Record<string, string>) ?? {}) }, S.session)
      return await next({ ...e, init: { ...e.init, headers } })
    } catch {
      return next(e)
    }
  })

  on('ui.render', { component: 'AbovePrompt' }, async ($, e, next) => {
    if (!S.enabled) return next(e)
    const { Box, Button, Text } = $.ui.resolve(e)
    if ((await read($, down)) && (await read($, seenUp))) {
      return (
        <Box gap="sm">
          <Text color="error">airlock unavailable: requests will fail until it is back</Text>
        </Box>
      )
    }
    const waiting = pending(await read($, snapshot))
    if (!waiting.length) return next(e)
    const n = waiting.length
    return (
      <Box gap="sm">
        <Text color="warning">⚠ {n} {n === 1 ? 'item' : 'items'} held for review</Text>
        <Button key="band-open" label="Review" onPress={() => $.ui.open({ id: PANE, title: 'airlock', focus: true })} />
      </Box>
    )
  })

  on('ui.render', { component: 'Pane', requestId: PANE }, async ($, e) => {
    const { Box, Button, Text } = $.ui.resolve(e)
    if ((await read($, down)) && (await read($, seenUp))) {
      return <Text color="error">airlock unavailable</Text>
    }
    const detail = await read($, snapshot)
    const findings = detail?.findings ?? []
    if (!findings.length) return <Text dimColor>Nothing held in this session.</Text>
    const waiting = pending(detail)
    const decided = findings.filter(f => f.decision !== null)
    const expanded = await read($, showDecided)

    return (
      <Box flexDirection="column" gap="sm">
        {waiting.length > 0 ? (
          <Box flexDirection="column" gap="sm">
            <Text bold>
              Needs your decision · {waiting.length} {waiting.length === 1 ? 'item' : 'items'}
            </Text>
            {waiting.length > 1 && (
              <Box gap="sm">
                <Text>For all {waiting.length} items:</Text>
                {LABELS.map(([label, d]) => (
                  <Button
                    key={`all-${d}`}
                    label={label}
                    hotkey={ALL_HOTKEYS[d]}
                    onPress={() => decide($, { decisions: Object.fromEntries(waiting.map(f => [f.key, d])) })}
                  />
                ))}
              </Box>
            )}
            {waiting.map((f, i) => (
              <Box key={`f-${f.key}`} flexDirection="column">
                <Text dimColor>{RULE}</Text>
                <Text>
                  {waiting.length > 1 ? `${i + 1}. ` : ''}
                  <Text bold>{f.rule}</Text> <Text mono>{f.value}</Text>
                </Text>
                {f.sources.length > 0 && <Text dimColor>from: {sourceLine(f)}</Text>}
                {latest(f) && (
                  <Text mono dimColor>
                    …{latest(f)?.before}[{f.value}]{latest(f)?.after}…
                  </Text>
                )}
                <Text dimColor>
                  If you don't decide: {f.on_timeout} in {Math.ceil(f.seconds_left)} s · {f.agents.length === 1 ? 'agent' : 'agents'}: {f.agents.join(', ')}
                </Text>
                <Box gap="sm">
                  {LABELS.map(([label, d]) => (
                    <Button
                      key={`${f.key}-${d}`}
                      label={label}
                      hotkey={waiting.length === 1 ? ALL_HOTKEYS[d] : undefined}
                      onPress={() => decide($, { decisions: { [f.key]: d } })}
                    />
                  ))}
                </Box>
              </Box>
            ))}
          </Box>
        ) : (
          <Text dimColor>Nothing is waiting for your decision.</Text>
        )}
        {decided.length > 0 && (
          <Box flexDirection="column">
            <Text dimColor>{RULE}</Text>
            <Box gap="sm">
              <Text dimColor>Decided this session ({decided.length})</Text>
              <Button
                key="decided-toggle"
                label={expanded ? 'Hide' : 'Show'}
                hotkey="d"
                onPress={() => update($, showDecided, v => !v)}
              />
            </Box>
            {expanded &&
              decided.map(f => (
                <Box key={`d-${f.key}`} gap="sm">
                  <Text dimColor>
                    {f.rule} {f.value} → {OUTCOME[f.decision!]} ({BY[f.decided_by ?? 'user']})
                  </Text>
                  {LABELS.filter(([, d]) => d !== f.decision).map(([label, d]) => (
                    <Button key={`${f.key}-${d}`} label={label} plain dimColor onPress={() => decide($, { decisions: { [f.key]: d } })} />
                  ))}
                </Box>
              ))}
          </Box>
        )}
      </Box>
    )
  })
}
