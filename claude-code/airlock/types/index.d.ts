export type Source = {
  kind: string
  tool: string | null
  tool_input: string | null
  message_index: number | null
  before: string
  after: string
}

export type Finding = {
  key: string
  rule: string
  value: string
  on_timeout: 'allow' | 'mask' | 'block'
  hits: number
  agents: string[]
  sources: Source[]
  decision: 'allow' | 'mask' | 'block' | null
  decided_by: 'user' | 'timeout' | null
  seconds_left: number
}

export type SessionDetail = { session: string; held: number; findings: Finding[] }

declare module 'claude-code' {
  interface PluginState {
    airlock: { snapshot: SessionDetail | null; down: boolean; seenUp: boolean; showDecided: boolean }
  }
}
