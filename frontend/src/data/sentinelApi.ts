
const API_BASE = (
  import.meta.env.VITE_SENTINEL_API_BASE ||
  'http://127.0.0.1:8300/api'
).replace(/\/$/, '')

const SIMULATION_API_BASE = (
  import.meta.env.VITE_SENTINEL_SIMULATION_API_BASE ||
  'http://127.0.0.1:8301/api'
).replace(/\/$/, '')

export interface SentinelEvent {
  seq: number
  ts: string
  agent: string
  tool: string
  decision: string
  reason: string
  executed: boolean
  approved: boolean | null
  is_error: boolean
  flag: string | null
}

export interface SentinelSummary {
  total_events: number
  decisions: {
    ALLOW: number
    BLOCK: number
    STEP_UP: number
    MONITOR: number
  }
  agents: {
    agent: string
    events: number
  }[]
  recent_events: SentinelEvent[]
}

export interface SentinelAgent {
  agent: string
  total: number
  allowed: number
  blocked: number
  step_up: number
  errors: number
}

export interface SentinelEventsResponse {
  count: number
  events: SentinelEvent[]
}

async function fetchJSON<T>(endpoint: string): Promise<T> {
  const response = await fetch(`${API_BASE}${endpoint}`, {
    headers: { Accept: 'application/json' },
    cache: 'no-store',
  })

  if (!response.ok) {
    throw new Error(`Sentinel API error: ${response.status}`)
  }

  return response.json() as Promise<T>
}

export function fetchSummary() {
  return fetchJSON<SentinelSummary>('/summary')
}

export function fetchEvents(limit = 500) {
  return fetchJSON<SentinelEventsResponse>(
    `/events?limit=${limit}`
  )
}

export function fetchAgents() {
  return fetchJSON<{ agents: SentinelAgent[] }>('/agents')
}

export function checkAPI() {
  return fetchJSON<{ ok: boolean; service: string }>('/health')
}

export interface SimulationResponse {
  ok: boolean
  scenario: string
  title: string
  expected_decision: string
  actual_decision: string
  result_text: string
  event: {
    seq: number
    ts: string
    agent: string
    tool: string
    decision: string
    reason: string
    executed: boolean
    is_error: boolean
  }
}

export async function runSimulation(
  scenario: string
): Promise<SimulationResponse> {
  const response = await fetch(`${SIMULATION_API_BASE}/simulate`, {
    method: 'POST',
    headers: {
      Accept: 'application/json',
      'Content-Type': 'application/json',
    },
    body: JSON.stringify({ scenario }),
    cache: 'no-store',
  })

  if (!response.ok) {
    const detail = await response.json().catch(() => null)
    throw new Error(
      detail?.error || `Simulation API error: ${response.status}`
    )
  }

  return response.json() as Promise<SimulationResponse>
}
