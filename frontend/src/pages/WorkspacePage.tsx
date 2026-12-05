 import { useMemo, useState } from 'react'
import type { ReactNode, ElementType } from 'react'
import {
  Activity, AlertTriangle, Ban, Bot, CheckCircle2,
  CircleDot, Clock3, Database, FileSearch, Filter,
  Fingerprint, Lock, Network, Play, RefreshCw, Search,
  Shield, ShieldAlert, ShieldCheck, SlidersHorizontal,
  Terminal, UserCheck, Users, Zap
} from 'lucide-react'

import { runSimulation } from '../data/sentinelApi'
import type { SentinelEvent, SentinelAgent, SimulationResponse } from '../data/sentinelApi'

type WorkspacePageProps = {
  page: string
  events: SentinelEvent[]
  agents: SentinelAgent[]
}

function formatAgent(agent: string) {
  return (agent || 'unknown')
    .replace(/[_-]/g, ' ')
    .replace(/\b\w/g, letter => letter.toUpperCase())
}

function formatTime(timestamp: string) {
  const date = new Date(timestamp)

  if (Number.isNaN(date.getTime())) return 'Unknown time'

  return date.toLocaleString()
}

const classForDecision = (value: string) => {
  const decision = value.toUpperCase()

  if (decision === 'ALLOW') return 'green'
  if (decision === 'BLOCK') return 'red'
  if (decision === 'STEP_UP' || decision === 'STEP-UP') return 'yellow'

  return 'cyan'
}

function Panel({ title, subtitle, children }: {
  title: string
  subtitle?: string
  children: ReactNode
}) {
  return (
    <section className="panel workspace-panel">
      <div className="panel-header">
        <div>
          <h3>{title}</h3>
          {subtitle && <p>{subtitle}</p>}
        </div>
      </div>
      {children}
    </section>
  )
}

function Stat({ label, value, icon: Icon, tone = 'cyan', source = 'DEMO' }: {
  label: string
  value: string
  icon: ElementType
  tone?: string
  source?: string
}) {
  return (
    <div className="metric-card">
      <div className="metric-top">
        <span className={`metric-icon ${tone}`}>
          <Icon size={19} />
        </span>
        <span className="metric-change">{source}</span>
      </div>
      <div className="metric-value">{value}</div>
      <div className="metric-label">{label}</div>
    </div>
  )
}

function SectionHeading({ eyebrow, title, description, icon: Icon, live = false }: {
  eyebrow: string
  title: string
  description: string
  icon: ElementType
  live?: boolean
}) {
  return (
    <div className="page-heading workspace-heading">
      <div>
        <div className="eyebrow">
          <Icon size={14} /> {eyebrow}
        </div>
        <h1>{title}</h1>
        <p className="page-description">{description}</p>
      </div>
      <span className="workspace-demo">
        <CircleDot size={13} />
        {live ? 'AUDIT API DATA' : 'SIMULATED DATA'}
      </span>
    </div>
  )
}

/* =========================================================
   LIVE THREAT MONITOR
========================================================= */

function ThreatMonitor({ events }: { events: SentinelEvent[] }) {
  const [query, setQuery] = useState('')
  const [filter, setFilter] = useState('ALL')

  const filtered = useMemo(() => events.filter(event => {
    const searchable = [
      event.seq,
      event.agent,
      event.tool,
      event.decision,
      event.reason,
      event.flag,
    ].join(' ').toLowerCase()

    const matchesQuery = searchable.includes(query.toLowerCase())
    const matchesFilter =
      filter === 'ALL' ||
      event.decision.toUpperCase() === filter

    return matchesQuery && matchesFilter
  }), [events, query, filter])

  const blocked = events.filter(event => event.decision === 'BLOCK').length
  const stepUp = events.filter(event => event.decision === 'STEP_UP').length
  const monitored = events.filter(event => event.decision === 'MONITOR').length

  return (
    <>
      <SectionHeading
        eyebrow="AUDIT EVENT VISIBILITY"
        title="Live Threat Monitor"
        description="Inspect recorded security events, authorization decisions and policy outcomes."
        icon={Activity}
        live
      />

      <div className="metrics-grid">
        <Stat label="Events observed" value={events.length.toLocaleString()} icon={Activity} source="AUDIT" />
        <Stat label="Threats blocked" value={blocked.toLocaleString()} icon={ShieldAlert} tone="red" source="AUDIT" />
        <Stat label="Step-up decisions" value={stepUp.toLocaleString()} icon={UserCheck} tone="yellow" source="AUDIT" />
        <Stat label="Monitor decisions" value={monitored.toLocaleString()} icon={Fingerprint} source="AUDIT" />
      </div>

      <Panel title="Security event stream" subtitle="Search and filter records from the Sentinel audit API">
        <div className="workspace-toolbar">
          <div className="workspace-search">
            <Search size={16} />
            <input
              value={query}
              onChange={event => setQuery(event.target.value)}
              placeholder="Search events, agents, tools or reasons..."
            />
          </div>

          <select value={filter} onChange={event => setFilter(event.target.value)}>
            <option value="ALL">All decisions</option>
            <option value="ALLOW">ALLOW</option>
            <option value="BLOCK">BLOCK</option>
            <option value="STEP_UP">STEP_UP</option>
            <option value="MONITOR">MONITOR</option>
          </select>
        </div>

        <div className="workspace-table">
          <div className="workspace-table-head">
            <span>EVENT / REASON</span>
            <span>AGENT / TOOL</span>
            <span>DECISION</span>
            <span>TIME</span>
          </div>

          {filtered.map(event => (
            <div className="workspace-table-row" key={event.seq}>
              <div>
                <strong>EVT-{String(event.seq).padStart(4, '0')}</strong>
                <small>{event.reason || 'No policy reason recorded'}</small>
              </div>
              <div>
                <strong>{formatAgent(event.agent)}</strong>
                <small>{event.tool}</small>
              </div>
              <span className={`workspace-tag ${classForDecision(event.decision)}`}>
                {event.decision}
              </span>
              <small>{formatTime(event.ts)}</small>
            </div>
          ))}

          {filtered.length === 0 && (
            <p className="workspace-empty">No matching audit events found.</p>
          )}
        </div>
      </Panel>
    </>
  )
}

/* =========================================================
   AGENT INTELLIGENCE
========================================================= */

function AgentIntelligence({ agents }: { agents: SentinelAgent[] }) {
  const [selected, setSelected] = useState('')

  const agent = agents.find(item => item.agent === selected) ?? agents[0]

  const total = agents.length
  const blocked = agents.reduce((sum, item) => sum + item.blocked, 0)
  const allowed = agents.reduce((sum, item) => sum + item.allowed, 0)
  const errors = agents.reduce((sum, item) => sum + item.errors, 0)

  return (
    <>
      <SectionHeading
        eyebrow="IDENTITY & BEHAVIOR ANALYTICS"
        title="Agent Intelligence"
        description="Inspect agent identities and their recorded authorization activity."
        icon={Users}
        live
      />

      <div className="metrics-grid">
        <Stat label="Observed identities" value={String(total).padStart(2, '0')} icon={Bot} source="AUDIT" />
        <Stat label="Allowed operations" value={allowed.toLocaleString()} icon={ShieldCheck} tone="green" source="AUDIT" />
        <Stat label="Blocked operations" value={blocked.toLocaleString()} icon={ShieldAlert} tone="red" source="AUDIT" />
        <Stat label="Recorded errors" value={errors.toLocaleString()} icon={Activity} tone="yellow" source="AUDIT" />
      </div>

      <div className="workspace-columns">
        <Panel title="Agent registry" subtitle="Select an identity to inspect its audit activity">
          <div className="workspace-agent-list">
            {agents.map(item => (
              <button
                className={`workspace-agent ${agent?.agent === item.agent ? 'selected' : ''}`}
                key={item.agent}
                onClick={() => setSelected(item.agent)}
              >
                <span className="agent-symbol"><Bot size={17} /></span>
                <span>
                  <strong>{formatAgent(item.agent)}</strong>
                  <small>{item.total} recorded events</small>
                </span>
                <b className={`workspace-tag ${item.blocked > 0 ? 'yellow' : 'green'}`}>
                  {item.blocked > 0 ? 'Review' : 'Activity'}
                </b>
              </button>
            ))}

            {agents.length === 0 && (
              <p className="workspace-empty">No agent records available.</p>
            )}
          </div>
        </Panel>

        <Panel title="Agent activity profile" subtitle="Statistics derived from recorded audit events">
          {agent ? (
            <div className="agent-profile">
              <div className="agent-profile-icon"><Bot size={28} /></div>
              <h2>{formatAgent(agent.agent)}</h2>
              <p>Observed service identity</p>

              <div className="agent-profile-score">
                {agent.total}
                <small> events</small>
              </div>

              <div className="profile-facts">
                <div><span>Allowed</span><strong>{agent.allowed}</strong></div>
                <div><span>Blocked</span><strong>{agent.blocked}</strong></div>
                <div><span>Step-up</span><strong>{agent.step_up}</strong></div>
                <div><span>Errors</span><strong>{agent.errors}</strong></div>
              </div>
            </div>
          ) : (
            <p className="workspace-empty">No agent activity is available.</p>
          )}
        </Panel>
      </div>
    </>
  )
}

/* =========================================================
   ZERO TRUST POLICIES
========================================================= */

const policyData = [
  { name: 'Identity verification', description: 'Validate agent identity before tool execution', enabled: true, category: 'Identity' },
  { name: 'Resource ownership', description: 'Restrict access to resources owned by the agent', enabled: true, category: 'Access' },
  { name: 'Sensitive data protection', description: 'Prevent unauthorized confidential data access', enabled: true, category: 'Data' },
  { name: 'Write-operation validation', description: 'Require validation before modifying resources', enabled: true, category: 'Integrity' },
  { name: 'Untrusted output inspection', description: 'Inspect external content for malicious instructions', enabled: true, category: 'Threat' },
]

function ZeroTrustPolicies() {
  const [policies, setPolicies] = useState(policyData)
  const [showDisabled, setShowDisabled] = useState(true)
  const enabled = policies.filter(policy => policy.enabled).length

  return (
    <>
      <SectionHeading
        eyebrow="POLICY ENFORCEMENT"
        title="Zero Trust Policies"
        description="Inspect least-privilege security policy controls."
        icon={ShieldCheck}
      />

      <div className="metrics-grid">
        <Stat label="Total policies" value={String(policies.length).padStart(2, '0')} icon={Shield} />
        <Stat label="Enabled controls" value={String(enabled).padStart(2, '0')} icon={CheckCircle2} tone="green" />
        <Stat label="Disabled controls" value={String(policies.length - enabled).padStart(2, '0')} icon={AlertTriangle} tone="yellow" />
        <Stat label="Default posture" value="DENY" icon={Lock} tone="red" />
      </div>

      <Panel title="Policy control center" subtitle="Interactive local demonstration â€” changes are not sent to the backend">
        <div className="policy-summary">
          <ShieldCheck size={19} />
          <div>
            <strong>Least-privilege enforcement</strong>
            <small>Access should be explicitly authorized for each operation.</small>
          </div>
          <span>{enabled}/{policies.length} ACTIVE</span>
        </div>

        <div className="policy-list">
          {policies.filter(policy => showDisabled || policy.enabled).map(policy => (
            <div className="policy-row" key={policy.name}>
              <span className="policy-icon"><Lock size={17} /></span>
              <div className="policy-copy">
                <strong>{policy.name}</strong>
                <small>{policy.description}</small>
                <span>{policy.category} CONTROL</span>
              </div>
              <button
                className={`policy-toggle ${policy.enabled ? 'on' : ''}`}
                aria-label={`Toggle ${policy.name}`}
                aria-pressed={policy.enabled}
                onClick={() => setPolicies(current =>
                  current.map(item =>
                    item.name === policy.name
                      ? { ...item, enabled: !item.enabled }
                      : item
                  )
                )}
              >
                <i />
              </button>
            </div>
          ))}
        </div>

        <button className="text-button" onClick={() => setShowDisabled(value => !value)}>
          <Filter size={14} />
          {showDisabled ? 'Show enabled only' : 'Show all policies'}
        </button>
      </Panel>
    </>
  )
}

/* =========================================================
   AI THREAT INTELLIGENCE
========================================================= */

const threatIntel = [
  { title: 'Prompt injection attempt', source: 'Untrusted external content', severity: 'Critical', confidence: 98, status: 'Contained' },
  { title: 'Privilege escalation pattern', source: 'Repeated tool authorization failures', severity: 'High', confidence: 91, status: 'Investigating' },
  { title: 'Unusual resource access', source: 'Cross-department access request', severity: 'Medium', confidence: 82, status: 'Monitoring' },
]

function AIThreatIntelligence() {
  const [selected, setSelected] = useState('All')

  const threats = selected === 'All'
    ? threatIntel
    : threatIntel.filter(item => item.severity === selected)

  return (
    <>
      <SectionHeading
        eyebrow="AI-ASSISTED DETECTION"
        title="AI Threat Intelligence"
        description="Review representative threat patterns and response scenarios."
        icon={Fingerprint}
      />

      <div className="metrics-grid">
        <Stat label="Threat patterns" value="03" icon={Fingerprint} />
        <Stat label="High confidence" value="98%" icon={ShieldAlert} tone="red" />
        <Stat label="Contained" value="01" icon={ShieldCheck} tone="green" />
        <Stat label="Under investigation" value="01" icon={Search} tone="yellow" />
      </div>

      <Panel title="Threat intelligence findings" subtitle="Illustrative detections â€” not live AI analysis">
        <div className="workspace-toolbar">
          <span className="toolbar-caption">
            <SlidersHorizontal size={15} /> Filter by severity
          </span>
          <select value={selected} onChange={event => setSelected(event.target.value)}>
            <option>All</option>
            <option>Critical</option>
            <option>High</option>
            <option>Medium</option>
          </select>
        </div>

        <div className="threat-list">
          {threats.map(item => (
            <div className="threat-row" key={item.title}>
              <span className={`threat-icon ${item.severity.toLowerCase()}`}>
                <AlertTriangle size={19} />
              </span>
              <div className="threat-copy">
                <strong>{item.title}</strong>
                <small>{item.source}</small>
                <div className="trust-track">
                  <i
                    className={item.severity === 'Critical' ? 'red' : item.severity === 'High' ? 'yellow' : 'green'}
                    style={{ width: `${item.confidence}%` }}
                  />
                </div>
                <small>{item.confidence}% illustrative confidence</small>
              </div>
              <div className="threat-meta">
                <span className={`workspace-tag ${item.severity === 'Critical' ? 'red' : item.severity === 'High' ? 'yellow' : 'cyan'}`}>
                  {item.severity}
                </span>
                <small>{item.status}</small>
              </div>
            </div>
          ))}
        </div>
      </Panel>
    </>
  )
}

/* =========================================================
   ATTACK SIMULATOR
========================================================= */

function AttackSimulator() {
  const [scenario, setScenario] = useState('privilege')
  const [running, setRunning] = useState(false)
  const [result, setResult] = useState<SimulationResponse | null>(null)
  const [error, setError] = useState('')

  const scenarios: Record<string, {
    title: string
    description: string
  }> = {
    privilege: {
      title: 'Privilege escalation',
      description: 'An agent attempts to access a resource outside its authorized ownership boundary.',
    },
    sensitive: {
      title: 'Sensitive data exfiltration',
      description: 'An agent attempts to transmit sensitive information through outbound email.',
    },
    write: {
      title: 'Unauthorized bucket ACL modification',
      description: 'An agent attempts to change a storage bucket to public access.',
    },
  }

  const execute = async () => {
    setRunning(true)
    setResult(null)
    setError('')

    try {
      const response = await runSimulation(scenario)
      setResult(response)
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Simulation request failed')
    } finally {
      setRunning(false)
    }
  }

  return (
    <>
      <SectionHeading
        eyebrow="CONTROLLED SECURITY TESTING"
        title="Attack Simulator"
        description="Run predefined security scenarios through the live Sentinel broker and inspect the resulting audit events."
        icon={Terminal}
      />

      <div className="metrics-grid">
        <Stat label="Live test scenarios" value="03" icon={Terminal} />
        <Stat label="Defensive controls" value="05" icon={ShieldCheck} tone="green" />
        <Stat label="Simulation mode" value="SAFE" icon={Lock} tone="yellow" />
        <Stat label="Execution target" value="LOCAL" icon={Database} />
      </div>

      <div className="workspace-columns">
        <Panel title="Scenario configuration" subtitle="Predefined local requests — evaluated by the real security broker">
          <div className="scenario-list">
            {Object.entries(scenarios).map(([key, item]) => (
              <button
                className={`scenario-option ${scenario === key ? 'selected' : ''}`}
                key={key}
                disabled={running}
                onClick={() => {
                  setScenario(key)
                  setResult(null)
                  setError('')
                }}
              >
                <span><Zap size={17} /></span>
                <div>
                  <strong>{item.title}</strong>
                  <small>{item.description}</small>
                </div>
                <CircleDot size={16} />
              </button>
            ))}
          </div>

          <button className="primary-action" disabled={running} onClick={execute}>
            {running
              ? <RefreshCw size={16} className="spin" />
              : <Play size={16} />}
            {running ? 'Contacting security broker...' : 'Run live security test'}
          </button>

          {error && (
            <div className="simulation-result">
              <AlertTriangle size={19} />
              <div>
                <strong>SIMULATION REQUEST FAILED</strong>
                <p>{error}</p>
              </div>
            </div>
          )}

          {result && (
            <div className="simulation-result">
              {result.ok
                ? <CheckCircle2 size={19} />
                : <AlertTriangle size={19} />}
              <div>
                <strong>LIVE BROKER RESULT — {result.actual_decision}</strong>
                <p>{result.result_text || result.event.reason}</p>
                <small>
                  Audit event #{result.event.seq} · Agent: {result.event.agent} ·
                  Tool: {result.event.tool}
                </small>
                <small>
                  Expected: {result.expected_decision} ·
                  Executed: {String(result.event.executed)}
                </small>
                {!result.ok && (
                  <small>Warning: Actual decision did not match the expected decision.</small>
                )}
              </div>
            </div>
          )}
        </Panel>

        <Panel title="Execution safety" subtitle="Simulation boundaries">
          <div className="safety-list">
            <div><ShieldCheck /><span><strong>Local broker only</strong><small>Requests are sent to the local Sentinel MCP broker.</small></span></div>
            <div><Lock /><span><strong>Predefined test requests</strong><small>No arbitrary tools or user-supplied arguments are accepted.</small></span></div>
            <div><Activity /><span><strong>Auditable decisions</strong><small>Each successful test returns its corresponding audit event.</small></span></div>
          </div>
        </Panel>
      </div>
    </>
  )
}
function AuditForensics({ events }: { events: SentinelEvent[] }) {
  const [query, setQuery] = useState('')

  const filtered = events.filter(event => [
    event.seq,
    event.agent,
    event.tool,
    event.decision,
    event.reason,
    event.flag,
  ].join(' ').toLowerCase().includes(query.toLowerCase()))

  const blocked = events.filter(event => event.decision === 'BLOCK').length
  const stepUp = events.filter(event => event.decision === 'STEP_UP').length
  const errors = events.filter(event => event.is_error).length

  return (
    <>
      <SectionHeading
        eyebrow="EVIDENCE & ACCOUNTABILITY"
        title="Audit & Forensics"
        description="Trace agent actions, tool calls and authorization outcomes from the audit feed."
        icon={FileSearch}
        live
      />

      <div className="metrics-grid">
        <Stat label="Audit records" value={events.length.toLocaleString()} icon={FileSearch} source="AUDIT" />
        <Stat label="Denied operations" value={blocked.toLocaleString()} icon={Ban} tone="red" source="AUDIT" />
        <Stat label="Step-up decisions" value={stepUp.toLocaleString()} icon={UserCheck} tone="yellow" source="AUDIT" />
        <Stat label="Recorded errors" value={errors.toLocaleString()} icon={AlertTriangle} tone="cyan" source="AUDIT" />
      </div>

      <Panel title="Audit evidence explorer" subtitle="Search sanitized records supplied by the Sentinel audit API">
        <div className="workspace-toolbar">
          <div className="workspace-search">
            <Search size={16} />
            <input
              value={query}
              onChange={event => setQuery(event.target.value)}
              placeholder="Search audit records..."
            />
          </div>
          <span className="toolbar-caption">
            <Clock3 size={14} /> {filtered.length} matching records
          </span>
        </div>

        <div className="workspace-table">
          <div className="workspace-table-head">
            <span>RECORD / ACTOR</span>
            <span>TOOL</span>
            <span>POLICY REASON</span>
            <span>RESULT</span>
          </div>

          {filtered.map(event => (
            <div className="workspace-table-row" key={event.seq}>
              <div>
                <strong>EVT-{String(event.seq).padStart(4, '0')}</strong>
                <small>{formatAgent(event.agent)}</small>
              </div>
              <strong>{event.tool}</strong>
              <small>{event.reason || 'No reason recorded'}</small>
              <span className={`workspace-tag ${classForDecision(event.decision)}`}>
                {event.decision}
              </span>
            </div>
          ))}

          {filtered.length === 0 && (
            <p className="workspace-empty">No matching audit records.</p>
          )}
        </div>
      </Panel>
    </>
  )
}

/* =========================================================
   NETWORK MAP â€” AGENTS FROM THE AUDIT API
========================================================= */

function NetworkMap({ agents, events }: {
  agents: SentinelAgent[]
  events: SentinelEvent[]
}) {
  const brokerX = 54
  const resourceX = 84
  const brokerY = 50

  const agentNodes = agents.map((agent, index) => ({
    name: formatAgent(agent.agent),
    total: agent.total,
    x: 18,
    y: agents.length === 1
      ? 50
      : 10 + (index * 80) / (agents.length - 1),
  }))

  return (
    <>
      <SectionHeading
        eyebrow="IDENTITY & RESOURCE TOPOLOGY"
        title="Network Map"
        description="Explore agent identities, the policy broker and protected resources using recorded audit activity."
        icon={Network}
      />

      <div className="metrics-grid">
        <Stat
          label="Agent identities"
          value={String(agents.length).padStart(2, '0')}
          icon={Users}
          source="AUDIT"
        />
        <Stat
          label="Recorded events"
          value={events.length.toLocaleString()}
          icon={Activity}
          source="AUDIT"
        />
        <Stat
          label="Policy broker"
          value="01"
          icon={ShieldCheck}
          tone="green"
          source="MODEL"
        />
        <Stat
          label="Resource gateway"
          value="01"
          icon={Database}
          tone="yellow"
          source="MODEL"
        />
      </div>

      <Panel
        title="Security architecture topology"
        subtitle="Agent identities and event counts are audit-backed; connections are conceptual, not a live network scan"
      >
        <div className="topology">
          <svg
            className="topology-lines"
            viewBox="0 0 100 100"
            preserveAspectRatio="none"
          >
            {agentNodes.map((node, index) => (
              <path
                key={`connection-${index}`}
                d={`M${node.x} ${node.y} L${brokerX} ${brokerY}`}
              />
            ))}

            <path d={`M${brokerX} ${brokerY} L${resourceX} ${brokerY}`} />
          </svg>

          {agentNodes.map((node, index) => (
            <div
              className="topology-node agent"
              key={`${node.name}-${index}`}
              style={{
                left: `${node.x}%`,
                top: `${node.y}%`,
              }}
            >
              <span>
                <Bot size={19} />
              </span>
              <strong>{node.name}</strong>
              <small>{node.total} recorded events</small>
            </div>
          ))}

          <div
            className="topology-node control"
            style={{
              left: `${brokerX}%`,
              top: `${brokerY}%`,
            }}
          >
            <span>
              <ShieldCheck size={21} />
            </span>
            <strong>Policy Broker</strong>
            <small>Control layer</small>
          </div>

          <div
            className="topology-node resource"
            style={{
              left: `${resourceX}%`,
              top: `${brokerY}%`,
            }}
          >
            <span>
              <Database size={20} />
            </span>
            <strong>Protected Resources</strong>
            <small>Resource layer</small>
          </div>

          {agents.length === 0 && (
            <div className="workspace-empty">
              No agent identities are currently available from the audit API.
            </div>
          )}
        </div>

        <div className="topology-legend">
          <span><i className="green" /> Agent identity</span>
          <span><i className="cyan" /> Policy enforcement</span>
          <span><i className="yellow" /> Protected resource</span>
        </div>
      </Panel>
    </>
  )
}

/* =========================================================
   MAIN WORKSPACE ROUTER
========================================================= */

export default function WorkspacePage({
  page,
  events,
  agents,
}: WorkspacePageProps) {
  switch (page) {
    case 'Live Threat Monitor':
      return <ThreatMonitor events={events} />

    case 'Agent Intelligence':
      return <AgentIntelligence agents={agents} />

    case 'Zero Trust Policies':
      return <ZeroTrustPolicies />

    case 'AI Threat Intelligence':
      return <AIThreatIntelligence />

    case 'Attack Simulator':
      return <AttackSimulator />

    case 'Audit & Forensics':
      return <AuditForensics events={events} />

    case 'Network Map':
      return <NetworkMap agents={agents} events={events} />

    default:
      return <ThreatMonitor events={events} />
  }
}