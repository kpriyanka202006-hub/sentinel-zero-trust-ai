
import { useEffect, useState } from 'react'
import type { ReactNode } from 'react'
import {
  Activity, AlertTriangle, Bell, Blocks, ChevronDown,
  CircleDot, Clock3, Command, FileSearch, Fingerprint,
  LayoutDashboard, LockKeyhole, Menu, Network, Search,
  Settings, Shield, ShieldAlert, ShieldCheck, ShieldHalf, X
} from 'lucide-react'
import {
  Area, AreaChart, CartesianGrid, ResponsiveContainer,
  Tooltip, XAxis, YAxis, PieChart, Pie, Cell
} from 'recharts'
import WorkspacePage from './pages/WorkspacePage'
import {
  fetchSummary,
  fetchEvents,
  fetchAgents
} from './data/sentinelApi'
import type {
  SentinelSummary,
  SentinelEvent,
  SentinelAgent
} from './data/sentinelApi'
import './App.css'

const navigation = [
  {
    title: 'OVERVIEW',
    items: [
      { name: 'SOC Overview', icon: LayoutDashboard },
      { name: 'Live Threat Monitor', icon: Activity },
    ],
  },
  {
    title: 'SECURITY',
    items: [
      { name: 'Agent Intelligence', icon: Blocks },
      { name: 'Zero Trust Policies', icon: ShieldCheck },
      { name: 'AI Threat Intelligence', icon: Fingerprint },
      { name: 'Attack Simulator', icon: Activity },
    ],
  },
  {
    title: 'INVESTIGATION',
    items: [
      { name: 'Audit & Forensics', icon: FileSearch },
      { name: 'Network Map', icon: Network },
    ],
  },
]

function formatTime(timestamp: string) {
  const date = new Date(timestamp)

  if (Number.isNaN(date.getTime())) return 'Unknown time'

  return date.toLocaleTimeString([], {
    hour: '2-digit',
    minute: '2-digit',
  })
}

function formatAgent(agent: string) {
  if (!agent) return 'Unknown agent'

  return agent
    .replace(/[_-]/g, ' ')
    .replace(/\b\w/g, letter => letter.toUpperCase())
}

function decisionClass(decision: string) {
  return decision.toLowerCase().replace('_', '-')
}

function eventLevel(decision: string) {
  const value = decision.toUpperCase()

  if (value === 'BLOCK') return 'critical'
  if (value === 'STEP_UP') return 'warning'
  if (value === 'MONITOR') return 'warning'

  return 'success'
}

function App() {
  const [activePage, setActivePage] = useState('SOC Overview')
  const [mobileOpen, setMobileOpen] = useState(false)

  const [summary, setSummary] = useState<SentinelSummary | null>(null)
  const [events, setEvents] = useState<SentinelEvent[]>([])
  const [agents, setAgents] = useState<SentinelAgent[]>([])

  const [connected, setConnected] = useState(false)
  const [loading, setLoading] = useState(true)
  const [lastUpdated, setLastUpdated] = useState<string | null>(null)
  const [apiError, setApiError] = useState('')

  useEffect(() => {
    let active = true

    const loadDashboard = async () => {
      try {
        const [summaryData, eventsData, agentsData] = await Promise.all([
          fetchSummary(),
          fetchEvents(500),
          fetchAgents(),
        ])

        if (!active) return

        setSummary(summaryData)
        setEvents(eventsData.events)
        setAgents(agentsData.agents)
        setConnected(true)
        setApiError('')
        setLastUpdated(new Date().toISOString())
      } catch (error) {
        if (!active) return

        setConnected(false)
        setApiError(
          error instanceof Error ? error.message : 'Unable to reach Sentinel API'
        )
      } finally {
        if (active) setLoading(false)
      }
    }

    loadDashboard()

    const interval = window.setInterval(loadDashboard, 5000)

    return () => {
      active = false
      window.clearInterval(interval)
    }
  }, [])

  const decisions = [
    {
      name: 'Allowed',
      value: summary?.decisions.ALLOW ?? 0,
      color: '#22d3a6',
    },
    {
      name: 'Blocked',
      value: summary?.decisions.BLOCK ?? 0,
      color: '#fb647c',
    },
    {
      name: 'Step-up',
      value: summary?.decisions.STEP_UP ?? 0,
      color: '#f6b94a',
    },
    {
      name: 'Monitor',
      value: summary?.decisions.MONITOR ?? 0,
      color: '#31d9f5',
    },
  ]

  const agentChartData = agents.map(agent => ({
    name: formatAgent(agent.agent),
    allowed: agent.allowed,
    blocked: agent.blocked,
  }))

  const recentEvents = events.slice(0, 5)

  return (
    <div className="app-shell">
      <aside className={`sidebar ${mobileOpen ? 'sidebar-open' : ''}`}>
        <div className="brand">
          <div className="brand-icon">
            <Shield size={23} />
          </div>
          <div>
            <div className="brand-name">ZERO<span>TRUST</span></div>
            <div className="brand-subtitle">AI SECURITY PLATFORM</div>
          </div>
          <button
            className="mobile-close"
            onClick={() => setMobileOpen(false)}
            aria-label="Close menu"
          >
            <X size={19} />
          </button>
        </div>

        <div className="workspace">
          <div className="workspace-icon"><Command size={17} /></div>
          <div className="workspace-text">
            <strong>Enterprise SOC</strong>
            <span>Security workspace</span>
          </div>
          <ChevronDown size={15} className="muted-icon" />
        </div>

        <nav className="navigation">
          {navigation.map(group => (
            <div className="nav-group" key={group.title}>
              <div className="nav-heading">{group.title}</div>
              {group.items.map(item => {
                const Icon = item.icon

                return (
                  <button
                    key={item.name}
                    className={`nav-item ${activePage === item.name ? 'active' : ''}`}
                    onClick={() => {
                      setActivePage(item.name)
                      setMobileOpen(false)
                    }}
                  >
                    <Icon size={17} />
                    <span>{item.name}</span>
                    {item.name === 'Live Threat Monitor' && (
                      <span className="nav-live-dot" />
                    )}
                  </button>
                )
              })}
            </div>
          ))}
        </nav>

        <div className="sidebar-bottom">
          <div className="system-status">
            <span className={`status-dot ${connected ? '' : 'disconnected'}`} />
            <div>
              <strong>Sentinel API</strong>
              <span>{connected ? 'Connected · Audit feed' : 'API disconnected'}</span>
            </div>
          </div>

          <button className="nav-item">
            <Settings size={17} />
            <span>Settings</span>
          </button>

          <div className="profile">
            <div className="avatar">SA</div>
            <div className="profile-info">
              <strong>Security Analyst</strong>
              <span>Administrator</span>
            </div>
            <ChevronDown size={15} />
          </div>
        </div>
      </aside>

      {mobileOpen && (
        <button
          className="mobile-overlay"
          onClick={() => setMobileOpen(false)}
          aria-label="Close menu"
        />
      )}

      <main className="main-content">
        <header className="topbar">
          <div className="topbar-left">
            <button
              className="mobile-menu"
              onClick={() => setMobileOpen(true)}
              aria-label="Open menu"
            >
              <Menu size={21} />
            </button>

            <div className="breadcrumb">
              Workspace <span>/</span> <strong>{activePage}</strong>
            </div>
          </div>

          <div className="topbar-right">
            <div className="environment">
              <span /> {connected ? 'AUDIT API CONNECTED' : 'API DISCONNECTED'}
            </div>
            <button className="icon-button" aria-label="Search">
              <Search size={18} />
            </button>
            <button className="icon-button notification" aria-label="Notifications">
              <Bell size={18} />
              <i />
            </button>
            <div className="top-avatar">SA</div>
          </div>
        </header>

        <div className="page-content">
          {activePage === 'SOC Overview' ? (
            <>
              <div className="page-heading">
                <div>
                  <div className="eyebrow">
                    <span className="live-indicator" />
                    SECURITY OPERATIONS CENTER
                  </div>
                  <h1>SOC Overview</h1>
                  <p className="page-description">
                    Monitor identities, enforce trust and investigate security activity.
                  </p>
                </div>

                <button className="date-button">
                  <Clock3 size={15} />
                  {lastUpdated ? `Updated ${formatTime(lastUpdated)}` : 'Waiting for API'}
                  <ChevronDown size={14} />
                </button>
              </div>

              <div className="demo-notice">
                <CircleDot size={15} />
                <span>
                  <strong>{connected ? 'AUDIT DATA CONNECTED' : 'CONNECTING TO SENTINEL API'}</strong>
                  {' — '}
                  {connected
                    ? 'Dashboard metrics are sourced from the local Sentinel audit API.'
                    : loading
                      ? 'Waiting for the audit API response.'
                      : `Unable to load audit data. ${apiError}`}
                </span>
              </div>

              <section className="metrics-grid">
                <Metric
                  icon={<Activity />}
                  label="Total Audit Events"
                  value={(summary?.total_events ?? 0).toLocaleString()}
                  change={connected ? 'Audit records' : 'Unavailable'}
                  color="cyan"
                />
                <Metric
                  icon={<ShieldCheck />}
                  label="Allowed Requests"
                  value={(summary?.decisions.ALLOW ?? 0).toLocaleString()}
                  change="ALLOW"
                  color="green"
                />
                <Metric
                  icon={<ShieldAlert />}
                  label="Blocked Requests"
                  value={(summary?.decisions.BLOCK ?? 0).toLocaleString()}
                  change="BLOCK"
                  color="red"
                />
                <Metric
                  icon={<LockKeyhole />}
                  label="Step-up Decisions"
                  value={(summary?.decisions.STEP_UP ?? 0).toLocaleString()}
                  change="STEP_UP"
                  color="yellow"
                />
              </section>

              <section className="analytics-grid">
                <div className="panel traffic-panel">
                  <div className="panel-header">
                    <div>
                      <h3>Agent Decision Activity</h3>
                      <p>Allowed and blocked audit events by agent</p>
                    </div>
                    <button className="select-button">
                      Audit records <ChevronDown size={14} />
                    </button>
                  </div>

                  <div className="chart-legend">
                    <span><i className="legend-dot allowed" /> Allowed</span>
                    <span><i className="legend-dot blocked" /> Blocked</span>
                  </div>

                  <div className="traffic-chart">
                    <ResponsiveContainer width="100%" height="100%">
                      <AreaChart
                        data={agentChartData}
                        margin={{ top: 10, right: 8, left: -18, bottom: 0 }}
                      >
                        <defs>
                          <linearGradient id="allowedGradient" x1="0" y1="0" x2="0" y2="1">
                            <stop offset="0%" stopColor="#16cda1" stopOpacity={0.24} />
                            <stop offset="95%" stopColor="#16cda1" stopOpacity={0} />
                          </linearGradient>
                          <linearGradient id="blockedGradient" x1="0" y1="0" x2="0" y2="1">
                            <stop offset="0%" stopColor="#fb647c" stopOpacity={0.2} />
                            <stop offset="95%" stopColor="#fb647c" stopOpacity={0} />
                          </linearGradient>
                        </defs>

                        <CartesianGrid stroke="#243044" strokeDasharray="3 5" vertical={false} />
                        <XAxis
                          dataKey="name"
                          tick={{ fill: '#77869b', fontSize: 10 }}
                          axisLine={false}
                          tickLine={false}
                        />
                        <YAxis
                          allowDecimals={false}
                          tick={{ fill: '#77869b', fontSize: 11 }}
                          axisLine={false}
                          tickLine={false}
                        />
                        <Tooltip
                          contentStyle={{
                            background: '#111c2d',
                            border: '1px solid #29374b',
                            borderRadius: 9,
                            color: '#fff',
                          }}
                        />
                        <Area
                          type="monotone"
                          dataKey="allowed"
                          name="Allowed"
                          stroke="#16cda1"
                          strokeWidth={2.5}
                          fill="url(#allowedGradient)"
                        />
                        <Area
                          type="monotone"
                          dataKey="blocked"
                          name="Blocked"
                          stroke="#fb647c"
                          strokeWidth={2}
                          fill="url(#blockedGradient)"
                        />
                      </AreaChart>
                    </ResponsiveContainer>
                  </div>
                </div>

                <div className="panel decisions-panel">
                  <div className="panel-header">
                    <div>
                      <h3>Policy Decisions</h3>
                      <p>Actual audit decision distribution</p>
                    </div>
                    <button className="more-button" aria-label="More options">•••</button>
                  </div>

                  <div className="donut-wrap">
                    <ResponsiveContainer width="100%" height="100%">
                      <PieChart>
                        <Pie
                          data={decisions}
                          dataKey="value"
                          nameKey="name"
                          innerRadius={66}
                          outerRadius={88}
                          paddingAngle={5}
                          stroke="none"
                        >
                          {decisions.map(entry => (
                            <Cell key={entry.name} fill={entry.color} />
                          ))}
                        </Pie>
                        <Tooltip
                          contentStyle={{
                            background: '#111c2d',
                            border: '1px solid #29374b',
                            borderRadius: 9,
                            color: '#fff',
                          }}
                        />
                      </PieChart>
                    </ResponsiveContainer>
                    <div className="donut-center">
                      <strong>{(summary?.total_events ?? 0).toLocaleString()}</strong>
                      <span>AUDIT EVENTS</span>
                    </div>
                  </div>

                  <div className="decision-legend">
                    {decisions.map(item => (
                      <div key={item.name}>
                        <span>
                          <i style={{ background: item.color }} />
                          {item.name}
                        </span>
                        <strong>{item.value}</strong>
                      </div>
                    ))}
                  </div>
                </div>
              </section>

              <section className="lower-grid">
                <div className="panel events-panel">
                  <div className="panel-header">
                    <div>
                      <h3>Recent Security Events</h3>
                      <p>Latest records from the Sentinel audit log</p>
                    </div>
                    <button
                      className="text-button"
                      onClick={() => setActivePage('Audit & Forensics')}
                    >
                      View audit log <span>↗</span>
                    </button>
                  </div>

                  <div className="events-table">
                    <div className="table-head">
                      <span>EVENT</span>
                      <span>AGENT</span>
                      <span>DECISION</span>
                      <span>TIME</span>
                    </div>

                    {recentEvents.map(event => (
                      <div className="event-row" key={event.seq}>
                        <div className="event-title">
                          <span className={`event-icon ${eventLevel(event.decision)}`}>
                            <AlertTriangle size={15} />
                          </span>
                          <div>
                            <strong>{event.tool}</strong>
                            <small>EVT-{String(event.seq).padStart(4, '0')}</small>
                          </div>
                        </div>
                        <span className="event-agent">{formatAgent(event.agent)}</span>
                        <span>
                          <b className={`decision-tag ${decisionClass(event.decision)}`}>
                            {event.decision}
                          </b>
                        </span>
                        <span className="event-time">{formatTime(event.ts)}</span>
                      </div>
                    ))}

                    {!loading && recentEvents.length === 0 && (
                      <p className="workspace-empty">
                        {connected ? 'No audit events found.' : 'Audit API is not connected.'}
                      </p>
                    )}
                  </div>
                </div>

                <div className="panel agents-panel">
                  <div className="panel-header">
                    <div>
                      <h3>Agent Activity</h3>
                      <p>Recorded actions by agent identity</p>
                    </div>
                    <button className="more-button" aria-label="More options">•••</button>
                  </div>

                  <div className="agent-list">
                    {agents.map(agent => {
                      const blockedRatio = agent.total > 0
                        ? (agent.blocked / agent.total) * 100
                        : 0

                      const barColor = agent.blocked > 0 ? 'yellow' : 'green'

                      return (
                        <div className="agent-row" key={agent.agent}>
                          <div className="agent-symbol">
                            <Blocks size={16} />
                          </div>
                          <div className="agent-details">
                            <strong>{formatAgent(agent.agent)}</strong>
                            <span>{agent.total} recorded events</span>
                            <div className="trust-track">
                              <i
                                className={barColor}
                                style={{ width: `${Math.max(blockedRatio, 3)}%` }}
                              />
                            </div>
                          </div>
                          <div className="agent-score">
                            <strong>{agent.total}</strong>
                            <span className={`trust-label ${barColor}`}>
                              {agent.blocked} blocked
                            </span>
                          </div>
                        </div>
                      )
                    })}

                    {!loading && agents.length === 0 && (
                      <p className="workspace-empty">No agent records available.</p>
                    )}
                  </div>
                </div>
              </section>

              <footer className="footer">
                <span>
                  <ShieldHalf size={14} />
                  ZERO TRUST SECURITY PLATFORM
                </span>
                <span>
                  {connected
                    ? 'Connected to local Sentinel audit API'
                    : 'Waiting for Sentinel API connection'}
                </span>
              </footer>
            </>
          ) : (
            <WorkspacePage
                page={activePage}
                events={events}
               agents={agents}
            />
          )}
        </div>
      </main>
    </div>
  )
}

function Metric({
  icon,
  label,
  value,
  change,
  color,
}: {
  icon: ReactNode
  label: string
  value: string
  change: string
  color: string
}) {
  return (
    <div className="metric-card">
      <div className="metric-top">
        <span className={`metric-icon ${color}`}>{icon}</span>
        <span className="metric-change neutral">{change}</span>
      </div>
      <div className="metric-value">{value}</div>
      <div className="metric-label">{label}</div>
    </div>
  )
}

export default App
