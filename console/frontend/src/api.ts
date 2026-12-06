import { reactive, watch } from 'vue'

// Empty base = same origin (nginx or the Vite dev proxy forwards /api). /config.json can override it at runtime.
let apiBase: string = (import.meta.env.VITE_API_BASE as string | undefined) ?? ''
const POLL_MS = 3000

export async function loadConfig(): Promise<void> {
  try {
    const r = await fetch('/config.json', { cache: 'no-store' })
    if (!r.ok) return
    const c = await r.json()
    if (typeof c?.apiBase === 'string' && c.apiBase) apiBase = c.apiBase
  } catch { /* no runtime config: same origin */ }
}

export function apiURL(path: string, base: string = apiBase, origin: string = globalThis.location?.origin ?? ''): URL {
  return new URL((base || origin).replace(/\/+$/, '') + path)
}

export type Range = '15m' | '1h' | '24h'
export type Page = 'overview' | 'workloads' | 'events' | 'incidents' | 'triage' | 'campaigns' | 'fleet' | 'actors' | 'lateral' | 'timeline' | 'coverage' | 'rules' | 'nodes' | 'performance' | 'autonomy' | 'settings'

export interface Point { t: number; v: number }
export interface Overview {
  kpis: { workloads: number; events_per_sec: number; kills: number; kills_total: number; audit_dropped: number; events_lost: number; rules: number; agents: number }
  events_series: Point[]
  kills_series: Point[]
  state_breakdown: Record<string, number>
}
export interface Workload { pod: string; namespace: string; node: string; comm: string; rule: string; state: string; action: string }
export interface AEvent { ts_ns: number; severity: string; pod: string; namespace: string; rule: string; event: string; node: string; action: string; enforced: boolean; comm?: string; pid?: number; ppid?: number; hook?: string; image?: string; image_id?: string }
export interface Rule {
  name: string; scope: string; num_states: number; window_ns: number; terminal_action: string; hits: number
  states?: string[]; events?: string[]; terminal_from?: number
  transitions?: { from: string; event: string; to: string; action: string; syscalls?: string[] }[]
}
export interface NodeInfo { node: string; kernel: string; hooks_attached: number; hooks_total: number; status: string; events_per_sec: number; events_lost: number }
export interface TraceStat { kind: string; label: string; count: number }
export interface Settings { enforce: boolean; metrics_addr: string; bundle: { rules: unknown }; audit_ring_bytes: number; kernel: string }
export interface Incident { pod: string; namespace: string; node: string; owner?: string; app?: string; rule: string; started_ts_ns: number; ended_ts_ns: number; max_state: string; outcome: string; steps: number; quarantined?: boolean }
export interface Quarantine { node: string; namespace: string; pod: string; rule: string; mode: string; released?: boolean; ts_ns: number }
export interface ChainStep { ts_ns: number; state: string; event: string; action: string; enforced: boolean; comm?: string; pid?: number; ppid?: number; hook?: string; path?: string; argv?: string }
export interface PerfProgram { program: string; runs: number; ns_per_run: number }
export interface Perf { bpf_map_bytes: number; events_per_sec: number; audit_dropped: number; programs: PerfProgram[] }
export interface TriageRow {
  pod: string; namespace: string; node: string; rule: string
  started_ts_ns: number; last_ts_ns: number; max_state: string; max_action: string
  outcome: string; steps: number; active: boolean; quarantined?: boolean
}
export interface CampaignRule {
  rule: string; incidents: number; pods: number; namespaces: number; nodes: number
  killed: number; blocked: number; detected: number; first_ts_ns: number; last_ts_ns: number
  affected_namespaces: string[]; affected_nodes: string[]
}
export interface CampaignNs {
  namespace: string; incidents: number; pods: number; rules: number; nodes: number
  killed: number; blocked: number; detected: number; first_ts_ns: number; last_ts_ns: number
  affected_rules: string[]
}
export interface Campaigns { by_rule: CampaignRule[]; by_namespace: CampaignNs[] }
export interface FleetNode { node: string; incidents: number; first_ts_ns: number; last_ts_ns: number }
export interface FleetThreat {
  kind: 'actor' | 'rule'; signature: string; image?: string; rule?: string
  node_count: number; incidents: number; killed: number; blocked: number; detected: number
  first_ts_ns: number; last_ts_ns: number; spreading: boolean; nodes: FleetNode[]
}
export interface Actor {
  image_id: string; image: string; incidents: number; pods: number; namespaces: number; nodes: number
  killed: number; blocked: number; detected: number
  rules: string[]; comms: string[]; affected_namespaces: string[]; dst_ips: string[]; shared_c2: string[]
  owners: string[]; apps: string[]; affected_pods: string[]
  first_ts_ns: number; last_ts_ns: number
}
export interface Containment {
  total: number; killed: number; blocked: number; observed_only: number
  by_action: { kill: number; deny: number; throttle: number; observe: number }
  gaps: { rule: string; observed_only: number }[]
}
export interface CoverageHook {
  hook: string; attached: boolean; rules: string[]; techniques: string[]; events: number
}
export interface Coverage { attached: number; total: number; hooks: CoverageHook[] }
export interface AutoRule {
  name: string; scope: string; mode: string; source: string
  hits: number; distinct_pods: number; benign_fires: number; days_observed: number; status: string
}
export interface Autonomy {
  rules: AutoRule[]; policy_version: string; policy_updated_ns: number; min_days: number; min_hits: number
}
export interface ActorTrail {
  image_id: string; image: string; path: string[]
  hops: number; namespaces: number; pods: number; incidents: number; killed: number; blocked: number
  rules: string[]; first_ts_ns: number; last_ts_ns: number
}
export interface Lateral { actors: ActorTrail[]; namespaces: string[] }
export interface Edge {
  src_namespace: string; src_pod: string; src_owner?: string; dst_namespace: string; dst_pod: string
  cross_ns: boolean; count: number; ports: number[]; rules: string[]; first_ts_ns: number; last_ts_ns: number
}

export const store = reactive({
  page: 'overview' as Page,
  range: '15m' as Range,
  customFrom: 0,
  customTo: 0,
  evAll: false,
  brushing: false,
  offline: false,
  loaded: false,
  wlFilter: 'all',
  wlQ: '',
  evSev: 'all',
  evQ: '',
  chainPod: '',
  chainModalPod: '',
  modalChain: [] as ChainStep[],
  incidents: [] as Incident[],
  triage: [] as TriageRow[],
  campaigns: null as Campaigns | null,
  fleet: [] as FleetThreat[],
  actors: [] as Actor[],
  containment: null as Containment | null,
  coverage: null as Coverage | null,
  autonomy: null as Autonomy | null,
  lateral: null as Lateral | null,
  edges: [] as Edge[],
  muted: [] as string[],
  observeNamespaces: [] as string[],
  learnNamespaces: [] as string[],
  traceStats: [] as TraceStat[],
  mode: { enforce: false, set: false },
  overview: null as Overview | null,
  allWorkloads: [] as Workload[],
  workloads: [] as Workload[],
  allEvents: [] as AEvent[],
  events: [] as AEvent[],
  rules: [] as Rule[],
  nodes: [] as NodeInfo[],
  settings: null as Settings | null,
  perf: null as Perf | null,
  chain: [] as ChainStep[],
  selectedRule: null as Rule | null,
})

// The console's control actions (mode / mutes / observe- & learn-namespaces writes) require the
// operator bearer token; the operator sets it once in Settings and it is kept per-browser. Reads stay
// open, so it is attached when present and simply ignored by the open read endpoints.
export function opToken(): string {
  try { return localStorage.getItem('ariguard_token') || '' } catch { return '' }
}
export function setOpToken(t: string) {
  try {
    if (t) localStorage.setItem('ariguard_token', t)
    else localStorage.removeItem('ariguard_token')
  } catch { /* storage unavailable (private window): token simply not persisted */ }
}

async function req<T>(method: string, path: string, params: Record<string, string> = {}, body?: unknown): Promise<T> {
  const u = apiURL(path)
  for (const [k, v] of Object.entries(params)) if (v) u.searchParams.set(k, v)
  const headers: Record<string, string> = {}
  if (body) headers['Content-Type'] = 'application/json'
  const tok = opToken()
  if (tok) headers['Authorization'] = `Bearer ${tok}`
  const r = await fetch(u.toString(), {
    method,
    headers: Object.keys(headers).length ? headers : undefined,
    body: body ? JSON.stringify(body) : undefined,
  })
  if (!r.ok) throw new Error(`${method} ${path}: ${r.status}`)
  const text = await r.text()
  return (text ? JSON.parse(text) : null) as T
}

export const hasWindow = () => store.customFrom > 0 && store.customTo > store.customFrom
const timeParams = (): Record<string, string> =>
  hasWindow() ? { from: String(Math.round(store.customFrom)), to: String(Math.round(store.customTo)) } : { range: store.range }

const get = <T>(path: string, params: Record<string, string> = {}) =>
  req<T>('GET', path, { ...timeParams(), ...params })

export function setWindow(fromMs: number, toMs: number) {
  store.customFrom = Math.round(fromMs)
  store.customTo = Math.round(toMs)
}
export function clearWindow() { store.customFrom = 0; store.customTo = 0 }

const arr = <T>(x: T[] | null | undefined): T[] => (Array.isArray(x) ? x : [])

export const SEV_TO_KEY: Record<string, string> = {
  crit: 'crit', critical: 'crit', compromised: 'crit', kill: 'crit',
  mid: 'mid', escalating: 'mid', high: 'mid', breakout_imminent: 'mid',
  warn: 'warn', warning: 'warn', suspicious: 'warn',
}
export const sevKey = (s: string) => SEV_TO_KEY[(s || '').toLowerCase()] || 'info'

// Threat states denote real progression; `normal` and reverse-shell's `connected` (a bare
// outbound connect, which every pod makes) are benign and never alerting.
const THREAT_STATES = ['suspicious', 'memfd_created', 'stdio_redirected', 'escalating', 'breakout_imminent', 'compromised']
export function isAlerting(w: Workload) { return THREAT_STATES.includes(w.state) }

function clientWorkloads(list: Workload[]) {
  const f = store.wlFilter
  const q = store.wlQ.trim().toLowerCase()
  return list.filter(w => {
    if (f === 'alerting' && !isAlerting(w)) return false
    if (f === 'quiet' && isAlerting(w)) return false
    if (f !== 'all' && f !== 'alerting' && f !== 'quiet' && w.node !== f) return false
    if (q && !`${w.pod}${w.comm}${w.rule}${w.namespace}`.toLowerCase().includes(q)) return false
    return true
  })
}

function clientEvents(list: AEvent[]) {
  const q = store.evQ.trim().toLowerCase()
  return list.filter(e => {
    if (store.evSev !== 'all' && sevKey(e.severity) !== store.evSev) return false
    if (q && !`${e.pod}${e.rule}${e.node}${e.event}${e.namespace}`.toLowerCase().includes(q)) return false
    return true
  })
}

export function pickChainPod(): string {
  if (store.chainPod) return store.chainPod
  // Prefer the most recent attacker that reached a terminal state. It lives in
  // the audit history (store.allEvents, newest first) and persists after the
  // pod is killed, so the panel stays on the real attack instead of flipping
  // every poll as killed pods vanish from the live workload set.
  const term = store.allEvents.find(e => e.enforced || e.severity === 'crit')
  if (term) return term.pod
  const w = store.allWorkloads
  const hit = w.find(x => x.state === 'compromised') || w.find(x => x.state === 'breakout_imminent')
    || w.find(x => x.state === 'escalating')
  return hit ? hit.pod : ''
}

let inflight = false
export async function refresh() {
  if (inflight || store.brushing) return
  inflight = true
  const wlParams = { filter: store.wlFilter === 'all' ? '' : store.wlFilter, q: store.wlQ.trim() }
  const evParams = { severity: store.evSev === 'all' ? '' : store.evSev, q: store.evQ.trim(), significant: store.evAll ? '' : '1' }
  const wlFiltered = !!(wlParams.filter || wlParams.q)
  const evFiltered = !!(evParams.severity || evParams.q || store.evAll)
  try {
    const [ov, wl, wlf, ev, evf, ru, nd, se, inc, pf, tr, cmp, cnt, cov, act, lat, edg, aut, obs, md, fl, lrn, tst] = await Promise.allSettled([
      get<Overview>('/api/overview'),
      get<Workload[]>('/api/workloads'),
      wlFiltered ? get<Workload[]>('/api/workloads', wlParams) : Promise.resolve(null),
      get<AEvent[]>('/api/events', { significant: '1' }),
      evFiltered ? get<AEvent[]>('/api/events', evParams) : Promise.resolve(null),
      get<Rule[]>('/api/rules'),
      get<NodeInfo[]>('/api/nodes'),
      get<Settings>('/api/settings'),
      get<Incident[]>('/api/incidents'),
      get<Perf>('/api/perf'),
      get<TriageRow[]>('/api/triage'),
      get<Campaigns>('/api/campaigns'),
      get<Containment>('/api/containment'),
      get<Coverage>('/api/coverage'),
      get<Actor[]>('/api/actors'),
      get<Lateral>('/api/lateral'),
      get<Edge[]>('/api/edges'),
      get<Autonomy>('/api/autonomy'),
      get<string[]>('/api/observe-namespaces'),
      get<{ enforce: boolean; set: boolean }>('/api/mode'),
      get<FleetThreat[]>('/api/fleet'),
      get<string[]>('/api/learn-namespaces'),
      get<TraceStat[]>('/api/traces/stats'),
    ])
    const all = [ov, wl, wlf, ev, evf, ru, nd, se, inc, pf, tr, cmp, cnt, cov, act, lat, edg, aut, obs, md, fl, lrn, tst]
    store.offline = all.some(r => r.status === 'rejected')
    if (ov.status === 'fulfilled') store.overview = ov.value
    if (wl.status === 'fulfilled') store.allWorkloads = arr(wl.value)
    if (ev.status === 'fulfilled') store.allEvents = arr(ev.value)
    if (ru.status === 'fulfilled') store.rules = arr(ru.value)
    if (nd.status === 'fulfilled') store.nodes = arr(nd.value)
    if (se.status === 'fulfilled') store.settings = se.value
    if (inc.status === 'fulfilled') store.incidents = arr(inc.value)
    if (pf.status === 'fulfilled') store.perf = pf.value
    if (tr.status === 'fulfilled') store.triage = arr(tr.value)
    if (cmp.status === 'fulfilled') store.campaigns = cmp.value
    if (cnt.status === 'fulfilled') store.containment = cnt.value
    if (cov.status === 'fulfilled') store.coverage = cov.value
    if (act.status === 'fulfilled') store.actors = arr(act.value)
    if (lat.status === 'fulfilled') store.lateral = lat.value
    if (edg.status === 'fulfilled') store.edges = arr(edg.value)
    if (aut.status === 'fulfilled') store.autonomy = aut.value
    if (obs.status === 'fulfilled') store.observeNamespaces = arr(obs.value)
    if (md.status === 'fulfilled' && md.value) store.mode = md.value
    if (fl.status === 'fulfilled') store.fleet = arr(fl.value)
    if (lrn.status === 'fulfilled') store.learnNamespaces = arr(lrn.value)
    if (tst.status === 'fulfilled') store.traceStats = arr(tst.value)
    store.workloads = clientWorkloads(wlf.status === 'fulfilled' && wlf.value ? arr(wlf.value) : store.allWorkloads)
    store.events = clientEvents(evf.status === 'fulfilled' && evf.value ? arr(evf.value) : store.allEvents)
    const pod = pickChainPod()
    if (pod) {
      try { store.chain = arr(await get<ChainStep[]>('/api/chain', { pod })) } catch { store.offline = true }
    } else {
      store.chain = []
    }
    await loadModalChain()
    store.loaded = true
  } finally {
    inflight = false
  }
}

// Mutes are keyed by "namespace/pod" (C4): a pod name alone is ambiguous across namespaces.
export function muteKey(namespace: string, pod: string) { return `${namespace}/${pod}` }
export function isMuted(namespace: string, pod: string) { return store.muted.includes(muteKey(namespace, pod)) }

export async function mute(namespace: string, pod: string) {
  await req('POST', '/api/mutes', {}, { namespace, pod })
  const k = muteKey(namespace, pod)
  if (!store.muted.includes(k)) store.muted.push(k)
  await refresh()
}

export async function unmute(namespace: string, pod: string) {
  await req('DELETE', `/api/mutes/${encodeURIComponent(namespace)}/${encodeURIComponent(pod)}`)
  store.muted = store.muted.filter(k => k !== muteKey(namespace, pod))
  await refresh()
}

export async function setMode(enforce: boolean) {
  store.mode = { enforce, set: true } // optimistic: the agents converge within a poll interval
  await req('POST', '/api/mode', {}, { enforce })
  await refresh()
}

export async function observeNamespace(ns: string) {
  await req('POST', '/api/observe-namespaces', {}, { namespace: ns })
  if (!store.observeNamespaces.includes(ns)) store.observeNamespaces.push(ns)
  await refresh()
}

export async function unobserveNamespace(ns: string) {
  await req('DELETE', `/api/observe-namespaces/${encodeURIComponent(ns)}`)
  store.observeNamespaces = store.observeNamespaces.filter(n => n !== ns)
  await refresh()
}

export async function learnNamespace(ns: string) {
  await req('POST', '/api/learn-namespaces', {}, { namespace: ns })
  if (!store.learnNamespaces.includes(ns)) store.learnNamespaces.push(ns)
  await refresh()
}

export async function unlearnNamespace(ns: string) {
  await req('DELETE', `/api/learn-namespaces/${encodeURIComponent(ns)}`)
  store.learnNamespaces = store.learnNamespaces.filter(n => n !== ns)
  await refresh()
}

async function loadModalChain() {
  const pod = store.chainModalPod
  if (!pod) return
  try {
    const c = arr(await get<ChainStep[]>('/api/chain', { pod }))
    if (store.chainModalPod === pod) store.modalChain = c
  } catch { store.offline = true }
}

export function openChainModal(pod: string) {
  store.chainModalPod = pod
  store.modalChain = []
  loadModalChain()
}
export function closeChainModal() { store.chainModalPod = ''; store.modalChain = [] }
export const inspectChain = openChainModal

export async function exportIncident(pod: string) {
  const bundle = await get<unknown>('/api/export', { pod })
  const blob = new Blob([JSON.stringify(bundle, null, 2)], { type: 'application/json' })
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url
  a.download = `ariguard-incident-${pod}.json`
  document.body.appendChild(a)
  a.click()
  a.remove()
  URL.revokeObjectURL(url)
}

export function openRuleModal(r: Rule) { store.selectedRule = r }
export function closeRuleModal() { store.selectedRule = null }

export function startPolling() {
  const fromHash = location.hash.replace('#/', '') as Page
  if (['overview', 'workloads', 'events', 'incidents', 'triage', 'campaigns', 'fleet', 'actors', 'lateral', 'timeline', 'coverage', 'rules', 'nodes', 'performance', 'settings'].includes(fromHash)) store.page = fromHash
  watch(() => store.page, p => { location.hash = '#/' + p; window.scrollTo(0, 0) })
  watch(() => [store.range, store.customFrom, store.customTo, store.evAll, store.wlFilter, store.wlQ, store.evSev, store.evQ, store.chainPod], () => refresh())
  refresh()
  setInterval(refresh, POLL_MS)
}

/* formatting helpers */
export function toMs(t: number): number {
  if (t > 1e17) return t / 1e6
  if (t > 1e14) return t / 1e3
  if (t > 1e11) return t
  return t * 1000
}
export const pad = (n: number) => String(n).padStart(2, '0')
export function clock(ms: number) {
  const d = new Date(ms)
  return `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`
}
export const clockNs = (ns: number) => clock(ns / 1e6)
export function fmtNum(n: number) {
  if (n == null || isNaN(n)) return '0'
  return Math.abs(n) >= 100 ? Math.round(n).toLocaleString() : (Math.round(n * 10) / 10).toLocaleString()
}
export function fmtWindow(ns: number) {
  const s = ns / 1e9
  if (s >= 3600) return `${+(s / 3600).toFixed(1)}h`
  if (s >= 60) return `${+(s / 60).toFixed(1)}m`
  if (s >= 1) return `${+s.toFixed(1)}s`
  return `${Math.round(ns / 1e6)}ms`
}
export function fmtBytes(b: number) {
  if (b >= 1048576) return `${+(b / 1048576).toFixed(1)} MiB`
  return `${+(b / 1024).toFixed(1)} KiB`
}
export const isKill = (a: string) => (a || '').toLowerCase().includes('kill')
export const isDeny = (a: string) => (a || '').toLowerCase().includes('deny')
export function actLabel(a: string, enforced: boolean): { text: string; cls: string } {
  if (isKill(a)) return enforced ? { text: 'KILL', cls: 'act kill' } : { text: 'would kill', cls: 'dim' }
  if (isDeny(a)) return enforced ? { text: 'DENY', cls: 'act deny' } : { text: 'would deny', cls: 'dim' }
  if ((a || '').toLowerCase().includes('throttle')) return { text: 'throttle', cls: 'dim' }
  return { text: 'observe', cls: 'dim' }
}
export function nodeOk(s: string) { return ['ready', 'healthy', 'up', 'ok', 'online'].includes((s || '').toLowerCase()) }

/* short image: last path segment + tag, e.g. "docker.io/library/nginx:1.25" -> "nginx:1.25" */
export function shortImage(image?: string): string {
  const s = (image || '').trim()
  if (!s) return ''
  const at = s.indexOf('@')
  const ref = at >= 0 ? s.slice(0, at) : s
  const slash = ref.lastIndexOf('/')
  return slash >= 0 ? ref.slice(slash + 1) : ref
}

/* process context: "comm[pid]", or "comm", or "[pid]", or '' when both missing */
export function procLabel(comm?: string, pid?: number): string {
  const c = (comm || '').trim()
  const p = pid != null && !isNaN(pid) ? `[${pid}]` : ''
  return c ? c + p : p
}
