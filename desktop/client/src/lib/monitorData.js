const MIB = 1024 ** 2
const GIB = 1024 ** 3
const SERIES_LENGTH = 40

const BASE = Object.freeze({
  downMBps: 18.4,
  upMBps: 2.6,
  rttMs: 34,
  activeCount: 148,
  lossPct: 0,
  downTotalBytes: 42.3 * GIB,
  upTotalBytes: 6.1 * GIB,
  tcpCount: 112,
  udpCount: 36,
  jitterMs: 2,
  muxActiveLinks: 4,
})

const CONNECTION_SPECS = Object.freeze([
  { id: 'chrome-video', process: 'chrome.exe', target: 'rr4---sn-ogueln7s.googlevideo.com:443', protocol: 'UDP', policy: 'Proxy', rule: 'geosite:youtube', rttMs: 36, downBps: 11.8 * MIB, upBps: 180 * 1024, totalBytes: 1.86 * GIB, durationMs: 1_284_000, status: 'active' },
  { id: 'code-github', process: 'Code.exe', target: 'api.github.com:443', protocol: 'TCP', policy: 'Proxy', rule: 'geosite:github', rttMs: 31, downBps: 1.4 * MIB, upBps: 420 * 1024, totalBytes: 312 * MIB, durationMs: 462_000, status: 'active' },
  { id: 'docker-registry', process: 'dockerd.exe', target: 'registry-1.docker.io:443', protocol: 'TCP', policy: 'Proxy', rule: 'geosite:docker', rttMs: 48, downBps: 4.2 * MIB, upBps: 95 * 1024, totalBytes: 2.41 * GIB, durationMs: 738_000, status: 'active' },
  { id: 'telegram', process: 'Telegram.exe', target: '149.154.167.91:443', protocol: 'TCP', policy: 'Proxy', rule: 'geosite:telegram', rttMs: 33, downBps: 340 * 1024, upBps: 120 * 1024, totalBytes: 486 * MIB, durationMs: 3_606_000, status: 'active' },
  { id: 'discord', process: 'Discord.exe', target: '162.159.135.234:50002', protocol: 'UDP', policy: 'Proxy', rule: 'geosite:discord', rttMs: 29, downBps: 210 * 1024, upBps: 195 * 1024, totalBytes: 214 * MIB, durationMs: 2_214_000, status: 'active' },
  { id: 'git-ssh', process: 'git.exe', target: 'github.com:22', protocol: 'TCP', policy: 'Proxy', rule: 'geosite:github', rttMs: 35, downBps: 620 * 1024, upBps: 1.65 * MIB, totalBytes: 840 * MIB, durationMs: 156_000, status: 'active' },
  { id: 'curl-ubuntu', process: 'curl.exe', target: 'releases.ubuntu.com:443', protocol: 'TCP', policy: 'Proxy', rule: 'geosite:ubuntu', rttMs: 178, downBps: 1.1 * MIB, upBps: 28 * 1024, totalBytes: 640 * MIB, durationMs: 94_000, status: 'active' },
  { id: 'wechat', process: 'WeChat.exe', target: 'szshort.weixin.qq.com:443', protocol: 'TCP', policy: 'Direct', rule: 'geosite:cn', rttMs: 14, downBps: 48 * 1024, upBps: 22 * 1024, totalBytes: 94 * MIB, durationMs: 5_400_000, status: 'active' },
  { id: 'edge-bing', process: 'msedge.exe', target: 'cn.bing.com:443', protocol: 'TCP', policy: 'Direct', rule: 'geosite:cn', rttMs: 19, downBps: 125 * 1024, upBps: 18 * 1024, totalBytes: 68 * MIB, durationMs: 382_000, status: 'active' },
  { id: 'spotify', process: 'Spotify.exe', target: 'ap-gew4.spotify.com:4070', protocol: 'TCP', policy: 'Proxy', rule: 'geosite:spotify', rttMs: 92, downBps: 310 * 1024, upBps: 14 * 1024, totalBytes: 520 * MIB, durationMs: 1_902_000, status: 'active' },
  { id: 'ssh-lan', process: 'ssh.exe', target: '10.8.0.7:22', protocol: 'TCP', policy: 'Direct', rule: 'ip:10.8.0.7', rttMs: 11, downBps: 18 * 1024, upBps: 9 * 1024, totalBytes: 42 * MIB, durationMs: 921_000, status: 'active' },
  { id: 'pwsh-npm', process: 'pwsh.exe', target: 'registry.npmjs.org:443', protocol: 'TCP', policy: 'Proxy', rule: 'geosite:npm', rttMs: 42, downBps: 880 * 1024, upBps: 64 * 1024, totalBytes: 198 * MIB, durationMs: 48_000, status: 'active' },
  { id: 'chrome-ads', process: 'chrome.exe', target: 'ads.doubleclick.net:443', protocol: 'TCP', policy: 'Reject', rule: 'keyword:adservice', rttMs: 0, downBps: 0, upBps: 0, totalBytes: 0, durationMs: 0, status: 'active' },
  { id: 'steam', process: 'Steam.exe', target: '155.133.248.34:27019', protocol: 'UDP', policy: 'Proxy', rule: 'geosite:steam', rttMs: 142, downBps: 2.8 * MIB, upBps: 95 * 1024, totalBytes: 3.25 * GIB, durationMs: 2_784_000, status: 'active' },
  { id: 'obsidian-sync', process: 'obsidian.exe', target: 'sync.obsidian.md:443', protocol: 'TCP', policy: 'Proxy', rule: 'geosite:obsidian', rttMs: 38, downBps: 0, upBps: 0, totalBytes: 18 * MIB, durationMs: 612_000, status: 'closed' },
  { id: 'curl-tracking', process: 'curl.exe', target: 'tracking.example-analytics.net:443', protocol: 'TCP', policy: 'Reject', rule: 'keyword:analytics', rttMs: 0, downBps: 0, upBps: 0, totalBytes: 0, durationMs: 0, status: 'closed' },
])

export const MOCK_TUNNEL_FALLBACK = Object.freeze({
  nodeName: '东京 01',
  nodeAddress: '47.102.41.18:32000',
  nodeCipher: 'aes-128-cfb / aes-256-cfb',
  tunInterface: 'OpenPPP2',
  tunIp: '10.8.0.2/24',
  tunMtu: 1500,
  gateway: '10.8.0.1',
  physicalInterface: 'Ethernet 2',
  physicalGateway: '192.168.1.1',
  dns: '8.8.8.8 · 1.1.1.1',
  kernelVersion: '2.1.10.3',
  natType: 'Symmetric NAT',
  concurrency: 4,
  muxMode: 'compat',
  tcpStack: 'xtcp',
  connectionMode: '虚拟网卡',
  administrator: true,
})

export function createMockConnections() {
  return CONNECTION_SPECS.map((row) => ({ ...row }))
}

function seededNoise(index, salt = 0) {
  const value = Math.sin((index + 1) * 12.9898 + salt * 78.233) * 43758.5453
  return (value - Math.floor(value)) * 2 - 1
}

function clamp(value, min, max) {
  return Math.min(max, Math.max(min, value))
}

function seriesAt(base, index, spread) {
  return clamp(base * (1 + seededNoise(index, base) * spread), 0, Number.MAX_SAFE_INTEGER)
}

function appendSeries(values, value) {
  return [...(Array.isArray(values) ? values : []), value].slice(-SERIES_LENGTH)
}

function copySeries(values, fallback) {
  if (!Array.isArray(values) || values.length === 0) return Array.from({ length: SERIES_LENGTH }, () => fallback)
  return values.slice(-SERIES_LENGTH).map((value) => Number.isFinite(value) ? value : fallback)
}

function routeModeNormalized(routeMode) {
  return ['rules', 'global', 'direct'].includes(routeMode) ? routeMode : 'rules'
}

function mockPolicy(routeMode, policy, rttMs) {
  if (policy === 'Reject') return 'Reject'
  if (routeMode === 'direct') return 'Direct'
  if (routeMode === 'global') return policy === 'Direct' && rttMs < 20 ? 'Direct' : 'Proxy'
  return policy
}

export function createInitialMonitorState(now = Date.now()) {
  const sparklines = {
    downMBps: Array.from({ length: SERIES_LENGTH }, (_, index) => Number(seriesAt(BASE.downMBps, index, 0.18).toFixed(2))),
    upMBps: Array.from({ length: SERIES_LENGTH }, (_, index) => Number(seriesAt(BASE.upMBps, index, 0.2).toFixed(2))),
    rttMs: Array.from({ length: SERIES_LENGTH }, (_, index) => Math.round(seriesAt(BASE.rttMs, index, 0.1))),
    activeCount: Array.from({ length: SERIES_LENGTH }, (_, index) => Math.round(seriesAt(BASE.activeCount, index, 0.035))),
    lossPct: Array.from({ length: SERIES_LENGTH }, (_, index) => Number(Math.max(0, seededNoise(index, 3) * 0.035).toFixed(3))),
  }
  return {
    updatedAt: now,
    routeMode: 'rules',
    metrics: {
      downMBps: BASE.downMBps,
      upMBps: BASE.upMBps,
      downTotalBytes: BASE.downTotalBytes,
      upTotalBytes: BASE.upTotalBytes,
      rttMs: BASE.rttMs,
      jitterMs: BASE.jitterMs,
      activeCount: BASE.activeCount,
      tcpCount: BASE.tcpCount,
      udpCount: BASE.udpCount,
      lossPct: BASE.lossPct,
      muxActiveLinks: BASE.muxActiveLinks,
    },
    sparklines,
    connections: createMockConnections(),
  }
}

function stepConnection(row, index, elapsedSeconds, routeMode, routeChanged) {
  if (row.status === 'closed') return row
  const originalPolicy = row.policy
  const policy = routeChanged ? mockPolicy(routeMode, row.policy, row.rttMs) : row.policy
  if (policy === 'Reject') {
    return { ...row, policy, downBps: 0, upBps: 0, rttMs: 0 }
  }
  const resumed = routeChanged && originalPolicy === 'Reject'
  const rateFactor = resumed ? 0.15 : 1 + seededNoise(index, row.durationMs / 1000) * 0.12
  const downBps = Math.max(0, row.downBps * rateFactor)
  const upBps = Math.max(0, row.upBps * (1 + seededNoise(index, row.durationMs / 2000) * 0.1))
  const rttFactor = 1 + seededNoise(index, row.totalBytes / MIB) * 0.05
  const rttMs = Math.max(1, Math.round(row.rttMs * rttFactor))
  return {
    ...row,
    policy,
    downBps,
    upBps,
    rttMs,
    totalBytes: row.totalBytes + (downBps + upBps) * elapsedSeconds,
    durationMs: row.durationMs + elapsedSeconds * 1000,
  }
}

export function stepMonitorState(prev, routeMode = 'rules', now = Date.now()) {
  const current = prev || createInitialMonitorState(now)
  const nextRoute = routeModeNormalized(routeMode)
  const routeChanged = current.routeMode !== nextRoute
  const elapsedMs = Number(now) - Number(current.updatedAt || now)
  const elapsedSeconds = Number.isFinite(elapsedMs) && elapsedMs > 0 ? Math.min(elapsedMs / 1000, 5) : 1
  const metrics = current.metrics || BASE
  const downMBps = clamp(metrics.downMBps * (1 + seededNoise(Math.floor(now / 1000), 11) * 0.035), 0, 100)
  const upMBps = clamp(metrics.upMBps * (1 + seededNoise(Math.floor(now / 1000), 17) * 0.045), 0, 40)
  const rttMs = Math.max(1, Math.round(metrics.rttMs * (1 + seededNoise(Math.floor(now / 1000), 23) * 0.04)))
  const activeCount = Math.max(0, Math.round(metrics.activeCount + seededNoise(Math.floor(now / 1000), 29) * 2))
  const lossPct = clamp(metrics.lossPct + seededNoise(Math.floor(now / 1000), 31) * 0.006, 0, 100)
  const jitterMs = clamp(Math.abs(rttMs - metrics.rttMs) + 1.2, 0.2, 20)
  const connections = (current.connections || []).map((row, index) => stepConnection(row, index, elapsedSeconds, nextRoute, routeChanged))
  const activeConnections = connections.filter((row) => row.status !== 'closed').length
  const resolvedActiveCount = Math.max(activeCount, activeConnections)
  const tcpCount = Math.max(0, Math.round(resolvedActiveCount * (BASE.tcpCount / BASE.activeCount)))
  const udpCount = Math.max(0, resolvedActiveCount - tcpCount)
  const downTotalBytes = metrics.downTotalBytes + downMBps * MIB * elapsedSeconds
  const upTotalBytes = metrics.upTotalBytes + upMBps * MIB * elapsedSeconds
  return {
    ...current,
    updatedAt: Number(now),
    routeMode: nextRoute,
    metrics: {
      ...metrics,
      downMBps,
      upMBps,
      downTotalBytes,
      upTotalBytes,
      rttMs,
      jitterMs,
      activeCount: resolvedActiveCount,
      tcpCount,
      udpCount,
      lossPct,
      muxActiveLinks: metrics.muxActiveLinks || BASE.muxActiveLinks,
    },
    sparklines: {
      downMBps: appendSeries(copySeries(current.sparklines?.downMBps, downMBps), downMBps),
      upMBps: appendSeries(copySeries(current.sparklines?.upMBps, upMBps), upMBps),
      rttMs: appendSeries(copySeries(current.sparklines?.rttMs, rttMs), rttMs),
      activeCount: appendSeries(copySeries(current.sparklines?.activeCount, resolvedActiveCount), resolvedActiveCount),
      lossPct: appendSeries(copySeries(current.sparklines?.lossPct, lossPct), lossPct),
    },
    connections,
  }
}

export function computeHeatmapLevel(kind, value) {
  const amount = Number(value)
  if (!Number.isFinite(amount) || amount <= 0) return 'none'
  const thresholds = {
    down: [MIB, 5 * MIB, 12 * MIB, 20 * MIB],
    up: [0.3 * MIB, 1.5 * MIB, 4 * MIB, 4 * MIB],
    total: [50 * MIB, 300 * MIB, GIB, 3 * GIB],
    rtt: [80, 160, Number.POSITIVE_INFINITY, Number.POSITIVE_INFINITY],
  }[kind]
  if (!thresholds) return 'none'
  if (kind === 'rtt') {
    if (amount < thresholds[0]) return 'none'
    return amount <= thresholds[1] ? 'amber-1' : 'amber-2'
  }
  if (amount < thresholds[0]) return 'none'
  if (amount < thresholds[1]) return 'blue-1'
  if (kind === 'up' && amount >= thresholds[2]) return 'amber-2'
  if (kind === 'up') return 'blue-2'
  if (amount < thresholds[2]) return 'blue-2'
  if (amount < thresholds[3]) return 'amber-1'
  return 'amber-2'
}

function policyMatches(rowPolicy, policyFilter) {
  if (!policyFilter || policyFilter === 'all') return true
  return String(rowPolicy || '').toLowerCase() === policyFilter
}

export function filterConnections(rows, { query = '', policyFilter = 'all' } = {}) {
  const needle = String(query || '').trim().toLowerCase()
  return (Array.isArray(rows) ? rows : []).filter((row) => {
    if (!policyMatches(row.policy, policyFilter)) return false
    if (!needle) return true
    return [row.process, row.target, row.protocol, row.policy, row.rule]
      .some((value) => String(value || '').toLowerCase().includes(needle))
  })
}

function sumField(rows, field) {
  return rows.reduce((total, row) => total + (Number(row[field]) || 0), 0)
}

export function aggregateConnections(rows) {
  const list = Array.isArray(rows) ? rows : []
  const active = list.filter((row) => row.status !== 'closed')
  const tcp = list.filter((row) => String(row.protocol || '').toUpperCase() === 'TCP')
  const udp = list.filter((row) => String(row.protocol || '').toUpperCase() === 'UDP')
  const withRtt = active.filter((row) => Number.isFinite(row.rttMs) && row.rttMs > 0)
  const rttTotal = withRtt.reduce((total, row) => total + row.rttMs, 0)
  return {
    totalCount: list.length,
    activeCount: active.length,
    closedCount: list.length - active.length,
    tcpCount: tcp.length,
    udpCount: udp.length,
    downBps: sumField(list, 'downBps'),
    upBps: sumField(list, 'upBps'),
    avgRttMs: withRtt.length ? Math.round(rttTotal / withRtt.length) : 0,
    uniqueProcesses: new Set(list.map((row) => row.process).filter(Boolean)).size,
  }
}

function pathForPoints(points, close = false) {
  if (points.length === 0) return ''
  if (points.length === 1) {
    return `M ${points[0].x.toFixed(2)} ${points[0].y.toFixed(2)}${close ? ` L ${points[0].x.toFixed(2)} 0 Z` : ''}`
  }
  let path = `M ${points[0].x.toFixed(2)} ${points[0].y.toFixed(2)}`
  for (let index = 1; index < points.length; index += 1) {
    const previous = points[index - 1]
    const point = points[index]
    const middleX = (previous.x + point.x) / 2
    path += ` C ${middleX.toFixed(2)} ${previous.y.toFixed(2)}, ${middleX.toFixed(2)} ${point.y.toFixed(2)}, ${point.x.toFixed(2)} ${point.y.toFixed(2)}`
  }
  return close ? `${path} L ${points.at(-1).x.toFixed(2)} 0 L ${points[0].x.toFixed(2)} 0 Z` : path
}

export function buildSparklinePath(values, width = 180, height = 34) {
  const safeWidth = Number.isFinite(width) && width > 0 ? width : 180
  const safeHeight = Number.isFinite(height) && height > 0 ? height : 34
  const numbers = (Array.isArray(values) ? values : [])
    .map(Number)
    .filter(Number.isFinite)
  if (numbers.length === 0) return { linePath: '', areaPath: '' }
  const min = Math.min(...numbers)
  const max = Math.max(...numbers)
  const span = max - min
  const inset = Math.min(1, safeHeight / 4)
  const usableHeight = Math.max(0, safeHeight - inset * 2)
  const step = numbers.length > 1 ? safeWidth / (numbers.length - 1) : 0
  const points = numbers.map((value, index) => ({
    x: numbers.length === 1 ? 0 : index * step,
    y: span === 0 ? safeHeight / 2 : inset + (1 - (value - min) / span) * usableHeight,
  }))
  return { linePath: pathForPoints(points), areaPath: pathForPoints(points, true) }
}

export function isKnownGrade(grade) {
  return !!grade && grade !== 'Unknown' && grade !== '—'
}

export function gradeLabel(grade, translate) {
  if (!isKnownGrade(grade)) return ''
  return ({
    Excellent: translate('Excellent', '极好'),
    Outstanding: translate('Outstanding', '优秀'),
    Good: translate('Good', '良好'),
    Average: translate('Average', '一般'),
    Poor: translate('Poor', '很差'),
    Terrible: translate('Terrible', '极差'),
    Unusable: translate('Unusable', '不可用'),
  })[grade] || grade
}

export function formatRateMBps(bytesPerSec) {
  const amount = Number(bytesPerSec)
  if (!Number.isFinite(amount) || amount <= 0) return '0 B/s'
  if (amount < 1024) return `${Math.round(amount)} B/s`
  if (amount < MIB) return `${(amount / 1024).toFixed(1)} KB/s`
  return `${(amount / MIB).toFixed(1)} MB/s`
}

function parseJson(value) {
  if (value && typeof value === 'object') return value
  if (typeof value !== 'string' || !value.trim()) return null
  try {
    return JSON.parse(value)
  } catch {
    return null
  }
}

function currentConfigNode(state) {
  const config = parseJson(state?.config)
  const client = config?.client
  if (!client || typeof client !== 'object') return null
  const server = typeof client.server === 'string' ? client.server : ''
  const key = client.key && typeof client.key === 'object' ? client.key : null
  return { server, key }
}

function addressFromServer(server) {
  if (!server) return ''
  const body = server.replace(/^ppp:\/\//, '').replace(/^(wss?\/)/, '')
  return body.split('/')[0] || ''
}

function valueOr(value, fallback) {
  return value === undefined || value === null || value === '' ? fallback : value
}

function numberOr(value, fallback) {
  const number = Number(value)
  return Number.isFinite(number) && number > 0 ? number : fallback
}

export function deriveTunnelSummary(state, mockFallback = null) {
  const live = state?.runtime?.kind === 'tauri'
  const fallback = live ? null : mockFallback
  const config = parseJson(state?.config)
  const pick = (value, name) => valueOr(value, fallback?.[name] ?? '—')
  const nodes = Array.isArray(state?.subscription?.nodes) ? state.subscription.nodes : []
  const nodeId = state?.connection?.currentNodeId
  const node = live
    ? (nodeId ? nodes.find((item) => item.id === nodeId) || null : null)
    : (nodes.find((item) => item.id === nodeId) || nodes[0] || null)
  const configNode = currentConfigNode(state)
  const launch = state?.launchOptions || {}
  const stats = state?.stats || {}
  const sample = state?.sample || stats
  const nodeAddress = node?.address || addressFromServer(configNode?.server)
  const key = configNode?.key || (config?.key && typeof config.key === 'object' ? config.key : null)
  const cipher = key?.protocol
    ? [key.protocol, key.transport].filter(Boolean).join(' / ')
    : ''
  const dns = [launch.dns1, launch.dns2].filter(Boolean).join(' · ') || sample.hostDns || ''
  const concurrency = numberOr(launch.mux, fallback?.concurrency ?? null)
  const connectionMode = state?.settings?.connectionMode
  const connectionModeLabel = connectionMode === 'client' ? '虚拟网卡' : connectionMode === 'proxy' ? '代理模式' : ''
  const rawVersion = String(state?.kernel?.version || '').trim().replace(/^version\s*:\s*/i, '')
  return {
    nodeName: pick(node?.name, 'nodeName'),
    nodeAddress: pick(nodeAddress, 'nodeAddress'),
    nodeCipher: pick(cipher, 'nodeCipher'),
    tunInterface: pick('', 'tunInterface'),
    tunIp: pick(sample.tunIp || launch.tunIp, 'tunIp'),
    tunMtu: pick('', 'tunMtu'),
    gateway: pick(sample.gateway || launch.gateway, 'gateway'),
    physicalInterface: pick(sample.physicalInterface, 'physicalInterface'),
    physicalGateway: pick(sample.physicalGateway, 'physicalGateway'),
    dns: pick(dns, 'dns'),
    kernelVersion: pick(rawVersion, 'kernelVersion'),
    natType: pick(sample.p2pState, 'natType'),
    concurrency: concurrency ?? '—',
    muxMode: pick(sample.effectiveMuxMode || launch.muxMode, 'muxMode'),
    tcpStack: pick(sample.tcpStack || launch.tcpStack, 'tcpStack'),
    connectionMode: pick(connectionModeLabel, 'connectionMode'),
    administrator: typeof state?.administrator === 'boolean'
      ? state.administrator
      : (fallback?.administrator ?? '—'),
  }
}

export function createLiveConnections(state) {
  const raw = state?.stats?.tauriConnections ?? state?.stats?.connections
  if (!Array.isArray(raw) || raw.length === 0) return []
  const now = Number.isFinite(state?.stats?.sampledAt) ? state.stats.sampledAt : Date.now()
  return raw
    .filter((row) => row && typeof row === 'object' && row.target)
    .map((row, index) => {
      const durationMs = Number.isFinite(row.durationMs) && row.durationMs >= 0
        ? Math.round(row.durationMs)
        : (Number.isFinite(row.startedAt) && row.startedAt > 0 ? Math.max(0, now - row.startedAt) : 0)
      const startedAt = Number.isFinite(row.startedAt) && row.startedAt > 0
        ? row.startedAt
        : Math.max(0, now - durationMs)
      return {
        id: String(row.id || `live-${index}`),
        process: String(row.process || row.proxyType || 'unknown'),
        target: String(row.target),
        protocol: String(row.protocol || 'TCP').toUpperCase(),
        policy: String(row.policy || 'Proxy'),
        rule: String(row.rule || (row.proxyType ? `${row.proxyType}-proxy` : '')),
        rttMs: Number.isFinite(row.rttMs) && row.rttMs > 0 ? Math.round(row.rttMs) : null,
        downBps: Number.isFinite(row.downBps) && row.downBps > 0 ? row.downBps : 0,
        upBps: Number.isFinite(row.upBps) && row.upBps > 0 ? row.upBps : 0,
        totalBytes: Number.isFinite(row.totalBytes) && row.totalBytes >= 0 ? row.totalBytes : 0,
        startedAt,
        durationMs,
        status: row.status === 'closed' ? 'closed' : 'active',
      }
    })
}

export function buildLiveMetrics(state) {
  const stats = state?.stats || {}
  const sample = state?.sample || state?.stats || state || {}
  const rxRateMbps = Number.isFinite(sample.rxRateMbps) ? Math.max(0, sample.rxRateMbps) : 0
  const txRateMbps = Number.isFinite(sample.txRateMbps) ? Math.max(0, sample.txRateMbps) : 0
  const rxBytes = Number.isFinite(sample.rxBytes) ? Math.max(0, sample.rxBytes) : 0
  const txBytes = Number.isFinite(sample.txBytes) ? Math.max(0, sample.txBytes) : 0
  const activeLinks = Number.isFinite(sample.activeLinks) ? Math.max(0, sample.activeLinks) : 0
  const muxActiveLinks = Number.isFinite(sample.muxActiveLinks) ? Math.max(0, sample.muxActiveLinks) : 0
  const quality = Number.isFinite(sample.qualityPercent) ? Math.max(0, Math.min(100, sample.qualityPercent)) : 0
  const lossPct = Number.isFinite(sample.lossPct)
    ? Math.max(0, Math.min(100, sample.lossPct))
    : null
  const sampledAt = Number.isFinite(sample.sampledAt) ? sample.sampledAt : null
  const nodes = Array.isArray(state?.subscription?.nodes) ? state.subscription.nodes : []
  const current = nodes.find((node) => node.id === state?.connection?.currentNodeId)
  const rttMs = Number.isFinite(current?.latencyMs) ? current.latencyMs : null
  const history = Array.isArray(state?.history) ? state.history : []
  const series = (key, value, valueIsBytes = false) => {
    const points = history.map((point) => Number(point?.[key])).filter(Number.isFinite)
    const converted = valueIsBytes ? points.map((point) => point / 8) : points
    if (Number.isFinite(value) && (converted.length === 0 || converted.at(-1) !== value)) converted.push(value)
    return converted.slice(-SERIES_LENGTH)
  }
  const downMBps = rxRateMbps / 8
  const upMBps = txRateMbps / 8
  const hasFlowTelemetry = Boolean(sample.hasFlowTelemetry)
  const liveFlows = hasFlowTelemetry ? createLiveConnections({ stats: sample }) : []
  const activeFlows = hasFlowTelemetry ? liveFlows.filter((row) => row.status !== 'closed') : []
  const flowAggregate = hasFlowTelemetry ? aggregateConnections(activeFlows) : null
  return {
    downMBps,
    upMBps,
    downTotalBytes: rxBytes,
    upTotalBytes: txBytes,
    rttMs,
    jitterMs: null,
    activeCount: flowAggregate ? flowAggregate.activeCount : null,
    tcpCount: flowAggregate ? flowAggregate.tcpCount : null,
    udpCount: flowAggregate ? flowAggregate.udpCount : null,
    lossPct,
    muxActiveLinks,
    sampledAt,
    sparklines: {
      downMBps: series('rx', downMBps, true),
      upMBps: series('tx', upMBps, true),
      rttMs: Number.isFinite(rttMs) ? [rttMs] : [],
      activeCount: [],
      lossPct: lossPct === null ? [] : [lossPct],
    },
  }
}

export function deriveConnectionPolicy(state) {
  const routing = String(state?.config || '')
  const match = routing.match(/^\s*default\s+(direct|proxy|reject)\b/im)
  if (!match) return 'unknown'
  return match[1].toLowerCase()
}
