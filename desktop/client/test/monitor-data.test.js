import test from 'node:test'
import assert from 'node:assert/strict'

import {
  aggregateConnections,
  buildLiveMetrics,
  buildSparklinePath,
  computeHeatmapLevel,
  createInitialMonitorState,
  createLiveConnections,
  deriveConnectionPolicy,
  deriveTunnelSummary,
  filterConnections,
  formatRateMBps,
  gradeLabel,
  isKnownGrade,
  MOCK_TUNNEL_FALLBACK,
  stepMonitorState,
} from '../src/lib/monitorData.js'
import { createMonitorStore } from '../src/lib/monitorStore.js'
import { createEmptyClientState } from '../src/lib/runtime/model.js'

test('quality labels keep unknown and translated grades distinct', () => {
  const translate = (en, zh) => zh
  for (const grade of [null, undefined, '', 'Unknown', '—']) {
    assert.equal(isKnownGrade(grade), false)
    assert.equal(gradeLabel(grade, translate), '')
  }
  assert.equal(gradeLabel('Good', translate), '良好')
  assert.equal(gradeLabel('Custom grade', translate), 'Custom grade')
})

const MIB = 1024 ** 2
const GIB = 1024 ** 3

function connection(overrides = {}) {
  return {
    process: 'Code.exe', target: 'api.github.com:443', protocol: 'TCP', policy: 'Proxy',
    rule: 'geosite:github', rttMs: 31, downBps: 1.4 * MIB, upBps: 420 * 1024,
    totalBytes: 312 * MIB, durationMs: 462_000, status: 'active', ...overrides,
  }
}

test('empty runtime state defaults to the dark appearance contract', () => {
  assert.equal(createEmptyClientState().settings.appearance, 'dark')
})

test('initial monitor state seeds five fixed sparklines and the representative rows', () => {
  const state = createInitialMonitorState(1234)
  assert.equal(state.updatedAt, 1234)
  assert.deepEqual(Object.keys(state.sparklines), ['downMBps', 'upMBps', 'rttMs', 'activeCount', 'lossPct'])
  for (const values of Object.values(state.sparklines)) assert.equal(values.length, 40)
  assert.ok(Math.abs(state.metrics.downMBps - 18.4) < 0.01)
  assert.ok(Math.abs(state.metrics.upMBps - 2.6) < 0.01)
  assert.equal(state.metrics.rttMs, 34)
  assert.equal(state.metrics.activeCount, 148)
  assert.equal(state.metrics.tcpCount, 112)
  assert.equal(state.metrics.udpCount, 36)
  assert.equal(state.metrics.muxActiveLinks, 4)
  assert.equal(state.connections.length, 16)
  assert.equal(state.connections.filter((row) => row.status === 'closed').length, 2)
  assert.equal(state.connections.find((row) => row.process === 'Steam.exe').policy, 'Proxy')
  assert.equal(state.connections.find((row) => row.target.includes('doubleclick')).policy, 'Reject')
})

test('mock connections are independent copies', () => {
  const first = createInitialMonitorState(1)
  first.connections[0].downBps = 0
  const second = createInitialMonitorState(2)
  assert.notEqual(second.connections[0].downBps, 0)
})

test('stepMonitorState is bounded, non-mutating, and keeps 40-point series', () => {
  const initial = createInitialMonitorState(1_000)
  const original = structuredClone(initial)
  const next = stepMonitorState(initial, 'rules', 2_000)
  assert.deepEqual(initial, original)
  assert.equal(next.updatedAt, 2_000)
  assert.equal(next.sparklines.downMBps.length, 40)
  assert.equal(next.sparklines.upMBps.length, 40)
  assert.equal(next.sparklines.rttMs.length, 40)
  assert.equal(next.sparklines.activeCount.length, 40)
  assert.equal(next.sparklines.lossPct.length, 40)
  assert.ok(Math.abs(next.metrics.downMBps - initial.metrics.downMBps) < initial.metrics.downMBps * 0.1)
  assert.ok(Math.abs(next.metrics.upMBps - initial.metrics.upMBps) < initial.metrics.upMBps * 0.1)
  assert.ok(Math.abs(next.metrics.rttMs - initial.metrics.rttMs) <= 3)
  assert.ok(Math.abs(next.metrics.activeCount - initial.metrics.activeCount) <= 3)
  assert.ok(next.metrics.downTotalBytes > initial.metrics.downTotalBytes)
  assert.ok(next.metrics.upTotalBytes > initial.metrics.upTotalBytes)
  assert.equal(next.metrics.tcpCount + next.metrics.udpCount, next.metrics.activeCount)
  assert.ok(next.connections.every((row) => Number.isFinite(row.downBps) && Number.isFinite(row.rttMs)))
})

test('route mode changes update mock policy without inventing real telemetry', () => {
  const initial = createInitialMonitorState(1_000)
  const direct = stepMonitorState(initial, 'direct', 2_000)
  assert.equal(direct.routeMode, 'direct')
  assert.ok(direct.connections.filter((row) => row.status !== 'closed' && row.rule !== 'keyword:adservice').every((row) => row.policy === 'Direct'))
  const global = stepMonitorState(direct, 'global', 3_000)
  assert.equal(global.routeMode, 'global')
  assert.ok(global.connections.some((row) => row.policy === 'Proxy'))
})

test('heatmap thresholds cover every column kind and boundary', () => {
  assert.equal(computeHeatmapLevel('down', 0), 'none')
  assert.equal(computeHeatmapLevel('down', MIB), 'blue-1')
  assert.equal(computeHeatmapLevel('down', 5 * MIB), 'blue-2')
  assert.equal(computeHeatmapLevel('down', 12 * MIB), 'amber-1')
  assert.equal(computeHeatmapLevel('down', 20 * MIB), 'amber-2')
  assert.equal(computeHeatmapLevel('up', 0.3 * MIB), 'blue-1')
  assert.equal(computeHeatmapLevel('up', 1.5 * MIB), 'blue-2')
  assert.equal(computeHeatmapLevel('up', 4 * MIB), 'amber-2')
  assert.equal(computeHeatmapLevel('total', 50 * MIB), 'blue-1')
  assert.equal(computeHeatmapLevel('total', 300 * MIB), 'blue-2')
  assert.equal(computeHeatmapLevel('total', GIB), 'amber-1')
  assert.equal(computeHeatmapLevel('total', 3 * GIB), 'amber-2')
  assert.equal(computeHeatmapLevel('rtt', 79), 'none')
  assert.equal(computeHeatmapLevel('rtt', 80), 'amber-1')
  assert.equal(computeHeatmapLevel('rtt', 160), 'amber-1')
  assert.equal(computeHeatmapLevel('rtt', 161), 'amber-2')
  assert.equal(computeHeatmapLevel('unknown', 1), 'none')
  assert.equal(computeHeatmapLevel('down', Number.NaN), 'none')
})

test('filterConnections searches all visible fields and applies policy filters', () => {
  const rows = [
    connection(),
    connection({ process: 'WeChat.exe', target: 'szshort.weixin.qq.com:443', policy: 'Direct', rule: 'geosite:cn' }),
    connection({ process: 'chrome.exe', target: 'ads.doubleclick.net:443', policy: 'Reject', rule: 'keyword:adservice' }),
  ]
  assert.deepEqual(filterConnections(rows, { query: 'GITHUB' }).map((row) => row.process), ['Code.exe'])
  assert.deepEqual(filterConnections(rows, { query: 'weixin' }).map((row) => row.process), ['WeChat.exe'])
  assert.deepEqual(filterConnections(rows, { query: 'adservice' }).map((row) => row.process), ['chrome.exe'])
  assert.deepEqual(filterConnections(rows, { query: 'udp' }), [])
  assert.equal(filterConnections(rows, { policyFilter: 'direct' }).length, 1)
  assert.equal(filterConnections(rows, { policyFilter: 'reject' }).length, 1)
  assert.equal(filterConnections(rows, { policyFilter: 'all' }).length, 3)
  assert.equal(filterConnections(rows, { query: '  github  ', policyFilter: 'proxy' }).length, 1)
})

test('aggregateConnections separates active and closed rows', () => {
  const rows = [
    connection(),
    connection({ protocol: 'UDP', downBps: MIB, upBps: 0, rttMs: 43 }),
    connection({ status: 'closed', downBps: 9 * MIB, upBps: 9 * MIB, rttMs: 99 }),
  ]
  const aggregate = aggregateConnections(rows)
  assert.equal(aggregate.totalCount, 3)
  assert.equal(aggregate.activeCount, 2)
  assert.equal(aggregate.closedCount, 1)
  assert.equal(aggregate.tcpCount, 2)
  assert.equal(aggregate.udpCount, 1)
  assert.equal(aggregate.downBps, 1.4 * MIB + MIB + 9 * MIB)
  assert.equal(aggregate.upBps, 420 * 1024 + 9 * MIB)
  assert.equal(aggregate.avgRttMs, 37)
  assert.equal(aggregate.uniqueProcesses, 1)
  assert.deepEqual(aggregateConnections([]), {
    totalCount: 0, activeCount: 0, closedCount: 0, tcpCount: 0, udpCount: 0,
    downBps: 0, upBps: 0, avgRttMs: 0, uniqueProcesses: 0,
  })
})

test('buildSparklinePath is finite and stable for empty, constant, and varying input', () => {
  assert.deepEqual(buildSparklinePath([]), { linePath: '', areaPath: '' })
  const constant = buildSparklinePath([2, 2, 2], 100, 20)
  assert.match(constant.linePath, /^M 0\.00 10\.00/)
  assert.match(constant.areaPath, /Z$/)
  assert.doesNotMatch(constant.linePath, /NaN|Infinity/)
  const varying = buildSparklinePath([0, 10, 5], 100, 20)
  assert.doesNotMatch(varying.linePath, /NaN|Infinity/)
  assert.match(varying.linePath, /^M 0\.00 19\.00/)
  const single = buildSparklinePath([3])
  assert.equal(single.linePath, 'M 0.00 17.00')
})

test('formatRateMBps adapts units and does not render negative or non-finite values', () => {
  assert.equal(formatRateMBps(0), '0 B/s')
  assert.equal(formatRateMBps(512), '512 B/s')
  assert.equal(formatRateMBps(1536), '1.5 KB/s')
  assert.equal(formatRateMBps(18.4 * MIB), '18.4 MB/s')
  assert.equal(formatRateMBps(Number.NaN), '0 B/s')
  assert.equal(formatRateMBps(-1), '0 B/s')
})

test('deriveTunnelSummary uses live values, omits unknown host fields, and only falls back in demo mode', () => {
  const liveState = {
    runtime: { kind: 'tauri' },
    connection: { currentNodeId: 'n1' },
    subscription: { nodes: [{ id: 'n1', name: 'Tokyo', address: '203.0.113.8:443', latencyMs: 28 }] },
    config: JSON.stringify({ client: { server: 'ppp://203.0.113.8:443/', key: { protocol: 'aes-256-gcm', transport: 'chacha20-poly1305' } } }),
    launchOptions: { tunIp: '10.8.0.2/24', gateway: '10.8.0.1', dns1: '1.1.1.1', dns2: '8.8.8.8', mux: 8, muxMode: 'flow' },
    stats: { tunIp: '10.8.0.2/24', gateway: '10.8.0.1', p2pState: 'direct', effectiveMuxMode: 'flow', tcpStack: 'lwip' },
    kernel: { version: '2.1.10.3' },
    administrator: false,
    settings: { connectionMode: 'client' },
  }
  const live = deriveTunnelSummary(liveState, MOCK_TUNNEL_FALLBACK)
  assert.equal(live.nodeName, 'Tokyo')
  assert.equal(live.nodeAddress, '203.0.113.8:443')
  assert.equal(live.nodeCipher, 'aes-256-gcm / chacha20-poly1305')
  assert.equal(live.tunIp, '10.8.0.2/24')
  assert.equal(live.gateway, '10.8.0.1')
  assert.equal(live.dns, '1.1.1.1 · 8.8.8.8')
  assert.equal(live.kernelVersion, '2.1.10.3')
  assert.equal(live.concurrency, 8)
  assert.equal(live.muxMode, 'flow')
  assert.equal(live.tcpStack, 'lwip')
  assert.equal(live.administrator, false)
  for (const key of ['tunInterface', 'tunMtu', 'physicalInterface', 'physicalGateway']) assert.equal(live[key], '—')
  const demo = deriveTunnelSummary({ runtime: { kind: 'demo' }, subscription: { nodes: [] } }, MOCK_TUNNEL_FALLBACK)
  assert.equal(demo.nodeName, '东京 01')
  assert.equal(demo.tunMtu, 1500)
  assert.equal(demo.physicalInterface, 'Ethernet 2')
  assert.equal(demo.administrator, true)
})

test('buildLiveMetrics converts Mbps to MB/s and keeps honest unknowns null', () => {
  const metrics = buildLiveMetrics({
    connection: { currentNodeId: 'n1' },
    subscription: { nodes: [{ id: 'n1', latencyMs: 28 }] },
    stats: {
      rxRateMbps: 147.2, txRateMbps: 20.8, rxBytes: 4 * GIB, txBytes: 512 * MIB,
      qualityPercent: 98.5, activeLinks: 4, muxActiveLinks: 4, sampledAt: 777,
    },
    history: [{ time: 1, rx: 80, tx: 8 }, { time: 2, rx: 160, tx: 16 }],
  })
  assert.equal(metrics.downMBps, 18.4)
  assert.equal(metrics.upMBps, 2.6)
  assert.equal(metrics.downTotalBytes, 4 * GIB)
  assert.equal(metrics.upTotalBytes, 512 * MIB)
  assert.equal(metrics.rttMs, 28)
  assert.equal(metrics.jitterMs, null)
  assert.equal(metrics.activeCount, null)
  assert.equal(metrics.tcpCount, null)
  assert.equal(metrics.udpCount, null)
  assert.equal(metrics.lossPct, null)
  assert.deepEqual(metrics.sparklines.downMBps, [10, 20, 18.4])
  assert.deepEqual(metrics.sparklines.upMBps, [1, 2, 2.6])
  assert.deepEqual(metrics.sparklines.rttMs, [28])
  assert.equal(metrics.sparklines.downMBps.length, 3)
  assert.deepEqual(metrics.sparklines.activeCount, [])
  assert.deepEqual(metrics.sparklines.lossPct, [])
  const unavailable = buildLiveMetrics({})
  assert.equal(unavailable.rttMs, null)
  assert.equal(unavailable.jitterMs, null)
  assert.equal(unavailable.lossPct, null)
  assert.deepEqual(unavailable.sparklines.downMBps, [0])
  const sampled = buildLiveMetrics({
    stats: { rxRateMbps: 0, sampledAt: 1 },
    sample: { rxRateMbps: 80, txRateMbps: 16, activeLinks: 4, qualityPercent: 100, sampledAt: 2 },
  })
  assert.equal(sampled.downMBps, 10)
  assert.equal(sampled.sampledAt, 2)
})

test('deriveConnectionPolicy only reads the explicit default action', () => {
  assert.equal(deriveConnectionPolicy({ config: 'default proxy\ndns direct local\n' }), 'proxy')
  assert.equal(deriveConnectionPolicy({ config: 'default direct\n' }), 'direct')
  assert.equal(deriveConnectionPolicy({ config: 'default reject\n' }), 'reject')
  assert.equal(deriveConnectionPolicy({ config: 'client/routing' }), 'unknown')
  assert.equal(deriveConnectionPolicy({}), 'unknown')
})

test('demo store exposes readable snapshots and refreshes through its timer', () => {
  let intervalCallback = null
  let cleared = 0
  let clock = 1_000
  const store = createMonitorStore({
    runtimeKind: 'demo',
    now: () => clock,
    requestFrame: (callback) => callback(),
    setInterval: (callback) => { intervalCallback = callback; return { unref() {} } },
    clearInterval: () => { cleared += 1 },
  })
  const snapshots = []
  const unsubscribe = store.subscribe((value) => snapshots.push(value))
  assert.equal(snapshots[0].kind, 'demo')
  assert.equal(snapshots[0].source, 'mock')
  assert.equal(snapshots[0].connections.length, 16)
  assert.equal(snapshots[0].aggregate.activeCount, 14)
  assert.equal(snapshots[0].tunnel.nodeName, '东京 01')
  assert.ok(intervalCallback)
  clock = 2_000
  intervalCallback()
  assert.equal(snapshots.at(-1).updatedAt, 2_000)
  assert.ok(snapshots.at(-1).metrics.downTotalBytes > snapshots[0].metrics.downTotalBytes)
  store.setRoute('direct')
  assert.equal(snapshots.at(-1).routeMode, 'direct')
  assert.ok(snapshots.at(-1).connections.filter((row) => row.status !== 'closed' && row.rule !== 'keyword:adservice').every((row) => row.policy === 'Direct'), 'route changes must update mock rows immediately')
  store.setPaused(true)
  assert.equal(snapshots.at(-1).paused, true)
  assert.equal(cleared, 1)
  store.clearClosed()
  assert.equal(snapshots.at(-1).connections.length, 14)
  assert.equal(snapshots.at(-1).aggregate.closedCount, 0)
  unsubscribe()
  assert.ok(cleared >= 1)
})

test('tauri store stays live, previews table rows only, and never fabricates tunnel data', () => {
  let intervalCallback = null
  let clock = 1_000
  const store = createMonitorStore({
    runtimeKind: 'tauri',
    now: () => clock,
    requestFrame: (callback) => callback(),
    setInterval: (callback) => { intervalCallback = callback; return { unref() {} } },
    clearInterval: () => {},
  })
  const snapshots = []
  const unsubscribe = store.subscribe((value) => snapshots.push(value))
  store.setRuntimeState({
    config: 'default proxy\n',
    connection: { currentNodeId: 'n1', status: 'connected' },
    subscription: { nodes: [{ id: 'n1', name: 'Tokyo', address: '203.0.113.8:443', latencyMs: 28 }] },
    launchOptions: { dns1: '1.1.1.1' },
    stats: { rxRateMbps: 80, txRateMbps: 16, rxBytes: 1000, txBytes: 500, qualityPercent: 99, activeLinks: 4, muxActiveLinks: 4, sampledAt: 1000 },
    settings: { connectionMode: 'client' },
    administrator: false,
  })
  const live = snapshots.at(-1)
  assert.equal(live.kind, 'tauri')
  assert.equal(live.source, 'live')
  assert.equal(live.connections.length, 0)
  assert.equal(live.metrics.downMBps, 10)
  assert.equal(live.policy, 'proxy')
  assert.deepEqual(live.connectionSummary, { total: 0, filtered: 0, downBps: 10 * MIB, upBps: 2 * MIB, avgRttMs: 28 })
  assert.equal(live.tunnel.nodeName, 'Tokyo')
  assert.equal(live.tunnel.tunInterface, '—')
  assert.equal(live.tunnel.administrator, false)
  store.setSimulateLive(true)
  const preview = snapshots.at(-1)
  assert.equal(preview.source, 'mock-preview')
  assert.equal(preview.connections.length, 16)
  assert.equal(preview.metrics.downMBps, 10)
  assert.equal(preview.tunnel.nodeName, 'Tokyo')
  assert.equal(preview.connectionSummary.filtered, 16)
  assert.ok(intervalCallback)
  clock = 2_000
  intervalCallback()
  assert.equal(snapshots.at(-1).metrics.downMBps, 10)
  store.setSimulateLive(false)
  assert.equal(snapshots.at(-1).connections.length, 0)
  unsubscribe()
})

test('refresh choices are clamped to the supported 1/2/5 second cadence', () => {
  let delay = null
  const store = createMonitorStore({
    runtimeKind: 'demo',
    setInterval: (_, ms) => { delay = ms; return { unref() {} } },
    clearInterval: () => {},
  })
  const unsubscribe = store.subscribe(() => {})
  assert.equal(delay, 1000)
  store.setRefreshSeconds(5)
  assert.equal(delay, 5000)
  store.setRefreshSeconds(3)
  assert.equal(delay, 1000)
  unsubscribe()
})

test('live flow telemetry populates connections, active counts, physical nic info, and clearClosed', () => {
  const runtimeState = {
    runtime: { kind: 'tauri' },
    connection: { currentNodeId: 'n1', status: 'connected', sessionId: 1 },
    subscription: { nodes: [{ id: 'n1', name: 'Haruka LAX', address: 'example.test:443', latencyMs: 42 }] },
    kernel: { version: 'Version: 2.1.10.2' },
    stats: {
      rxRateMbps: 16,
      txRateMbps: 4,
      rxBytes: 10 * MIB,
      txBytes: 2 * MIB,
      activeLinks: 2,
      muxActiveLinks: 1,
      sampledAt: 5000,
      hasFlowTelemetry: true,
      physicalInterface: 'Ethernet (Intel I225-V)',
      physicalGateway: '192.168.1.1',
      hostDns: '192.168.1.1 · 1.1.1.1',
      connections: [
        {
          id: 'flow-1',
          process: 'chrome.exe',
          target: 'api.github.com:443',
          protocol: 'TCP',
          policy: 'Proxy',
          rule: 'http-proxy',
          rttMs: 36,
          downBps: 2 * MIB,
          upBps: 512 * 1024,
          totalBytes: 8 * MIB,
          durationMs: 12_500,
          status: 'active',
        },
        {
          id: 'flow-2',
          process: 'curl.exe',
          target: 'example.com:80',
          protocol: 'TCP',
          policy: 'Direct',
          rule: 'direct',
          rttMs: 18,
          downBps: 0,
          upBps: 0,
          totalBytes: 4096,
          durationMs: 2_000,
          status: 'closed',
        },
      ],
    },
    settings: { connectionMode: 'proxy' },
    administrator: false,
  }

  const liveRows = createLiveConnections(runtimeState)
  assert.equal(liveRows.length, 2)
  assert.equal(liveRows[0].process, 'chrome.exe')
  assert.equal(liveRows[0].durationMs, 12_500)

  const metrics = buildLiveMetrics(runtimeState)
  assert.equal(metrics.activeCount, 1)
  assert.equal(metrics.tcpCount, 1)
  assert.equal(metrics.udpCount, 0)

  const summary = deriveTunnelSummary(runtimeState)
  assert.equal(summary.kernelVersion, '2.1.10.2')
  assert.equal(summary.physicalInterface, 'Ethernet (Intel I225-V)')
  assert.equal(summary.physicalGateway, '192.168.1.1')
  assert.equal(summary.dns, '192.168.1.1 · 1.1.1.1')

  const store = createMonitorStore({
    runtimeKind: 'tauri',
    requestFrame: (cb) => cb(),
    setInterval: () => ({ unref() {} }),
    clearInterval: () => {},
  })
  const unsubscribe = store.subscribe(() => {})
  store.setRuntimeState(runtimeState)
  assert.equal(store.getSnapshot().hasFlowTelemetry, true)
  assert.equal(store.getSnapshot().connections.length, 2)
  assert.equal(store.clearClosed(), 1)
  assert.equal(store.getSnapshot().connections.length, 1)
  // A new session resets dismissed live flow ids so reused kernel IDs remain visible.
  store.setRuntimeState({ ...runtimeState, connection: { ...runtimeState.connection, sessionId: 2 } })
  assert.equal(store.getSnapshot().connections.length, 2)
  unsubscribe()
})
