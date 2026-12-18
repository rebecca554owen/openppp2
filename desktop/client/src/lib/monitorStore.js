import {
  aggregateConnections,
  buildLiveMetrics,
  createInitialMonitorState,
  createLiveConnections,
  deriveConnectionPolicy,
  deriveTunnelSummary,
  MOCK_TUNNEL_FALLBACK,
  stepMonitorState,
} from './monitorData.js'

function clampRefresh(value) {
  const seconds = Number(value)
  return [1, 2, 5].includes(seconds) ? seconds : 1
}

function normalizeRoute(value) {
  return ['rules', 'global', 'direct'].includes(value) ? value : 'rules'
}

function fromConnectionPolicy(value) {
  const policy = String(value || '').toLowerCase()
  return ['proxy', 'direct'].includes(policy) ? policy : 'rules'
}

function nextFrame(callback) {
  if (typeof globalThis.requestAnimationFrame === 'function') return globalThis.requestAnimationFrame(callback)
  return setTimeout(callback, 16)
}

export function createMonitorStore({
  runtimeKind = 'demo',
  routeMode = 'rules',
  refreshSeconds = 1,
  now = () => Date.now(),
  requestFrame = nextFrame,
  setInterval: scheduleInterval = setInterval,
  clearInterval: cancelInterval = clearInterval,
} = {}) {
  const live = runtimeKind === 'tauri'
  let mockState = live ? null : createInitialMonitorState(now())
  let snapshot = null
  let runtimeState = null
  let currentRoute = normalizeRoute(routeMode)
  let mockRoute = currentRoute
  let refreshMs = clampRefresh(refreshSeconds) * 1000
  let paused = false
  let simulateLive = false
  let dismissedLiveIds = new Set()
  let lastSessionId = null
  let frozenSnapshot = null
  let timer = null
  let tickGeneration = 0
  const subscribers = new Set()

  function build() {
    const livePolicy = deriveConnectionPolicy(runtimeState)
    if (!live) {
      const mock = mockState
      return {
        kind: 'demo',
        source: 'mock',
        paused,
        simulateLive: false,
        refreshMs,
        routeMode: currentRoute,
        mockRoute,
        updatedAt: mock.updatedAt,
        metrics: mock.metrics,
        sparklines: mock.sparklines,
        connections: mock.connections,
        aggregate: aggregateConnections(mock.connections),
        connectionSummary: null,
        policy: livePolicy === 'unknown' ? currentRoute : livePolicy,
        tunnel: deriveTunnelSummary({ runtime: { kind: 'demo' }, ...runtimeState }, MOCK_TUNNEL_FALLBACK),
        hasFlowTelemetry: false,
      }
    }
    const liveMetrics = buildLiveMetrics(runtimeState ? { ...runtimeState, sample: runtimeState.stats || {} } : null)
    const preview = simulateLive ? mockState : null
    const rawLiveConnections = createLiveConnections(runtimeState).filter((row) => !(row.status === 'closed' && dismissedLiveIds.has(row.id)))
    const hasFlowTelemetry = !preview && Boolean(runtimeState?.stats?.hasFlowTelemetry)
    const connections = preview ? preview.connections : rawLiveConnections
    const agg = aggregateConnections(connections)
    return {
      kind: 'tauri',
      source: preview ? 'mock-preview' : 'live',
      paused,
      simulateLive,
      refreshMs,
      routeMode: currentRoute,
      updatedAt: now(),
      metrics: liveMetrics,
      sparklines: liveMetrics.sparklines,
      connections,
      aggregate: agg,
      connectionSummary: {
        total: connections.length,
        filtered: connections.length,
        downBps: liveMetrics.downMBps * 1024 ** 2,
        upBps: liveMetrics.upMBps * 1024 ** 2,
        avgRttMs: hasFlowTelemetry && agg.avgRttMs > 0 ? agg.avgRttMs : liveMetrics.rttMs,
      },
      policy: livePolicy,
      tunnel: deriveTunnelSummary({ runtime: { kind: 'tauri' }, ...runtimeState }),
      hasFlowTelemetry,
    }
  }

  function publish() {
    const next = build()
    snapshot = next
    subscribers.forEach((listener) => listener(next))
  }

  function publishCurrent() {
    publish()
    if (paused) frozenSnapshot = snapshot
  }

  function refresh() {
    // Pausing freezes the displayed snapshot, including live Tauri events and
    // the statsStale transition. The runtime keeps collecting in the background.
    if (paused) {
      if (!frozenSnapshot) frozenSnapshot = snapshot
      return
    }
    frozenSnapshot = null
    publish()
  }

  publish()

  function stopTimer() {
    tickGeneration += 1
    if (timer !== null) {
      cancelInterval(timer)
      timer = null
    }
  }

  function armTimer() {
    stopTimer()
    if (paused || subscribers.size === 0 || (live && !simulateLive) || (!live && !mockState)) return
    const generation = tickGeneration
    const scheduled = scheduleInterval(() => {
      if (generation !== tickGeneration || paused) return
      requestFrame(() => {
        if (generation !== tickGeneration || paused) return
        tick()
      })
    }, refreshMs)
    timer = scheduled ?? undefined
    scheduled?.unref?.()
  }

  function tick() {
    if (paused) return
    if (!live) {
      mockState = stepMonitorState(mockState, mockRoute, now())
      currentRoute = mockState.routeMode
      publish()
    } else if (simulateLive) {
      mockState = stepMonitorState(mockState, currentRoute, now())
      publish()
    }
  }

  function setRoute(route) {
    const next = normalizeRoute(route)
    if (next === currentRoute) return
    currentRoute = next
    if (!live || simulateLive) {
      mockRoute = next
      // Route changes are a visible state transition: update per-row policies
      // immediately instead of waiting for the next refresh tick.
      mockState = stepMonitorState(mockState, next, now())
    }
    publishCurrent()
  }

  function setPaused(value) {
    const next = Boolean(value)
    if (next === paused) return
    paused = next
    if (paused) {
      stopTimer()
      publish()
      frozenSnapshot = snapshot
    } else {
      frozenSnapshot = null
      publish()
      armTimer()
    }
  }

  function setSimulateLive(value) {
    if (!live) return
    simulateLive = Boolean(value)
    mockState = simulateLive ? createInitialMonitorState(now()) : null
    if (simulateLive) mockRoute = currentRoute
    publishCurrent()
    if (!paused) armTimer()
  }

  function setRefreshSeconds(value) {
    const next = clampRefresh(value)
    if (next * 1000 === refreshMs) return
    refreshMs = next * 1000
    publishCurrent()
    if (!paused) armTimer()
  }

  function setRuntimeState(state) {
    const nextSessionId = state?.connection?.sessionId ?? null
    if (
      state?.connection?.status === 'disconnected' ||
      (nextSessionId !== null && lastSessionId !== null && nextSessionId !== lastSessionId)
    ) {
      dismissedLiveIds.clear()
    }
    if (nextSessionId !== null) lastSessionId = nextSessionId
    runtimeState = state
    if (!live) {
      const requestedRoute = state?.routeMode || state?.monitor?.routeMode
      if (requestedRoute) {
        currentRoute = normalizeRoute(requestedRoute)
        mockRoute = currentRoute
      }
    } else if (state?.monitor?.routeMode) {
      currentRoute = normalizeRoute(state.monitor.routeMode)
    } else if (!simulateLive) {
      const policy = deriveConnectionPolicy(state)
      if (policy !== 'unknown') currentRoute = fromConnectionPolicy(policy)
    }
    refresh()
  }

  function clearClosed() {
    if (live && !simulateLive) {
      const closedIds = createLiveConnections(runtimeState)
        .filter((row) => row.status === 'closed' && !dismissedLiveIds.has(row.id))
        .map((row) => row.id)
      closedIds.forEach((id) => dismissedLiveIds.add(id))
      publishCurrent()
      return closedIds.length
    }
    const source = !live ? mockState : (simulateLive ? mockState : null)
    if (!source) return 0
    const removed = source.connections.filter((row) => row.status === 'closed').length
    const connections = source.connections.filter((row) => row.status !== 'closed')
    mockState = { ...mockState, connections }
    publishCurrent()
    return removed
  }

  function start() {
    if (subscribers.size > 0) armTimer()
    return stop
  }

  function stop() {
    stopTimer()
    subscribers.clear()
  }

  const store = {
    subscribe(listener) {
      subscribers.add(listener)
      listener(snapshot)
      if (subscribers.size === 1) armTimer()
      return () => {
        subscribers.delete(listener)
        if (subscribers.size === 0) stopTimer()
      }
    },
    setRoute,
    setPaused,
    setSimulateLive,
    setRefreshSeconds,
    setRuntimeState,
    clearClosed,
    start,
    stop,
    getSnapshot: () => snapshot,
    get frozen() { return frozenSnapshot },
  }
  return store
}

export function createMonitorReadable(store) {
  return {
    subscribe: (run) => store.subscribe(run),
  }
}

