<script>
  import { Activity, ArrowDown, ArrowUp, Gauge, Layers3, RadioTower } from 'lucide-svelte'
  import { t } from '../lib/i18n.js'
  import { formatBytes } from '../lib/format.js'
  import {
    buildSparklinePath,
    createInitialMonitorState,
    formatRateMBps,
  } from '../lib/monitorData.js'
  import Paths from './Paths.svelte'

  export let state
  export let runtime
  export let monitor
  export let multipathVisible = false
  export let activeRoute = 'traffic'

  const MIB = 1024 ** 2
  const PREVIEW_SECONDS = 60
  const emptyMonitor = createInitialMonitorState()
  emptyMonitor.connections = []
  emptyMonitor.sparklines = { downMBps: [], upMBps: [], rttMs: [], activeCount: [], lossPct: [] }
  emptyMonitor.metrics = {
    ...emptyMonitor.metrics,
    downMBps: 0, upMBps: 0, downTotalBytes: 0, upTotalBytes: 0,
    rttMs: null, jitterMs: null, activeCount: null, tcpCount: null, udpCount: null,
    lossPct: null, muxActiveLinks: null,
  }

  $: snapshot = monitor || emptyMonitor
  $: previewEnabled = snapshot.source === 'mock-preview' || (snapshot.kind === 'tauri' && snapshot.simulateLive === true)
  $: previewData = snapshot.kind === 'demo' || previewEnabled
  $: flowRows = Array.isArray(snapshot.connections) ? snapshot.connections.filter((row) => row.status !== 'closed') : []
  $: hasFlowData = snapshot.hasFlowTelemetry === true || (previewData && flowRows.length > 0)
  $: showFlowRankings = hasFlowData && flowRows.length > 0
  $: metrics = snapshot.metrics || emptyMonitor.metrics
  $: effectiveDownMBps = effectiveRate(state?.history, 'rx', metrics.downMBps)
  $: effectiveUpMBps = effectiveRate(state?.history, 'tx', metrics.upMBps)
  $: downSeries = sampleSeries(state?.history, 'rx', snapshot.sparklines?.downMBps, effectiveDownMBps * 8, previewData)
  $: upSeries = sampleSeries(state?.history, 'tx', snapshot.sparklines?.upMBps, effectiveUpMBps * 8, previewData)
  $: sampleCount = sampleCountFor(state?.history, snapshot.sparklines?.downMBps, downSeries, previewData)
  $: downPath = buildSparklinePath(downSeries, 720, 210)
  $: upPath = buildSparklinePath(upSeries, 720, 210)
  $: peakDown = Math.max(0, ...downSeries)
  $: peakUp = Math.max(0, ...upSeries)
  $: peakRate = Math.max(peakDown, peakUp)
  $: totalDown = Number(metrics.downTotalBytes) || 0
  $: totalUp = Number(metrics.upTotalBytes) || 0
  $: activeCount = Number.isFinite(metrics.activeCount) ? metrics.activeCount : (Number.isFinite(snapshot.aggregate?.activeCount) ? snapshot.aggregate.activeCount : null)
  $: tcpCount = Number.isFinite(metrics.tcpCount) ? metrics.tcpCount : (Number.isFinite(snapshot.aggregate?.tcpCount) ? snapshot.aggregate.tcpCount : null)
  $: udpCount = Number.isFinite(metrics.udpCount) ? metrics.udpCount : (Number.isFinite(snapshot.aggregate?.udpCount) ? snapshot.aggregate.udpCount : null)
  $: processRanking = rankProcesses(flowRows)
  $: policyRanking = rankPolicies(flowRows)
  $: flowRateTotal = processRanking.reduce((sum, row) => sum + row.down + row.up, 0)
  $: lastSample = Number.isFinite(metrics.sampledAt) ? new Date(metrics.sampledAt).toLocaleTimeString('zh-CN', { hour12: false }) : '—'

  function effectiveRate(history, key, fallbackMBps) {
    const latest = Array.isArray(history) ? history.at(-1) : null
    const rate = Number(latest?.[key])
    return Number.isFinite(rate) ? rate / 8 : fallbackMBps
  }

  function sampleSeries(history, key, fallback, currentBytesPerSecond, allowSynthetic) {
    const samples = Array.isArray(history) ? history : []
    if (samples.length) {
      const end = Number(samples.at(-1)?.time) || Date.now()
      const start = end - PREVIEW_SECONDS * 1000
      const points = samples
        .filter((point) => Number.isFinite(Number(point?.time)) && Number(point.time) >= start && Number(point.time) <= end)
        .map((point) => ({ time: Number(point.time), value: Math.max(0, Number(point[key]) || 0) * MIB / 8 }))
      const current = Number(currentBytesPerSecond)
      if (Number.isFinite(current) && current >= 0 && points.length && points.at(-1).time !== end) points.push({ time: end, value: current })
      if (points.length) return densify(points, start, end)
    }
    const values = Array.isArray(fallback) ? fallback.filter((value) => Number.isFinite(Number(value))).map((value) => Math.max(0, Number(value) * MIB)) : []
    // Live snapshots may carry a sparkline built from state.history. Demo and
    // explicit preview may use the monitor engine's synthetic history.
    if (allowSynthetic && values.length) return values.slice(-PREVIEW_SECONDS)
    return []
  }

  function sampleCountFor(history, fallback, series, preview) {
    const samples = Array.isArray(history) ? history : []
    if (samples.length) {
      const end = Number(samples.at(-1)?.time) || Date.now()
      const start = end - PREVIEW_SECONDS * 1000
      const count = samples.filter((point) => Number.isFinite(Number(point?.time)) && Number(point.time) >= start && Number(point.time) <= end).length
      if (count) return count
    }
    if (preview) return (Array.isArray(fallback) ? fallback : []).filter((value) => Number.isFinite(Number(value))).length
    return Array.isArray(series) && series.length ? 1 : 0
  }

  function densify(points, start, end) {
    const buckets = Array.from({ length: PREVIEW_SECONDS }, () => null)
    for (const point of points) {
      const index = Math.min(PREVIEW_SECONDS - 1, Math.max(0, Math.floor((point.time - start) / 1000)))
      buckets[index] = point.value
    }
    let previous = 0
    return buckets.map((value) => {
      if (value !== null) previous = value
      return previous
    })
  }

  function rankProcesses(rows) {
    const totals = new Map()
    for (const row of rows) {
      const process = row.process || '—'
      const current = totals.get(process) || { process, down: 0, up: 0, bytes: 0, connections: 0 }
      current.down += Number(row.downBps) || 0
      current.up += Number(row.upBps) || 0
      current.bytes += Number(row.totalBytes) || 0
      current.connections += 1
      totals.set(process, current)
    }
    return [...totals.values()].sort((a, b) => (b.down + b.up) - (a.down + a.up) || b.bytes - a.bytes)
  }

  function rankPolicies(rows) {
    const actions = ['Proxy', 'Direct', 'Reject']
    const totals = new Map(actions.map((policy) => [policy, { policy, down: 0, up: 0, bytes: 0, connections: 0 }]))
    for (const row of rows) {
      const policy = actions.find((action) => action.toLowerCase() === String(row.policy || '').toLowerCase()) || 'Proxy'
      const current = totals.get(policy)
      current.down += Number(row.downBps) || 0
      current.up += Number(row.upBps) || 0
      current.bytes += Number(row.totalBytes) || 0
      current.connections += 1
    }
    return [...totals.values()]
  }

  function ratio(value, total) {
    return total > 0 ? Math.max(0, Math.min(100, (value / total) * 100)) : 0
  }

  function policyClass(policy) {
    return String(policy || '').toLowerCase()
  }
</script>

<div class="page traffic-page">
  <div class="page-heading">
    <div>
      <h1>{$t('Traffic', '流量统计')}</h1>
      <p class="page-lead">{$t('Download and upload rates, totals and where traffic is going.', '查看上下行速率、累计流量以及流量去向。')}</p>
    </div>
    <div class="toolbar summary-tools">
      <span class="badge" title={$t('The 60-second window follows the current session or preview.', '60 秒窗口跟随当前会话或预览。')}>
        <Activity size={13} />
        {$t('60 s', '60 秒')}
      </span>
      <span class="badge">{snapshot.kind === 'demo' || previewEnabled ? $t('Preview data', '预览数据') : snapshot.source === 'live' ? $t('Live session', '实时会话') : $t('No flow sample', '无流量样本')}</span>
      <span class="subtle mono">{$t('Last sample', '最近采样')} {lastSample}</span>
    </div>
  </div>

  <section class="throughput card" aria-label={$t('60-second throughput', '60 秒吞吐走势')}>
    <div class="throughput-head">
      <div class="legend"><span class="dot down"></span>{$t('Download', '下行')} <strong>{formatRateMBps(effectiveDownMBps * MIB)}</strong></div>
      <div class="legend"><span class="dot up"></span>{$t('Upload', '上行')} <strong>{formatRateMBps(effectiveUpMBps * MIB)}</strong></div>
      <div class="legend muted"><Gauge size={13} />{$t('Peak', '峰值')} <span class="mono">{formatRateMBps(peakDown)} / {formatRateMBps(peakUp)}</span></div>
      {#if snapshot.paused}<span class="badge">{$t('Paused', '已暂停')}</span>{/if}
    </div>
    <div class="chart-wrap">
      <div class="axis"><span>{formatRateMBps(peakRate)}</span><span>0</span></div>
      <svg class="throughput-chart" viewBox="0 0 720 210" preserveAspectRatio="none" role="img" aria-label={$t('Download and upload traffic over the last 60 seconds', '最近 60 秒上下行流量')}>
        <line x1="0" x2="720" y1="209" y2="209" class="baseline" />
        {#if downPath.areaPath}<path d={downPath.areaPath} class="area down-area" />{/if}
        {#if upPath.areaPath}<path d={upPath.areaPath} class="area up-area" />{/if}
        {#if downPath.linePath}<path d={downPath.linePath} class="line down-line" />{/if}
        {#if upPath.linePath}<path d={upPath.linePath} class="line up-line" />{/if}
      </svg>
    </div>
    <div class="chart-foot">
      <span>{$t('Window', '窗口')} 60s</span>
      <span>{$t('Samples', '样本')} {sampleCount}</span>
      <span class="mono">{$t('Total', '累计')} ↓ {formatBytes(totalDown)} · ↑ {formatBytes(totalUp)}</span>
    </div>
  </section>

  <div class="metric-strip">
    <article class="metric-card"><span class="metric-label"><ArrowDown size={13} />{$t('Downloaded', '累计下行')}</span><strong class="metric-value">{formatBytes(totalDown)}</strong><small>{formatRateMBps(effectiveDownMBps * MIB)}</small></article>
    <article class="metric-card"><span class="metric-label"><ArrowUp size={13} />{$t('Uploaded', '累计上行')}</span><strong class="metric-value">{formatBytes(totalUp)}</strong><small>{formatRateMBps(effectiveUpMBps * MIB)}</small></article>
    <article class="metric-card"><span class="metric-label"><RadioTower size={13} />{$t('Active connections', '活跃连接')}</span><strong class="metric-value">{activeCount ?? '—'}</strong><small>{tcpCount != null && udpCount != null ? `TCP ${tcpCount} · UDP ${udpCount}` : $t('Flow detail unavailable', '暂无连接明细')}</small></article>
    <article class="metric-card"><span class="metric-label"><Layers3 size={13} />{$t('Node latency', '节点延迟')}</span><strong class="metric-value">{Number.isFinite(metrics.rttMs) ? `${metrics.rttMs} ms` : '—'}</strong><small>{Number.isFinite(metrics.lossPct) ? $t(`TCP probe · node reference · ${metrics.lossPct.toFixed(1)}% loss`, `TCP 探测 · 节点参考 · 丢包 ${metrics.lossPct.toFixed(1)}%`) : $t('TCP probe · node reference', 'TCP 探测 · 节点参考')}</small></article>
  </div>

  <div class="ranking-grid">
    <section class="card ranking" aria-label={$t('Top processes', '进程流量排行')}>
      <div class="card-head"><div><h2>{$t('Top processes', '进程流量排行')}</h2><small class="subtle">{$t('Aggregated from the current flow rows', '按当前连接明细聚合')}</small></div>{#if hasFlowData}<span class="badge">{processRanking.length} {$t('processes', '个进程')}</span>{/if}</div>
      {#if showFlowRankings}
        <div class="ranking-list">
          {#each processRanking.slice(0, 8) as row}
            <div class="rank-row">
              <div class="rank-label"><strong title={row.process}>{row.process}</strong><span class="mono">{formatRateMBps(row.down + row.up)}</span></div>
              <div class="bar"><span style={`width:${ratio(row.down + row.up, flowRateTotal)}%`}></span></div>
              <div class="rank-meta"><span>↓ {formatRateMBps(row.down)}</span><span>↑ {formatRateMBps(row.up)}</span><span>{row.connections} {$t('conn.', '连接')}</span></div>
            </div>
          {/each}
        </div>
      {:else}
        <div class="empty-state">
          <strong>{snapshot.kind === 'tauri' && !previewEnabled ? $t('Waiting for flow telemetry', '等待内核连接流遥测') : $t('No flow rows available', '暂无连接明细')}</strong>
          <p>{snapshot.kind === 'tauri' && !previewEnabled ? $t('Process rankings require per-flow telemetry. Enable the preview in the connection table to inspect sample rows.', '进程排行需要逐连接遥测。可在连接监控表开启预览以查看示例数据。') : $t('This snapshot has no per-connection rows to rank.', '当前快照没有可排行的连接明细。')}</p>
          {#if snapshot.kind === 'tauri' && !previewEnabled}<span class="badge">{$t('No process or policy rankings without flow data', '无流数据时不生成进程或策略排行')}</span>{/if}
        </div>
      {/if}
    </section>

    <section class="card ranking" aria-label={$t('Policy distribution', '出站策略分布')}>
      <div class="card-head"><div><h2>{$t('Outbound policy', '出站策略分布')}</h2><small class="subtle">{$t('Proxy, direct and rejected flow rows', '代理、直连与拒绝的连接明细')}</small></div>{#if hasFlowData}<span class="badge">{flowRows.length} {$t('rows', '条')}</span>{/if}</div>
      {#if showFlowRankings}
        <div class="policy-list">
          {#each policyRanking as row}
            <div class="policy-row">
              <div class="policy-label"><span class:proxy={policyClass(row.policy) === 'proxy'} class:direct={policyClass(row.policy) === 'direct'} class:reject={policyClass(row.policy) === 'reject'} class="policy-dot"></span><strong>{row.policy}</strong><span class="mono">{ratio(row.down + row.up, flowRateTotal).toFixed(0)}%</span></div>
              <div class="bar policy-bar"><span class:proxy={policyClass(row.policy) === 'proxy'} class:direct={policyClass(row.policy) === 'direct'} class:reject={policyClass(row.policy) === 'reject'} style={`width:${ratio(row.down + row.up, flowRateTotal)}%`}></span></div>
              <div class="rank-meta"><span>{row.connections} {$t('conn.', '连接')}</span><span class="mono">{formatRateMBps(row.down + row.up)}</span></div>
            </div>
          {/each}
        </div>
      {:else}
        <div class="empty-state">
          <strong>{$t('No policy ranking', '暂无策略分布')}</strong>
          <p>{$t('Policy distribution is derived from flow rows, not from configured rules.', '策略分布来自连接明细，而不是配置文件中的规则。')}</p>
        </div>
      {/if}
    </section>
  </div>

  {#if multipathVisible}
    <section class="paths-embed" aria-label={$t('Multipath telemetry', '多路径遥测')}>
      <div class="paths-head"><div><h2>{$t('Multipath', '多路径')}</h2><p class="subtle">{$t('Live path metrics reported by the current session.', '当前会话上报的实时路径指标。')}</p></div><button class="inline-link" on:click={() => runtime.navigate('paths')}>{$t('Open full view', '打开完整视图')}</button></div>
      <Paths {state} />
    </section>
  {:else if activeRoute === 'paths'}
    <section class="card"><div class="empty-state"><strong>{$t('Multipath is not available', '多路径不可用')}</strong><p>{$t('Enable multipath in the configuration, or connect with a session that reports paths.', '请在配置中启用多路径，或连接会报告路径的会话。')}</p></div></section>
  {/if}
</div>

<style>
  .traffic-page { gap: 12px; }
  .summary-tools { color: var(--text-3); font-size: 11.5px; }
  .summary-tools .badge { display: inline-flex; gap: 5px; align-items: center; }
  .throughput { padding: 0; overflow: hidden; }
  .throughput-head { display: flex; align-items: center; flex-wrap: wrap; gap: 8px 18px; padding: 12px 16px; border-bottom: 1px solid var(--border); }
  .legend { display: inline-flex; align-items: center; gap: 6px; color: var(--text-2); font-size: 11.5px; }
  .legend strong { color: var(--text); font-family: var(--mono); font-variant-numeric: tabular-nums; font-weight: 600; }
  .legend.muted { margin-left: auto; color: var(--text-3); }
  .dot { width: 7px; height: 7px; border-radius: 50%; }
  .dot.down { background: var(--cyan); }
  .dot.up { background: var(--purple); }
  .chart-wrap { display: grid; grid-template-columns: 50px minmax(0, 1fr); gap: 8px; padding: 12px 16px 4px; }
  .axis { display: flex; flex-direction: column; justify-content: space-between; color: var(--text-3); font-family: var(--mono); font-size: 10px; text-align: right; padding: 2px 0 2px; }
  .throughput-chart { width: 100%; height: 210px; display: block; overflow: visible; }
  .baseline { stroke: var(--border); stroke-width: 1; }
  .line { fill: none; stroke-width: 1.8; vector-effect: non-scaling-stroke; }
  .down-line { stroke: var(--cyan); }
  .up-line { stroke: var(--purple); }
  .area { stroke: none; }
  .down-area { fill: var(--cyan); opacity: .08; }
  .up-area { fill: var(--purple); opacity: .08; }
  .chart-foot { display: flex; align-items: center; justify-content: space-between; flex-wrap: wrap; gap: 8px; padding: 8px 16px 12px 74px; color: var(--text-3); font-size: 10.5px; }
  .metric-strip { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 8px; }
  .metric-card { min-width: 0; padding: 10px 12px; border: 1px solid var(--border); border-radius: var(--radius); background: var(--surface); background-image: var(--surface-sheen); box-shadow: var(--highlight); transition: border-color var(--dur) var(--ease-out), background-color var(--dur) var(--ease-out); }
  .metric-card:hover { border-color: var(--border-strong); background: var(--surface-raised); }
  .metric-label { display: inline-flex; align-items: center; gap: 5px; color: var(--text-2); font-size: 11px; }
  .metric-value { display: block; margin-top: 3px; font-family: var(--mono); font-variant-numeric: tabular-nums; font-size: 17px; font-weight: 600; white-space: nowrap; }
  .metric-card small { display: block; margin-top: 2px; color: var(--text-3); font-size: 10.5px; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
  .ranking-grid { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 12px; }
  .ranking { display: flex; flex-direction: column; }
  .ranking .card-head h2 { margin: 0; }
  .ranking .card-head small { display: block; margin-top: 2px; }
  .ranking-list, .policy-list { display: grid; gap: 0; padding: 4px 16px 10px; }
  .rank-row, .policy-row { padding: 8px 6px; margin: 0 -6px; border-bottom: 1px solid var(--border); border-radius: var(--radius-xs); transition: background-color var(--dur-fast) var(--ease-out); }
  .rank-row:hover, .policy-row:hover { background: var(--surface-hover); }
  .rank-row:last-child, .policy-row:last-child { border-bottom: 0; }
  .rank-label, .policy-label { display: flex; align-items: center; gap: 8px; min-width: 0; }
  .rank-label strong { flex: 1; min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; font-size: 12px; }
  .rank-label .mono, .policy-label .mono { color: var(--text-2); font-size: 11px; }
  .bar { height: 4px; margin-top: 6px; border-radius: 999px; background: var(--surface-hover); overflow: hidden; }
  .bar span { display: block; height: 100%; border-radius: inherit; background: var(--cyan); transition: width var(--dur-slow) var(--ease-out); }
  .rank-meta { display: flex; align-items: center; gap: 10px; margin-top: 4px; color: var(--text-3); font-size: 10.5px; font-family: var(--mono); }
  .rank-meta span:last-child { margin-left: auto; }
  .policy-label strong { flex: 0 0 auto; font-size: 12px; }
  .policy-label .mono { margin-left: auto; }
  .policy-dot { width: 7px; height: 7px; border-radius: 50%; background: var(--text-3); }
  .policy-dot.proxy, .bar span.proxy { background: var(--policy-proxy); }
  .policy-dot.direct, .bar span.direct { background: var(--policy-direct); }
  .policy-dot.reject, .bar span.reject { background: var(--policy-reject); }
  .paths-embed { display: grid; gap: 0; border-top: 1px solid var(--border); padding-top: 10px; }
  .paths-head { display: flex; align-items: end; justify-content: space-between; gap: 12px; }
  .paths-head h2 { margin: 0; }
  .paths-head p { margin: 2px 0 0; font-size: 11.5px; }
  @media (max-width: 980px) { .metric-strip { grid-template-columns: repeat(2, minmax(0, 1fr)); } .ranking-grid { grid-template-columns: 1fr; } }
  @media (max-width: 640px) { .chart-wrap { grid-template-columns: 1fr; } .axis { display: none; } .chart-foot { padding-left: 16px; } .legend.muted { margin-left: 0; } }
</style>
