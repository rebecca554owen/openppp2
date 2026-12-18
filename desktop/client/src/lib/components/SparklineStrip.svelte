<script>
  import { tweened } from 'svelte/motion'
  import { cubicOut } from 'svelte/easing'
  import { t } from '../i18n.js'
  import { formatBytes } from '../format.js'
  import { buildSparklinePath, formatRateMBps } from '../monitorData.js'

  export let state
  export let runtime
  export let monitor
  export let initialized

  const tweenDown = tweened(0, { duration: 420, easing: cubicOut })
  const tweenUp = tweened(0, { duration: 420, easing: cubicOut })
  const tweenLatency = tweened(0, { duration: 420, easing: cubicOut })
  const tweenLinks = tweened(0, { duration: 420, easing: cubicOut })
  const tweenQuality = tweened(0, { duration: 420, easing: cubicOut })
  const seeded = { down: false, up: false, latency: false, links: false, quality: false }
  let localHistory = { latency: [], links: [], quality: [] }
  let lastSessionId = null
  let lastSampleKey = null
  let docHidden = typeof document !== 'undefined' && document.hidden

  function pushTween(store, key, value) {
    if (!Number.isFinite(value)) {
      seeded[key] = false
      return
    }
    const duration = docHidden || !seeded[key] ? 0 : 420
    seeded[key] = true
    void store.set(value, { duration })
  }

  function appendPoint(list, value) {
    if (!Number.isFinite(value)) return list
    const next = list.length >= 40 ? list.slice(-39) : list.slice()
    next.push(value)
    return next
  }

  function preferSeries(externalValues, localValues) {
    const points = (Array.isArray(externalValues) ? externalValues : []).filter(Number.isFinite)
    return points.length >= 2 ? points : localValues
  }

  $: live = runtime?.kind === 'tauri' || state?.runtime?.kind === 'tauri' || monitor?.kind === 'tauri'
  $: ready = initialized !== false
  $: connection = state?.connection || {}
  $: stale = live && ready && !!connection.statsStale
  $: awaitingBootstrap = live && !ready
  $: statsReady = !live || (ready && !!connection.statsAvailable && !stale)
  $: awaitingStats = live && !awaitingBootstrap && !statsReady && !stale
  $: statsUnavailable = awaitingBootstrap || awaitingStats || stale
  $: metrics = monitor?.metrics || {}
  $: sparklines = monitor?.sparklines || {}
  $: stats = state?.stats || {}
  $: nodes = Array.isArray(state?.subscription?.nodes) ? state.subscription.nodes : []
  $: currentNode = nodes.find((node) => node.id === connection.currentNodeId)
  $: nodeLatency = Number.isFinite(currentNode?.latencyMs) ? currentNode.latencyMs : null
  $: probeLatency = Number.isFinite(metrics.rttMs) ? metrics.rttMs : nodeLatency
  $: links = live ? (statsReady ? numberOrNull(stats.activeLinks) : null) : numberOrNull(metrics.activeCount)
  $: muxLinks = live ? (statsReady ? numberOrNull(stats.muxActiveLinks) : null) : numberOrNull(metrics.muxActiveLinks)
  $: errors = statsReady && Number.isFinite(stats.errorCount) ? stats.errorCount : null
  $: successes = statsReady && Number.isFinite(stats.successCount) ? stats.successCount : null
  $: quality = statsReady ? resolveQuality(stats) : null
  $: qualityLabel = quality === null ? '' : gradeLabel(stats.qualityGrade, $t)
  $: qualityNote = quality === null ? '' : (qualityLabel || $t('Derived','推导'))
  $: lossPct = !live && Number.isFinite(metrics.lossPct) ? Math.max(0, Math.min(100, metrics.lossPct)) : null
  $: paused = Boolean(monitor?.paused)
  $: sampleKey = metrics.sampledAt ?? monitor?.updatedAt ?? null
  $: {
    const nextSessionId = connection.sessionId ?? null
    if (connection.status === 'disconnected' || (nextSessionId !== null && lastSessionId !== null && nextSessionId !== lastSessionId)) {
      localHistory = { latency: [], links: [], quality: [] }
      lastSampleKey = null
    }
    if (nextSessionId !== null) lastSessionId = nextSessionId
    if (!paused && sampleKey !== null && sampleKey !== lastSampleKey) {
      lastSampleKey = sampleKey
      const latPoint = !(live && awaitingBootstrap) ? probeLatency : null
      const linksPoint = !statsUnavailable ? links : null
      const qualityPoint = live ? (!statsUnavailable ? quality : null) : lossPct
      if (Number.isFinite(latPoint) || Number.isFinite(linksPoint) || Number.isFinite(qualityPoint)) {
        localHistory = {
          latency: appendPoint(localHistory.latency, latPoint),
          links: appendPoint(localHistory.links, linksPoint),
          quality: appendPoint(localHistory.quality, qualityPoint),
        }
      }
    }
  }
  $: pushTween(tweenDown, 'down', statsUnavailable ? NaN : metrics.downMBps)
  $: pushTween(tweenUp, 'up', statsUnavailable ? NaN : metrics.upMBps)
  $: pushTween(tweenLatency, 'latency', (live && awaitingBootstrap) ? NaN : probeLatency)
  $: pushTween(tweenLinks, 'links', statsUnavailable ? NaN : links)
  $: pushTween(tweenQuality, 'quality', live ? (statsUnavailable ? NaN : quality) : lossPct)
  $: demoLinkSub = !live
    ? numberOrNull(metrics.tcpCount) !== null && numberOrNull(metrics.udpCount) !== null
      ? `TCP ${metrics.tcpCount} / UDP ${metrics.udpCount}`
      : $t('Mock connections','模拟连接')
    : ''
  $: cards = [
    {
      key: 'down',
      stats: true,
      en: 'Download',
      zh: '下行速率',
      sub: statsUnavailable ? unavailableText(awaitingBootstrap, stale, $t) : $t('Total','总计') + ' ' + bytesValue(metrics.downTotalBytes),
      color: 'var(--cyan)',
      values: series(sparklines.downMBps, metrics.downMBps, !statsUnavailable),
    },
    {
      key: 'up',
      stats: true,
      en: 'Upload',
      zh: '上行速率',
      sub: statsUnavailable ? unavailableText(awaitingBootstrap, stale, $t) : $t('Total','总计') + ' ' + bytesValue(metrics.upTotalBytes),
      color: 'var(--purple)',
      values: series(sparklines.upMBps, metrics.upMBps, !statsUnavailable),
    },
    live ? {
      key: 'latency',
      stats: false,
      en: 'Node latency',
      zh: '节点延迟',
      sub: awaitingBootstrap ? $t('Waiting for runtime','等待运行时就绪') : $t('TCP probe · node reference','TCP 探测 · 节点参考'),
      color: 'var(--emerald)',
      values: series(preferSeries(sparklines.rttMs, localHistory.latency), probeLatency, !awaitingBootstrap && probeLatency !== null),
    } : {
      key: 'latency',
      stats: false,
      en: 'Tunnel latency',
      zh: '隧道延迟',
      sub: $t('Mock latency','模拟延迟'),
      color: 'var(--emerald)',
      values: series(preferSeries(sparklines.rttMs, localHistory.latency), probeLatency, probeLatency !== null),
    },
    live ? {
      key: 'links',
      stats: true,
      en: 'Active links',
      zh: '活动链路',
      sub: statsUnavailable
        ? unavailableText(awaitingBootstrap, stale, $t)
        : links === null
          ? $t('Kernel links unavailable','内核链路不可用')
          : muxLinks === null
            ? $t('Primary link','主链路') + (stats.tcpStack ? ` · ${stats.tcpStack}` : '')
            : `Mux ${muxLinks}${stats.tcpStack ? ` · ${stats.tcpStack}` : ''}`,
      color: 'var(--amber)',
      values: series(preferSeries(sparklines.activeCount, localHistory.links), links, !statsUnavailable && links !== null),
    } : {
      key: 'links',
      stats: true,
      en: 'Active connections',
      zh: '活跃连接',
      sub: demoLinkSub,
      color: 'var(--amber)',
      values: series(preferSeries(sparklines.activeCount, localHistory.links), links, links !== null),
    },
    live ? {
      key: 'quality',
      stats: true,
      en: 'Link quality / errors',
      zh: '链路质量 / 错误',
      sub: statsUnavailable
        ? unavailableText(awaitingBootstrap, stale, $t)
        : quality === null
          ? errors !== null && successes !== null
            ? `${errors} ${$t('errors','错误')} / ${successes} ${$t('clean closes','正常关闭')}`
            : $t('Awaiting link quality','等待链路质量')
          : `${qualityNote}${errors !== null && successes !== null ? ` · ${errors} ${$t('errors','错误')} / ${successes} ${$t('clean closes','正常关闭')}` : ''}`,
      color: 'var(--magenta)',
      values: series(preferSeries(sparklines.quality, localHistory.quality), quality, !statsUnavailable && quality !== null),
    } : {
      key: 'loss',
      stats: true,
      en: 'Loss & retransmits',
      zh: '丢包与重传',
      sub: muxLinks === null ? $t('Mock connections','模拟连接') : `Mux ${muxLinks}`,
      color: 'var(--magenta)',
      values: series(preferSeries(sparklines.lossPct, localHistory.quality), lossPct, lossPct !== null),
    },
  ]

  function numberOrNull(value) {
    return Number.isFinite(value) ? value : null
  }

  function isKnownGrade(grade) {
    return !!grade && grade !== 'Unknown' && grade !== '—'
  }

  function clampQuality(value) {
    return Number.isFinite(value) ? Math.max(0, Math.min(100, value)) : null
  }

  function resolveQuality(sample) {
    const errorCount = Number.isFinite(sample?.errorCount) ? sample.errorCount : null
    const successCount = Number.isFinite(sample?.successCount) ? sample.successCount : null
    const eventCount = errorCount !== null && successCount !== null ? errorCount + successCount : 0
    if (!isKnownGrade(sample?.qualityGrade)) {
      return eventCount > 0 ? clampQuality((successCount / eventCount) * 100) : null
    }
    if (Number.isFinite(sample?.qualityPercent)) return clampQuality(sample.qualityPercent)
    return eventCount > 0 ? clampQuality((successCount / eventCount) * 100) : null
  }

  function gradeLabel(grade, translate) {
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

  function unavailableText(bootstrapPending, isStale, translate) {
    if (bootstrapPending) return translate('Waiting for runtime','等待运行时就绪')
    if (isStale) return translate('Stale sample','采样已过期')
    return translate('Waiting for kernel stats','等待内核统计')
  }

  function rateValue(bytesPerSecond, isLive) {
    if (Number.isFinite(bytesPerSecond)) return formatRateMBps(bytesPerSecond * 1024 ** 2)
    return isLive ? '—' : '0 B/s'
  }

  function bytesValue(value) {
    return Number.isFinite(value) ? formatBytes(value) : '—'
  }

  function series(values, current, enabled = true) {
    if (!enabled) return []
    const points = (Array.isArray(values) ? values : []).filter(Number.isFinite)
    if (Number.isFinite(current) && (points.length === 0 || points.at(-1) !== current)) points.push(current)
    return points.slice(-40)
  }

  function endPoint(values, width = 180, height = 30) {
    const numbers = (Array.isArray(values) ? values : []).map(Number).filter(Number.isFinite)
    if (numbers.length === 0) return null
    if (numbers.length === 1) return { x: width - 1, y: height / 2 }
    const min = Math.min(...numbers)
    const max = Math.max(...numbers)
    const span = max - min
    const inset = Math.min(1, height / 4)
    const usableHeight = Math.max(0, height - inset * 2)
    const last = numbers.at(-1)
    return {
      x: width - 1,
      y: span === 0 ? height / 2 : inset + (1 - (last - min) / span) * usableHeight,
    }
  }
</script>

<svelte:document on:visibilitychange={() => { docHidden = document.hidden }} />

<section class="sparklines" class:paused aria-label={$t('Live link telemetry','实时链路遥测')} aria-busy={live && initialized === false}>
  {#each cards as card (card.key)}
    {@const path = buildSparklinePath(card.values, 180, 30)}
    {@const areaPath = card.values.length > 1 && path.linePath ? `${path.linePath} L 180 30 L 0 30 Z` : ''}
    {@const end = endPoint(card.values, 180, 30)}
    {@const gradId = `spark-grad-${card.key}`}
    <article class="stat-card" class:stale={stale && card.stats}>
      <div class="stat-card-head"><i style:background={card.color}></i><span>{$t(card.en, card.zh)}</span>{#if !live}<em>{$t('Mock','模拟')}</em>{:else if awaitingBootstrap}<em>{$t('Wait','等待')}</em>{:else if stale && card.stats}<em>{$t('Stale','过期')}</em>{:else if awaitingStats && card.stats}<em>{$t('Wait','等待')}</em>{/if}</div>
      <div class="stat-card-value">
        {#if card.key === 'down'}
          {statsUnavailable ? '—' : rateValue($tweenDown, live)}
        {:else if card.key === 'up'}
          {statsUnavailable ? '—' : rateValue($tweenUp, live)}
        {:else if card.key === 'latency'}
          {(live && awaitingBootstrap) || probeLatency === null ? '—' : `${Math.round($tweenLatency)} ms`}
        {:else if card.key === 'links'}
          {statsUnavailable || links === null ? '—' : Math.round($tweenLinks)}
        {:else if card.key === 'quality'}
          {statsUnavailable || quality === null ? '—' : `${$tweenQuality.toFixed(1)}%`}
        {:else}
          {lossPct === null ? '—' : `${$tweenQuality.toFixed(1)}%`}
        {/if}
      </div>
      <div class="stat-card-sub">{card.sub}</div>
      <div class="sparkline-wrap">
        <svg class="sparkline" viewBox="0 0 180 30" preserveAspectRatio="none" aria-hidden="true">
          <defs>
            <linearGradient id={gradId} x1="0" y1="0" x2="0" y2="1">
              <stop offset="0%" stop-color={card.color} stop-opacity="0.28"/>
              <stop offset="100%" stop-color={card.color} stop-opacity="0"/>
            </linearGradient>
          </defs>
          {#if card.values.length > 1}
            {#if areaPath}<path class="sparkline-area" d={areaPath} fill={`url(#${gradId})`}/>{/if}
            {#if path.linePath}<path class="sparkline-line" d={path.linePath} stroke={card.color}/>{/if}
          {:else if card.values.length === 0}
            <line x1="0" x2="180" y1="15" y2="15" stroke={card.color} stroke-opacity="0.35" stroke-dasharray="3 5" vector-effect="non-scaling-stroke"/>
          {/if}
        </svg>
        {#if card.values.length > 0 && end}
          <span
            class="spark-end"
            class:live={live && !paused}
            style:top={`${(end.y / 30) * 100}%`}
            style:color={card.color}
            aria-hidden="true"
          ></span>
        {/if}
      </div>
    </article>
  {/each}
</section>

<style>
  .sparklines { display: grid; grid-template-columns: repeat(5, minmax(0, 1fr)); gap: 8px; min-width: 0; transition: opacity var(--dur) var(--ease-out); }
  .sparklines.paused { opacity: .7; }
  .stat-card {
    min-width: 0;
    padding: 9px 11px 7px;
    border: 1px solid var(--border);
    border-radius: var(--radius);
    background: var(--surface);
    background-image: var(--surface-sheen);
    box-shadow: var(--highlight);
    transition: border-color var(--dur) var(--ease-out), background-color var(--dur) var(--ease-out), opacity var(--dur) var(--ease-out);
  }
  .stat-card:hover { border-color: var(--border-strong); background: var(--surface-raised); }
  .stat-card.stale { opacity: .68; }
  .stat-card-head { display: flex; align-items: center; gap: 6px; min-width: 0; color: var(--text-2); font-size: 10.5px; }
  .stat-card-head i { width: 6px; height: 6px; border-radius: 50%; flex: none; }
  .stat-card-head span { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .stat-card-head em { margin-left: auto; flex: none; padding: 0 4px; border: 1px solid var(--border); border-radius: var(--radius-xs); color: var(--text-3); font-size: 9px; font-style: normal; line-height: 15px; }
  .stat-card-value { margin-top: 3px; overflow: hidden; color: var(--text); font-family: var(--mono); font-size: 17px; font-variant-numeric: tabular-nums; font-weight: 600; letter-spacing: -.02em; text-overflow: ellipsis; white-space: nowrap; }
  .stat-card-sub { overflow: hidden; color: var(--text-3); font-size: 10px; line-height: 15px; text-overflow: ellipsis; white-space: nowrap; }
  .sparkline-wrap { position: relative; height: 28px; margin-top: 3px; }
  .sparkline { display: block; width: 100%; height: 100%; overflow: visible; }
  .sparkline-area { opacity: 1; }
  .sparkline-line { fill: none; stroke-width: 1.5; stroke-linecap: round; stroke-linejoin: round; vector-effect: non-scaling-stroke; }
  .spark-end {
    position: absolute;
    right: 0;
    width: 5px;
    height: 5px;
    border-radius: 50%;
    background: currentColor;
    pointer-events: none;
    transform: translate(50%, -50%);
    transition: top var(--dur-slow) var(--ease-out), box-shadow var(--dur) var(--ease-out);
  }
  .spark-end.live {
    box-shadow: 0 0 0 3px color-mix(in srgb, currentColor 24%, transparent);
  }
  @media(max-width:1060px) { .sparklines { grid-template-columns: repeat(3, minmax(0, 1fr)); } }
  @media(max-width:640px) { .sparklines { grid-template-columns: repeat(2, minmax(0, 1fr)); } }
</style>
