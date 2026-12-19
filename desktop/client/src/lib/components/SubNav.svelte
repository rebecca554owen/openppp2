<script>
  import { onDestroy, onMount, tick } from 'svelte'
  import {
    ArrowRightLeft,
    Waypoints,
    Route,
    ChartNoAxesColumnIncreasing,
    Logs,
    Settings,
    GitBranch,
    Globe,
    ArrowRight,
    Eraser,
    Pause,
    Play,
  } from 'lucide-svelte'
  import { t } from '../i18n.js'

  export let route = 'connection'
  export let navigate = () => {}
  export let monitor = {}
  export let onRouteMode = null
  export let onClearClosed = null
  export let onTogglePaused = null
  export let multipathVisible = false

  const aliases = { subscription: 'nodes', dns: 'routing', paths: 'traffic' }
  const sections = [
    { id: 'connection', en: 'Connection monitor', zh: '连接监控', icon: ArrowRightLeft, hintEn: 'Connection monitor', hintZh: '连接监控' },
    { id: 'nodes', en: 'Nodes', zh: '节点配置', icon: Waypoints, hintEn: 'Nodes and subscription sources', hintZh: '节点配置与订阅来源' },
    { id: 'routing', en: 'Routing', zh: '路由分流', icon: Route, hintEn: 'Routing rules and DNS', hintZh: '分流规则与 DNS' },
    { id: 'traffic', en: 'Traffic', zh: '流量统计', icon: ChartNoAxesColumnIncreasing, hintEn: 'Traffic statistics and multipath', hintZh: '流量统计与多路径' },
    { id: 'logs', en: 'Core logs', zh: '核心日志', icon: Logs, hintEn: 'Core logs', hintZh: '核心日志' },
    { id: 'settings', en: 'Settings', zh: '设置', icon: Settings, hintEn: 'Settings', hintZh: '设置' },
  ]
  const modes = [
    { id: 'rules', en: 'Rules', zh: '规则', icon: GitBranch },
    { id: 'global', en: 'Global', zh: '全局', icon: Globe },
    { id: 'direct', en: 'Direct', zh: '直连', icon: ArrowRight },
  ]

  let feedback = ''
  let feedbackTone = 'info'
  let feedbackTimer
  let clearBusy = false
  let pauseBusy = false
  let modeBusy = false
  let tabElements = {}
  let modeElements = {}
  let tabIndicator = { x: 0, w: 0 }
  let modeIndicator = { x: 0, w: 0 }

  $: activeRoute = aliases[route] || route
  $: activeMode = ['rules', 'global', 'direct'].includes(monitor?.routeMode) ? monitor.routeMode : 'rules'
  $: paused = Boolean(monitor?.paused)
  $: closedCount = (monitor?.connections || []).filter((row) => row.status === 'closed').length
  $: canClear = typeof onClearClosed === 'function' && closedCount > 0 && !clearBusy
  $: canPause = typeof onTogglePaused === 'function' && !pauseBusy
  $: canChangeMode = typeof onRouteMode === 'function' && !modeBusy
  $: showModeNote = monitor?.kind === 'tauri'
  $: modeNoteTitle = $t('Quick switch changes the live monitor only. Save the routing policy in Routes to persist it.', '快捷切换仅影响实时监控预览。如需持久化，请在「分流」页保存路由策略。')
  $: pauseTitle = paused ? $t('Resume live refresh', '恢复实时刷新') : $t('Pause live refresh', '暂停实时刷新')
  $: clearTitle = closedCount ? $t(`Clear ${closedCount} closed connection${closedCount === 1 ? '' : 's'}`, `清空 ${closedCount} 条已断开连接`) : $t('No closed connections to clear', '没有已断开的连接可清空')

  async function measureIndicators() {
    await tick()
    const activeTabEl = tabElements[activeRoute]
    if (activeTabEl) {
      tabIndicator = { x: activeTabEl.offsetLeft, w: activeTabEl.offsetWidth }
    }
    const activeModeEl = modeElements[activeMode]
    if (activeModeEl) {
      modeIndicator = { x: activeModeEl.offsetLeft, w: activeModeEl.offsetWidth }
    }
  }

  $: activeRoute, activeMode, multipathVisible, $t, void measureIndicators()

  onMount(() => {
    void measureIndicators()
    document.fonts?.ready?.then(() => void measureIndicators())
  })

  function announce(message, tone = 'info') {
    clearTimeout(feedbackTimer)
    feedback = message
    feedbackTone = tone
    feedbackTimer = setTimeout(() => { feedback = '' }, 2600)
  }

  async function chooseMode(mode) {
    if (!canChangeMode || mode === activeMode) return
    modeBusy = true
    try {
      await onRouteMode(mode)
      if (monitor?.kind === 'tauri') announce($t('Preview mode changed. Save the routing policy in Routes to persist it.', '预览模式已切换。如需持久化，请在「分流」页保存路由策略。'))
      else announce($t('Simulated routing mode changed.', '模拟路由模式已切换。'))
    } catch (cause) {
      announce(String(cause), 'error')
    } finally {
      modeBusy = false
    }
  }

  async function clearClosed() {
    if (!canClear) return
    clearBusy = true
    try {
      const result = await onClearClosed()
      const count = typeof result === 'number' ? result : closedCount
      announce(count ? $t(`Cleared ${count} closed connection${count === 1 ? '' : 's'}`, `已清空 ${count} 条已断开连接`) : $t('No closed connections to clear', '没有已断开的连接可清空'))
    } catch (cause) {
      announce(String(cause), 'error')
    } finally {
      clearBusy = false
    }
  }

  async function togglePaused() {
    if (!canPause) return
    const next = !paused
    pauseBusy = true
    try {
      await onTogglePaused(next)
      announce(next ? $t('Live refresh paused.', '已暂停实时刷新。') : $t('Live refresh resumed.', '已恢复实时刷新。'))
    } catch (cause) {
      announce(String(cause), 'error')
    } finally {
      pauseBusy = false
    }
  }

  onDestroy(() => clearTimeout(feedbackTimer))
</script>

<svelte:window on:resize={() => void measureIndicators()} />

<div class="subnav">
  <nav class="tabs" aria-label={$t('Sections', '导航')}>
    <span
      class="tab-indicator"
      style:transform={`translateX(${tabIndicator.x}px)`}
      style:width={`${tabIndicator.w}px`}
      style:opacity={tabIndicator.w > 0 ? 1 : 0}
      aria-hidden="true"
    ></span>
    {#each sections as section (section.id)}
      <button
        type="button"
        class="tab"
        class:active={activeRoute === section.id}
        bind:this={tabElements[section.id]}
        aria-current={activeRoute === section.id ? 'page' : undefined}
        aria-label={$t(section.en, section.zh)}
        title={`${$t(section.en, section.zh)} · ${$t(section.hintEn, section.hintZh)}`}
        on:click={() => navigate(section.id)}
      >
        <svelte:component this={section.icon} size={14} aria-hidden="true"/>
        <span class="tab-label">{$t(section.en, section.zh)}</span>
        {#if section.id === 'traffic' && multipathVisible}<span class="multipath-dot" title={$t('Multipath telemetry is available', '多路径遥测可用')} aria-hidden="true"></span>{/if}
      </button>
    {/each}
  </nav>

  <div class="tools">
    <div class="mode-group" role="group" aria-label={$t('Routing mode preview', '路由模式预览')}>
      <span
        class="mode-indicator"
        style:transform={`translateX(${modeIndicator.x}px)`}
        style:width={`${modeIndicator.w}px`}
        style:opacity={modeIndicator.w > 0 ? 1 : 0}
        aria-hidden="true"
      ></span>
      {#each modes as mode (mode.id)}
        <button
          type="button"
          class="mode-button"
          class:active={activeMode === mode.id}
          bind:this={modeElements[mode.id]}
          aria-pressed={activeMode === mode.id}
          aria-label={$t(mode.en, mode.zh)}
          title={$t(`${mode.en} routing mode`, `${mode.zh}路由模式`)}
          disabled={!canChangeMode}
          on:click={() => chooseMode(mode.id)}
        >
          <svelte:component this={mode.icon} size={13} aria-hidden="true"/>
          <span class="mode-label">{$t(mode.en, mode.zh)}</span>
        </button>
      {/each}
    </div>
    {#if showModeNote}
      <span class="mode-note" title={modeNoteTitle} aria-label={modeNoteTitle}>{$t('Preview', '预览')}</span>
    {/if}
    <button type="button" class="icon-button compact tool-button" disabled={!canClear} title={clearTitle} aria-label={clearTitle} on:click={clearClosed}><Eraser size={14}/></button>
    <button type="button" class="icon-button compact tool-button" class:paused aria-pressed={paused} disabled={!canPause} title={pauseTitle} aria-label={pauseTitle} on:click={togglePaused}>{#if paused}<Play size={14}/>{:else}<Pause size={14}/>{/if}</button>
  </div>

  {#if feedback}
    <div class="subnav-feedback" class:error={feedbackTone === 'error'} role={feedbackTone === 'error' ? 'alert' : 'status'}>{feedback}</div>
  {/if}
</div>

<style>
  .subnav { position:relative; z-index:8; height:36px; min-height:36px; display:flex; align-items:center; gap:8px; padding:0 10px; border-bottom:1px solid var(--border); background:var(--surface); }
  .tabs { position:relative; display:flex; align-items:center; gap:2px; min-width:0; flex:0 1 auto; overflow-x:auto; scrollbar-width:none; }
  .tabs::-webkit-scrollbar { display:none; }
  .tab-indicator {
    position:absolute; top:0; left:0; height:26px;
    border-radius:var(--radius-sm);
    background:var(--surface-hover);
    box-shadow:inset 0 -2px 0 var(--accent);
    pointer-events:none;
    transition:transform var(--dur-slow) var(--ease-spring), width var(--dur-slow) var(--ease-spring), opacity var(--dur-fast) var(--ease-out);
  }
  .tab { position:relative; z-index:1; height:26px; display:inline-flex; align-items:center; gap:5px; flex:none; padding:0 7px; border:0; border-radius:var(--radius-sm); background:transparent; color:var(--text-2); font-size:11.5px; white-space:nowrap; cursor:pointer; }
  .tab:hover { background:rgba(255,255,255,.03); color:var(--text); }
  .tab.active { color:var(--text); }
  .tab.active:hover { background:transparent; }
  .tab-label { overflow:hidden; text-overflow:ellipsis; }
  .multipath-dot { width:5px; height:5px; border-radius:50%; background:var(--cyan); flex:none; }
  .tools { display:flex; align-items:center; gap:4px; margin-left:auto; flex:none; }
  .mode-group { position:relative; display:flex; align-items:center; gap:1px; height:26px; padding:1px; border:1px solid var(--border); border-radius:var(--radius-sm); background:var(--surface-raised); }
  .mode-indicator {
    position:absolute; top:1px; left:0; height:22px;
    border-radius:var(--radius-xs);
    background:var(--accent-soft);
    pointer-events:none;
    transition:transform var(--dur-slow) var(--ease-spring), width var(--dur-slow) var(--ease-spring), opacity var(--dur-fast) var(--ease-out);
  }
  .mode-button { position:relative; z-index:1; height:22px; display:inline-flex; align-items:center; justify-content:center; gap:4px; padding:0 6px; border:0; border-radius:var(--radius-xs); background:transparent; color:var(--text-2); font-size:10.5px; white-space:nowrap; cursor:pointer; }
  .mode-button:hover:not(:disabled):not(.active) { background:var(--surface-hover); color:var(--text); }
  .mode-button.active { color:var(--accent); }
  .mode-note { display:inline-flex; align-items:center; height:20px; padding:0 5px; border:1px solid var(--border); border-radius:var(--radius-xs); color:var(--text-3); font-size:9.5px; white-space:nowrap; }
  .tool-button { color:var(--text-2); }
  .tool-button.paused { color:var(--yellow); background:rgba(245,158,11,.1); border-color:rgba(245,158,11,.28); }
  .subnav-feedback { position:absolute; top:38px; right:10px; z-index:30; max-width:min(460px,calc(100vw - 20px)); padding:6px 9px; border:1px solid var(--border-strong); border-radius:var(--radius-sm); background:var(--surface-raised); color:var(--text); font-size:11.5px; }
  .subnav-feedback.error { border-color:rgba(248,113,113,.35); color:var(--red); }

  @media (max-width: 820px) {
    .mode-label { display:none; }
    .mode-button { width:26px; padding:0; }
  }

  @media (max-width: 680px) {
    .subnav { gap:5px; padding-inline:7px; }
    .tab { padding-inline:5px; }
    .mode-note { display:none; }
  }

  @media (max-width: 560px) {
    .tab-label { display:none; }
    .tab { width:28px; justify-content:center; padding:0; }
    .subnav { gap:4px; padding-inline:6px; }
  }
</style>
