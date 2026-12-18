<script>
  import { onDestroy } from 'svelte'
  import { ArrowDown, ArrowUp, Clock3, ShieldAlert, ShieldCheck } from 'lucide-svelte'
  import { t } from '../i18n.js'
  import { formatBytes, formatDuration } from '../format.js'

  export let state
  export let monitor = {}
  export let onRefreshSeconds = null

  let docHidden = typeof document !== 'undefined' && document.hidden
  let now = Date.now()
  let clock = null

  function syncClock() {
    docHidden = typeof document !== 'undefined' && document.hidden
    if (!docHidden) now = Date.now()
    if (connected && !docHidden) {
      if (!clock) clock = setInterval(() => { now = Date.now() }, 1000)
    } else if (clock) {
      clearInterval(clock)
      clock = null
    }
  }

  onDestroy(() => {
    if (clock) clearInterval(clock)
  })

  $: refreshSeconds = [1, 2, 5].includes(Number(monitor?.refreshMs) / 1000) ? Number(monitor.refreshMs) / 1000 : 1
  $: paused = Boolean(monitor?.paused)
  $: metrics = monitor?.metrics || {}
  $: connection = state?.connection || {}
  $: connected = ['connected', 'reconnecting'].includes(connection.status) && !!connection.connectedAt
  $: connected, docHidden, syncClock()
  $: sessionDown = connected ? Number(metrics.downTotalBytes) || 0 : 0
  $: sessionUp = connected ? Number(metrics.upTotalBytes) || 0 : 0
  $: version = String(state?.kernel?.version || '').trim().replace(/^version\s*:\s*/i, '').replace(/^v/i, '')
  $: activeProcesses = connected ? Number(monitor?.aggregate?.uniqueProcesses) || 0 : 0
  $: tunRequested = state?.settings?.connectionMode !== 'proxy'
  $: tunReady = tunRequested && (state?.administrator === true || (state?.runtime?.kind === 'demo' && monitor?.tunnel?.administrator === true))
  $: permissionLabel = tunReady
    ? $t('TUN permission ready', 'TUN 权限就绪')
    : tunRequested
      ? $t('Standard permission · proxy only', '标准权限 · 仅代理')
      : $t('Proxy mode · no TUN', '代理模式 · 不使用 TUN')
  $: permissionTone = tunReady ? 'ready' : tunRequested ? 'warning' : 'muted'
  $: refreshLabel = $t(`Update every ${refreshSeconds} s`, `每 ${refreshSeconds} 秒更新`)
  $: refreshDisabled = typeof onRefreshSeconds !== 'function'

  function changeRefresh(event) {
    if (refreshDisabled) return
    const value = Number(event.currentTarget.value)
    if ([1, 2, 5].includes(value)) void onRefreshSeconds(value)
  }
</script>

<svelte:document on:visibilitychange={syncClock} />

<footer class="status-footer" aria-label={$t('Status bar', '状态栏')}>
  <div class="status-left">
    <span class="status-item version" title={version ? `OpenPPP2 v${version}` : $t('Kernel version unavailable', '内核版本未知')}>OpenPPP2 <span class="value">{version ? `v${version}` : '—'}</span></span>
    <span class="status-divider" aria-hidden="true"></span>
    <span class="status-item" title={$t('Distinct processes in the current snapshot', '当前快照中的不同进程数')}>
      <span class="label">{$t('Active processes', '活跃进程')}</span><span class="value">{connected ? activeProcesses : '—'}</span>
    </span>
    <span class="status-divider" aria-hidden="true"></span>
    <span class="status-item traffic" title={$t('Session traffic from the current monitor snapshot', '当前监控快照中的会话流量')}>
      <span class="label">{$t('Session', '会话')}</span>
      <span class="value inline-icon"><ArrowDown size={10} aria-hidden="true"/>{connected ? formatBytes(sessionDown) : '—'}</span>
      <span class="value inline-icon"><ArrowUp size={10} aria-hidden="true"/>{connected ? formatBytes(sessionUp) : '—'}</span>
    </span>
    <span class="status-divider" aria-hidden="true"></span>
    <span class="status-item" title={$t('Continuous session uptime', '当前会话连续运行时间')}>
      <Clock3 size={10} aria-hidden="true"/><span class="value mono">{connected ? formatDuration(connection.connectedAt, now) : '00:00:00'}</span>
    </span>
  </div>

  <div class="status-right">
    {#if paused}<span class="paused-badge" role="status">{$t('Paused', '已暂停')}</span>{/if}
    <label class="refresh-control" title={$t('Live monitor refresh interval', '实时监控刷新间隔')}>
      <span class="label">{$t('Refresh', '刷新')}</span>
      <select value={refreshSeconds} disabled={refreshDisabled} aria-label={$t('Refresh interval', '刷新频率')} on:change={changeRefresh}>
        {#each [1, 2, 5] as seconds}
          <option value={seconds}>{$t(`${seconds}s`, `${seconds} 秒`)}</option>
        {/each}
      </select>
    </label>
    <span class="permission {permissionTone}" title={permissionLabel} aria-label={permissionLabel}>
      <i class="status-dot" class:connected={permissionTone === 'ready'} class:warning={permissionTone === 'warning'} aria-hidden="true"></i>
      {#if tunReady}<ShieldCheck size={11} aria-hidden="true"/>{:else}<ShieldAlert size={11} aria-hidden="true"/>{/if}
      <span class="permission-text">{$t('TUN', 'TUN')} {$t(tunReady ? 'ready' : 'limited', tunReady ? '就绪' : '受限')}</span>
    </span>
    <span class="refresh-summary" title={refreshLabel} aria-hidden="true">{refreshLabel}</span>
  </div>
</footer>

<style>
  .status-footer { height:26px; min-height:26px; display:flex; align-items:center; justify-content:space-between; gap:12px; padding:0 10px; border-top:1px solid var(--border); background:var(--surface); color:var(--text-3); font-family:var(--mono); font-size:10.5px; white-space:nowrap; }
  .status-left, .status-right { display:flex; align-items:center; gap:8px; min-width:0; }
  .status-left { overflow:hidden; }
  .status-right { flex:none; margin-left:auto; }
  .status-item { display:inline-flex; align-items:center; gap:4px; min-width:0; }
  .status-divider { width:1px; height:10px; background:var(--border); flex:none; }
  .label { color:var(--text-3); }
  .value { color:var(--text-2); font-variant-numeric:tabular-nums; }
  .version .value { color:var(--text-2); }
  .traffic { gap:5px; }
  .inline-icon { display:inline-flex; align-items:center; gap:1px; }
  .refresh-control { display:inline-flex; align-items:center; gap:4px; color:var(--text-3); }
  .refresh-control select { height:18px; padding:0 15px 0 3px; border:1px solid transparent; border-radius:var(--radius-xs); background:transparent; color:var(--text-2); font:inherit; cursor:pointer; }
  .refresh-control select:hover:not(:disabled), .refresh-control select:focus-visible { border-color:var(--border-strong); background:var(--surface-raised); color:var(--text); }
  .refresh-control select:disabled { cursor:default; opacity:.8; }
  .paused-badge { display:inline-flex; align-items:center; height:17px; padding:0 5px; border:1px solid rgba(245,158,11,.28); border-radius:var(--radius-xs); background:rgba(245,158,11,.08); color:var(--yellow); font-size:9.5px; }
  .permission { display:inline-flex; align-items:center; gap:4px; height:18px; padding:0 5px; border:1px solid var(--border); border-radius:var(--radius-xs); transition:border-color var(--dur) var(--ease-out), background-color var(--dur) var(--ease-out), color var(--dur) var(--ease-out); }
  .permission .status-dot { width:6px; height:6px; }
  .permission.ready { border-color:rgba(52,211,153,.26); color:var(--green); background:rgba(52,211,153,.06); }
  .permission.warning { border-color:rgba(245,158,11,.28); color:var(--yellow); background:rgba(245,158,11,.06); }
  .permission.muted { color:var(--text-3); }
  .refresh-summary { display:none; }

  @media (max-width: 820px) {
    .refresh-summary { display:none; }
    .traffic .label { display:none; }
  }

  @media (max-width: 720px) {
    .status-footer { gap:6px; padding-inline:7px; }
    .status-left, .status-right { gap:5px; }
    .status-left .label { display:none; }
    .status-left .status-divider { display:none; }
    .status-item { gap:3px; }
    .permission-text { display:none; }
    .permission { padding-inline:4px; }
  }

  @media (max-width: 560px) {
    .version .value, .traffic .value:last-child { display:none; }
    .status-footer { font-size:10px; }
  }
</style>
