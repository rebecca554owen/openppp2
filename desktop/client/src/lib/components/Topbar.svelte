<script>
  import { Search, X as CloseIcon, Minus, Square, X, Sun, Moon, Monitor as SystemIcon, DatabaseZap } from 'lucide-svelte'
  import { t } from '../i18n.js'
  import { connectionControls, runConnectionAction } from '../connectionControls.js'
  import { createWindowControls } from '../runtime/windowControls.js'

  export let state
  export let runtime
  export let initialized = undefined
  export let searchQuery = ''

  let searchInput
  let actionError = ''
  let windowError = ''
  const windowControls = createWindowControls()
  const shortcut = typeof navigator !== 'undefined' && /Mac|iPhone|iPad/.test(navigator.userAgent) ? '⌘F' : 'Ctrl F'
  const statusLabels = {
    connected: ['Connected', '已连接'],
    connecting: ['Connecting', '连接中'],
    starting: ['Starting', '启动中'],
    reconnecting: ['Reconnecting', '重连中'],
    stopping: ['Stopping', '停止中'],
    disconnected: ['Disconnected', '未连接'],
    error: ['Connection failed', '连接失败'],
    recovery_pending: ['Network recovery pending', '网络恢复待处理'],
  }
  const actionLabels = {
    connected: ['Disconnect', '断开'],
    connecting: ['Cancel', '取消'],
    starting: ['Cancel', '取消'],
    reconnecting: ['Cancel', '取消'],
    stopping: ['Stopping', '停止中'],
    disconnected: ['Connect', '连接'],
    error: ['Retry', '重试'],
    recovery_pending: ['Restore network', '恢复网络'],
  }
  const tones = {
    connected: 'success',
    connecting: 'warning',
    starting: 'warning',
    reconnecting: 'warning',
    stopping: 'muted',
    disconnected: 'muted',
    error: 'danger',
    recovery_pending: 'danger',
  }

  $: legacy = initialized === undefined
  $: showPower = initialized !== undefined
  $: connectionStatus = state?.connection?.status || 'disconnected'
  $: statusLabel = $t(...(statusLabels[connectionStatus] || statusLabels.disconnected))
  $: statusTone = tones[connectionStatus] || 'muted'
  $: controls = state
    ? connectionControls(state, runtime?.kind || 'demo')
    : { busy: false, idle: true, selected: '', needsElevation: false, action: null }
  $: actionLabel = $t(...(actionLabels[connectionStatus] || actionLabels.disconnected))
  $: actionDisabled = !state || initialized !== true || !controls.action
  $: actionTitle = controls.needsElevation
    ? $t('Virtual adapter requires administrator rights. Restart from Connection to elevate.', '虚拟网卡需要管理员权限。请在连接页以管理员身份重启。')
    : controls.action
      ? actionLabel
      : $t('Choose a node before connecting', '请先选择节点再连接')
  $: sources = Array.isArray(state?.subscription?.sources) ? state.subscription.sources : []
  $: cachedSources = sources.filter((source) => source.enabled !== false && source.cached)
  $: cacheNotice = cacheLabel(state?.subscription, cachedSources)
  $: cacheTitle = $t('Using cached subscription data. Refresh it in Subscriptions.', '正在使用订阅缓存。请前往订阅页更新。')
  $: enabledSources = sources.filter((source) => source.enabled).length
  $: nodeCount = state?.subscription?.nodes?.length || 0

  function cacheAgeLabel(minutes) {
    const value = Math.max(1, Number(minutes) || 0)
    if (value < 60) return $t(`${value} min ago`, `${value} 分钟前`)
    return $t(`${Math.ceil(value / 60)} h ago`, `${Math.ceil(value / 60)} 小时前`)
  }

  function cacheLabel(subscription, cached) {
    if (subscription?.cached) return $t(`Cached · ${cacheAgeLabel(subscription.cacheAgeMinutes)}`, `缓存 · ${cacheAgeLabel(subscription.cacheAgeMinutes)}`)
    if (cached.length === 1) return $t('1 source cached', '1 个来源使用缓存')
    if (cached.length > 1) return $t(`${cached.length} sources cached`, `${cached.length} 个来源使用缓存`)
    return ''
  }

  export function focusSearch() {
    searchInput?.focus()
    searchInput?.select()
  }

  function clearSearch() {
    searchQuery = ''
    searchInput?.focus()
  }

  function searchKeydown(event) {
    if (event.key !== 'Escape') return
    event.preventDefault()
    if (searchQuery) searchQuery = ''
    else searchInput?.blur()
  }

  async function act() {
    if (actionDisabled) return
    actionError = ''
    try {
      await runConnectionAction(runtime, controls)
    } catch (cause) {
      actionError = String(cause)
    }
  }

  async function windowAction(name) {
    if (!windowControls.available || typeof windowControls[name] !== 'function') return
    windowError = ''
    try {
      await windowControls[name]()
    } catch (cause) {
      windowError = String(cause)
    }
  }

  async function theme(value) {
    actionError = ''
    try {
      await runtime.updateSetting('appearance', value)
    } catch (cause) {
      actionError = String(cause)
    }
  }
</script>

<header data-tauri-drag-region>
  <div class="identity">
    <span class="brand"><img src="/icon.ico" alt="" width="20" height="20"/><strong>OpenPPP2</strong></span>
    <span class="connection-state {statusTone}" title={statusLabel} aria-label={statusLabel}>
      <i class="state-dot {statusTone}" aria-hidden="true"></i>
      <span class="status-text">{$t(statusLabels[connectionStatus]?.[0] || 'Disconnected', statusLabels[connectionStatus]?.[1] || '未连接')}</span>
    </span>
    {#if cacheNotice}
      <span class="cache-notice" title={cacheTitle} aria-label={`${cacheNotice}. ${cacheTitle}`}>
        <DatabaseZap size={12} aria-hidden="true"/><span class="cache-text">{cacheNotice}</span>
      </span>
    {/if}
    {#if legacy}
      <span class="legacy-count">{#if runtime?.kind === 'demo'}{$t('Preview','预览')} · {/if}{enabledSources} {$t('subscriptions','个订阅')} · {nodeCount} {$t('nodes','个节点')}</span>
    {/if}
  </div>

  <div class="search-shell" role="search">
    <Search size={13} aria-hidden="true"/>
    <input
      bind:this={searchInput}
      bind:value={searchQuery}
      on:keydown={searchKeydown}
      type="search"
      autocomplete="off"
      spellcheck="false"
      aria-label={$t('Search domains, IPs, processes or rules','搜索目标域名、IP、进程名或规则')}
      placeholder={$t('Search domains, IPs, processes or rules…','搜索目标域名、IP、进程名或规则…')}
    />
    {#if searchQuery}
      <button type="button" class="search-clear" on:click={clearSearch} aria-label={$t('Clear search','清空搜索')} title={$t('Clear search','清空搜索')}><CloseIcon size={12}/></button>
    {/if}
    <kbd class="keycap" aria-label={$t('Search shortcut','搜索快捷键')}>{shortcut}</kbd>
  </div>

  <div class="actions">
    {#if showPower}
      <button
        id="connection-power"
        type="button"
        class="power {statusTone}"
        disabled={actionDisabled}
        title={actionTitle}
        aria-label={actionLabel}
        on:click={act}
      >
        <i class="state-dot {statusTone}" aria-hidden="true"></i><span>{actionLabel}</span>
      </button>
    {/if}

    {#if legacy}
      <div class="legacy-themes" role="group" aria-label={$t('Appearance','外观')}>
        {#each [['light',Sun,'Light','浅色'],['dark',Moon,'Dark','深色'],['system',SystemIcon,'System','跟随系统']] as [value,icon,en,zh]}
          <button type="button" class="icon-button compact" class:active={state?.settings?.appearance === value} title={$t(en,zh)} aria-label={$t(en,zh)} aria-pressed={state?.settings?.appearance === value} on:click={() => theme(value)}><svelte:component this={icon} size={14}/></button>
        {/each}
      </div>
    {/if}

    <div class="window-controls" role="group" aria-label={$t('Window controls','窗口控制')}>
      <button type="button" class="window-button" disabled={!windowControls.available} title={windowControls.available ? $t('Minimize','最小化') : $t('Available in the desktop app','仅桌面端可用')} aria-label={$t('Minimize','最小化')} on:click={() => windowAction('minimize')}><Minus size={13}/></button>
      <button type="button" class="window-button" disabled={!windowControls.available} title={windowControls.available ? $t('Maximize or restore','最大化或还原') : $t('Available in the desktop app','仅桌面端可用')} aria-label={$t('Maximize or restore','最大化或还原')} on:click={() => windowAction('toggleMaximize')}><Square size={11}/></button>
      <button type="button" class="window-button close" disabled={!windowControls.available} title={windowControls.available ? $t('Close','关闭') : $t('Available in the desktop app','仅桌面端可用')} aria-label={$t('Close','关闭')} on:click={() => windowAction('close')}><X size={13}/></button>
    </div>
  </div>

  {#if actionError || windowError}
    <div class="topbar-alert" role="alert">{actionError || windowError}</div>
  {/if}
</header>

<style>
  header { position:relative; z-index:10; height:40px; min-height:40px; display:flex; align-items:center; gap:10px; padding:0 10px; border-bottom:1px solid var(--border); background:var(--surface); color:var(--text-2); user-select:none; }
  .identity, .actions { display:flex; align-items:center; gap:8px; min-width:0; flex:none; }
  .brand { display:flex; align-items:center; gap:7px; color:var(--text); white-space:nowrap; }
  .brand img { display:block; width:20px; height:20px; }
  .brand strong { font-size:13px; letter-spacing:-.01em; }
  .connection-state { display:inline-flex; align-items:center; gap:5px; min-width:0; font-size:11px; color:var(--text-2); white-space:nowrap; }
  .status-text { overflow:hidden; text-overflow:ellipsis; transition: color var(--dur) var(--ease-out); }
  .connection-state.danger .status-text { color:var(--red); }
  .connection-state.warning .status-text { color:var(--yellow); }
  .connection-state.success .status-text { color:var(--text); }
  .state-dot { width:7px; height:7px; border-radius:50%; background:var(--text-3); flex:none; transition: background-color var(--dur) var(--ease-out), box-shadow var(--dur) var(--ease-out); }
  .state-dot.success { background:var(--green); box-shadow:0 0 0 3px color-mix(in srgb, var(--green) 22%, transparent); }
  .state-dot.warning { background:var(--yellow); animation:pulse-dot 1.4s var(--ease-out) infinite; }
  .state-dot.danger { background:var(--red); }
  .state-dot.muted { background:var(--text-3); }
  .cache-notice { display:inline-flex; align-items:center; gap:4px; min-height:20px; padding:0 6px; border:1px solid rgba(245,158,11,.28); border-radius:var(--radius-xs); background:rgba(245,158,11,.08); color:var(--yellow); font-size:10.5px; white-space:nowrap; }
  .legacy-count { color:var(--text-3); font-size:10.5px; white-space:nowrap; }
  .search-shell { flex:1 1 260px; min-width:120px; max-width:440px; height:26px; display:flex; align-items:center; gap:6px; margin-inline:auto; padding:0 7px 0 9px; border:1px solid var(--border); border-radius:999px; background:var(--surface-raised); color:var(--text-3); transition: border-color var(--dur) var(--ease-out), box-shadow var(--dur) var(--ease-out), background-color var(--dur) var(--ease-out), color var(--dur-fast) var(--ease-out); }
  .search-shell:hover { border-color:var(--border-strong); }
  .search-shell:focus-within { border-color:var(--accent); box-shadow:var(--focus-ring); background:var(--surface); color:var(--text); }
  .search-shell input { flex:1; min-width:0; height:24px; border:0; outline:0; background:transparent; color:var(--text); font-size:11.5px; }
  .search-shell input:focus-visible { box-shadow:none; }
  .search-shell input::placeholder { color:var(--text-3); }
  .search-shell input::-webkit-search-cancel-button { display:none; }
  .search-clear { width:20px; height:20px; display:grid; place-items:center; flex:none; padding:0; border:0; border-radius:var(--radius-xs); background:transparent; color:var(--text-3); cursor:pointer; }
  .search-clear:hover { background:var(--surface-hover); color:var(--text); }
  .keycap { flex:none; }
  .actions { margin-left:auto; }
  .power { min-height:26px; display:inline-flex; align-items:center; gap:6px; padding:0 9px; border:1px solid var(--border-strong); border-radius:999px; background:transparent; color:var(--text); font-size:11.5px; font-weight:600; white-space:nowrap; cursor:pointer; }
  .power:hover:not(:disabled) { background:var(--surface-hover); }
  .power.success { border-color:rgba(52,211,153,.35); color:var(--green); background:rgba(52,211,153,.06); }
  .power.warning { border-color:rgba(245,158,11,.35); color:var(--yellow); }
  .power.danger { border-color:rgba(248,113,113,.38); color:var(--red); }
  .legacy-themes, .window-controls { display:flex; align-items:center; gap:2px; }
  .legacy-themes { padding-inline:2px; }
  .window-controls { padding-left:4px; border-left:1px solid var(--border); }
  .window-button { width:28px; height:26px; display:grid; place-items:center; padding:0; border:0; border-radius:var(--radius-xs); background:transparent; color:var(--text-2); cursor:pointer; }
  .window-button:hover:not(:disabled) { background:var(--surface-hover); color:var(--text); }
  .window-button.close:hover:not(:disabled) { background:rgba(248,113,113,.14); color:var(--red); }
  .icon-button.compact.active { color:var(--accent); background:var(--accent-soft); border-color:rgba(52,211,153,.3); }
  .topbar-alert { position:absolute; top:42px; right:10px; z-index:30; max-width:min(460px,calc(100vw - 20px)); padding:7px 10px; border:1px solid rgba(248,113,113,.35); border-radius:var(--radius-sm); background:var(--surface-raised); color:var(--red); font-size:11.5px; }

  @media (max-width: 900px) {
    .legacy-count { display:none; }
  }

  @media (max-width: 760px) {
    header { gap:7px; padding-inline:8px; }
    .identity, .actions { gap:5px; }
    .keycap { display:none; }
    .search-shell { min-width:90px; }
    .cache-notice { padding-inline:5px; }
  }

  @media (max-width: 620px) {
    .brand strong, .status-text, .cache-text, .legacy-themes { display:none; }
    .cache-notice { width:20px; justify-content:center; padding:0; border-color:transparent; background:transparent; }
    .power { padding-inline:8px; }
    .window-controls { padding-left:2px; }
  }
</style>
