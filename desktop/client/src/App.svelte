<script>
  import { onDestroy, onMount } from 'svelte'
  import { fly } from 'svelte/transition'
  import { cubicOut } from 'svelte/easing'
  import Topbar from './lib/components/Topbar.svelte'
  import SubNav from './lib/components/SubNav.svelte'
  import StatusFooter from './lib/components/StatusFooter.svelte'
  import Connection from './routes/Connection.svelte'
  import Nodes from './routes/Nodes.svelte'
  import Logs from './routes/Logs.svelte'
  import Settings from './routes/Settings.svelte'
  import Routing from './routes/Routing.svelte'
  import Traffic from './routes/Traffic.svelte'
  import { language } from './lib/i18n.js'
  import { createRuntime } from './lib/runtime/index.js'
  import { connectionControls, runConnectionAction } from './lib/connectionControls.js'
  import { createMonitorStore } from './lib/monitorStore.js'
  import { parseRules, listRules } from './lib/policyRules.js'

  const runtime = createRuntime()
  const monitorStore = createMonitorStore({ runtimeKind: runtime.kind })
  let state
  let unsubscribe
  let startupError = ''
  let shortcutError = ''
  let initialized = runtime.kind === 'demo'
  let topbar
  let searchQuery = ''
  let routeMode = 'rules'
  let policyRequest = 0
  let systemDark = window.matchMedia('(prefers-color-scheme: dark)').matches

  const routeAliases = { subscription: 'nodes', dns: 'routing', paths: 'traffic' }
  $: activeTab = routeAliases[state?.route] || state?.route || 'connection'
  $: if (state) language.set(state.settings.language)
  $: theme = state?.settings.appearance || 'system'
  $: multipathConfigEnabled = (() => { try { return JSON.parse(state?.config || '{}')?.client?.multipath?.enabled === true } catch { return false } })()
  $: multipathVisible = multipathConfigEnabled || (['connected', 'reconnecting'].includes(state?.connection?.status) && state.connection.statsAvailable && state.stats?.multipath?.enabled === true)
  $: if (state?.route === 'paths' && !multipathVisible) runtime.navigate('traffic')
  $: if (state && initialized) {
    localStorage.setItem('openppp2-appearance', theme)
    document.documentElement.lang = state.settings.language === 'English' ? 'en' : 'zh-CN'
  }
  $: if (initialized) document.documentElement.dataset.theme = theme === 'light' || theme === '浅色' ? 'light' : theme === 'dark' || theme === '深色' ? 'dark' : systemDark ? 'dark' : 'light'

  async function readPolicyMode() {
    if (runtime.kind !== 'tauri') return
    const request = ++policyRequest
    try {
      const info = await runtime.policyLoad()
      if (request !== policyRequest) return
      const model = parseRules(info?.rules || '')
      const action = model.defaultAction
      // `enabled` is the master policy switch. A default action alone is not a
      // rule; only explicit rules distinguish "rules" from "global"/"direct".
      routeMode = !info?.enabled || listRules(model).some((rule) => rule.enabled)
        ? 'rules'
        : action === 'direct' ? 'direct' : action === 'proxy' ? 'global' : 'rules'
      monitorStore.setRoute(routeMode)
    } catch {
      // Routing owns its visible workspace error; the monitor keeps the last mode.
    }
  }

  async function setRouteMode(value) {
    if (runtime.kind === 'tauri') {
      // Persisting policy belongs to Routing. The quick switch only previews the
      // monitor, so take the user to the page that can actually save it.
      routeMode = value
      monitorStore.setRoute(value)
      runtime.navigate('routing')
      return
    }
    routeMode = value
    monitorStore.setRoute(value)
  }

  function receiveState(next) {
    const changedPolicyContext = state?.route !== next.route || state?.policyEnabled !== next.policyEnabled
    state = next
    monitorStore.setRuntimeState({ ...next, monitor: { routeMode } })
    if (initialized && changedPolicyContext) void readPolicyMode()
  }

  async function handleKeydown(event) {
    if (!(event.ctrlKey || event.metaKey) || event.isComposing) return
    const key = event.key.toLowerCase()
    if (key === 'f' && !event.altKey && !event.shiftKey && !document.querySelector('dialog[open],[aria-modal="true"],[role="dialog"]')) {
      event.preventDefault()
      topbar?.focusSearch()
      return
    }
    if (key === 'k') {
      event.preventDefault()
      runtime.navigate('nodes')
      return
    }
    if (key === 'd') {
      if (event.defaultPrevented || event.shiftKey || event.altKey || !initialized || !state) return
      if (event.target?.closest?.('input,textarea,select,[contenteditable]:not([contenteditable="false"])') || document.querySelector('dialog[open],[aria-modal="true"],[role="dialog"]')) return
      event.preventDefault()
      if (event.repeat) return
      if (state.route === 'connection') { document.getElementById('connection-power')?.click(); return }
      // Away from Connection, keep this a connect/disconnect shortcut. Recovery
      // and cancellation have dedicated, labelled actions on Connection.
      if (!['connected', 'disconnected', 'error'].includes(state.connection.status)) return
      shortcutError = ''
      try { await runConnectionAction(runtime, connectionControls(state, runtime.kind)) } catch (cause) { shortcutError = String(cause) }
    }
  }

  onMount(() => {
    unsubscribe = runtime.subscribe(receiveState)
    window.addEventListener('keydown', handleKeydown)
    const syncVisibility = () => {
      document.documentElement.dataset.windowHidden = document.hidden ? 'true' : ''
    }
    syncVisibility()
    document.addEventListener('visibilitychange', syncVisibility)
    const media = window.matchMedia('(prefers-color-scheme: dark)')
    const update = (event) => { systemDark = event.matches }
    media.addEventListener('change', update)
    runtime.ready?.then(() => {
      initialized = true
      void readPolicyMode()
    }).catch((error) => { startupError = String(error) })
    return () => {
      media.removeEventListener('change', update)
      document.removeEventListener('visibilitychange', syncVisibility)
      delete document.documentElement.dataset.windowHidden
    }
  })

  onDestroy(() => {
    unsubscribe?.()
    monitorStore.stop()
    window.removeEventListener('keydown', handleKeydown)
  })
</script>

{#if state}
  <div class="desktop-shell">
    <Topbar {state} {runtime} {initialized} bind:searchQuery bind:this={topbar} />
    <SubNav route={state.route} navigate={(route) => runtime.navigate(route)} monitor={$monitorStore}
      onRouteMode={setRouteMode} onClearClosed={monitorStore.clearClosed}
      onTogglePaused={() => monitorStore.setPaused(!$monitorStore.paused)} {multipathVisible} />
    <main class="workspace" class:monitoring={state.route === 'connection'}>
      {#if startupError}<div role="alert" class="notice">{startupError}</div>{/if}
      {#if shortcutError}<div role="alert" class="error-line">{shortcutError}</div>{/if}
      {#key activeTab}
        <div class="route-stage" class:monitoring={activeTab === 'connection'} in:fly={{ y: 6, duration: 180, easing: cubicOut }}>
          {#if state.route === 'connection'}
            <Connection {state} {runtime} {initialized} {searchQuery} monitor={$monitorStore}
              onSimulate={monitorStore.setSimulateLive} />
          {:else if ['nodes', 'subscription'].includes(state.route)}
            <Nodes {state} {runtime} bind:searchQuery activeRoute={state.route} />
          {:else if state.route === 'logs'}
            <Logs {state} {runtime} bind:searchQuery />
          {:else if ['routing', 'dns'].includes(state.route)}
            <Routing {state} {runtime} {searchQuery} activeRoute={state.route} />
          {:else if ['traffic', 'paths'].includes(state.route)}
            <Traffic {state} {runtime} monitor={$monitorStore} {multipathVisible} activeRoute={state.route} />
          {:else if state.route === 'settings'}
            <Settings {state} {runtime} />
          {:else}
            <div class="blank-route" role="status">
              <strong>页面不可用</strong>
              <button class="secondary-button" on:click={() => runtime.navigate('connection')}>返回连接监控</button>
            </div>
          {/if}
        </div>
      {/key}
    </main>
    <StatusFooter {state} monitor={$monitorStore} onRefreshSeconds={monitorStore.setRefreshSeconds} />
  </div>
{/if}

<style>
  .desktop-shell {
    display: grid;
    grid-template-rows: auto auto minmax(0, 1fr) auto;
    width: 100%;
    height: 100vh;
    overflow: hidden;
  }

  .workspace {
    min-width: 0;
    min-height: 0;
    overflow: auto;
    padding: 10px;
  }

  .workspace:not(.monitoring) {
    padding-inline: clamp(10px, 2vw, 24px);
    padding-bottom: 24px;
  }

  .route-stage {
    min-width: 0;
  }

  .route-stage.monitoring {
    height: 100%;
    min-height: 0;
  }

  .blank-route {
    display: grid;
    justify-items: start;
    gap: 10px;
    padding: 24px;
    color: var(--text-2);
  }
</style>
