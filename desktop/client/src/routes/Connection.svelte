<script>
  import ConnectionTable from '../lib/components/ConnectionTable.svelte'
  import SparklineStrip from '../lib/components/SparklineStrip.svelte'
  import TunnelSidebar from '../lib/components/TunnelSidebar.svelte'
  import { t } from '../lib/i18n.js'
  import { sessionKey, pendingReconnect } from '../lib/pendingReconnect.js'

  export let state
  export let runtime
  export let initialized
  export let monitor
  export let searchQuery
  export let onSimulate

  let applying = false
  let error = ''
  $: session = sessionKey(state?.connection || {})
  $: pending = session !== null && ($pendingReconnect.routing === session || $pendingReconnect.dns === session)

  async function applySaved() {
    if (applying || !pending || state.connection.status !== 'connected' || !state.connection.currentNodeId) return
    applying = true
    error = ''
    try { await runtime.switchNode(state.connection.currentNodeId) } catch (cause) { error = String(cause) } finally { applying = false }
  }
</script>

<section class="monitor-workspace" aria-label={$t('Connection monitor', '连接监控')}>
  {#if pending && state.connection.status === 'connected'}
    <div class="reconnect-notice" role="note">
      <span>{$t('Saved routing or DNS changes take effect after reconnecting.', '已保存的分流或 DNS 修改需重连后生效。')}</span>
      <button class="secondary-button" disabled={applying || !state.connection.currentNodeId} on:click={applySaved}>{$t('Reconnect now', '立即重连生效')}</button>
    </div>
  {/if}
  {#if error}<div class="reconnect-error" role="alert">{error}</div>{/if}
  <SparklineStrip {state} {runtime} {monitor} {initialized} />
  <div class="monitor-columns">
    <div class="flow-panel">
      <ConnectionTable {monitor} {searchQuery} {onSimulate} />
    </div>
    <div class="tunnel-panel">
      <TunnelSidebar {state} {runtime} {monitor} {initialized} />
    </div>
  </div>
</section>

<style>
  .monitor-workspace {
    display: grid;
    grid-template-rows: auto auto minmax(0, 1fr);
    gap: 10px;
    min-height: 100%;
    height: 100%;
  }

  .monitor-columns {
    display: grid;
    grid-template-columns: minmax(0, 1fr) 304px;
    gap: 10px;
    min-height: 0;
  }

  .flow-panel, .tunnel-panel {
    min-height: 0;
    min-width: 0;
    display: flex;
    flex-direction: column;
  }

  .reconnect-notice {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    min-height: 34px;
    padding: 4px 10px;
    border: 1px solid rgba(245, 158, 11, .28);
    border-radius: var(--radius-sm);
    background: rgba(245, 158, 11, .06);
    color: var(--text-2);
    font-size: 11px;
  }

  .reconnect-notice .secondary-button { min-height: 24px; padding: 0 9px; font-size: 11px; flex: none; }

  .reconnect-error {
    padding: 5px 10px;
    border: 1px solid rgba(248, 113, 113, .35);
    border-radius: var(--radius-sm);
    background: rgba(248, 113, 113, .06);
    color: var(--red);
    font-size: 11px;
    overflow-wrap: anywhere;
  }

  @media (max-width: 960px) {
    .monitor-workspace { height: auto; grid-template-rows: auto auto auto; }
    .monitor-columns { grid-template-columns: minmax(0, 1fr); }
    .flow-panel { max-height: 52vh; }
  }
</style>
