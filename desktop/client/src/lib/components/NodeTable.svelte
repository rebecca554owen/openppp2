<script>
  import { Pencil, Star, Trash2, Copy } from 'lucide-svelte'
  import { t } from '../i18n.js'
  import { latencyTone } from '../runtime/model.js'
  export let nodes = []
  export let currentNodeId = null
  export let runtime
  export let showFavorite = false
  export let onEdit = () => {}
  export let onDelete = () => {}
  export let onCopy = () => {}
  let error=''
  async function run(action) { try { await action(); error='' } catch(cause) { error=String(cause) } }
</script>

<div class="table-scroll node-table" class:library={showFavorite}>
  <table>
    <thead><tr>{#if showFavorite}<th class="fav"></th>{/if}<th>{$t('Name','名称')}</th><th>{$t('Source','来源')}</th><th class="address">{$t('Address','地址')}</th><th class="latency">{$t('TCP latency','TCP 延迟')}</th><th class="action"></th></tr></thead>
    <tbody>
      {#each nodes as node (node.id)}
        <tr class:current={node.id === currentNodeId}>
          {#if showFavorite}<td class="fav"><button class:active={node.favorite} class="favorite" aria-pressed={!!node.favorite} on:click={() => run(() => runtime.toggleFavorite(node.id))} title={$t('Favorite','收藏')} aria-label={$t('Favorite','收藏')}><Star size={14} fill={node.favorite ? 'currentColor' : 'none'} /></button></td>{/if}
          <td class="name-cell"><div class="node-name"><strong title={node.name}>{node.name}</strong></div></td><td class="muted">{node.source === 'manual' ? $t('Local','本地') : node.sourceName || node.subtitle}</td><td class="address mono" title={node.address}>{node.address}</td><td class="latency number {latencyTone(node.latencyMs)}">{Number.isFinite(node.latencyMs) ? `${node.latencyMs} ms` : '—'}</td>
          <td class="action"><div class="row-actions">{#if showFavorite}<button class="mini-icon" title={$t('Duplicate','复制节点')} aria-label={$t('Duplicate','复制节点')} on:click={() => onCopy(node)}><Copy size={13}/></button>{/if}{#if node.source === 'manual'}<button class="mini-icon" title={$t('Edit','编辑')} aria-label={$t('Edit','编辑')} on:click={() => onEdit(node)}><Pencil size={13} /></button><button class="mini-icon danger-action" title={$t('Delete','删除')} aria-label={$t('Delete','删除')} on:click={() => onDelete(node)}><Trash2 size={13} /></button>{/if}{#if node.id === currentNodeId && currentNodeId}<span class="current-label">{$t('Selected','已选择')}</span>{:else}<button class="row-button" disabled={false} on:click={() => run(() => runtime.switchNode(node.id))}>{$t('Connect','连接')}</button>{/if}</div></td>
        </tr>
      {/each}
    </tbody>
  </table>
  {#if !nodes.length}<div class="empty">{$t('No nodes','暂无节点')}</div>{/if}
  {#if error}<div class="error-line" role="alert">{error}</div>{/if}
</div>

<style>
  .node-table th { height: 28px; padding: 0 8px; font-size: 10.5px; }
  .node-table td { height: 32px; padding: 0 8px; font-size: 11.5px; }
  th:nth-child(1), td:nth-child(1) { width: 18%; }
  .name-cell { width: 21%; }
  .address { width: 24%; color: var(--text-2); }
  .latency { width: 12%; } .action { width: 174px; text-align: right; }
  tr { transition: background-color var(--dur-fast) var(--ease-out), box-shadow var(--dur) var(--ease-out); }
  tr:hover { background: var(--surface-hover); }
  tr.current { background: rgba(255,255,255,.025); box-shadow: inset 2px 0 var(--green); }
  .current-label { color: var(--text-2); font-size: 11px; }
  .good { color: var(--green); } .warning { color: var(--yellow); } .danger { color: var(--red); } .muted { color: var(--text-3); }
  .fav { width: 38px !important; padding-right: 0; }
  .favorite { width: 24px; height: 24px; display: grid; place-items: center; border: 0; background: none; color: var(--text-3); padding: 0; cursor: pointer; }
  .favorite.active { color: #d9b14a; }
  .node-name { min-width: 0; display: flex; align-items: center; gap: 7px; flex-wrap: wrap; }
  .node-name strong { min-width: 0; overflow-wrap: anywhere; }
  .source-badge { flex: none; padding: 1px 5px; border: 1px solid rgba(63,185,80,.3); border-radius: var(--radius-xs); color: #69d27a; font-size: 9px; font-weight: 600; }
  .row-actions { display: flex; align-items: center; justify-content: flex-end; gap: 5px; }
  .mini-icon { width: 24px; height: 24px; display: grid; place-items: center; padding: 0; border: 1px solid transparent; border-radius: var(--radius-xs); background: transparent; color: var(--text-3); cursor: pointer; }
  .mini-icon:hover { color: var(--text); border-color: var(--border-strong); background: var(--surface-hover); }
  .mini-icon.danger-action:hover { color: #ff7770; }
  .library .action { width:210px; } .library .action .mini-icon { min-width:24px; }
  @media(max-width:860px) {
    .library table,.library tbody { display:block; min-width:0; }
    .library thead { position:absolute; width:1px; height:1px; overflow:hidden; clip-path:inset(50%); }
    .library tr { display:grid; grid-template-columns:32px minmax(0,1fr) auto; align-items:center; gap:4px 8px; padding:12px; border-bottom:1px solid var(--border); }
    .library td { border:0; width:auto; height:auto; padding:0; }
    .library .name-cell { grid-column:2; } .library td.muted { grid-column:2; grid-row:2; }
    .library .address { grid-column:2/-1; grid-row:3; } .library .latency { grid-column:3; grid-row:1; }
    .library .action { grid-column:1/-1; width:auto; } .library .mini-icon,.library .favorite { width:32px; height:32px; }
  }
</style>
