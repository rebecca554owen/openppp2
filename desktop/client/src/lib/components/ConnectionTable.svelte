<script>
  import { onDestroy } from 'svelte'
  import { flip } from 'svelte/animate'
  import { fade } from 'svelte/transition'
  import { cubicOut } from 'svelte/easing'
  import { Activity, ArrowDown, ArrowUp, ArrowUpDown, Box, Check, Code, Copy, Cpu, Gamepad2, Globe, MessageSquare, Terminal } from 'lucide-svelte'
  import { t } from '../i18n.js'
  import { aggregateConnections, computeHeatmapLevel, filterConnections, formatRateMBps } from '../monitorData.js'
  import { formatBytes } from '../format.js'

  export let monitor = null
  export let searchQuery = ''
  export let onSimulate = () => {}

  const POLICY_FILTERS = ['all', 'proxy', 'direct', 'reject']
  const ICONS = { globe: Globe, terminal: Terminal, code: Code, message: MessageSquare, box: Box, gamepad: Gamepad2, cpu: Cpu }
  const PROCESS_ICON = [
    [/chrome|msedge|firefox|safari|opera|brave/i, 'globe'],
    [/pwsh|powershell|cmd|bash|zsh|fish|ssh|git|curl|wget/i, 'terminal'],
    [/code|devenv|idea|webstorm|vim|neovim/i, 'code'],
    [/telegram|discord|wechat|slack|teams|signal/i, 'message'],
    [/docker|dockerd|containerd|podman/i, 'box'],
    [/steam|game|epic/i, 'gamepad'],
    [/obsidian|system|svchost|kernel/i, 'cpu'],
  ]

  let policyFilter = 'all'
  let sortKey = ''
  let sortDirection = 'asc'
  let selectedKey = ''
  let copyNotice = ''
  let copyTimer = null
  let tableElement = null
  let lastRowIds = ''
  let flipEnabled = false

  $: rows = Array.isArray(monitor?.connections) ? monitor.connections : []
  $: filteredRows = filterConnections(rows, { query: searchQuery, policyFilter })
  $: sortedRows = sortRows(filteredRows, sortKey, sortDirection)
  $: {
    const nextIds = sortedRows.map((row, index) => rowKey(row, index)).join('\0')
    flipEnabled = nextIds !== lastRowIds && sortedRows.length <= 80
    lastRowIds = nextIds
  }
  $: visibleAggregate = aggregateConnections(sortedRows)
  $: totalAggregate = aggregateConnections(rows)
  $: isTauri = monitor?.kind === 'tauri'
  $: isPreview = monitor?.source === 'mock-preview' || (isTauri && monitor?.simulateLive === true)
  $: awaitingTelemetry = isTauri && !isPreview && !monitor?.hasFlowTelemetry
  $: totalConnections = totalAggregate.totalCount
  $: visibleConnections = sortedRows.length
  $: downRate = formatRateMBps(visibleAggregate.downBps)
  $: upRate = formatRateMBps(visibleAggregate.upBps)
  $: avgRtt = visibleAggregate.avgRttMs > 0 ? `${visibleAggregate.avgRttMs} ms` : '—'
  $: connectionCount = totalConnections
  $: filteredCount = visibleConnections
  $: sourceLabel = isPreview
    ? $t('Synthetic preview', '模拟预览')
    : isTauri ? $t('Live telemetry', '实时遥测') : $t('Demo data', '演示数据')
  $: policyLabels = {
    all: $t('All', '全部'),
    proxy: $t('Proxy', '代理'),
    direct: $t('Direct', '直连'),
    reject: $t('Reject', '拒绝'),
  }

  function sortRows(list, key, direction) {
    if (!key) return list
    const factor = direction === 'desc' ? -1 : 1
    return list.map((row, index) => ({ row, index })).sort((left, right) => {
      const a = sortValue(left.row, key)
      const b = sortValue(right.row, key)
      let result = 0
      if (typeof a === 'number' && typeof b === 'number') result = a - b
      else result = String(a).localeCompare(String(b), undefined, { numeric: true, sensitivity: 'base' })
      return result === 0 ? left.index - right.index : result * factor
    }).map(({ row }) => row)
  }

  function sortValue(row, key) {
    if (key === 'target') return row.target || ''
    if (key === 'rtt') return Number.isFinite(row.rttMs) ? row.rttMs : -1
    if (key === 'down') return Number.isFinite(row.downBps) ? row.downBps : 0
    if (key === 'up') return Number.isFinite(row.upBps) ? row.upBps : 0
    if (key === 'total') return Number.isFinite(row.totalBytes) ? row.totalBytes : 0
    if (key === 'duration') return Number.isFinite(row.durationMs) ? row.durationMs : 0
    return ''
  }

  function toggleSort(key) {
    if (sortKey === key) sortDirection = sortDirection === 'asc' ? 'desc' : 'asc'
    else {
      sortKey = key
      sortDirection = 'asc'
    }
  }

  function ariaSort(key) {
    if (sortKey !== key) return 'none'
    return sortDirection === 'asc' ? 'ascending' : 'descending'
  }

  function sortIcon(key) {
    if (sortKey !== key) return ArrowUpDown
    return sortDirection === 'asc' ? ArrowUp : ArrowDown
  }

  function rowKey(row, index) {
    return row.id || `${row.process || ''}:${row.target || ''}:${row.protocol || ''}:${index}`
  }

  function processIcon(process) {
    const match = PROCESS_ICON.find(([pattern]) => pattern.test(String(process || '')))
    return ICONS[match?.[1] || 'cpu']
  }

  function splitTarget(target) {
    const value = String(target || '')
    const match = value.match(/^(.*):(\d+)$/)
    return match ? { host: match[1], port: `:${match[2]}` } : { host: value, port: '' }
  }

  function formatDurationMs(value) {
    const total = Math.max(0, Math.floor((Number(value) || 0) / 1000))
    const hours = String(Math.floor(total / 3600)).padStart(2, '0')
    const minutes = String(Math.floor(total / 60) % 60).padStart(2, '0')
    const seconds = String(total % 60).padStart(2, '0')
    return `${hours}:${minutes}:${seconds}`
  }

  function heatClass(kind, value) {
    return `heat-${computeHeatmapLevel(kind, value)}`
  }

  function policyClass(policy) {
    return `policy-tag ${String(policy || '').toLowerCase()}`
  }

  function policyLabel(policy) {
    return policyLabels[String(policy || '').toLowerCase()] || policy || '—'
  }

  function selectRow(key) {
    selectedKey = key
  }

  function handleRowKeydown(event, row, key) {
    // The copy button lives inside the row. Never let the row swallow Enter/Space
    // while a nested control has focus, or keyboard activation is blocked.
    if (event.target !== event.currentTarget) return
    if (event.key === 'Enter' || event.key === ' ') {
      event.preventDefault()
      selectRow(key)
    } else if (event.key === 'ArrowDown' || event.key === 'ArrowUp') {
      event.preventDefault()
      moveSelection(event.key === 'ArrowDown' ? 1 : -1)
    } else if (event.key === 'Home' || event.key === 'End') {
      event.preventDefault()
      moveSelection(event.key === 'Home' ? 'first' : 'last')
    } else if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === 'c') {
      const selection = window.getSelection?.()
      if (selection && !selection.isCollapsed) return
      event.preventDefault()
      copyTarget(row)
    }
  }

  function handleTableKeydown(event) {
    if (event.target?.closest?.('tbody .connection-row, button, [role="button"]')) return
    if (event.key !== 'ArrowDown' && event.key !== 'Home' && event.key !== 'End') return
    event.preventDefault()
    moveSelection(event.key === 'ArrowDown' ? 1 : event.key === 'Home' ? 'first' : 'last')
  }

  function moveSelection(target) {
    const rows = [...(tableElement?.querySelectorAll('tbody .connection-row') || [])]
    if (!rows.length) return
    const current = rows.findIndex((row) => row.dataset.rowKey === selectedKey)
    let index
    if (target === 'first') index = 0
    else if (target === 'last') index = rows.length - 1
    else index = Math.max(0, Math.min(rows.length - 1, (current < 0 ? 0 : current) + target))
    rows[index].focus()
    selectRow(rows[index].dataset.rowKey)
  }

  async function copyTarget(row) {
    const target = String(row?.target || '')
    if (!target) return
    try {
      if (navigator.clipboard?.writeText) await navigator.clipboard.writeText(target)
      else {
        const area = document.createElement('textarea')
        area.value = target
        area.setAttribute('readonly', '')
        area.style.position = 'fixed'
        area.style.opacity = '0'
        document.body.appendChild(area)
        area.select()
        if (!document.execCommand?.('copy')) throw new Error('copy unavailable')
        area.remove()
      }
      copyNotice = $t('Target copied', '目标地址已复制')
    } catch {
      copyNotice = $t('Could not copy target', '无法复制目标地址')
    }
    if (copyTimer) clearTimeout(copyTimer)
    copyTimer = setTimeout(() => { copyNotice = ''; copyTimer = null }, 1500)
  }

  function handleDoubleClick(row, key) {
    selectRow(key)
    copyTarget(row)
  }

  onDestroy(() => { if (copyTimer) clearTimeout(copyTimer) })
</script>

<section class="connection-card" aria-labelledby="connection-table-title">
  <header class="connection-toolbar">
    <div class="aggregate" aria-live="polite">
      <strong id="connection-table-title">{$t('Live connections', '实时连接')}</strong>
      <span class="tabular">{$t('Connections', '连接')} {connectionCount} <span class="aggregate-muted">({$t('Filtered', '筛选')} {filteredCount})</span></span>
      <span class="tabular">↓ {downRate}</span>
      <span class="tabular">↑ {upRate}</span>
      <span class="tabular">{$t('Avg RTT', '均延迟')} {avgRtt}</span>
    </div>
    <div class="toolbar-controls">
      <span class:preview={isPreview} class="source-label" title={$t('Connection row data source', '连接行数据来源')}>{sourceLabel}</span>
      {#if isTauri}
        <button
          class="compact-button"
          class:active={isPreview}
          type="button"
          aria-pressed={isPreview}
          on:click={() => onSimulate(!isPreview)}
        >{$t('Preview synthetic rows', '模拟数据预览')}</button>
      {/if}
      <div class="filter-pills" role="group" aria-label={$t('Policy filter', '出站策略筛选')}>
        {#each POLICY_FILTERS as filter}
          <button
            class="compact-button"
            class:active={policyFilter === filter}
            type="button"
            aria-pressed={policyFilter === filter}
            on:click={() => (policyFilter = filter)}
          >{policyLabels[filter]}</button>
        {/each}
      </div>
    </div>
  </header>

  {#if isPreview}
    <div class="preview-banner" role="status">{$t('Synthetic preview rows; metrics remain live kernel values.', '当前为合成预览行，指标仍来自实时内核数据。')}</div>
  {/if}

  <div class="connection-scroll">
    <table bind:this={tableElement} class="connection-table" role="grid" tabindex="0" aria-label={$t('Connection details', '连接明细')} on:keydown={handleTableKeydown}>
      <colgroup>
        <col class="col-process" />
        <col class="col-target" />
        <col class="col-protocol" />
        <col class="col-policy" />
        <col class="col-rtt" />
        <col class="col-down" />
        <col class="col-up" />
        <col class="col-total" />
        <col class="col-duration" />
      </colgroup>
      <thead>
        <tr>
          <th scope="col">{$t('Process / App', '进程 / 应用')}</th>
          <th scope="col" aria-sort={ariaSort('target')}>
            <button class="sort-button" type="button" on:click={() => toggleSort('target')}>
              {$t('Target / Domain', '目标地址 / 域名')}
              <svelte:component this={sortIcon('target')} size={12} aria-hidden="true" />
            </button>
          </th>
          <th scope="col">{$t('Protocol', '协议')}</th>
          <th scope="col">{$t('Policy', '出站策略')}</th>
          <th scope="col" class="numeric" aria-sort={ariaSort('rtt')}>
            <button class="sort-button numeric" type="button" on:click={() => toggleSort('rtt')}>
              {$t('RTT', '延迟 (RTT)')}
              <svelte:component this={sortIcon('rtt')} size={12} aria-hidden="true" />
            </button>
          </th>
          <th scope="col" class="numeric" aria-sort={ariaSort('down')}>
            <button class="sort-button numeric" type="button" on:click={() => toggleSort('down')}>
              {$t('Down', '下行速度')}
              <svelte:component this={sortIcon('down')} size={12} aria-hidden="true" />
            </button>
          </th>
          <th scope="col" class="numeric" aria-sort={ariaSort('up')}>
            <button class="sort-button numeric" type="button" on:click={() => toggleSort('up')}>
              {$t('Up', '上行速度')}
              <svelte:component this={sortIcon('up')} size={12} aria-hidden="true" />
            </button>
          </th>
          <th scope="col" class="numeric" aria-sort={ariaSort('total')}>
            <button class="sort-button numeric" type="button" on:click={() => toggleSort('total')}>
              {$t('Total', '累计流量')}
              <svelte:component this={sortIcon('total')} size={12} aria-hidden="true" />
            </button>
          </th>
          <th scope="col" class="numeric" aria-sort={ariaSort('duration')}>
            <button class="sort-button numeric" type="button" on:click={() => toggleSort('duration')}>
              {$t('Duration', '连接时长')}
              <svelte:component this={sortIcon('duration')} size={12} aria-hidden="true" />
            </button>
          </th>
        </tr>
      </thead>
      <tbody>
        {#each sortedRows as row, index (rowKey(row, index))}
          {@const key = rowKey(row, index)}
          {@const target = splitTarget(row.target)}
          {@const Icon = processIcon(row.process)}
          <tr
            animate:flip={{ duration: flipEnabled ? 200 : 0, easing: cubicOut }}
            in:fade={{ duration: 160 }}
            class="connection-row"
            class:selected={selectedKey === key}
            class:closed={row.status === 'closed'}
            tabindex="0"
            data-row-key={key}
            on:click={() => selectRow(key)}
            on:dblclick={() => handleDoubleClick(row, key)}
            on:keydown={(event) => handleRowKeydown(event, row, key)}
          >
            <td class="process-cell" title={row.process}>
              <span class="process-icon" aria-hidden="true"><svelte:component this={Icon} size={14} /></span>
              <span class="process-name">{row.process}</span>
            </td>
            <td class="target-cell" title={row.target}>
              <span class="target-host">{target.host}</span><span class="target-port">{target.port}</span>
              <button
                class="copy-target"
                type="button"
                title={$t('Copy target', '复制目标地址')}
                aria-label={$t('Copy target', '复制目标地址')}
                on:click|stopPropagation={() => copyTarget(row)}
              ><Copy size={11} aria-hidden="true" /></button>
            </td>
            <td><span class="protocol-tag tabular">{row.protocol}</span></td>
            <td><span class={policyClass(row.policy)}>{policyLabel(row.policy)}</span></td>
            <td class="numeric {heatClass('rtt', row.rttMs)}" title={Number.isFinite(row.rttMs) ? `${row.rttMs} ms` : '—'}>
              {Number.isFinite(row.rttMs) ? `${row.rttMs} ms` : '—'}
            </td>
            <td class="numeric {heatClass('down', row.downBps)}" title={formatRateMBps(row.downBps)}>{formatRateMBps(row.downBps)}</td>
            <td class="numeric {heatClass('up', row.upBps)}" title={formatRateMBps(row.upBps)}>{formatRateMBps(row.upBps)}</td>
            <td class="numeric {heatClass('total', row.totalBytes)}" title={formatBytes(row.totalBytes)}>{formatBytes(row.totalBytes) || '0 B'}</td>
            <td class="numeric" title={formatDurationMs(row.durationMs)}>{formatDurationMs(row.durationMs)}</td>
          </tr>
        {/each}
      </tbody>
    </table>
    {#if sortedRows.length === 0}
      <div class="empty-stage" in:fade={{ duration: 180 }}>
        {#if awaitingTelemetry}
          <div class="empty-state">
            <span class="empty-icon" aria-hidden="true"><Activity size={17} /></span>
            <strong>{$t('Waiting for kernel connection telemetry', '等待内核连接流遥测')}</strong>
            <p>{$t('Per-connection rows are not reported by the kernel yet. Enable preview to explore the table without changing live metrics.', '内核尚未上报单连接明细。可开启模拟预览体验表格，实时指标不会改变。')}</p>
            <span class="empty-listening"><i class="status-dot connecting" aria-hidden="true"></i>{$t('Listening for kernel flows…', '正在监听内核连接流…')}</span>
          </div>
        {:else}
          <div class="empty-state">
            <span class="empty-icon" aria-hidden="true"><Activity size={17} /></span>
            <strong>{$t('No connections', '暂无连接')}</strong>
            <p>{searchQuery || policyFilter !== 'all' ? $t('No rows match the current search or policy filter.', '没有符合当前搜索或策略筛选的连接。') : $t('There are no active or closed connection rows to show.', '当前没有可显示的活跃或已断开连接。')}</p>
            {#if !searchQuery && policyFilter === 'all'}
              <span class="empty-listening"><i class="status-dot connecting" aria-hidden="true"></i>{$t('Listening for active connections…', '正在监听连接活动…')}</span>
            {/if}
          </div>
        {/if}
      </div>
    {/if}
  </div>

  {#if copyNotice}
    <div class="copy-toast" role="status" aria-live="polite">
      {#if copyNotice === $t('Target copied', '目标地址已复制')}<Check size={13} aria-hidden="true" />{:else}<Copy size={13} aria-hidden="true" />{/if}
      {copyNotice}
    </div>
  {/if}
</section>

<style>
  .connection-card { position: relative; flex: 1; display: flex; flex-direction: column; min-height: 0; overflow: hidden; background: var(--surface); background-image: var(--surface-sheen); border: 1px solid var(--border); border-radius: var(--radius); box-shadow: var(--highlight); }
  .connection-toolbar { display: flex; align-items: center; justify-content: space-between; flex-wrap: wrap; gap: 6px 10px; min-height: 32px; padding: 3px 10px; border-bottom: 1px solid var(--border); }
  .aggregate { display: flex; align-items: center; flex-wrap: wrap; gap: 3px 10px; min-width: 0; color: var(--text-2); font-size: 11px; }
  .aggregate strong { color: var(--text); font-weight: 650; }
  .aggregate-muted { color: var(--text-3); }
  .toolbar-controls { display: flex; align-items: center; flex-wrap: wrap; justify-content: flex-end; gap: 5px; }
  .source-label { padding: 0 6px; border: 1px solid var(--border); border-radius: var(--radius-xs); color: var(--text-3); font-size: 10.5px; line-height: 18px; white-space: nowrap; }
  .source-label.preview { color: var(--amber); border-color: rgba(245, 158, 11, .35); background: rgba(245, 158, 11, .08); }
  .filter-pills { display: flex; align-items: center; gap: 3px; }
  .filter-pills .compact-button { min-height: 22px; padding: 0 7px; font-size: 10.5px; }
  .compact-button { min-height: 24px; padding: 0 8px; }
  .preview-banner { padding: 4px 10px; border-bottom: 1px solid rgba(245, 158, 11, .25); background: rgba(245, 158, 11, .07); color: var(--amber); font-size: 10.5px; }
  .connection-scroll { flex: 1; min-height: 0; max-width: 100%; display: flex; flex-direction: column; overflow: auto; scrollbar-width: thin; scrollbar-color: var(--scrollbar-thumb) transparent; }
  .connection-table { width: 100%; min-width: 820px; border-collapse: separate; border-spacing: 0; table-layout: fixed; }
  .connection-table:focus-visible { outline: none; box-shadow: inset 0 0 0 1px var(--accent), inset 0 0 0 3px var(--accent-soft); }
  .col-process { width: 14%; } .col-target { width: 26%; } .col-protocol { width: 58px; } .col-policy { width: 76px; } .col-rtt { width: 74px; } .col-down { width: 92px; } .col-up { width: 88px; } .col-total { width: 88px; } .col-duration { width: 76px; }
  .connection-table th { position: sticky; top: 0; z-index: 2; height: 28px; padding: 0 8px; border-bottom: 1px solid var(--border); background: var(--surface-raised); color: var(--text-3); font-size: 10.5px; font-weight: 500; text-align: left; white-space: nowrap; }
  .connection-table th.numeric { text-align: right; }
  .connection-table td { height: 30px; max-width: 0; padding: 0 8px; border-bottom: 1px solid var(--border); color: var(--text); font-size: 11.5px; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
  .connection-table td.numeric { transition: background-color 400ms var(--ease-out), color 400ms var(--ease-out); }
  .connection-table tbody tr:last-child td { border-bottom: 0; }
  .connection-row { height: 30px; cursor: default; animation: row-enter 160ms var(--ease-out); transition: background-color var(--dur-fast) var(--ease-out), opacity var(--dur-slow) var(--ease-out), box-shadow var(--dur) var(--ease-out); }
  .connection-row:hover { background: var(--surface-hover); }
  .connection-row.selected { background: var(--surface-hover); box-shadow: inset 2px 0 var(--accent); }
  .connection-row.closed { opacity: .45; }
  .connection-row:focus-visible { outline: none; box-shadow: inset 0 0 0 1px var(--accent), inset 0 0 0 3px var(--accent-soft); }
  .process-cell { min-width: 0; }
  .process-cell > .process-icon { margin-right: 7px; vertical-align: middle; }
  .process-icon { display: inline-grid; place-items: center; width: 18px; height: 18px; flex: none; color: var(--text-2); }
  .process-name { min-width: 0; overflow: hidden; text-overflow: ellipsis; vertical-align: middle; }
  .target-cell { min-width: 0; }
  .target-host { min-width: 0; overflow: hidden; text-overflow: ellipsis; }
  .target-port { color: var(--text-3); }
  .copy-target { display: inline-grid; place-items: center; width: 18px; height: 18px; flex: none; padding: 0; border: 0; border-radius: var(--radius-xs); background: transparent; color: var(--text-3); cursor: pointer; opacity: 0; transition: opacity var(--dur-fast) var(--ease-out), background-color var(--dur-fast) var(--ease-out), color var(--dur-fast) var(--ease-out); }
  .connection-row:hover .copy-target, .connection-row:focus-within .copy-target, .connection-row.selected .copy-target { opacity: 1; }
  .copy-target:hover { color: var(--text); background: var(--surface-raised); }
  .copy-target:focus-visible { outline: none; box-shadow: var(--focus-ring); opacity: 1; }
  .protocol-tag { display: inline-flex; align-items: center; min-height: 17px; padding: 0 4px; border: 1px solid var(--border); border-radius: var(--radius-xs); color: var(--text-2); font-size: 10px; }
  .numeric { text-align: right; font-family: var(--mono); font-variant-numeric: tabular-nums; }
  .sort-button { display: inline-flex; align-items: center; justify-content: flex-start; gap: 3px; width: 100%; min-height: 24px; padding: 0; border: 0; background: transparent; color: inherit; font: inherit; cursor: pointer; }
  .sort-button.numeric { justify-content: flex-end; }
  .sort-button:hover { color: var(--text); }
  .sort-button:focus-visible { outline: none; box-shadow: var(--focus-ring); border-radius: var(--radius-xs); }
  .policy-tag { display: inline-flex; align-items: center; min-height: 18px; padding: 0 5px; border-radius: var(--radius-xs); font-size: 10px; font-weight: 600; line-height: 1; }
  .policy-tag.proxy { color: var(--policy-proxy); background: var(--policy-proxy-bg); }
  .policy-tag.direct { color: var(--policy-direct); background: var(--policy-direct-bg); }
  .policy-tag.reject { color: var(--policy-reject); background: var(--policy-reject-bg); }
  .heat-none { background: transparent; color: var(--text-2); }
  .heat-blue-1 { background: var(--heat-blue-1); color: var(--heat-blue-text); }
  .heat-blue-2 { background: var(--heat-blue-2); color: var(--heat-blue-strong-text); }
  .heat-amber-1 { background: var(--heat-amber-1); color: var(--heat-amber-text); }
  .heat-amber-2 { background: var(--heat-amber-2); color: var(--heat-amber-strong-text); }
  .empty-stage { flex: 1; min-height: 180px; display: grid; place-items: center; padding: 24px 16px; }
  .empty-state { display: grid; justify-items: center; align-content: center; text-align: center; gap: 6px; padding: 0; min-height: 0; color: var(--text-2); white-space: normal; }
  .empty-icon { width: 36px; height: 36px; display: grid; place-items: center; margin-bottom: 2px; border-radius: 50%; background: var(--accent-soft); color: var(--accent); border: 1px solid color-mix(in srgb, var(--accent) 26%, transparent); }
  .empty-state strong { color: var(--text); font-size: 13px; font-weight: 600; }
  .empty-state p { max-width: 360px; margin: 0; color: var(--text-2); font-size: 11.5px; line-height: 1.5; }
  .empty-listening { display: inline-flex; align-items: center; gap: 6px; margin-top: 2px; color: var(--text-3); font-size: 10.5px; }
  .copy-toast { position: absolute; top: 38px; right: 10px; z-index: 3; display: inline-flex; align-items: center; gap: 5px; padding: 5px 8px; border: 1px solid var(--border-strong); border-radius: var(--radius-sm); background: var(--surface-raised); color: var(--text); font-size: 11px; box-shadow: 0 4px 12px rgba(0, 0, 0, .18); }
  @media (max-width: 760px) {
    .connection-toolbar { align-items: flex-start; }
    .toolbar-controls { justify-content: flex-start; }
  }
  @media (prefers-reduced-motion: reduce) { .connection-row { transition: none; animation: none; } }
</style>
