<script>
  import { onDestroy } from 'svelte'
  import { Copy, Cpu, Network, RefreshCw, Server, ShieldAlert, ShieldCheck, Undo2, Wifi } from 'lucide-svelte'
  import { t } from '../i18n.js'
  import { redactText } from '../security.js'
  import { connectionControls, runConnectionAction } from '../connectionControls.js'
  import { pendingReconnect, sessionKey } from '../pendingReconnect.js'
  import { deriveTunnelSummary } from '../monitorData.js'

  export let state
  export let runtime
  export let monitor
  export let initialized

  let error = ''
  let notice = ''
  let noticeTimer = null
  let probing = false
  let applying = false
  let pickingKernel = false
  let restoring = false

  function showNotice(text) {
    notice = text
    if (noticeTimer) clearTimeout(noticeTimer)
    noticeTimer = setTimeout(() => { notice = ''; noticeTimer = null }, 2200)
  }

  async function writeClipboard(text) {
    if (navigator.clipboard?.writeText) {
      await navigator.clipboard.writeText(text)
      return
    }
    const area = document.createElement('textarea')
    area.value = text
    area.setAttribute('readonly', '')
    area.style.position = 'fixed'
    area.style.opacity = '0'
    document.body.appendChild(area)
    area.select()
    const ok = document.execCommand?.('copy')
    area.remove()
    if (!ok) throw new Error('Clipboard unavailable')
  }

  async function copyField(label, value) {
    if (!value || value === '—') return
    await run(async () => {
      await writeClipboard(String(value))
      showNotice($t(`${label} copied`, `已复制 ${label}`))
    })
  }

  onDestroy(() => {
    if (noticeTimer) clearTimeout(noticeTimer)
  })

  $: live = runtime?.kind === 'tauri' || state?.runtime?.kind === 'tauri'
  $: ready = initialized !== false
  $: connection = state?.connection || {}
  $: session = sessionKey(connection)
  $: pendingRouting = session !== null && $pendingReconnect.routing === session
  $: pendingDns = session !== null && $pendingReconnect.dns === session
  $: pending = pendingRouting || pendingDns
  $: controls = connectionControls(state, runtime?.kind || 'demo')
  $: busy = controls.busy
  $: idle = controls.idle
  $: selected = controls.selected
  $: needsElevation = ready && controls.needsElevation
  $: stale = live && ready && !!connection.statsStale
  $: statsReady = !live || (ready && !!connection.statsAvailable && !stale)
  $: awaitingStats = live && ready && !statsReady && !stale
  $: stats = state?.stats || {}
  $: nodes = Array.isArray(state?.subscription?.nodes) ? state.subscription.nodes : []
  $: tunnel = monitor?.tunnel || deriveTunnelSummary(state, null)
  $: mode = state?.settings?.connectionMode === 'proxy' ? 'proxy' : 'client'
  $: currentNode = nodes.find((node) => node.id === connection.currentNodeId)
  $: latency = live && ready && Number.isFinite(currentNode?.latencyMs) ? currentNode.latencyMs : null
  $: quality = statsReady ? resolveQuality(stats) : null
  $: qualityLabel = quality === null ? '' : gradeLabel(stats.qualityGrade, $t)
  $: errorCount = statsReady && Number.isFinite(stats.errorCount) ? stats.errorCount : null
  $: successCount = statsReady && Number.isFinite(stats.successCount) ? stats.successCount : null
  $: p2p = statsReady ? p2pLabel(stats.p2pState, $t) : ''
  $: links = statsReady && Number.isFinite(stats.activeLinks) ? stats.activeLinks : null
  $: muxLinks = statsReady && Number.isFinite(stats.muxActiveLinks) ? stats.muxActiveLinks : null
  $: hint = hintText()
  $: nodeName = display(tunnel.nodeName)
  $: nodeAddress = display(tunnel.nodeAddress)
  $: nodeCipher = display(tunnel.nodeCipher)
  $: tunInterface = display(tunnel.tunInterface)
  $: tunIp = display(tunnel.tunIp)
  $: tunMtu = display(tunnel.tunMtu)
  $: gateway = display(tunnel.gateway)
  $: physicalInterface = display(tunnel.physicalInterface)
  $: physicalGateway = display(tunnel.physicalGateway)
  $: dns = display(tunnel.dns)
  $: kernelVersion = display(tunnel.kernelVersion)
  $: muxMode = display(tunnel.muxMode)
  $: tcpStack = display(tunnel.tcpStack)
  $: concurrency = display(tunnel.concurrency)
  $: proxyAddress = [stats.httpProxy, stats.socksProxy].filter(Boolean).join(' · ')

  function display(value) {
    return value === undefined || value === null || value === '' ? '—' : String(value)
  }

  function isKnownGrade(grade) {
    return !!grade && grade !== 'Unknown' && grade !== '—'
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

  function resolveQuality(sample) {
    const errors = Number.isFinite(sample?.errorCount) ? sample.errorCount : null
    const successes = Number.isFinite(sample?.successCount) ? sample.successCount : null
    const total = errors !== null && successes !== null ? errors + successes : 0
    if (!isKnownGrade(sample?.qualityGrade)) return total > 0 ? (successes / total) * 100 : null
    if (Number.isFinite(sample?.qualityPercent)) return Math.max(0, Math.min(100, sample.qualityPercent))
    return total > 0 ? (successes / total) * 100 : null
  }

  function p2pLabel(value, translate) {
    if (!value) return ''
    return ({
      disabled: translate('P2P disabled', 'P2P 已关闭'),
      unavailable: translate('P2P unavailable', 'P2P 不可用'),
      relay: translate('P2P relay', 'P2P 中转'),
      eligible: translate('P2P eligible', 'P2P 待协商'),
      probing: translate('P2P probing', 'P2P 探测中'),
      direct: translate('P2P direct', 'P2P 直连'),
      suspect: translate('P2P suspect', 'P2P 链路可疑'),
      falling_back: translate('P2P falling back', 'P2P 回退中'),
      failed: translate('P2P failed', 'P2P 失败'),
    })[value] || value
  }

  function statsText(value, staleText) {
    if (value !== null) return value
    return stale ? staleText : '—'
  }

  function hintText() {
    if (!ready) return $t('Waiting for the desktop runtime','等待桌面运行时就绪')
    if (connection.status === 'recovery_pending') return $t('Network recovery is pending; reconnect is blocked until it completes.','网络恢复尚未完成，完成前无法重新连接。')
    if (state?.proxyRecoveryPending) return $t('System proxy recovery is pending; restore it before relying on direct networking.','系统代理恢复尚未完成；恢复前请勿依赖直连网络。')
    if (pending) return $t('Saved routing or DNS changes require a reconnect to take effect.','已保存的分流或 DNS 修改需要重连后生效。')
    if (needsElevation) return $t('Virtual adapter mode needs administrator rights; switch to proxy mode or restart elevated.','虚拟网卡模式需要管理员权限；可切换代理模式或以管理员身份重启。')
    if (mode === 'proxy') return proxyAddress ? $t('Proxy mode · local listeners ','代理模式 · 本地监听 ') + proxyAddress : $t('Proxy mode · local HTTP/SOCKS listeners carry opted-in traffic','代理模式 · 本地 HTTP/SOCKS 监听承载接入流量')
    return $t('Virtual adapter · TUN carries routed traffic','虚拟网卡 · TUN 承载匹配路由的流量')
  }

  async function run(action) {
    error = ''
    notice = ''
    try {
      await action()
    } catch (cause) {
      error = String(cause)
    }
  }

  async function copySummary() {
    const summary = [
      `OpenPPP2 ${kernelVersion}`,
      `node=${nodeName}`,
      `address=${nodeAddress}`,
      `cipher=${nodeCipher}`,
      `mode=${mode === 'proxy' ? 'proxy' : 'virtual-adapter'}`,
      `tun=${tunIp}`,
      `gateway=${gateway}`,
      `dns=${dns}`,
      `http=${stats.httpProxy || '—'}`,
      `socks=${stats.socksProxy || '—'}`,
    ].join('\n')
    await run(async () => {
      await writeClipboard(redactText(summary, subscriptionUrls()))
      showNotice($t('Redacted summary copied','已复制脱敏摘要'))
    })
  }

  function subscriptionUrls() {
    return [
      ...(state?.subscription?.sources || []).map((source) => source.url),
      state?.subscription?.url,
    ].filter(Boolean)
  }

  async function probe() {
    if (probing || !ready) return
    probing = true
    await run(async () => {
      await runtime.probeNodes()
      showNotice($t('TCP probe complete','TCP 探测完成'))
    })
    probing = false
  }

  async function chooseNode(event) {
    const nodeId = event.currentTarget.value
    if (!ready || !nodeId || nodeId === connection.currentNodeId) return
    if (!idle) {
      event.currentTarget.value = selected || ''
      return
    }
    await run(() => runtime.selectNode(nodeId))
  }

  async function chooseMode(value) {
    if (!ready || busy || value === mode) return
    await run(() => runtime.updateSetting('connectionMode', value))
  }

  async function reconnectNow() {
    if (!ready || !pending || applying || connection.status !== 'connected' || !connection.currentNodeId) return
    applying = true
    await run(async () => {
      await runtime.switchNode(connection.currentNodeId)
      showNotice($t('Reconnect requested','已请求重连'))
    })
    applying = false
  }

  async function recoverNetwork() {
    if (!ready || applying) return
    applying = true
    await run(async () => {
      await runConnectionAction(runtime, controls)
      showNotice($t('Recovery requested','已请求恢复'))
    })
    applying = false
  }

  async function restoreProxy() {
    if (!ready || restoring || !confirm($t('Restore the saved system proxy settings?','恢复保存的系统代理设置？'))) return
    restoring = true
    await run(async () => {
      await runtime.restoreProxy(true)
      showNotice($t('System proxy restored','系统代理已恢复'))
    })
    restoring = false
  }

  async function elevate() {
    if (!ready || !needsElevation || !idle || !confirm($t('Restart the client as administrator to set up the virtual adapter? Windows may ask for approval.','以管理员身份重启客户端以配置虚拟网卡？Windows 可能会请求授权。'))) return
    await run(() => runtime.elevate())
  }

  async function chooseKernel() {
    if (!ready || !idle || pickingKernel) return
    pickingKernel = true
    await run(() => runtime.pickExecutable())
    pickingKernel = false
  }

  async function firstNode() {
    if (!ready) return
    await run(() => runtime.navigate('nodes'))
  }
</script>

<aside class="tunnel" aria-label={$t('Tunnel status','隧道状态')}>
  <header class="head">
    <div><strong>{$t('Tunnel status','隧道状态')}</strong>{#if !live}<span class="badge">{$t('Mock','模拟')}</span>{:else if !ready}<span class="badge">{$t('Wait','等待')}</span>{/if}</div>
    <div class="head-actions">
      <button class="icon-button compact" title={$t('Copy redacted summary','复制脱敏摘要')} aria-label={$t('Copy redacted summary','复制脱敏摘要')} on:click={() => run(copySummary)}><Copy size={13}/></button>
      <button class="icon-button compact probe-button" title={$t('Probe TCP latency','测 TCP 延迟')} aria-label={$t('Probe TCP latency','测 TCP 延迟')} disabled={!ready || probing} on:click={probe}><span class="probe-icon" class:spin={probing}><RefreshCw size={13}/></span></button>
    </div>
  </header>

  <div class="hint" class:warn={connection.status === 'recovery_pending' || state?.proxyRecoveryPending || needsElevation}>
    <span>{hint}</span>
    {#if connection.status === 'recovery_pending'}<button class="text-action" disabled={applying} on:click={recoverNetwork}><Undo2 size={12}/>{$t('Recover','恢复网络')}</button>{/if}
    {#if state?.proxyRecoveryPending}<button class="text-action" disabled={restoring} on:click={restoreProxy}><ShieldCheck size={12}/>{$t('Restore proxy','恢复代理')}</button>{/if}
    {#if pending && connection.status === 'connected'}<button class="text-action" disabled={!ready || applying || !connection.currentNodeId} on:click={reconnectNow}><RefreshCw size={12}/>{$t('Reconnect now','立即重连')}</button>{/if}
    {#if needsElevation}<button class="text-action" disabled={!idle} on:click={elevate}><ShieldAlert size={12}/>{$t('Restart elevated','提权重启')}</button>{/if}
  </div>

  <div class="quick">
    {#if nodes.length}
      <label class="field"><span>{$t('Node','节点')}</span>
        <select class="select-input" value={selected} disabled={!ready || busy} on:change={chooseNode}>
          {#each nodes as node}<option value={node.id}>{node.name}{Number.isFinite(node.latencyMs) ? ` · ${node.latencyMs} ms` : ''}</option>{/each}
        </select>
      </label>
    {:else}
      <button class="first-node" disabled={!ready} on:click={firstNode}>{$t('Add your first node','添加第一个节点')}</button>
    {/if}
    <div class="mode" role="radiogroup" aria-label={$t('Access mode','接入方式')}>
      <button role="radio" aria-checked={mode === 'client'} class:active={mode === 'client'} disabled={!ready || busy} on:click={() => chooseMode('client')}>{$t('TUN','虚拟网卡')}</button>
      <button role="radio" aria-checked={mode === 'proxy'} class:active={mode === 'proxy'} disabled={!ready || busy} on:click={() => chooseMode('proxy')}>{$t('Proxy','本地代理')}</button>
    </div>
    {#if live && ready && idle && !state?.settings?.pppPath}
      <button class="kernel-link" disabled={pickingKernel} on:click={chooseKernel}>{$t('Choose ppp executable…','选择 ppp 可执行文件…')}</button>
    {:else if live && state?.settings?.pppPath}
      <div class="kernel-path mono" title={state.settings.pppPath}>{state.settings.pppPath}</div>
    {/if}
  </div>

  {#if error}<p class="error-line" role="alert">{error}</p>{/if}
  {#if notice}<p class="notice-line" role="status">{notice}</p>{/if}

  <div class="groups">
    <section class="group">
      <div class="group-head"><span class="icon"><Server size={14}/></span><strong>{$t('Current node','当前节点')}</strong>{#if latency !== null}<span class="mono latency" title={$t('Node latency from TCP probe','节点 TCP 探测延迟')}>TCP {latency} ms</span>{/if}</div>
      <dl class="tunnel-list">
        <div><dt>{$t('Name','名称')}</dt><dd title={nodeName}>{nodeName}</dd></div>
        <div><dt>{$t('Server','服务器')}</dt><dd title={nodeAddress}>{#if nodeAddress !== '—'}<button type="button" class="kv-copy" title={`${nodeAddress} · ${$t('Click to copy','点击复制')}`} on:click={() => copyField($t('Server','服务器'), nodeAddress)}>{nodeAddress}</button>{:else}—{/if}</dd></div>
        <div><dt>{$t('Cipher / transport','加密 / 传输')}</dt><dd title={nodeCipher}>{nodeCipher}</dd></div>
      </dl>
    </section>

    <section class="group">
      <div class="group-head"><span class="icon"><Network size={14}/></span><strong>{$t('Virtual adapter','虚拟网卡')}</strong></div>
      <dl class="tunnel-list">
        <div><dt>{$t('Interface','接口')}</dt><dd title={tunInterface}>{tunInterface}</dd></div>
        <div><dt>{$t('Address','地址')}</dt><dd title={tunIp}>{#if tunIp !== '—'}<button type="button" class="kv-copy" title={`${tunIp} · ${$t('Click to copy','点击复制')}`} on:click={() => copyField($t('Address','地址'), tunIp)}>{tunIp}</button>{:else}—{/if}</dd></div>
        <div><dt>{$t('Gateway','网关')}</dt><dd title={gateway}>{#if gateway !== '—'}<button type="button" class="kv-copy" title={`${gateway} · ${$t('Click to copy','点击复制')}`} on:click={() => copyField($t('Gateway','网关'), gateway)}>{gateway}</button>{:else}—{/if}</dd></div>
        <div><dt>MTU</dt><dd title={tunMtu}>{tunMtu}</dd></div>
        {#if proxyAddress}<div><dt>{$t('Local proxies','本地代理')}</dt><dd title={proxyAddress}><button type="button" class="kv-copy" title={`${proxyAddress} · ${$t('Click to copy','点击复制')}`} on:click={() => copyField($t('Local proxies','本地代理'), proxyAddress)}>{proxyAddress}</button></dd></div>{/if}
      </dl>
    </section>

    <section class="group">
      <div class="group-head"><span class="icon"><Wifi size={14}/></span><strong>{$t('Physical egress','物理出口')}</strong></div>
      <dl class="tunnel-list">
        <div><dt>{$t('Interface','接口')}</dt><dd title={physicalInterface}>{physicalInterface}</dd></div>
        <div><dt>{$t('Gateway','网关')}</dt><dd title={physicalGateway}>{#if physicalGateway !== '—'}<button type="button" class="kv-copy" title={`${physicalGateway} · ${$t('Click to copy','点击复制')}`} on:click={() => copyField($t('Physical gateway','物理网关'), physicalGateway)}>{physicalGateway}</button>{:else}—{/if}</dd></div>
        <div><dt>DNS</dt><dd title={dns}>{#if dns !== '—'}<button type="button" class="kv-copy" title={`${dns} · ${$t('Click to copy','点击复制')}`} on:click={() => copyField('DNS', dns)}>{dns}</button>{:else}—{/if}</dd></div>
      </dl>
    </section>

    <section class="group">
      <div class="group-head"><span class="icon"><Cpu size={14}/></span><strong>{$t('Core','核心参数')}</strong></div>
      <dl class="tunnel-list">
        <div><dt>{$t('Version','版本')}</dt><dd title={kernelVersion}>{kernelVersion}</dd></div>
        <div><dt>{$t('Link quality','链路质量')}</dt><dd>{quality === null ? statsText(null, $t('Stale','已过期')) : `${quality.toFixed(1)}%${qualityLabel ? ` · ${qualityLabel}` : ''}`}</dd></div>
        <div><dt>{$t('Errors / clean closes','错误 / 正常关闭')}</dt><dd>{errorCount === null || successCount === null ? statsText(null, $t('Stale','已过期')) : `${errorCount} / ${successCount}`}</dd></div>
        <div><dt>{$t('Active / Mux links','活动 / Mux 链路')}</dt><dd>{!live ? (links === null ? '—' : muxLinks === null ? String(links) : `${links} / ${muxLinks}`) : links === null ? statsText(null, $t('Stale','已过期')) : `${links} / ${muxLinks ?? '—'}`}</dd></div>
        <div><dt>{$t('Mux / TCP stack','Mux / TCP 栈')}</dt><dd title={`${muxMode} · ${tcpStack}`}>{muxMode} · {tcpStack}</dd></div>
        <div><dt>{$t('Concurrency','并发')}</dt><dd>{concurrency}</dd></div>
        <div><dt>P2P</dt><dd>{awaitingStats && !p2p ? $t('Waiting for kernel stats','等待内核统计') : p2p || '—'}</dd></div>
        <div><dt>{$t('Administrator','管理员')}</dt><dd>{!ready ? $t('Waiting','等待') : typeof state?.administrator === 'boolean' ? state.administrator ? $t('Ready','就绪') : $t('Standard rights','标准权限') : '—'}</dd></div>
      </dl>
    </section>
  </div>
</aside>

<style>
  .tunnel { width: 304px; max-width: 100%; max-height: 100%; overflow: auto; display: grid; align-content: start; background: var(--surface); background-image: var(--surface-sheen); border: 1px solid var(--border); border-radius: var(--radius); box-shadow: var(--highlight); }
  .head { position: sticky; top: 0; z-index: 2; min-height: 34px; padding: 0 8px 0 12px; display: flex; align-items: center; justify-content: space-between; gap: 8px; border-bottom: 1px solid var(--border); background: var(--surface); }
  .head > div { display: flex; align-items: center; gap: 6px; min-width: 0; }
  .head strong { font-size: 12px; font-weight: 650; }
  .head-actions { gap: 2px !important; }
  .probe-button :global(.probe-icon.spin svg) { animation: spin 1s linear infinite; }
  .hint { display: flex; flex-wrap: wrap; align-items: center; gap: 6px; margin: 8px; padding: 7px 8px; border: 1px solid var(--border); border-radius: var(--radius-sm); background: var(--surface-raised); color: var(--text-2); font-size: 10.5px; line-height: 1.45; }
  .hint.warn { border-color: rgba(245, 158, 11, .28); background: rgba(245, 158, 11, .06); color: var(--text); }
  .hint span { flex: 1 1 100%; }
  .text-action { display: inline-flex; align-items: center; gap: 4px; padding: 2px 5px; border: 1px solid var(--border-strong); border-radius: var(--radius-xs); background: transparent; color: var(--accent); font-size: 10px; cursor: pointer; }
  .text-action:disabled { opacity: .5; cursor: default; }
  .quick { display: grid; gap: 6px; padding: 0 8px 8px; border-bottom: 1px solid var(--border); }
  .field { display: grid; gap: 3px; }
  .field > span { color: var(--text-3); font-size: 10px; }
  .select-input { min-height: 28px; padding: 4px 7px; font-size: 11px; border-radius: var(--radius-sm); }
  .mode { display: grid; grid-template-columns: 1fr 1fr; border: 1px solid var(--border-strong); border-radius: var(--radius-sm); overflow: hidden; }
  .mode button { min-height: 26px; padding: 0 6px; border: 0; background: transparent; color: var(--text-2); font-size: 10.5px; cursor: pointer; }
  .mode button:hover:not(:disabled):not(.active) { background: var(--surface-hover); color: var(--text); }
  .mode button + button { border-left: 1px solid var(--border); }
  .mode button.active { background: var(--accent-soft); color: var(--accent); }
  .mode button:disabled { opacity: .5; cursor: default; }
  .first-node, .kernel-link { min-height: 28px; padding: 4px 7px; border: 1px dashed var(--border-strong); border-radius: var(--radius-sm); background: transparent; color: var(--accent); font-size: 10.5px; text-align: left; cursor: pointer; }
  .first-node:disabled, .kernel-link:disabled { opacity: .5; cursor: default; }
  .kernel-path { overflow: hidden; color: var(--text-3); font-size: 9.5px; text-overflow: ellipsis; white-space: nowrap; }
  .groups { display: grid; gap: 0; }
  .group { padding: 12px; border-bottom: 1px solid var(--border); }
  .group:last-child { border-bottom: 0; }
  .group-head { display: flex; align-items: center; gap: 7px; min-width: 0; }
  .group-head strong { font-size: 11.5px; font-weight: 600; }
  .group-head .latency { margin-left: auto; color: var(--text-2); font-size: 10px; }
  .icon { width: 22px; height: 22px; flex: none; display: grid; place-items: center; border: 1px solid var(--border); border-radius: var(--radius-sm); background: rgba(255, 255, 255, .035); color: var(--text-2); }
  .tunnel-list { display: grid; gap: 1px; margin: 6px 0 0; }
  .tunnel-list > div { display: grid; grid-template-columns: 72px minmax(0, 1fr); align-items: center; gap: 8px; padding: 3px 5px; margin: 0 -5px; border-radius: var(--radius-xs); transition: background-color var(--dur-fast) var(--ease-out); }
  .tunnel-list > div:hover { background: var(--surface-hover); }
  .tunnel-list dt { color: var(--text-3); font-size: 10px; line-height: 1.35; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
  .tunnel-list dd { margin: 0; color: var(--text); font-family: var(--mono); font-variant-numeric: tabular-nums; font-size: 10.5px; line-height: 1.35; text-align: right; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
  .kv-copy { display: block; width: 100%; padding: 0; border: 0; border-radius: var(--radius-xs); background: transparent; color: inherit; font: inherit; text-align: right; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; cursor: pointer; }
  .kv-copy:hover { color: var(--accent); }
  .badge { padding: 0 4px; border: 1px solid var(--border); border-radius: var(--radius-xs); color: var(--text-3); font-size: 9px; line-height: 15px; }
  .error-line, .notice-line { margin: 0 8px 8px; font-size: 10.5px; line-height: 1.4; overflow-wrap: anywhere; }
  .notice-line { color: var(--accent); padding: 4px 8px; border: 1px solid color-mix(in srgb, var(--accent) 28%, transparent); border-radius: var(--radius-xs); background: var(--accent-soft); }
  @keyframes spin { to { transform: rotate(360deg); } }
  @media (prefers-reduced-motion: reduce) { .probe-button :global(.probe-icon.spin svg) { animation: none; } }
  @media(max-width:960px) { .tunnel { width: 100%; max-height: none; } }
</style>
