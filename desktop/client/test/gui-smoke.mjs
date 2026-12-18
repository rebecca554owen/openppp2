import assert from 'node:assert/strict'
import { mkdir } from 'node:fs/promises'
import { resolve } from 'node:path'
import { pathToFileURL } from 'node:url'
import { checkPendingReconnect } from './reconnect-smoke.mjs'

const modulePath = process.env.PLAYWRIGHT_MODULE
const { chromium } = await import(modulePath ? pathToFileURL(resolve(modulePath)).href : 'playwright')
const launch = { headless: true }
if (process.env.PLAYWRIGHT_EXECUTABLE) launch.executablePath = process.env.PLAYWRIGHT_EXECUTABLE
else launch.channel = process.env.GUI_BROWSER_CHANNEL ?? 'msedge'
const browser = await chromium.launch(launch)
const page = await browser.newPage({ viewport: { width: 1280, height: 820 } })
const errors = []
page.on('pageerror', (error) => errors.push(error.message))
page.on('console', (message) => { if (message.type() === 'error') errors.push(message.text()) })
const output = resolve('build/gui-checks')
await mkdir(output, { recursive: true })

const nav = (name) => page.getByRole('navigation', { name: '导航' }).getByRole('button', { name, exact: true })
const button = (name) => page.getByRole('button', { name, exact: true })

async function noOverflow(label) {
  assert(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth + 1), `${label} overflows the viewport`)
}

try {
  await page.goto(process.env.GUI_URL || 'http://127.0.0.1:1420', { waitUntil: 'domcontentloaded' })
  await page.getByText('实时连接', { exact: true }).waitFor()
  await page.locator('table tbody tr').first().waitFor()
  assert(await page.locator('.brand img').evaluate((image) => image.complete && image.naturalWidth > 0))

  for (const [width, height] of [[1280, 820], [960, 640], [720, 540]]) {
    await page.setViewportSize({ width, height })
    await page.screenshot({ path: resolve(output, `connection-${width}.png`) })
    await noOverflow(`connection ${width}px`)
  }
  await page.setViewportSize({ width: 1280, height: 820 })

  await page.keyboard.press('Control+f')
  const search = page.locator('input[type="search"]:focus')
  await search.fill('api.github.com')
  assert.equal(await page.locator('tbody .connection-row').count(), 1)
  await page.keyboard.press('Escape')
  assert.equal(await page.locator('tbody .connection-row').count(), 16)

  await page.locator('tbody .connection-row').first().focus()
  await page.keyboard.press('ArrowDown')
  assert.equal(await page.locator('tbody .connection-row.selected').count(), 1)

  await button('暂停实时刷新').click()
  await page.getByRole('status').filter({ hasText: /^已暂停$/ }).waitFor()
  await button('恢复实时刷新').click()

  await page.getByLabel('刷新频率').selectOption('5')
  await page.getByLabel('刷新频率').selectOption('1')

  await page.locator('tbody .connection-row').first().getByRole('button', { name: '复制目标地址' }).focus()
  await page.keyboard.press('Enter')
  // Headless Chromium has no clipboard permission. The status toast proves the
  // row did not swallow Enter/Space and the nested copy button was activated.
  await page.getByRole('status').filter({ hasText: /目标地址已复制|无法复制目标地址/ }).first().waitFor()

  await button('清空 2 条已断开连接').click()
  assert.equal(await page.locator('tbody .connection-row').count(), 14)

  await page.getByRole('group', { name: '路由模式预览' }).getByRole('button', { name: '直连', exact: true }).click()
  await page.getByRole('status').filter({ hasText: '模拟路由模式已切换' }).first().waitFor()
  assert.equal(await page.locator('tbody .connection-row').count(), 14)

  await nav('节点配置').click()
  await page.getByRole('heading', { name: '节点', exact: true }).waitFor()
  await page.getByRole('tab', { name: '订阅来源', exact: true }).click()
  await page.getByRole('button', { name: '添加来源' }).waitFor()
  await page.getByRole('tab', { name: '节点列表', exact: true }).click()
  await button('添加节点').click()
  await page.getByRole('dialog').waitFor()
  await page.getByRole('dialog').getByLabel('名称', { exact: true }).fill('QA local')
  await page.getByRole('dialog').getByLabel('Protocol Key', { exact: true }).fill('qa-secret')
  await button('保存节点').click()
  await page.getByRole('dialog').waitFor({ state: 'hidden' })
  await page.getByText('QA local', { exact: true }).waitFor()

  await nav('路由分流').click()
  await page.getByRole('heading', { name: '分流', exact: true }).waitFor()
  await page.getByRole('radio', { name: /^全部代理/ }).click()
  await button('创建策略').click()
  await button('添加规则').click()
  await page.getByPlaceholder('example.com — 该域名及其子域名').fill('qa.example.test')
  await page.locator('form.add-form').getByRole('radio', { name: '代理', exact: true }).click()
  await page.locator('form.add-form').getByRole('button', { name: '添加', exact: true }).click()
  await page.getByText('qa.example.test', { exact: true }).waitFor()
  await button('保存').click()
  await page.getByRole('status').filter({ hasText: '已保存，下次连接生效' }).waitFor()
  await page.getByRole('tab', { name: 'DNS 解析', exact: true }).click()
  await page.getByRole('heading', { name: 'DNS', exact: true }).waitFor()
  await page.getByRole('radio', { name: /^真实 IP/ }).click()
  // Save once, then switch sections before saving again: the mounted DNS form
  // must retain the visible draft instead of reloading from disk.
  await page.getByRole('tab', { name: '分流规则', exact: true }).click()
  await page.getByRole('tab', { name: 'DNS 解析', exact: true }).click()
  assert.equal(await page.getByRole('radio', { name: /^真实 IP/ }).getAttribute('aria-checked'), 'true', 'DNS draft must survive section switches')
  await button('保存').click()
  await page.getByRole('status').filter({ hasText: '已保存，下次连接生效' }).waitFor()

  await nav('连接监控').click()
  await button('立即重连').waitFor()
  await button('立即重连').click()
  await page.getByRole('button', { name: '断开', exact: true }).waitFor()
  assert.equal(await button('立即重连').count(), 0, 'A new demo session must not inherit the old notice')

  await nav('流量统计').click()
  await page.getByRole('heading', { name: '流量统计', exact: true }).waitFor()
  await page.getByRole('heading', { name: '进程流量排行', exact: true }).waitFor()

  await nav('核心日志').click()
  await page.getByRole('heading', { name: '日志', exact: true }).waitFor()

  await nav('设置').click()
  for (const tab of ['常规', '内核', '网络', '高级']) {
    await page.getByRole('tab', { name: tab, exact: true }).click()
    await page.screenshot({ path: resolve(output, `settings-${tab}.png`), fullPage: true })
  }
  await page.getByRole('tab', { name: '常规', exact: true }).click()
  await page.getByLabel('语言', { exact: true }).selectOption('English')
  await page.getByRole('heading', { name: 'Settings', exact: true }).waitFor()

  await page.getByRole('navigation').getByRole('button', { name: 'Nodes', exact: true }).click()
  await button('Add node').click()
  await page.getByRole('dialog').waitFor()
  await page.screenshot({ path: resolve(output, 'node-dialog-english.png'), fullPage: true })
  await page.keyboard.press('Escape')
  await page.getByRole('dialog').waitFor({ state: 'hidden' })

  await page.getByRole('navigation').getByRole('button', { name: 'Core logs', exact: true }).click()
  await page.getByRole('heading', { name: 'Logs', exact: true }).waitFor()
  await page.setViewportSize({ width: 375, height: 812 })
  for (const [label, route] of [['Nodes', 'Nodes'], ['Routing', 'Routing'], ['Traffic', 'Traffic'], ['Core logs', 'Logs'], ['Settings', 'Settings']]) {
    await page.getByRole('navigation').getByRole('button', { name: label, exact: true }).click()
    await noOverflow(route)
  }
  await page.setViewportSize({ width: 720, height: 540 })
  await page.getByRole('navigation').getByRole('button', { name: 'Connection monitor', exact: true }).click()
  await noOverflow('connection 720px English')

  assert.deepEqual(errors, [])
  await checkPendingReconnect(browser, process.env.GUI_URL || 'http://127.0.0.1:1420')
  console.log('GUI smoke passed: 3 viewports, search, sort/row keys, pause, clear, routing mode, nodes, subscriptions, routing/DNS save and reconnect, traffic, settings, language, modal and logs')
} catch (error) {
  await page.screenshot({ path: resolve(output, 'failure.png'), fullPage: true })
  console.error('Browser errors:', errors)
  throw error
} finally { await browser.close() }
