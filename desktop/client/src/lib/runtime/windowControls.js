const DRAG_REGION_SELECTOR = '[data-tauri-drag-region]'
const INTERACTIVE_SELECTOR = 'button, a, input, textarea, select, label, summary, [contenteditable]:not([contenteditable="false"]), [tabindex]:not([tabindex="-1"]), [role="button"], [role="link"], [role="menuitem"], [role="tab"], [role="checkbox"], [role="radio"], [role="switch"], [role="option"], [data-no-drag]'

function getCurrentWindow(bridge = globalThis.window?.__TAURI__) {
  try {
    return bridge?.window?.getCurrentWindow?.() ?? null
  } catch {
    return null
  }
}

function canInvokeWindow(currentWindow, name) {
  return typeof currentWindow?.[name] === 'function'
}

async function invokeWindow(currentWindow, bridge, name) {
  if (!currentWindow) return { available: false, supported: false }
  if (canInvokeWindow(currentWindow, name)) {
    await currentWindow[name]()
    return { available: true, supported: true }
  }
  if (typeof bridge?.core?.invoke === 'function') {
    const command = name === 'toggleMaximize' ? 'toggle_maximize' : name.replace(/[A-Z]/g, (letter) => `_${letter.toLowerCase()}`)
    await bridge.core.invoke(`plugin:window|${command}`)
    return { available: true, supported: true }
  }
  return { available: true, supported: false }
}

export function createWindowControls(bridge = globalThis.window?.__TAURI__) {
  const currentWindow = getCurrentWindow(bridge)
  return {
    available: Boolean(currentWindow),
    minimize: () => invokeWindow(currentWindow, bridge, 'minimize'),
    toggleMaximize: () => invokeWindow(currentWindow, bridge, 'toggleMaximize'),
    close: () => invokeWindow(currentWindow, bridge, 'close'),
    startDragging: () => invokeWindow(currentWindow, bridge, 'startDragging'),
  }
}

export function isWindowDragTarget(target, container) {
  if (!target || typeof target.getAttribute !== 'function') return false
  for (let node = target; node; node = node.parentElement) {
    if (typeof node.getAttribute !== 'function') continue
    const mode = node.getAttribute('data-tauri-drag-region')
    if (mode === null) {
      if (node.matches?.(INTERACTIVE_SELECTOR)) return false
      continue
    }
    if (mode === 'false' || (container && !container.contains(node))) return false
    return mode === 'deep' || node === target
  }
  return false
}
