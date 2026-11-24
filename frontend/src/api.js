const LEGACY_SESSION_KEY = 'la_session_token'
// 仅清理旧版本残留；不再向前端 localStorage 写入任何令牌。
try { localStorage.removeItem(LEGACY_SESSION_KEY) } catch {}

/** 引导：URL 中的 tk 换取服务端 HttpOnly Cookie。成功后可重试业务请求。 */
export async function bootstrap() {
  const url = new URL(location.href)
  const tk = url.searchParams.get('tk')
  if (!tk) return false
  try {
    const r = await fetch('/api/bootstrap', {
      method: 'POST',
      credentials: 'same-origin',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ token: tk })
    })
    if (!r.ok) return false
    try { localStorage.removeItem(LEGACY_SESSION_KEY) } catch {}
    try {
      url.searchParams.delete('tk')
      history.replaceState({}, '', url.pathname + url.search + (location.hash || ''))
    } catch {}
    return true
  } catch {
    return false
  }
}

async function _api(path, params = {}, opts = {}) {
  const q = new URLSearchParams(Object.entries(params)
    .filter(([, v]) => v !== '' && v != null)).toString()
  const url = '/api' + path + (q ? '?' + q : '')
  const init = {
    method: opts.method || 'GET',
    credentials: 'same-origin',
    headers: opts.body ? { 'Content-Type': 'application/json' } : {},
    body: opts.body ? JSON.stringify(opts.body) : undefined
  }
  let r = await fetch(url, init)
  if (r.status === 401 && await bootstrap()) {
    r = await fetch(url, init)
  }
  if (r.status === 401) {
    if (location.hash !== '#/locked') location.hash = '#/locked'
    throw new Error('会话失效，请通过主程序重新启动')
  }
  if (!r.ok) {
    let detail = r.statusText
    try { const j = await r.json(); detail = typeof j.detail === 'string' ? j.detail : JSON.stringify(j) } catch {}
    throw new Error(detail)
  }
  return r.json()
}

let tasksInFlight = null
export function api(path, params = {}, opts = {}) {
  if ((opts.method || 'GET') === 'GET' && path === '/tasks'
      && !Object.keys(params || {}).length) {
    if (!tasksInFlight) {
      tasksInFlight = _api(path, params, opts).finally(() => { tasksInFlight = null })
    }
    return tasksInFlight
  }
  return _api(path, params, opts)
}

export function fmtTs(ms, tz) {
  if (!ms) return '-'
  const d = new Date(ms)
  const p = n => String(n).padStart(2, '0')
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`
}

export function fmtBytes(n) {
  if (n == null) return '-'
  if (n < 1024) return n + ' B'
  if (n < 1048576) return (n / 1024).toFixed(1) + ' KB'
  if (n < 1073741824) return (n / 1048576).toFixed(1) + ' MB'
  return (n / 1073741824).toFixed(2) + ' GB'
}
