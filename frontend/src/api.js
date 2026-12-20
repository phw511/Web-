// 统一请求封装：401 只清令牌并跳登录（不再无脑 location.href 造成死循环），
// 错误优先取后端 detail，便于界面显示"为什么被拒"而不是一个裸状态码。
//
// 注意 `{ auth: false }`：登录/注册这类公共接口也会返回 401（密码错误），
// 那是业务结果而不是"会话过期"，不能清令牌、也不能把提示改写成"登录已过期"。
import { clearSession, getToken } from './auth'

function toError(data, status) {
  const detail = data && data.detail ? data.detail : status
  const message = typeof detail === 'string' ? detail : JSON.stringify(detail)
  const err = new Error(message)
  err.status = status
  return err
}

export function req(path, opts = {}) {
  const { auth: _auth, headers: extraHeaders, ...rest } = opts
  const publicCall = opts.auth === false
  const token = getToken()
  const headers = {
    'Content-Type': 'application/json',
    ...(token ? { Authorization: 'Bearer ' + token } : {}),
    ...(extraHeaders || {}),
  }
  return fetch('/api' + path, { ...rest, headers }).then(async (r) => {
    const text = await r.text()
    let data = null
    if (text) {
      try { data = JSON.parse(text) } catch { data = text }
    }
    if (r.status === 401 && !publicCall) {
      clearSession()
      if (location.pathname !== '/login') location.href = '/login?expired=1'
      throw toError({ detail: '登录已过期，请重新登录' }, 401)
    }
    if (!r.ok) throw toError(data, r.status)
    return data
  })
}

export const get = (p, opts = {}) => req(p, { ...opts, method: 'GET' })
export const post = (p, body, opts = {}) => req(p, { ...opts, method: 'POST', body: JSON.stringify(body) })
export const patch = (p, body, opts = {}) => req(p, { ...opts, method: 'PATCH', body: JSON.stringify(body) })
export const del = (p, opts = {}) => req(p, { ...opts, method: 'DELETE' })
