// 会话工具：token / username / role 存 localStorage（v1.1.5 保持既有存储方式）。
// 令牌有效期直接从 JWT 的 exp 读取，不需要后端额外发 expires_at。
export const ROLE_LABELS = {
  admin: '管理员',
  submitter: '提交人',
  approver: '审批人',
  signer: '签署人',
}

export function roleLabel(role) {
  return ROLE_LABELS[role] || role || ''
}

export function saveSession({ token, username, role }) {
  localStorage.setItem('token', token || '')
  localStorage.setItem('username', username || '')
  localStorage.setItem('role', role || '')
}

export function clearSession() {
  localStorage.removeItem('token')
  localStorage.removeItem('username')
  localStorage.removeItem('role')
}

export function getToken() {
  return localStorage.getItem('token') || ''
}

export function getUsername() {
  return localStorage.getItem('username') || ''
}

export function getRole() {
  return localStorage.getItem('role') || ''
}

// 解析令牌 payload 的 exp（毫秒时间戳）；解析失败或无令牌返回 0。
export function tokenExpiry() {
  const token = getToken()
  if (!token) return 0
  try {
    const part = token.split('.')[1]
    const b64 = part.replace(/-/g, '+').replace(/_/g, '/')
    const padded = b64 + '='.repeat((4 - (b64.length % 4)) % 4)
    const payload = JSON.parse(atob(padded))
    return (Number(payload.exp) || 0) * 1000
  } catch {
    return 0
  }
}

// 距离过期还有多少秒（≤0 表示已过期）。
export function secondsUntilExpiry() {
  const exp = tokenExpiry()
  if (!exp) return 0
  return Math.floor((exp - Date.now()) / 1000)
}
