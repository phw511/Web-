import { createApp } from 'vue'
import { createRouter, createWebHistory } from 'vue-router'
import App from './App.vue'
import Login from './views/Login.vue'
import Register from './views/Register.vue'
import Targets from './views/Targets.vue'
import Scans from './views/Scans.vue'
import Approvals from './views/Approvals.vue'
import Evidence from './views/Evidence.vue'
import Stats from './views/Stats.vue'
import ApiKey from './views/ApiKey.vue'
import Users from './views/Users.vue'
import { clearSession, getRole, getToken, secondsUntilExpiry } from './auth'

// 路由表：新增页面只改这里与 App.vue 的导航，组件本身不感知路由
const routes = [
  { path: '/', redirect: '/scans' },
  { path: '/login', component: Login },
  { path: '/register', component: Register },
  { path: '/targets', component: Targets },
  { path: '/scans', component: Scans },
  // 扫描视图落到 URL：刷新/分享后可直接恢复该次扫描的结论与筛选视图
  { path: '/scans/:scanId', component: Scans },
  { path: '/approvals', component: Approvals },
  { path: '/evidence', component: Evidence },
  { path: '/settings', component: ApiKey },
  { path: '/stats', component: Stats },
  { path: '/users', component: Users, meta: { adminOnly: true } },
]
const PUBLIC_PATHS = ['/login', '/register']

const router = createRouter({ history: createWebHistory(), routes })
router.beforeEach((to) => {
  const token = getToken()
  // 令牌本地可解析出 exp：已过期就当作未登录（清掉残留会话），避免进页面后
  // 每个请求都 401 再被踢回来
  const authed = !!token && secondsUntilExpiry() > 0
  if (token && !authed) clearSession()
  if (!PUBLIC_PATHS.includes(to.path) && !authed) {
    return { path: '/login', query: token ? { expired: '1' } : {} }
  }
  // 已登录不再看登录/注册页
  if (PUBLIC_PATHS.includes(to.path) && authed) return '/scans'
  // 用户管理仅管理员可见（前端拦一次，后端仍有 require_role(admin) 兜底）
  if (to.meta.adminOnly && getRole() !== 'admin') return '/scans'
})
createApp(App).use(router).mount('#app')
