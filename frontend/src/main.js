import { createApp } from 'vue'
import { createRouter, createWebHistory } from 'vue-router'
import App from './App.vue'
import Login from './views/Login.vue'
import Targets from './views/Targets.vue'
import Scans from './views/Scans.vue'
import Approvals from './views/Approvals.vue'
import Evidence from './views/Evidence.vue'
import Stats from './views/Stats.vue'
import ApiKey from './views/ApiKey.vue'

// 路由表：新增页面只改这里与 App.vue 的导航，组件本身不感知路由
const routes = [
  { path: '/', redirect: '/scans' },
  { path: '/login', component: Login },
  { path: '/targets', component: Targets },
  { path: '/scans', component: Scans },
  { path: '/approvals', component: Approvals },
  { path: '/evidence', component: Evidence },
  { path: '/settings', component: ApiKey },
  { path: '/stats', component: Stats },
]
const router = createRouter({ history: createWebHistory(), routes })
router.beforeEach((to) => {
  if (to.path !== '/login' && !localStorage.getItem('token')) return '/login'
})
createApp(App).use(router).mount('#app')
