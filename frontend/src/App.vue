<template>
  <nav v-if="showNav">
    <b>WebVuln</b>
    <router-link to="/targets">目标</router-link>
    <router-link to="/scans">扫描</router-link>
    <router-link to="/approvals">审批</router-link>
    <router-link to="/evidence">证据</router-link>
    <router-link to="/settings">API 密钥</router-link>
    <router-link to="/stats">统计</router-link>
    <router-link v-if="isAdmin" to="/users">用户管理</router-link>
    <span class="sp"></span>
    <span class="who">
      <template v-if="username">{{ username }}（{{ roleLabel(role) }}）</template>
      <template v-else>{{ roleLabel(role) }}</template>
    </span>
    <a href="#" @click.prevent="logout">退出</a>
  </nav>
  <div v-if="showNav && expiring > 0" class="expire-banner" role="status">
    <span>登录将在 {{ expiryText }}后过期，请保存工作后重新登录。</span>
    <button class="link-btn" @click="relogin">立即重新登录</button>
  </div>
  <router-view />
</template>
<script setup>
import { computed, onMounted, onUnmounted, ref, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import {
  clearSession, getRole, getToken, getUsername, roleLabel, secondsUntilExpiry,
} from './auth'

const PUBLIC_PATHS = ['/login', '/register']
const route = useRoute()
const router = useRouter()

const username = ref(getUsername())
const role = ref(getRole())
const expiring = ref(0)          // 剩余秒数；>0 时显示过期提醒横幅

const showNav = computed(() => !PUBLIC_PATHS.includes(route.path))
const isAdmin = computed(() => role.value === 'admin')
const expiryText = computed(() => (expiring.value > 60
  ? `${Math.ceil(expiring.value / 60)} 分钟` : `${expiring.value} 秒`))

function refresh() {
  username.value = getUsername()
  role.value = getRole()
}

let timer = null
function tick() {
  if (!getToken()) { expiring.value = 0; return }
  const left = secondsUntilExpiry()
  if (left <= 0) {
    // 到点：清会话并回登录页；登录页凭 expired=1 显示"登录已过期"
    clearSession()
    refresh()
    expiring.value = 0
    if (!PUBLIC_PATHS.includes(route.path)) {
      router.replace({ path: '/login', query: { expired: '1' } })
    }
    return
  }
  // 过期前 5 分钟开始提示
  expiring.value = left <= 300 ? left : 0
}

watch(() => route.fullPath, () => { refresh(); tick() })
onMounted(() => { refresh(); tick(); timer = setInterval(tick, 15000) })
onUnmounted(() => { if (timer) clearInterval(timer) })

function logout() {
  if (!confirm('确定退出登录？')) return
  clearSession()
  refresh()
  expiring.value = 0
  router.push('/login')
}

function relogin() {
  clearSession()
  refresh()
  expiring.value = 0
  router.push('/login')
}
</script>
<style>
nav { display: flex; gap: 14px; align-items: center; padding: 10px 16px;
  background: #1f2937; color: #fff; }
nav a { color: #cbd5e1; text-decoration: none; } nav .sp { flex: 1 }
nav .who { font-size: 13px; color: #cbd5e1; }
.expire-banner { display: flex; gap: 12px; align-items: center; padding: 8px 16px;
  background: #fef3c7; color: #92400e; font-size: 13px; border-bottom: 1px solid #fde68a; }
.link-btn { background: transparent; color: #92400e; padding: 0; font-size: 13px;
  text-decoration: underline; }
body { margin: 0; font-family: system-ui; background: #f8fafc; color: #111827; }
table { border-collapse: collapse; width: 100%; background: #fff; }
td, th { border: 1px solid #e5e7eb; padding: 6px 10px; font-size: 14px; text-align: left; }
button { padding: 6px 14px; border: 0; border-radius: 6px; background: #2563eb;
  color: #fff; cursor: pointer; }
button:disabled { opacity: .55; cursor: not-allowed; }
button.small { padding: 3px 9px; font-size: 12px; border-radius: 5px; margin-right: 4px; }
button.ghost { background: #e5e7eb; color: #374151; }
button.danger { background: #dc2626; }
input, select { padding: 6px 8px; border: 1px solid #d1d5db; border-radius: 6px; margin: 2px; }
.page { padding: 20px; } .card { background: #fff; border: 1px solid #e5e7eb;
  border-radius: 8px; padding: 16px; margin-bottom: 16px; }
.row { display: flex; flex-wrap: wrap; gap: 6px; align-items: center; }
.hint { color: #64748b; font-size: 13px; margin: 6px 0 10px; }
.msg { font-size: 13px; margin: 8px 0; padding: 7px 10px; border-radius: 6px; }
.msg.ok { background: #ecfdf5; color: #047857; border: 1px solid #a7f3d0; }
.msg.err { background: #fef2f2; color: #b91c1c; border: 1px solid #fecaca; }
.self-tag { color: #2563eb; font-size: 12px; }
.reset-box { margin-top: 12px; padding: 10px 12px; background: #f8fafc;
  border: 1px dashed #cbd5e1; border-radius: 8px; display: flex; flex-wrap: wrap;
  gap: 8px; align-items: center; font-size: 13px; }
.badge { padding: 2px 8px; border-radius: 10px; font-size: 12px; background: #e5e7eb; }
.b-CONFIRMED { background: #dcfce7; } .b-REJECTED { background: #fee2e2; }
.b-INCONCLUSIVE { background: #fef9c3; } .b-INCOMPLETE { background: #e0e7ff; }

/* 登录 / 注册共用版式 */
.auth-wrap { min-height: 100vh; display: flex; align-items: center; justify-content: center;
  background: linear-gradient(135deg, #eef2ff 0%, #f8fafc 55%, #ecfeff 100%);
  padding: 24px; box-sizing: border-box; }
.auth-card { width: 100%; max-width: 380px; background: #fff; border: 1px solid #e5e7eb;
  border-radius: 14px; padding: 30px 28px 22px; box-shadow: 0 12px 32px rgba(15, 23, 42, .08); }
.auth-brand { display: flex; align-items: center; gap: 12px; margin-bottom: 20px; }
.auth-logo { width: 42px; height: 42px; border-radius: 11px; display: flex; align-items: center;
  justify-content: center; background: linear-gradient(135deg, #2563eb, #1d4ed8); color: #fff;
  flex: none; box-shadow: 0 4px 10px rgba(37, 99, 235, .3); }
.auth-brand h1 { margin: 0; font-size: 20px; letter-spacing: .3px; }
.auth-brand p { margin: 2px 0 0; font-size: 12px; color: #64748b; }
.auth-card label { display: block; font-size: 13px; color: #374151; margin: 12px 0 5px; }
.auth-card input { width: 100%; box-sizing: border-box; margin: 0; padding: 9px 11px;
  font-size: 14px; border: 1px solid #d1d5db; border-radius: 8px; outline: none;
  transition: border-color .15s, box-shadow .15s; }
.auth-card input:focus { border-color: #2563eb; box-shadow: 0 0 0 3px rgba(37, 99, 235, .15); }
.auth-card .pw { position: relative; }
.auth-card .pw input { padding-right: 54px; }
.auth-card .eye { position: absolute; right: 6px; top: 50%; transform: translateY(-50%);
  background: transparent; color: #2563eb; font-size: 12px; padding: 4px 6px; }
.auth-card .submit { width: 100%; margin-top: 18px; padding: 10px; font-size: 15px;
  border-radius: 8px; }
.auth-card .msg { margin: 10px 0 0; }
.auth-card .field-hint { margin: 4px 0 0; font-size: 12px; color: #94a3b8; }
.auth-card .foot { margin: 16px 0 0; text-align: center; font-size: 13px; color: #64748b; }
.auth-card .foot a { color: #2563eb; text-decoration: none; }
</style>
