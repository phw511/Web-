<template>
  <div class="auth-wrap">
    <div class="auth-card">
      <div class="auth-brand">
        <div class="auth-logo" aria-hidden="true">
          <svg viewBox="0 0 24 24" width="22" height="22" fill="none" stroke="currentColor"
               stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
            <path d="M12 3l7 3v5c0 4.5-3 8.2-7 9.5C8 19.2 5 15.5 5 11V6l7-3z"/>
            <path d="M9 12l2 2 4-4"/>
          </svg>
        </div>
        <div>
          <h1>WebVuln</h1>
          <p>Web 漏洞检测与验证平台</p>
        </div>
      </div>

      <p v-if="notice" class="msg ok" role="status">{{ notice }}</p>

      <form @submit.prevent="login" novalidate>
        <label for="login-u">用户名</label>
        <input id="login-u" ref="userInput" v-model.trim="u" autocomplete="username"
               placeholder="请输入用户名" :disabled="loading || lockLeft > 0" />

        <label for="login-p">密码</label>
        <div class="pw">
          <input id="login-p" ref="pwInput" v-model="p" :type="showPw ? 'text' : 'password'"
                 autocomplete="current-password" placeholder="请输入密码"
                 :disabled="loading || lockLeft > 0" />
          <button type="button" class="eye" :aria-label="showPw ? '隐藏密码' : '显示密码'"
                  @click="showPw = !showPw">{{ showPw ? '隐藏' : '显示' }}</button>
        </div>

        <p v-if="err" class="msg err" role="alert">{{ err }}</p>

        <button class="submit" type="submit" :disabled="loading || lockLeft > 0">
          {{ submitText }}
        </button>
      </form>

      <p class="foot">还没有账号？<router-link to="/register">立即注册</router-link></p>
    </div>
  </div>
</template>
<script setup>
import { computed, nextTick, onMounted, onUnmounted, ref } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { post } from '../api'
import { clearSession, getToken, saveSession, secondsUntilExpiry } from '../auth'

const route = useRoute()
const router = useRouter()

const u = ref('')
const p = ref('')
const err = ref('')
const notice = ref('')
const loading = ref(false)
const showPw = ref(false)
const lockLeft = ref(0)      // 429 锁定的剩余秒数；>0 时禁用提交按钮
const userInput = ref(null)
const pwInput = ref(null)

let lockTimer = null

onMounted(() => {
  if (route.query.expired) {
    notice.value = '登录已过期，请重新登录'
  } else if (route.query.reset) {
    notice.value = '密码已重置，请重新登录'
  } else if (route.query.registered) {
    notice.value = '注册成功，请登录'
    if (route.query.u) u.value = String(route.query.u)
    nextTick(() => pwInput.value && pwInput.value.focus())
    return
  }
  // 残留的过期令牌就地清掉，避免登录后带着旧会话
  if (getToken() && secondsUntilExpiry() <= 0) clearSession()
})

onUnmounted(() => { if (lockTimer) clearInterval(lockTimer) })

const submitText = computed(() => {
  if (loading.value) return '登录中…'
  if (lockLeft.value > 0) return `请 ${lockLeft.value} 秒后再试`
  return '登录'
})

function startLock(seconds) {
  lockLeft.value = Math.max(1, Math.floor(seconds) || 60)
  if (lockTimer) clearInterval(lockTimer)
  lockTimer = setInterval(() => {
    lockLeft.value -= 1
    if (lockLeft.value <= 0) {
      clearInterval(lockTimer)
      lockTimer = null
      lockLeft.value = 0
    }
  }, 1000)
}

async function login() {
  if (loading.value || lockLeft.value > 0) return
  err.value = ''
  if (!u.value) { err.value = '请输入用户名'; userInput.value && userInput.value.focus(); return }
  if (!p.value) { err.value = '请输入密码'; pwInput.value && pwInput.value.focus(); return }
  loading.value = true
  try {
    // auth:false：登录失败返回的 401 是业务结果，不能当"会话过期"处理
    const r = await post('/auth/login', { username: u.value, password: p.value }, { auth: false })
    saveSession({ token: r.token, username: r.username, role: r.role })
    router.replace('/targets')
  } catch (e) {
    if (e.status === 429) {
      const m = /(\d+)\s*秒/.exec(e.message || '')
      startLock(m ? Number(m[1]) : 60)
      err.value = e.message || '登录失败次数过多，请稍后再试'
    } else if (e.status === 401) {
      p.value = ''
      pwInput.value && pwInput.value.focus()
      err.value = e.message || '用户名或密码错误'
    } else {
      err.value = e.message || '登录失败，请稍后重试'
    }
  } finally {
    loading.value = false
  }
}
</script>
