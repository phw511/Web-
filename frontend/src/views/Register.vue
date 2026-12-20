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
          <h1>注册账号</h1>
          <p>注册后默认为「提交人」角色，审批 / 签署 / 管理权限由管理员授予</p>
        </div>
      </div>

      <form @submit.prevent="submit" novalidate>
        <label for="reg-u">用户名</label>
        <input id="reg-u" ref="userInput" v-model.trim="username" autocomplete="username"
               maxlength="32" placeholder="不超过 32 个字符，不含空白与斜杠"
               :disabled="loading" />

        <label for="reg-p">密码</label>
        <div class="pw">
          <input id="reg-p" v-model="password" :type="showPw ? 'text' : 'password'"
                 autocomplete="new-password" placeholder="至少 6 位" :disabled="loading" />
          <button type="button" class="eye" :aria-label="showPw ? '隐藏密码' : '显示密码'"
                  @click="showPw = !showPw">{{ showPw ? '隐藏' : '显示' }}</button>
        </div>

        <label for="reg-p2">确认密码</label>
        <input id="reg-p2" v-model="confirm" :type="showPw ? 'text' : 'password'"
               autocomplete="new-password" placeholder="再次输入密码" :disabled="loading" />

        <p v-if="err" class="msg err" role="alert">{{ err }}</p>

        <button class="submit" type="submit" :disabled="loading || lockLeft > 0">
          {{ submitText }}
        </button>
      </form>

      <p class="foot">已有账号？<router-link to="/login">返回登录</router-link></p>
    </div>
  </div>
</template>
<script setup>
import { computed, onMounted, onUnmounted, ref } from 'vue'
import { useRouter } from 'vue-router'
import { post } from '../api'

const router = useRouter()
const username = ref('')
const password = ref('')
const confirm = ref('')
const err = ref('')
const loading = ref(false)
const showPw = ref(false)
const lockLeft = ref(0)
const userInput = ref(null)

let lockTimer = null
onUnmounted(() => { if (lockTimer) clearInterval(lockTimer) })
onMounted(() => { userInput.value && userInput.value.focus() })

const submitText = computed(() => {
  if (loading.value) return '注册中…'
  if (lockLeft.value > 0) return `请 ${lockLeft.value} 秒后再试`
  return '注册'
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

// 与服务端 _validate_username 保持同一套规则：非空、≤32、不含空白/控制字符/斜杠
function validate() {
  const name = username.value
  if (!name) return '请输入用户名'
  if (name.length > 32) return '用户名不能超过 32 个字符'
  if (/[\s\u0000-\u001f/\\]/.test(name)) return '用户名不能包含空白、控制字符或斜杠'
  if (password.value.length < 6) return '密码至少 6 位'
  if (!confirm.value) return '请再次输入密码'
  if (password.value !== confirm.value) return '两次输入的密码不一致'
  return ''
}

async function submit() {
  if (loading.value || lockLeft.value > 0) return
  err.value = validate()
  if (err.value) return
  loading.value = true
  try {
    const r = await post('/auth/register',
      { username: username.value, password: password.value }, { auth: false })
    router.replace({ path: '/login', query: { registered: '1', u: r.created || username.value } })
  } catch (e) {
    if (e.status === 429) {
      const m = /(\d+)\s*秒/.exec(e.message || '')
      startLock(m ? Number(m[1]) : 60)
      err.value = e.message || '注册过于频繁，请稍后再试'
    } else if (e.status === 403) {
      err.value = e.message || '当前未开放自助注册，请联系管理员创建账号'
    } else {
      err.value = e.message || '注册失败，请稍后重试'
    }
  } finally {
    loading.value = false
  }
}
</script>
