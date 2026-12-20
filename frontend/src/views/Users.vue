<template>
  <div class="page">
    <div class="card">
      <h3>新建用户</h3>
      <form class="row" @submit.prevent="create">
        <input v-model.trim="form.username" placeholder="用户名（≤32 字符，不含空白/斜杠）"
               size="28" :disabled="isBusy" />
        <input v-model="form.password" type="password" placeholder="初始密码（至少 6 位）"
               size="22" autocomplete="new-password" :disabled="isBusy" />
        <select v-model="form.role" :disabled="isBusy">
          <option v-for="r in roles" :key="r" :value="r">{{ roleLabel(r) }}（{{ r }}）</option>
        </select>
        <button type="submit" :disabled="isBusy">
          {{ isBusy && busyAction === 'create' ? '创建中…' : '创建用户' }}
        </button>
      </form>
      <p class="hint">
        新建账号可立即登录；登录页「立即注册」自助创建的账号默认是「提交人」。
        改角色、重置密码、删除都会让该用户已签发的令牌立即失效。
      </p>
    </div>

    <div class="card">
      <h3>用户列表（{{ users.length }}）</h3>
      <p v-if="err" class="msg err" role="alert">{{ err }}</p>
      <p v-if="msg" class="msg ok" role="status">{{ msg }}</p>

      <table>
        <tr><th>用户名</th><th>角色</th><th>创建时间</th><th>操作</th></tr>
        <tr v-for="u in users" :key="u.username">
          <td>
            {{ u.username }}
            <span v-if="u.username === me" class="self-tag">（我）</span>
          </td>
          <td>
            <select v-model="draftRole[u.username]" :disabled="u.username === me || isBusy"
                    :title="u.username === me ? '不能修改自己的角色' : ''">
              <option v-for="r in roles" :key="r" :value="r">{{ roleLabel(r) }}</option>
            </select>
            <button class="small" :disabled="u.username === me || isBusy || draftRole[u.username] === u.role"
                    :title="u.username === me ? '不能修改自己的角色' : ''"
                    @click="changeRole(u)">保存角色</button>
          </td>
          <td>{{ (u.created_at || '').slice(0, 10) }}</td>
          <td>
            <button class="small" :disabled="isBusy" @click="openReset(u)">重置密码</button>
            <button class="small danger" :disabled="u.username === me || isBusy"
                    :title="u.username === me ? '不能删除自己的账号' : ''"
                    @click="remove(u)">删除</button>
          </td>
        </tr>
        <tr v-if="!users.length">
          <td colspan="4" style="color:#94a3b8">暂无用户</td>
        </tr>
      </table>

      <div v-if="resetTarget" class="reset-box">
        <span>为 <b>{{ resetTarget }}</b> 设置新密码：</span>
        <input v-model="resetPw" type="password" placeholder="新密码（至少 6 位）" size="22"
               autocomplete="new-password" :disabled="isBusy"
               @keyup.enter="doReset" />
        <button class="small" :disabled="isBusy" @click="doReset">确认重置</button>
        <button class="small ghost" :disabled="isBusy" @click="cancelReset">取消</button>
      </div>
    </div>
  </div>
</template>
<script setup>
import { computed, onMounted, reactive, ref } from 'vue'
import { useRouter } from 'vue-router'
import { del, get, patch, post } from '../api'
import { clearSession, getUsername, roleLabel } from '../auth'

const ROLE_ORDER = ['submitter', 'approver', 'signer', 'admin']
const roles = ROLE_ORDER
const router = useRouter()
const me = ref(getUsername())

const users = ref([])
const draftRole = reactive({})
const form = ref({ username: '', password: '', role: 'submitter' })
const err = ref('')
const msg = ref('')
const busy = ref(false)
const busyAction = ref('')
const resetTarget = ref('')
const resetPw = ref('')

const isBusy = computed(() => busy.value)

function say(text) { msg.value = text; err.value = '' }
function fail(text) { err.value = text; msg.value = '' }
function userPath(username) { return `/auth/users/${encodeURIComponent(username)}` }

async function load() {
  try {
    const list = await get('/auth/users')
    users.value = list
    // 重建草稿角色：已删除的用户自然清掉，新用户用库里的真实角色
    for (const key of Object.keys(draftRole)) delete draftRole[key]
    for (const u of list) draftRole[u.username] = u.role
  } catch (e) {
    fail(e.message || '加载用户列表失败')
  }
}
onMounted(load)

async function create() {
  err.value = ''
  msg.value = ''
  const username = form.value.username
  if (!username) return fail('请输入用户名')
  if (username.length > 32) return fail('用户名不能超过 32 个字符')
  if (/[\s\u0000-\u001f/\\]/.test(username)) return fail('用户名不能包含空白、控制字符或斜杠')
  if (form.value.password.length < 6) return fail('初始密码至少 6 位')
  busy.value = true
  busyAction.value = 'create'
  const createdRole = form.value.role
  try {
    await post('/auth/users',
      { username, password: form.value.password, role: createdRole })
    form.value = { username: '', password: '', role: 'submitter' }
    say(`已创建用户 ${username}（${roleLabel(createdRole)}）`)
    await load()
  } catch (e) {
    fail(e.message || '创建失败')
  } finally {
    busy.value = false
    busyAction.value = ''
  }
}

async function changeRole(u) {
  const role = draftRole[u.username]
  if (!role || role === u.role) return
  if (!confirm(`确定把 ${u.username} 的角色改为「${roleLabel(role)}」？该用户的登录令牌会立即失效。`)) {
    draftRole[u.username] = u.role
    return
  }
  busy.value = true
  busyAction.value = 'role:' + u.username
  try {
    await patch(userPath(u.username), { role })
    say(`已将 ${u.username} 的角色改为「${roleLabel(role)}」，其旧令牌已失效`)
    await load()
  } catch (e) {
    draftRole[u.username] = u.role
    fail(e.message || '修改角色失败')
  } finally {
    busy.value = false
    busyAction.value = ''
  }
}

function openReset(u) {
  resetTarget.value = u.username
  resetPw.value = ''
  err.value = ''
  msg.value = ''
}

function cancelReset() {
  resetTarget.value = ''
  resetPw.value = ''
}

async function doReset() {
  const target = resetTarget.value
  if (!target || busy.value) return
  if (resetPw.value.length < 6) return fail('新密码至少 6 位')
  busy.value = true
  busyAction.value = 'reset'
  try {
    await post(`${userPath(target)}/reset-password`, { new_password: resetPw.value })
    resetTarget.value = ''
    resetPw.value = ''
    if (target === me.value) {
      // 重置的是自己的密码：当前令牌已失效，清会话回登录页
      clearSession()
      router.replace({ path: '/login', query: { reset: '1' } })
      return
    }
    say(`已重置 ${target} 的密码，其旧令牌已失效，请通知对方用新密码重新登录`)
    await load()
  } catch (e) {
    fail(e.message || '重置密码失败')
  } finally {
    busy.value = false
    busyAction.value = ''
  }
}

async function remove(u) {
  if (u.username === me.value || busy.value) return
  if (!confirm(`确定删除用户 ${u.username}？删除后其令牌立即失效且无法恢复。`)) return
  busy.value = true
  busyAction.value = 'delete:' + u.username
  try {
    await del(userPath(u.username))
    if (resetTarget.value === u.username) cancelReset()
    say(`已删除用户 ${u.username}`)
    await load()
  } catch (e) {
    fail(e.message || '删除失败')
  } finally {
    busy.value = false
    busyAction.value = ''
  }
}
</script>
