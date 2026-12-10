<template>
  <div class="page">
    <div class="card">
      <h3>注册授权目标</h3>
      <input v-model="form.url" placeholder="http://target:port" size="40" />
      <input v-model="form.scope_paths" placeholder="范围路径,如 /" size="12" />
      <input v-model="form.params" placeholder="基准参数,如 q=book,id=1" size="24" />
      <input v-model="form.justification" placeholder="授权依据" size="24" />
      <label><input type="checkbox" v-model="form.allow_private" /> 本地靶场(内网地址)</label>
      <div class="row">
        <input v-model="form.headers_a" placeholder="身份A凭证: Cookie=sid=alice" size="36" />
        <input v-model="form.headers_b" placeholder="身份B凭证: Cookie=sid=bob（可空）" size="36" />
      </div>
      <p class="hint">
        越权（IDOR）判定需要两个身份：同时填 A 与 B，才能证明"用户 A 读到了用户 B 的对象"；
        只填 A 时结论最高为「疑似」，不会被确认为已复现。凭证只用于出站请求，列表里不回显。
      </p>
      <button @click="submit">提交</button> <span style="color:#dc2626">{{ err }}</span>
    </div>
    <div class="card">
      <h3>目标列表</h3>
      <table><tr><th>URL</th><th>状态</th><th>身份</th><th>提交人</th><th>有效期至</th><th>操作</th></tr>
      <tr v-for="t in targets" :key="t.id">
        <td>{{ t.url }}</td><td>{{ t.status }}</td>
        <td>
          <span v-if="t.auth_a_configured">A</span>
          <span v-if="t.auth_b_configured"> + B</span>
          <span v-if="!t.auth_a_configured && !t.auth_b_configured">匿名</span>
        </td>
        <td>{{ t.submitted_by }}</td>
        <td>{{ (t.expires_at || '').slice(0, 10) }}</td>
        <td>
          <template v-if="t.status === 'pending' && canApprove">
            <button @click="approve(t)">批准</button>
            <button style="background:#dc2626" @click="reject(t.id)">拒绝</button>
          </template>
          <span v-else-if="t.status === 'pending'" style="color:#94a3b8">等待审批人处理</span>
        </td>
      </tr></table>
    </div>
  </div>
</template>
<script setup>
import { ref, onMounted, computed } from 'vue'
import { req, post } from '../api'
// 只有 approver/admin 才显示审批按钮（后端仍会二次校验，这里只是别让人白点）
const role = computed(() => localStorage.getItem('role'))
const canApprove = computed(() => ['approver', 'admin'].includes(role.value))
const targets = ref([]), err = ref('')
const form = ref({ url: '', scope_paths: '/', params: 'q=book', justification: '',
  allow_private: false, headers_a: '', headers_b: '' })

// "k=v,k=v" / "k=v;k=v" 都接受，返回 {k: v}
function parsePairs(text) {
  const out = {}
  for (const part of (text || '').split(/[,;\n]/)) {
    const idx = part.indexOf('=')
    if (idx <= 0) continue
    const key = part.slice(0, idx).trim()
    const value = part.slice(idx + 1).trim()
    if (key) out[key] = value
  }
  return out
}

async function load() { targets.value = await req('/targets') }

async function submit() {
  err.value = ''
  try {
    await post('/targets', {
      url: form.value.url,
      scope_paths: form.value.scope_paths.split(',').map(s => s.trim()).filter(Boolean),
      base_params: parsePairs(form.value.params),
      justification: form.value.justification,
      allow_private: form.value.allow_private,
      auth_headers_a: parsePairs(form.value.headers_a),
      auth_headers_b: parsePairs(form.value.headers_b),
    })
    load()
  } catch (e) { err.value = e.message }
}

const reason = () => prompt('审批理由：') || ''
async function approve(t) {
  const r = reason()
  if (!r.trim()) { err.value = '审批必须填写理由'; return }
  try {
    // 内网目标必须在审批时一并显式放行，否则后端拒绝（双人审批 + 显式声明）
    await post(`/targets/${t.id}/approve`,
      { reason: r, allow_private: !!t.allow_private })
    load()
  } catch (e) { err.value = e.message }
}
async function reject(id) {
  const r = reason()
  if (!r.trim()) { err.value = '审批必须填写理由'; return }
  try { await post(`/targets/${id}/reject`, { reason: r }); load() } catch (e) { err.value = e.message }
}
onMounted(load)
</script>
<style scoped>
.row { display: flex; gap: 8px; margin: 6px 0; flex-wrap: wrap; }
.hint { font-size: 12px; color: #6b7280; max-width: 720px; }
</style>
