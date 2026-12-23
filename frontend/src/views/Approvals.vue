<template>
  <div class="page">
    <div class="card">
      <h3>中高危攻击审批单</h3>
      <p v-if="!items.length">暂无待审批（低危函数由 Agent 自动放行并留痕）</p>
      <table v-else><tr><th>目标</th><th>类型</th><th>函数</th><th>风险</th><th>理由</th><th>操作</th></tr>
      <tr v-for="i in items" :key="i.decision_id">
        <td>{{ i.target_url }}</td><td>{{ i.vuln_type }}</td><td>{{ i.function_name }}</td>
        <td>{{ i.risk_level }}</td><td>{{ (i.reason || '').slice(0, 60) }}…</td>
        <td><button @click="decide(i.decision_id, 'approve')">批准执行</button>
            <button style="background:#dc2626" @click="decide(i.decision_id, 'reject')">否决</button></td>
      </tr></table>
      <p v-if="err" style="color:#dc2626">{{ err }}</p>
    </div>

    <!-- 审批人离线造成的堆积：只读快照 + 链内交接证据，不代批 -->
    <div class="card">
      <div class="head">
        <h3>跨轮交接清单（含待审批目标/批次）</h3>
        <div class="tools">
          <button class="small ghost" @click="loadBacklog">刷新</button>
          <button class="small" @click="sealHandoff">写入/更新交接证据</button>
        </div>
      </div>
      <p v-if="backlog">
        待办 {{ backlog.pending_count }} 项（目标/批次 {{ backlog.pending_targets.length }} ·
        攻击决策 {{ backlog.pending_decisions.length }}） ·
        证据链 {{ backlog.evidence_verified ? '✅ 校验通过' : '❌ 校验失败' }} ·
        链头 <code class="mono">{{ short(backlog.chain_head_hash) }}</code>
      </p>
      <p class="hint">下一轮 AI Agent 只能依据本清单与链内 handoff 记录续跑，不得代 approver/signer 审批。</p>
      <p v-if="msg" class="msg" :class="msg.ok ? 'ok' : 'err'">{{ msg.text }}</p>
      <table v-if="backlog && backlog.pending_targets.length">
        <tr><th>待审批目标/批次</th><th>提交人</th><th>所需角色</th><th>授权依据</th></tr>
        <tr v-for="t in backlog.pending_targets" :key="t.target_id">
          <td class="mono">{{ t.url }}<span v-if="t.catalog_batch_id">（{{ t.catalog_batch_id }}）</span></td>
          <td>{{ t.submitted_by }}</td><td>{{ t.required_role }}</td>
          <td>{{ (t.justification || '').slice(0, 60) }}</td>
        </tr>
      </table>
    </div>
  </div>
</template>
<script setup>
import { ref, onMounted } from 'vue'
import { req, post } from '../api'
const items = ref([]), err = ref(''), backlog = ref(null), msg = ref(null)
function short(v) { return v ? String(v).slice(0, 12) + '…' : '-' }
async function load() { items.value = await req('/approvals/pending') }
async function loadBacklog() { backlog.value = await req('/approvals/backlog') }
async function sealHandoff() {
  msg.value = null
  try {
    const r = await post('/approvals/handoff', {})
    msg.value = { ok: true, text: r.sealed ? `已写入交接证据 ${r.evidence_id}` : `堆积未变化，沿用 ${r.evidence_id}` }
    await loadBacklog()
  } catch (e) { msg.value = { ok: false, text: e.message } }
}
async function decide(id, action) {
  err.value = ''
  // 后端要求审批理由非空（谁、何时、为什么放行），前端先挡一次，避免 400 往返
  const reason = (prompt('理由（必填）：') || '').trim()
  if (!reason) { err.value = '审批理由不能为空'; return }
  try {
    await post('/approvals', { decision_id: id, action, reason })
    await load()
    await loadBacklog()
  } catch (e) { err.value = e.message }
}
onMounted(async () => { await load(); await loadBacklog() })
</script>
<style scoped>
.head { display: flex; justify-content: space-between; align-items: center; gap: 12px; flex-wrap: wrap; }
.tools { display: flex; gap: 8px; flex-wrap: wrap; }
.mono { font-family: ui-monospace, monospace; font-size: 12px; }
</style>
