<template>
  <div class="page">
    <div class="card">
      <h3>发起扫描</h3>
      <select v-model="targetId">
        <option v-for="t in targets.filter(x => x.status === 'approved')" :key="t.id"
          :value="t.id">{{ t.url }}<span v-if="t.catalog_batch_id">（批次样本）</span></option>
      </select>
      <input v-if="selectedBatch" v-model="sampleId" placeholder="样本编号，如 S001（留空=全部）" size="24" />
      <button @click="run" :disabled="!targetId">执行检测→决策→攻击→复核</button>
      <pre v-if="result">{{ result }}</pre>
      <p v-if="metrics" class="metrics">
        结论：已确认={{ metrics.CONFIRMED }} 疑似={{ metrics.SUSPECTED }}
        证据不足={{ metrics.INCONCLUSIVE }} 待定={{ metrics.PENDING }}
        不验证(agent_reject)={{ metrics.agent_reject ?? 0 }}
        <br />
        真值集口径：TP={{ shown(metrics.TP) }} FP={{ shown(metrics.FP) }}
        FN={{ shown(metrics.FN) }} TN={{ shown(metrics.TN) }}
        精确率={{ pct(metrics.PRECISION) }} 召回率={{ pct(metrics.RECALL) }}
        <span v-if="metrics.benchmark">（真值集：{{ metrics.benchmark }}）</span>
        <span v-else>（未跑真值集评测，TP/FP 为未度量）</span>
      </p>
      <p v-if="err" style="color:#dc2626">{{ err }}</p>
    </div>

    <!-- 刷新后仍有入口恢复任意一次扫描的视图：scanId 落在 URL /scans/:scanId -->
    <div class="card">
      <div class="head">
        <h3>最近扫描</h3>
        <button class="small ghost" @click="loadScans">刷新列表</button>
      </div>
      <p v-if="!scans.length" class="hint">暂无扫描记录。</p>
      <table v-else>
        <tr><th>扫描 ID</th><th>状态</th><th>提交人</th><th>开始</th><th>结束</th><th>操作</th></tr>
        <tr v-for="s in scans" :key="s.id" :class="{ active: s.id === scanId }">
          <td class="mono">{{ s.id }}</td>
          <td>{{ s.status }}</td>
          <td>{{ s.started_by }}</td>
          <td class="mono">{{ fmt(s.started_at) }}</td>
          <td class="mono">{{ fmt(s.finished_at) }}</td>
          <td><button class="small" @click="openScan(s.id)">查看视图</button></td>
        </tr>
      </table>
    </div>

    <div class="card" v-if="scanId">
      <div class="head">
        <h3>结论（状态机） · <span class="mono">{{ scanId }}</span></h3>
        <div class="tools">
          <span class="hint">库内状态：{{ currentScanStatus || '未知' }}</span>
          <span v-if="chain" class="hint">
            证据链：{{ chain.verified ? '✅ 校验通过' : '❌ 失败' }}（{{ chain.record_count }} 条）
          </span>
          <button class="small ghost" @click="refresh()">刷新结论</button>
        </div>
      </div>
      <div class="tools" style="margin-bottom:10px">
        <select v-model="stateFilter">
          <option value="">全部结论</option>
          <option v-for="(label, key) in STATE_LABEL" :key="key" :value="key">{{ label }}</option>
        </select>
        <select v-model="sevFilter">
          <option value="">全部严重度</option>
          <option v-for="(label, key) in SEV_LABEL" :key="key" :value="key">{{ label }}</option>
        </select>
        <select v-model="typeFilter">
          <option value="">全部类型</option>
          <option v-for="t in allTypes" :key="t" :value="t">{{ t }}</option>
        </select>
        <input v-model="keyword" placeholder="按参数/候选过滤" />
      </div>

      <table>
        <tr>
          <th v-for="col in columns" :key="col.key" @click="sortBy(col.key)" class="sortable">
            {{ col.label }}<span v-if="sortKey === col.key">{{ sortAsc ? ' ▲' : ' ▼' }}</span>
          </th>
          <th>签署</th>
        </tr>
        <tr v-for="c in rows" :key="c.id">
          <td class="mono">{{ c.candidate_id }}</td>
          <td>{{ c.vuln_type }}</td>
          <td><span class="sev" :class="'s-' + c.severity">{{ SEV_LABEL[c.severity] || c.severity }}</span></td>
          <td>{{ c.parameter }}</td>
          <td><span class="badge" :class="'b-' + c.state">{{ STATE_LABEL[c.state] || c.state }}</span></td>
          <td>{{ c.evidence_level }}</td>
          <td>{{ c.signed_by || '-' }}</td>
          <td>
            <button v-if="canSign && !c.signed_by && ['CONFIRMED','REJECTED'].includes(c.state) && c.has_attack_evidence"
              @click="sign(c.id)">签署</button>
          </td>
        </tr>
      </table>
      <p v-if="!rows.length" class="hint">当前筛选条件下没有结论。</p>
      <p class="hint">共 {{ rows.length }} / {{ conclusions.length }} 条。仅 CONFIRMED/REJECTED 且执行过验证攻击的结论可签署（后端强制）；疑似、证据不足、未执行攻击验证的结论不显示签署按钮。</p>

      <div class="exports">
        导出：
        <a href="#" @click.prevent="dl('json')">JSON</a> ·
        <a href="#" @click.prevent="dl('md')">MD</a> ·
        <a href="#" @click.prevent="dl('html')">HTML</a>
      </div>
    </div>

    <!-- 审批人离线时的堆积与跨轮交接入口（提交人也可查看与固化证据） -->
    <div class="card">
      <div class="head">
        <h3>本轮待审批堆积与交接清单</h3>
        <div class="tools">
          <button class="small ghost" @click="loadBacklog()">刷新清单</button>
          <button class="small" @click="sealHandoff">写入/更新交接证据</button>
        </div>
      </div>
      <p v-if="backlog" class="metrics">
        待办 {{ backlog.pending_count }} 项（目标/批次 {{ backlog.pending_targets.length }} ·
        攻击决策 {{ backlog.pending_decisions.length }} ·
        中断扫描 {{ (backlog.interrupted_scans || []).length }} ·
        已批未执行 {{ (backlog.approved_unexecuted || []).length }}） ·
        证据链 {{ backlog.evidence_verified ? '✅ 校验通过' : '❌ 校验失败' }}
        <br />
        链头 <span class="mono">{{ short(backlog.chain_head_hash) }}</span> ·
        交接摘要 <span class="mono">{{ short(backlog.handoff_digest) }}</span>
      </p>
      <p class="hint">
        审批人离线时堆积项保留在数据库与证据链中；写入 <code>handoff</code> 证据后，
        下一轮 AI Agent 可依据上轮证据链与续跑清单继续未完成工作，禁止代行审批。
      </p>
      <p v-if="handoffMsg" class="msg" :class="handoffMsg.ok ? 'ok' : 'err'">{{ handoffMsg.text }}</p>
      <p v-if="resumeMsg" class="msg" :class="resumeMsg.ok ? 'ok' : 'err'">{{ resumeMsg.text }}</p>
      <table v-if="backlog && (backlog.interrupted_scans || []).length">
        <tr><th>中断扫描（可续跑）</th><th>状态</th><th>候选进度</th><th>证据锚点</th><th>操作</th></tr>
        <tr v-for="s in backlog.interrupted_scans" :key="s.scan_id">
          <td class="mono">{{ s.scan_id }}</td>
          <td>{{ s.status }}</td>
          <td>{{ s.concluded_count }} / {{ s.candidate_count }}（待审批 {{ s.pending_approval_count }}）</td>
          <td class="mono">{{ short(s.evidence_anchor) }}</td>
          <td><button class="small" @click="resumeScan(s.scan_id)">续跑</button></td>
        </tr>
      </table>
      <table v-if="backlog && (backlog.approved_unexecuted || []).length">
        <tr><th>已批准未执行</th><th>风险</th><th>原审批人</th><th>证据锚点</th><th>操作</th></tr>
        <tr v-for="d in backlog.approved_unexecuted" :key="d.decision_id">
          <td class="mono">{{ d.decision_id }}（{{ d.vuln_type }} / {{ d.function_name }}）</td>
          <td>{{ d.risk_level }}</td><td>{{ d.approved_by }}</td>
          <td class="mono">{{ short(d.evidence_anchor) }}</td>
          <td><button class="small" @click="resumeScan(d.scan_id)">续跑</button></td>
        </tr>
      </table>
      <table v-if="backlog && backlog.pending_targets.length">
        <tr><th>待审批目标/批次</th><th>提交人</th><th>所需角色</th><th>授权依据</th></tr>
        <tr v-for="t in backlog.pending_targets" :key="t.target_id">
          <td class="mono">{{ t.url }}<span v-if="t.catalog_batch_id">（{{ t.catalog_batch_id }}）</span></td>
          <td>{{ t.submitted_by }}</td><td>{{ t.required_role }}</td>
          <td>{{ (t.justification || '').slice(0, 60) }}</td>
        </tr>
      </table>
      <table v-if="backlog && backlog.pending_decisions.length">
        <tr><th>待审批决策</th><th>扫描</th><th>风险</th><th>所需角色</th><th>证据锚点</th></tr>
        <tr v-for="d in backlog.pending_decisions" :key="d.decision_id">
          <td class="mono">{{ d.decision_id }}（{{ d.vuln_type }} / {{ d.function_name }}）</td>
          <td class="mono">{{ d.scan_id }}</td>
          <td>{{ d.risk_level }}</td><td>{{ d.required_role }}</td>
          <td class="mono">{{ short(d.evidence_anchor) }}</td>
        </tr>
      </table>
    </div>
  </div>
</template>

<script setup>
import { ref, computed, onMounted, onUnmounted, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { req, post } from '../api'

const route = useRoute()
const router = useRouter()

const targets = ref([]), scans = ref([]), targetId = ref(''), result = ref('')
const scanId = ref(String(route.params.scanId || ''))
const conclusions = ref([]), metrics = ref(null), chain = ref(null), err = ref('')
const backlog = ref(null), handoffMsg = ref(null), resumeMsg = ref(null)
const stateFilter = ref(String(route.query.state || ''))
const sevFilter = ref(String(route.query.sev || ''))
const typeFilter = ref(String(route.query.type || ''))
const keyword = ref(String(route.query.kw || ''))
const sortKey = ref(String(route.query.sort || 'severity'))
const sortAsc = ref(route.query.asc !== '0')

const STATE_LABEL = {
  CONFIRMED: '已确认', SUSPECTED: '疑似', INCONCLUSIVE: '证据不足',
  PENDING: '待定', REJECTED: '已排除', INCOMPLETE: '未完成',
}
const SEV_LABEL = { critical: '严重', high: '高', medium: '中', low: '低' }
const SEV_RANK = { critical: 0, high: 1, medium: 2, low: 3 }
const STATE_RANK = { CONFIRMED: 0, SUSPECTED: 1, INCONCLUSIVE: 2, PENDING: 3, REJECTED: 4 }

const columns = [
  { key: 'candidate_id', label: '候选' },
  { key: 'vuln_type', label: '类型' },
  { key: 'severity', label: '严重度' },
  { key: 'parameter', label: '参数' },
  { key: 'state', label: '结论' },
  { key: 'evidence_level', label: '证据等级' },
]

const role = computed(() => localStorage.getItem('role'))
const canSign = computed(() => ['signer', 'admin'].includes(role.value))
const currentScanStatus = computed(() =>
  (scans.value.find(s => s.id === scanId.value) || {}).status || '')

const allTypes = computed(() =>
  [...new Set(conclusions.value.map((c) => c.vuln_type))].sort())

function short(v) { return v ? String(v).slice(0, 12) + '…' : '-' }
function fmt(v) { return v ? String(v).replace('T', ' ').slice(0, 19) : '-' }
function shown(v) { return v === null || v === undefined ? '未度量' : v }
function pct(v) { return v === null || v === undefined ? '未度量' : (v * 100).toFixed(1) + '%' }

// 筛选与排序落到 URL query：刷新或分享链接后恢复同一个视图
const viewQuery = computed(() => {
  const q = {}
  if (stateFilter.value) q.state = stateFilter.value
  if (sevFilter.value) q.sev = sevFilter.value
  if (typeFilter.value) q.type = typeFilter.value
  if (keyword.value.trim()) q.kw = keyword.value.trim()
  if (sortKey.value !== 'severity') q.sort = sortKey.value
  if (!sortAsc.value) q.asc = '0'
  return q
})
watch(viewQuery, () => {
  if (JSON.stringify(route.query) !== JSON.stringify(viewQuery.value)) {
    router.replace({ path: route.path, query: viewQuery.value })
  }
})

watch(() => route.params.scanId, (v) => {
  const id = String(v || '')
  if (id && id !== scanId.value) {
    scanId.value = id
    refresh()
  } else if (!id) {
    scanId.value = ''
  }
})

function sortValue(row, key) {
  if (key === 'severity') {
    const rank = SEV_RANK[row.severity]
    return rank === undefined ? 9 : rank
  }
  if (key === 'state') {
    const rank = STATE_RANK[row.state]
    return rank === undefined ? 9 : rank
  }
  return String(row[key] ?? '')
}

const rows = computed(() => {
  const kw = keyword.value.trim().toLowerCase()
  let list = conclusions.value.filter((c) => {
    if (stateFilter.value && c.state !== stateFilter.value) return false
    if (sevFilter.value && c.severity !== sevFilter.value) return false
    if (typeFilter.value && c.vuln_type !== typeFilter.value) return false
    if (kw && !(`${c.parameter} ${c.candidate_id}`.toLowerCase().includes(kw))) return false
    return true
  })
  list = [...list].sort((a, b) => {
    const va = sortValue(a, sortKey.value)
    const vb = sortValue(b, sortKey.value)
    if (va === vb) return 0
    return (va > vb ? 1 : -1) * (sortAsc.value ? 1 : -1)
  })
  return list
})

function sortBy(key) {
  if (sortKey.value === key) sortAsc.value = !sortAsc.value
  else { sortKey.value = key; sortAsc.value = true }
}

async function load() { targets.value = await req('/targets') }
async function loadScans() { scans.value = await req('/scans') }
async function loadBacklog(silent = false) {
  try { backlog.value = await req('/approvals/backlog') }
  catch (e) { if (!silent) err.value = e.message }
}

// 清单批次的目标按"一次运行 = 一个样本"执行；样本编号写错会被后端拒绝
// （不允许悄悄退化成一整批，否则漏报就无法归因到具体样本）。
const selectedBatch = computed(() => {
  const t = targets.value.find(x => x.id === targetId.value)
  return !!(t && t.catalog_batch_id)
})
const sampleId = ref('')

function openScan(id) {
  router.push({ path: '/scans/' + id, query: viewQuery.value })
}

async function run() {
  err.value = ''
  try {
    const body = { target_id: targetId.value }
    const one = sampleId.value.trim()
    if (selectedBatch.value && one) body.sample_ids = [one]
    const r = await post('/scans', body)
    result.value = JSON.stringify(r, null, 2)
    scanId.value = r.scan_id
    await router.replace({ path: '/scans/' + r.scan_id, query: viewQuery.value })
    await loadScans()
    await refresh()
    await loadBacklog()
  } catch (e) { err.value = e.message }
}

// 审批在另一个会话完成后，数据库与后端接口已生效；这里 poll + 切回标签页即刷新，
// 不再出现"页面是旧快照、不刷新看不到"的情况。
async function refresh(silent = false) {
  if (!scanId.value) return
  try {
    const [conRes, report, chainRes] = await Promise.all([
      req('/conclusions?scan_id=' + scanId.value),
      req(`/reports/${scanId.value}?format=json`),
      req(`/evidence/${scanId.value}/chain`),
    ])
    conclusions.value = conRes
    // 指标与报告同源（reporter.summary），避免前端另算一套口径
    metrics.value = report.metrics
    chain.value = chainRes
    await loadScans()
  } catch (e) { if (!silent) err.value = e.message }
}

async function sign(id) {
  const note = prompt('签署意见：') || ''
  if (!note.trim()) { err.value = '签署必须填写意见'; return }
  try {
    await post(`/conclusions/${id}/sign`, { note })
    await refresh()
  } catch (e) { err.value = e.message }
}

async function sealHandoff() {
  handoffMsg.value = null
  try {
    const r = await post('/approvals/handoff', {})
    handoffMsg.value = {
      ok: true,
      text: r.sealed
        ? `已写入交接证据 ${r.evidence_id}（${r.reason}），链头 ${short(r.record_hash)}`
        : `堆积未变化，沿用交接证据 ${r.evidence_id}`,
    }
    await loadBacklog()
  } catch (e) { handoffMsg.value = { ok: false, text: e.message } }
}

// 续跑：新建子扫描（parent_scan_id），旧扫描与证据不变；随后切换到子扫描视图
async function resumeScan(id) {
  resumeMsg.value = null
  try {
    const r = await post(`/scans/${id}/resume`, {})
    scanId.value = r.scan_id
    result.value = JSON.stringify(r, null, 2)
    await router.replace({ path: '/scans/' + r.scan_id, query: viewQuery.value })
    await refresh()
    await loadBacklog()
    resumeMsg.value = {
      ok: true,
      text: `已续跑为 ${r.scan_id}（父扫描 ${id}）：跳过已执行 ${r.resume?.skipped_executed ?? 0} · `
        + `沿用已批准 ${r.resume?.inherited_approved ?? 0} · 新执行 ${r.auto_executed ?? 0}`,
    }
  } catch (e) { resumeMsg.value = { ok: false, text: e.message } }
}

async function dl(fmt) {
  const r = await fetch(`/api/reports/${scanId.value}?format=${fmt}`,
    { headers: { Authorization: 'Bearer ' + localStorage.getItem('token') } })
  if (!r.ok) { err.value = '导出失败：' + r.status; return }
  const a = document.createElement('a')
  a.href = URL.createObjectURL(await r.blob())
  a.download = `report-${scanId.value}.${fmt}`
  a.click()
}

let timer = null
function onFocus() {
  if (document.visibilityState === 'visible') {
    if (scanId.value) refresh(true)
    loadBacklog(true)
  }
}
onMounted(async () => {
  await load()
  if (scanId.value) await refresh()
  await loadBacklog()
  timer = setInterval(onFocus, 5000)
  window.addEventListener('focus', onFocus)
})
onUnmounted(() => {
  if (timer) clearInterval(timer)
  window.removeEventListener('focus', onFocus)
})
</script>

<style scoped>
.head { display: flex; justify-content: space-between; align-items: center; gap: 12px; flex-wrap: wrap; }
.tools { display: flex; gap: 8px; flex-wrap: wrap; align-items: center; }
.tools input, .tools select { padding: 4px 8px; }
.sortable { cursor: pointer; user-select: none; }
.mono { font-family: ui-monospace, monospace; font-size: 12px; }
.metrics { font-size: 13px; line-height: 1.6; }
.hint { font-size: 12px; color: #6b7280; }
.exports { margin-top: 10px; font-size: 13px; }
.badge { padding: 1px 6px; border-radius: 4px; font-size: 12px; background: #e5e7eb; }
.b-CONFIRMED { background: #dcfce7; color: #166534; }
.b-SUSPECTED { background: #fef3c7; color: #92400e; }
.b-INCONCLUSIVE { background: #fed7aa; color: #9a3412; }
.b-INCOMPLETE { background: #e0e7ff; color: #3730a3; }
.b-REJECTED { background: #fee2e2; color: #991b1b; }
.sev { padding: 1px 6px; border-radius: 4px; font-size: 12px; }
.s-critical { background: #fee2e2; color: #7f1d1d; }
.s-high { background: #ffedd5; color: #9a3412; }
.s-medium { background: #fef9c3; color: #854d0e; }
.s-low { background: #e0f2fe; color: #075985; }
tr.active { background: #eff6ff; }
</style>
