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

    <div class="card" v-if="scanId">
      <div class="head">
        <h3>结论（状态机）</h3>
        <div class="tools">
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
  </div>
</template>

<script setup>
import { ref, computed, onMounted } from 'vue'
import { req, post } from '../api'

const targets = ref([]), targetId = ref(''), result = ref(''), scanId = ref('')
const conclusions = ref([]), metrics = ref(null), err = ref('')
const stateFilter = ref(''), sevFilter = ref(''), typeFilter = ref('')
const keyword = ref(''), sortKey = ref('severity'), sortAsc = ref(true)

const STATE_LABEL = {
  CONFIRMED: '已确认', SUSPECTED: '疑似', INCONCLUSIVE: '证据不足',
  PENDING: '待定', REJECTED: '已排除',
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

const allTypes = computed(() =>
  [...new Set(conclusions.value.map((c) => c.vuln_type))].sort())

function shown(v) { return v === null || v === undefined ? '未度量' : v }
function pct(v) { return v === null || v === undefined ? '未度量' : (v * 100).toFixed(1) + '%' }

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

// 清单批次的目标按"一次运行 = 一个样本"执行；样本编号写错会被后端拒绝
// （不允许悄悄退化成一整批，否则漏报就无法归因到具体样本）。
const selectedBatch = computed(() => {
  const t = targets.value.find(x => x.id === targetId.value)
  return !!(t && t.catalog_batch_id)
})
const sampleId = ref('')

async function run() {
  err.value = ''
  try {
    const body = { target_id: targetId.value }
    const one = sampleId.value.trim()
    if (selectedBatch.value && one) body.sample_ids = [one]
    const r = await post('/scans', body)
    result.value = JSON.stringify(r, null, 2)
    scanId.value = r.scan_id
    await refresh()
  } catch (e) { err.value = e.message }
}

async function refresh() {
  conclusions.value = await req('/conclusions?scan_id=' + scanId.value)
  // 指标与报告同源（reporter.summary），避免前端另算一套口径
  const report = await req(`/reports/${scanId.value}?format=json`)
  metrics.value = report.metrics
}

async function sign(id) {
  const note = prompt('签署意见：') || ''
  if (!note.trim()) { err.value = '签署必须填写意见'; return }
  try {
    await post(`/conclusions/${id}/sign`, { note })
    await refresh()
  } catch (e) { err.value = e.message }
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

onMounted(load)
</script>

<style scoped>
.head { display: flex; justify-content: space-between; align-items: center; gap: 12px; flex-wrap: wrap; }
.tools { display: flex; gap: 8px; flex-wrap: wrap; }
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
.b-REJECTED { background: #fee2e2; color: #991b1b; }
.sev { padding: 1px 6px; border-radius: 4px; font-size: 12px; }
.s-critical { background: #fee2e2; color: #7f1d1d; }
.s-high { background: #ffedd5; color: #9a3412; }
.s-medium { background: #fef9c3; color: #854d0e; }
.s-low { background: #e0f2fe; color: #075985; }
</style>
