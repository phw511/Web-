<template>
  <div class="page">
    <div class="card">
      <h3>全局指标</h3>
      <p v-if="err" style="color:#dc2626">{{ err }}</p>
      <div class="kpis">
        <div class="kpi"><span class="n">{{ m.CONFIRMED }}</span><span class="l">已确认</span></div>
        <div class="kpi"><span class="n">{{ m.SUSPECTED }}</span><span class="l">疑似</span></div>
        <div class="kpi"><span class="n">{{ m.INCONCLUSIVE }}</span><span class="l">证据不足</span></div>
        <div class="kpi"><span class="n">{{ m.PENDING }}</span><span class="l">待定</span></div>
      </div>
      <div class="kpis second">
        <div class="kpi"><span class="n">{{ shown(m.TP) }}</span><span class="l">TP（真值集）</span></div>
        <div class="kpi"><span class="n">{{ shown(m.FP) }}</span><span class="l">FP（真值集）</span></div>
        <div class="kpi"><span class="n">{{ shown(m.FN) }}</span><span class="l">FN（真值集）</span></div>
        <div class="kpi"><span class="n">{{ shown(m.TN) }}</span><span class="l">TN（真值集）</span></div>
      </div>
      <p class="hint">
        TP/FP/FN/TN 只能由真值集评测得出：跑过评测才有数字，否则显示「—」。
        没有真值集时，平台自己的结论只会给出「已确认 / 疑似 / 证据不足 / 待定」，
        不会把"我们确认了几条"当成检出率（那等于自证）。
      </p>
    </div>

    <div class="card">
      <h3>真值集口径</h3>
      <div class="two">
        <div class="gauge">
          <div class="g-label">精确率 P = TP/(TP+FP)</div>
          <div class="g-value">{{ ratio(m.PRECISION) }}</div>
        </div>
        <div class="gauge">
          <div class="g-label">召回率 R = TP/(TP+FN)</div>
          <div class="g-value">{{ ratio(m.RECALL) }}</div>
        </div>
      </div>
      <p class="hint">只报召回率不报精确率会被误读为"全都抓到了"，因此两者必须同时给出。</p>
    </div>

    <div class="card">
      <h3>严重度分布</h3>
      <p v-if="!severityTotal" class="hint">还没有结论数据。</p>
      <div v-else class="donut-wrap">
        <svg viewBox="0 0 160 160" class="donut">
          <circle cx="80" cy="80" r="60" fill="none" stroke="#e5e7eb" stroke-width="24" />
          <circle v-for="seg in severityDonut" :key="seg.severity" cx="80" cy="80" r="60"
            fill="none" :stroke="seg.color" stroke-width="24"
            :stroke-dasharray="`${seg.len} ${CIRC - seg.len}`"
            :stroke-dashoffset="-seg.offset"
            transform="rotate(-90 80 80)" />
          <text x="80" y="76" text-anchor="middle" class="d-total">{{ severityTotal }}</text>
          <text x="80" y="96" text-anchor="middle" class="d-label">条发现</text>
        </svg>
        <ul class="legend">
          <li v-for="seg in severityDonut" :key="seg.severity">
            <i :style="{ background: seg.color }"></i>{{ LABEL[seg.severity] }}：{{ seg.n }}
          </li>
        </ul>
      </div>
      <p class="hint">
        严重度由漏洞类型决定（命令执行/模板注入/反序列化为严重，注入类为高，
        XSS/CORS/配置泄露为中，开放重定向为低），与结论状态解耦：未被验证成功的
        SQL 注入依然是个高严重度风险。
      </p>
    </div>

    <div class="card">
      <h3>按漏洞类型分布</h3>
      <p v-if="!types.length" class="hint">还没有结论数据。</p>
      <svg v-else :viewBox="`0 0 560 ${types.length * 44 + 16}`" class="chart">
        <g v-for="(t, i) in types" :key="t.vuln_type" :transform="`translate(0, ${i * 44 + 8})`">
          <text x="0" y="18" class="tick">{{ t.label }}</text>
          <rect x="108" :y="4" :width="t.width" height="18" :fill="t.color" rx="3" />
          <text :x="108 + t.width + 8" y="18" class="num">{{ t.total }}</text>
          <text x="108" y="34" class="sub">
            {{ t.detail }}
          </text>
        </g>
      </svg>
    </div>

    <div class="card">
      <h3>结论状态占比</h3>
      <div class="donut-wrap">
        <svg viewBox="0 0 160 160" class="donut">
          <circle cx="80" cy="80" r="60" fill="none" stroke="#e5e7eb" stroke-width="24" />
          <circle v-for="seg in donut" :key="seg.state" cx="80" cy="80" r="60"
            fill="none" :stroke="seg.color" stroke-width="24"
            :stroke-dasharray="`${seg.len} ${CIRC - seg.len}`"
            :stroke-dashoffset="-seg.offset"
            transform="rotate(-90 80 80)" />
          <text x="80" y="76" text-anchor="middle" class="d-total">{{ totalStates }}</text>
          <text x="80" y="96" text-anchor="middle" class="d-label">条结论</text>
        </svg>
        <ul class="legend">
          <li v-for="seg in donut" :key="seg.state">
            <i :style="{ background: seg.color }"></i>{{ STATE_LABEL[seg.state] }}：{{ seg.n }}
          </li>
        </ul>
      </div>
    </div>
  </div>
</template>

<script setup>
import { ref, computed, onMounted } from 'vue'
import { req } from '../api'

const m = ref({ CONFIRMED: 0, SUSPECTED: 0, INCONCLUSIVE: 0, PENDING: 0,
  TP: null, FP: null, FN: null, TN: null, PRECISION: null, RECALL: null,
  by_vuln_type: [], by_severity: [] })
const err = ref('')

const STATE_COLORS = {
  CONFIRMED: '#16a34a', SUSPECTED: '#d97706', INCONCLUSIVE: '#f59e0b',
  PENDING: '#94a3b8', REJECTED: '#dc2626',
}
const STATE_LABEL = {
  CONFIRMED: '已确认', SUSPECTED: '疑似', INCONCLUSIVE: '证据不足',
  PENDING: '待定', REJECTED: '已排除',
}
// 13 类漏洞全覆盖：v1.1.0 只配了 5 种，新增类型全显示灰色，
// 图上看不出区别（D7）。
const TYPE_COLORS = {
  sqli: '#2563eb', xss: '#7c3aed', lfi: '#0891b2', idor: '#db2777',
  config: '#65a30d', ssrf: '#0d9488', cmdi: '#b91c1c', xxe: '#c2410c',
  cors: '#4f46e5', jwt: '#9333ea', redirect: '#0ea5e9', ssti: '#be123c',
  deser: '#7f1d1d',
}
const SEVERITY_COLORS = {
  critical: '#b91c1c', high: '#ea580c', medium: '#eab308', low: '#0ea5e9',
}
const LABEL = { critical: '严重', high: '高', medium: '中', low: '低' }
const CIRC = 2 * Math.PI * 60

function shown(v) { return v === null || v === undefined ? '—' : v }
function ratio(v) { return v === null || v === undefined ? '未度量' : (v * 100).toFixed(1) + '%' }

const types = computed(() => {
  const map = {}
  for (const row of m.value.by_vuln_type || []) {
    const t = (map[row.vuln_type] = map[row.vuln_type] || { total: 0, states: {} })
    t.states[row.state] = (t.states[row.state] || 0) + row.n
    t.total += row.n
  }
  const max = Math.max(1, ...Object.values(map).map((t) => t.total))
  return Object.entries(map).map(([vuln_type, t]) => ({
    vuln_type,
    label: vuln_type.toUpperCase(),
    total: t.total,
    width: Math.round((t.total / max) * 340),
    color: TYPE_COLORS[vuln_type] || '#475569',
    detail: Object.entries(t.states)
      .map(([s, n]) => `${STATE_LABEL[s] || s} ${n}`).join(' · '),
  }))
})

function ring(entries) {
  const total = entries.reduce((sum, s) => sum + s.n, 0) || 1
  let offset = 0
  return entries.map((s) => {
    const len = (s.n / total) * CIRC
    const seg = { ...s, len, offset }
    offset += len
    return seg
  })
}

const donut = computed(() => ring(Object.entries(STATE_COLORS)
  .map(([state, color]) => ({ state, color, n: stateCount(state) }))
  .filter((s) => s.n > 0)))

const severityRows = computed(() => {
  const rows = m.value.by_severity || []
  if (rows.length && typeof rows[0] === 'object') {
    return rows.map((r) => ({ severity: r.severity, n: r.n || 0 }))
  }
  const fallback = m.value.SEVERITY || {}
  return Object.entries(fallback).map(([severity, n]) => ({ severity, n }))
})

const severityDonut = computed(() => ring(severityRows.value
  .filter((r) => r.n > 0)
  .map((r) => ({ severity: r.severity, n: r.n,
    color: SEVERITY_COLORS[r.severity] || '#475569' }))))

const severityTotal = computed(() =>
  severityRows.value.reduce((sum, r) => sum + r.n, 0))

const totalStates = computed(() => donut.value.reduce((sum, s) => sum + s.n, 0))

function stateCount(state) {
  const key = state === 'REJECTED' ? 'REJECTED' : state
  const value = m.value[key]
  return typeof value === 'number' ? value : 0
}

onMounted(async () => {
  try { m.value = await req('/stats') } catch (e) { err.value = e.message }
})
</script>

<style scoped>
.kpis { display: grid; grid-template-columns: repeat(4, 1fr); gap: 10px; }
.kpis.second { margin-top: 10px; }
.kpi { background: #f8fafc; border: 1px solid #e5e7eb; border-radius: 8px;
  padding: 12px; display: flex; flex-direction: column; gap: 4px; }
.kpi .n { font-size: 22px; font-weight: 700; }
.kpi .l { font-size: 12px; color: #6b7280; }
.hint { font-size: 12px; color: #6b7280; margin: 10px 0 0; }
.two { display: flex; gap: 16px; }
.gauge { flex: 1; background: #f8fafc; border: 1px solid #e5e7eb; border-radius: 8px;
  padding: 12px; }
.g-label { font-size: 12px; color: #6b7280; }
.g-value { font-size: 26px; font-weight: 700; margin-top: 4px; }
.chart { width: 100%; max-width: 560px; }
.tick { font-size: 12px; fill: #374151; }
.num { font-size: 12px; fill: #111827; font-weight: 600; }
.sub { font-size: 11px; fill: #9ca3af; }
.donut-wrap { display: flex; align-items: center; gap: 24px; }
.donut { width: 180px; height: 180px; }
.d-total { font-size: 20px; font-weight: 700; fill: #111827; }
.d-label { font-size: 11px; fill: #6b7280; }
.legend { list-style: none; padding: 0; margin: 0; font-size: 13px; }
.legend li { display: flex; align-items: center; gap: 8px; margin-bottom: 6px; }
.legend i { width: 10px; height: 10px; border-radius: 2px; display: inline-block; }
</style>
