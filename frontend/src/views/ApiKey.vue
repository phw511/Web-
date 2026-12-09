<template>
  <div class="page">
    <div class="card">
      <h3>外部模型接入（API 密钥）</h3>
      <p class="hint">
        默认使用离线规则模型，无需联网；勾选启用并填写下方 OpenAI 兼容接口后，
        决策时才会调用外部模型。外部模型不可用会自动退回规则模型。
      </p>
      <p v-if="isAdmin === false" class="hint" style="color:#dc2626">
        仅管理员可保存与测试接入配置。
      </p>

      <p v-if="msg" :style="{ color: msgOk ? '#16a34a' : '#dc2626' }">{{ msg }}</p>

      <label class="row">
        <input type="checkbox" v-model="form.enabled" />
        启用外部 LLM 模型
      </label>

      <div class="row">
        <span class="label">接入方式</span>
        <select v-model="form.provider">
          <option value="openai">OpenAI 兼容接口</option>
        </select>
      </div>

      <div class="row">
        <span class="label">Base URL</span>
        <input v-model="form.base_url" placeholder="https://api.deepseek.com/v1" />
      </div>

      <div class="row">
        <span class="label">模型</span>
        <input v-model="form.model" placeholder="deepseek-chat" />
      </div>

      <div class="row">
        <span class="label">API Key</span>
        <input v-model="form.api_key" type="password" autocomplete="off"
               :placeholder="cfg.has_key ? '已保存：' + cfg.api_key + '（留空表示不改动）' : 'sk-...'" />
      </div>

      <div class="actions">
        <button :disabled="!isAdmin" @click="save">保存配置</button>
        <button :disabled="!isAdmin" class="ghost" @click="test">测试连接</button>
      </div>
      <p v-if="lastReply" class="hint">模型回复：{{ lastReply }}</p>
    </div>
  </div>
</template>

<script setup>
import { ref, computed, onMounted } from 'vue'
import { req, post } from '../api'

const form = ref({ enabled: false, provider: 'openai', base_url: '', model: '', api_key: '' })
const cfg = ref({ has_key: false, api_key: '' })
const msg = ref('')
const msgOk = ref(false)
const lastReply = ref('')

const role = localStorage.getItem('role') || ''
const isAdmin = computed(() => role === 'admin')

function payload(keepKey) {
  const body = {
    enabled: form.value.enabled,
    provider: form.value.provider,
    base_url: form.value.base_url,
    model: form.value.model,
  }
  const typed = form.value.api_key.trim()
  if (typed) body.api_key = typed
  else if (keepKey) body.api_key = null
  else body.api_key = ''
  return body
}

async function save() {
  msg.value = ''
  try {
    const data = await post('/llm-config', payload(true))
    cfg.value = data
    form.value.api_key = ''
    msgOk.value = true
    msg.value = '配置已保存'
  } catch (e) {
    msgOk.value = false
    msg.value = e.message
  }
}

async function test() {
  msg.value = ''
  lastReply.value = ''
  try {
    const data = await post('/llm-config/test', payload(false))
    if (data.ok) {
      msgOk.value = true
      msg.value = '连接成功'
      lastReply.value = data.reply || ''
    } else {
      msgOk.value = false
      msg.value = data.message || '连接失败'
    }
  } catch (e) {
    msgOk.value = false
    msg.value = e.message
  }
}

onMounted(async () => {
  try {
    const data = await req('/llm-config')
    cfg.value = data
    form.value.enabled = data.enabled
    form.value.provider = data.provider
    form.value.base_url = data.base_url
    form.value.model = data.model
  } catch (e) {
    msg.value = e.message
  }
})
</script>

<style scoped>
.row { display: flex; align-items: center; gap: 10px; margin: 10px 0; }
.label { width: 90px; color: #374151; font-size: 14px; }
.row input, .row select { flex: 1; max-width: 420px; }
.actions { margin-top: 14px; display: flex; gap: 10px; }
.ghost { background: #64748b; }
.hint { font-size: 12px; color: #6b7280; }
</style>
