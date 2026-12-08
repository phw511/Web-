<template>
  <div class="page">
    <div class="card">
      <h3>证据链回放</h3>
      <input v-model="scanId" placeholder="scan id" />
      <button @click="load">校验</button>
      <p v-if="chain">
        完整性：{{ chain.verified ? '✅ 哈希链校验通过' : '❌ 证据被篡改' }}
        （{{ chain.record_count }} 条记录）
      </p>
      <table v-if="chain"><tr><th>时序</th><th>类型</th><th>哈希</th></tr>
      <tr v-for="t in chain.timeline" :key="t.id">
        <td>{{ t.created_at }}</td><td>{{ t.kind }}</td>
        <td style="font-family:monospace">{{ t.hash.slice(0,16) }}…</td>
      </tr></table>
    </div>

    <div class="card">
      <h3>证据链清单（manifest）</h3>
      <button @click="loadManifest">刷新清单</button>
      <p v-if="err" style="color:#dc2626">{{ err }}</p>
      <template v-if="manifest">
        <p>
          全链校验：{{ manifest.verified ? '✅ 通过' : '❌ 失败' }} ·
          记录数：{{ manifest.record_count }} ·
          运行版本：{{ manifest.app_version }}
        </p>
        <p>
          加密：{{ manifest.protection.encryption_enabled ? '已启用' : '未启用' }}
          （密文记录 {{ manifest.protection.encrypted_records }} 条）·
          签名：{{ manifest.protection.signing_enabled ? '已启用' : '未启用' }}
          （验签 {{ manifest.signatures_valid ? '通过' : '未通过' }}，共
          {{ manifest.signatures.length }} 条）
        </p>
        <p v-if="manifest.protection.decrypt_error" style="color:#b45309">
          解密告警：{{ manifest.protection.decrypt_error }}
        </p>
        <table>
          <tr><th>类型</th><th>扫描</th><th>哈希</th><th>加密</th><th>签名</th></tr>
          <tr v-for="r in manifest.records.slice(-12)" :key="r.id">
            <td>{{ r.kind }}</td><td>{{ r.scan_id }}</td>
            <td style="font-family:monospace">{{ r.hash.slice(0, 12) }}…</td>
            <td>{{ r.encrypted ? '是' : '否' }}</td>
            <td>{{ r.signature ? (r.signature_valid ? '✅ 有效' : '❌ 无效') : '-' }}</td>
          </tr>
        </table>
        <p class="hint">只显示最近 12 条；完整清单见 `verify-evidence` 命令输出。</p>
      </template>
    </div>
  </div>
</template>

<script setup>
import { ref } from 'vue'
import { req } from '../api'
const scanId = ref(''), chain = ref(null), manifest = ref(null), err = ref('')
async function load() {
  err.value = ''
  try { chain.value = await req(`/evidence/${scanId.value}/chain`) }
  catch (e) { err.value = e.message }
}
async function loadManifest() {
  err.value = ''
  try { manifest.value = await req('/evidence/verify') }
  catch (e) { err.value = e.message }
}
</script>

<style scoped>
.hint { font-size: 12px; color: #6b7280; }
</style>
