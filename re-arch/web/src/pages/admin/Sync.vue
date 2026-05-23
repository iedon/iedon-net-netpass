<script setup lang="ts">
import { ref, onMounted } from 'vue'
import { useI18n } from 'vue-i18n'
import { api } from '../../api/client'
import type { SyncStatus } from '../../api/types'
import { datetime } from '../../format'
import { useToast } from '../../composables/useToast'

const { t } = useI18n()
const toast = useToast()
const status = ref<SyncStatus | null>(null)
const running = ref(false)

async function load() {
  const { data } = await api.get<SyncStatus>('/api/admin/sync/status')
  status.value = data
}
onMounted(load)

async function run() {
  running.value = true
  try {
    await api.post('/api/admin/sync/run')
    toast.success(t('sync.triggered'))
    setTimeout(load, 2000)
  } catch (e) {
    toast.error((e as Error).message)
  } finally {
    running.value = false
  }
}

function badgeClass(s?: string) {
  if (s === 'ok') return 'badge-success'
  if (s === 'error') return 'badge-danger'
  return 'badge-muted'
}
</script>

<template>
  <div class="config-wrap">
    <div class="toolbar">
      <h1 class="page-heading" style="margin:0;flex:1">{{ t('sync.title') }}</h1>
      <button class="btn btn-sm btn-secondary" @click="load">{{ t('common.refresh') }}</button>
      <button class="btn btn-sm btn-primary" :disabled="running" @click="run">{{ t('sync.run') }}</button>
    </div>

    <div class="card config-card">
      <div class="card-title">{{ t('sync.lastRun') }}</div>
      <table class="summary-table" v-if="status">
        <tr><td>{{ t('sync.status') }}</td><td><span class="badge" :class="badgeClass(status.status)">{{ status.status || '—' }}</span></td></tr>
        <tr><td>{{ t('sync.remote') }}</td><td>{{ status.remoteUsers }}</td></tr>
        <tr><td>{{ t('sync.local') }}</td><td>{{ status.localUsers }}</td></tr>
        <tr><td>{{ t('sync.deleted') }}</td><td>{{ status.deleted }}</td></tr>
        <tr><td>Started</td><td>{{ datetime(status.startedAt) }}</td></tr>
        <tr><td>Finished</td><td>{{ datetime(status.finishedAt) }}</td></tr>
        <tr v-if="status.error"><td>Error</td><td style="color:var(--danger)">{{ status.error }}</td></tr>
      </table>
    </div>
  </div>
</template>
