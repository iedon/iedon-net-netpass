<script setup lang="ts">
import { ref, computed, onMounted } from 'vue'
import { useI18n } from 'vue-i18n'
import { api } from '../api/client'
import type { UsageSummary, Bucket, RadacctView } from '../api/types'
import { VChart } from '../echarts'
import { bytes, datetime, duration } from '../format'
import { useToast } from '../composables/useToast'

const { t } = useI18n()
const toast = useToast()

const summary = ref<UsageSummary | null>(null)
const buckets = ref<Bucket[]>([])
const granularity = ref<'hour' | 'day' | 'month'>('day')

async function loadSummary() {
  const { data } = await api.get<UsageSummary>('/api/usage/summary')
  summary.value = data
}
async function loadSeries() {
  try {
    const { data } = await api.get<Bucket[]>(`/api/usage/timeseries?granularity=${granularity.value}`)
    buckets.value = data || []
  } catch (e) {
    toast.error((e as Error).message)
  }
}
onMounted(() => {
  loadSummary()
  loadSeries()
})

const chartOption = computed(() => ({
  tooltip: { trigger: 'axis' },
  legend: { data: [t('usage.upload'), t('usage.download')], textStyle: { color: '#9e9890' } },
  grid: { left: 50, right: 20, top: 30, bottom: 30 },
  xAxis: { type: 'category', data: buckets.value.map((b) => b.bucket), axisLabel: { color: '#9e9890' } },
  yAxis: { type: 'value', axisLabel: { color: '#9e9890', formatter: (v: number) => bytes(v) } },
  series: [
    { name: t('usage.upload'), type: 'line', smooth: true, areaStyle: {}, data: buckets.value.map((b) => b.inputOctets) },
    { name: t('usage.download'), type: 'line', smooth: true, areaStyle: {}, data: buckets.value.map((b) => b.outputOctets) },
  ],
}))

const recent = computed<RadacctView[]>(() => summary.value?.recent || [])
</script>

<template>
  <div>
    <h1 class="page-heading">{{ t('usage.title') }}</h1>

    <div class="stats-grid" v-if="summary">
      <div class="stat-card">
        <div class="stat-number">{{ bytes(summary.todayInput + summary.todayOutput) }}</div>
        <div class="stat-label">{{ t('usage.today') }}</div>
      </div>
      <div class="stat-card">
        <div class="stat-number">{{ bytes(summary.monthInput + summary.monthOutput) }}</div>
        <div class="stat-label">{{ t('usage.month') }}</div>
      </div>
      <div class="stat-card">
        <div class="stat-number">{{ summary.online ? t('common.online') : t('common.offline') }}</div>
        <div class="stat-label">{{ summary.onlineCount }} {{ t('usage.sessions') }}</div>
      </div>
    </div>

    <div class="card" style="margin-top:20px">
      <div class="toolbar">
        <div class="card-title" style="flex:1;margin:0">{{ t('usage.trend') }}</div>
        <select v-model="granularity" class="input-sm" style="max-width:140px" @change="loadSeries">
          <option value="hour">{{ t('usage.hour') }}</option>
          <option value="day">{{ t('usage.day') }}</option>
          <option value="month">{{ t('usage.monthly') }}</option>
        </select>
      </div>
      <VChart :option="chartOption" style="height:320px" autoresize />
    </div>

    <div class="card" style="margin-top:20px">
      <div class="card-title">{{ t('usage.recent') }}</div>
      <div class="table-wrap">
        <table class="data-table">
          <thead>
            <tr>
              <th>{{ t('fields.startTime') }}</th>
              <th>{{ t('fields.sessionTime') }}</th>
              <th>{{ t('fields.input') }}</th>
              <th>{{ t('fields.output') }}</th>
              <th>{{ t('fields.framedIp') }}</th>
              <th>{{ t('fields.mac') }}</th>
              <th>{{ t('fields.service') }}</th>
            </tr>
          </thead>
          <tbody>
            <tr v-if="recent.length === 0"><td colspan="7" class="center muted empty-cell">{{ t('common.empty') }}</td></tr>
            <tr v-for="s in recent" :key="s.id">
              <td class="mono-cell">{{ datetime(s.startTime) }}</td>
              <td>{{ duration(s.sessionTime) }}</td>
              <td>{{ bytes(s.inputOctets) }}</td>
              <td>{{ bytes(s.outputOctets) }}</td>
              <td class="mono-cell">{{ s.framedIp || '—' }}</td>
              <td class="mono-cell">{{ s.callingMac || '—' }}</td>
              <td>{{ s.serviceType || '—' }}</td>
            </tr>
          </tbody>
        </table>
      </div>
    </div>
  </div>
</template>
