<script setup lang="ts">
import { ref, computed, onMounted } from 'vue'
import { useI18n } from 'vue-i18n'
import { api } from '../api/client'
import type { Dashboard } from '../api/types'
import { VChart } from '../echarts'
import { bytes, datetime } from '../format'

const { t } = useI18n()
const data = ref<Dashboard | null>(null)

onMounted(async () => {
  const res = await api.get<Dashboard>('/api/admin/dashboard')
  data.value = res.data
})

const trafficOption = computed(() => ({
  tooltip: { trigger: 'axis' },
  legend: { data: [t('usage.upload'), t('usage.download')], textStyle: { color: '#9e9890' } },
  grid: { left: 50, right: 20, top: 30, bottom: 30 },
  xAxis: { type: 'category', data: data.value?.dailyTraffic.map((d) => d.date) || [], axisLabel: { color: '#9e9890' } },
  yAxis: { type: 'value', axisLabel: { color: '#9e9890', formatter: (v: number) => bytes(v) } },
  series: [
    { name: t('usage.upload'), type: 'bar', stack: 'x', data: data.value?.dailyTraffic.map((d) => d.inputOctets) || [] },
    { name: t('usage.download'), type: 'bar', stack: 'x', data: data.value?.dailyTraffic.map((d) => d.outputOctets) || [] },
  ],
}))
</script>

<template>
  <div v-if="data">
    <h1 class="page-heading">{{ t('dash.title') }}</h1>

    <div class="stats-grid">
      <div class="stat-card"><div class="stat-number">{{ data.totalUsers }}</div><div class="stat-label">{{ t('dash.totalUsers') }}</div></div>
      <div class="stat-card"><div class="stat-number">{{ data.totalNas }}</div><div class="stat-label">{{ t('dash.totalNas') }}</div></div>
      <div class="stat-card"><div class="stat-number">{{ data.onlineCount }}</div><div class="stat-label">{{ t('dash.online') }}</div></div>
      <div class="stat-card"><div class="stat-number">{{ data.todayAuth.total }}</div><div class="stat-label">{{ t('dash.todayAuth') }}</div></div>
    </div>

    <div class="card" style="margin-top:20px">
      <div class="card-title">{{ t('dash.dailyTraffic') }}</div>
      <VChart :option="trafficOption" style="height:300px" autoresize />
    </div>

    <div class="grid-3" style="margin-top:20px">
      <div class="card" style="grid-column:span 1">
        <div class="card-title">{{ t('dash.topUsers') }}</div>
        <div class="table-wrap">
          <table class="data-table">
            <thead><tr><th>{{ t('fields.username') }}</th><th>{{ t('common.total') }}</th></tr></thead>
            <tbody>
              <tr v-for="u in data.topUsers" :key="u.username">
                <td class="mono-cell">{{ u.username }}</td><td>{{ bytes(u.totalOctets) }}</td>
              </tr>
            </tbody>
          </table>
        </div>
      </div>
      <div class="card" style="grid-column:span 2">
        <div class="card-title">{{ t('dash.recent') }}</div>
        <div class="table-wrap">
          <table class="data-table">
            <thead><tr><th>{{ t('fields.username') }}</th><th>{{ t('fields.startTime') }}</th><th>{{ t('fields.nasIp') }}</th><th>{{ t('fields.framedIp') }}</th></tr></thead>
            <tbody>
              <tr v-for="s in data.recentSessions" :key="s.id">
                <td class="mono-cell">{{ s.username }}</td>
                <td class="mono-cell">{{ datetime(s.startTime) }}</td>
                <td class="mono-cell">{{ s.nasIpAddress }}</td>
                <td class="mono-cell">{{ s.framedIp || '—' }}</td>
              </tr>
            </tbody>
          </table>
        </div>
      </div>
    </div>
  </div>
</template>
