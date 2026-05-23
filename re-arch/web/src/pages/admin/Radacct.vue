<script setup lang="ts">
import { ref, reactive, onMounted } from 'vue'
import { useI18n } from 'vue-i18n'
import { api, type Meta } from '../../api/client'
import type { RadacctView } from '../../api/types'
import { bytes, datetime, duration } from '../../format'
import { useToast } from '../../composables/useToast'
import Pagination from '../../components/Pagination.vue'
import Modal from '../../components/Modal.vue'

const { t } = useI18n()
const toast = useToast()

const rows = ref<RadacctView[]>([])
const meta = ref<Meta>({ page: 1, pageSize: 20, total: 0 })
const page = ref(1)
const loading = ref(false)
const showCreate = ref(false)
const saving = ref(false)

const emptyForm = () => ({
  username: '',
  nasIpAddress: '',
  framedIp: '',
  callingMac: '',
  startTime: '',
  stopTime: '',
  inputOctets: 0,
  outputOctets: 0,
})
const createForm = reactive(emptyForm())

async function load() {
  loading.value = true
  try {
    const { data, meta: m } = await api.get<RadacctView[]>(`/api/admin/radacct?page=${page.value}&pageSize=${meta.value.pageSize}`)
    rows.value = data || []
    if (m) meta.value = m
  } catch (e) {
    toast.error((e as Error).message)
  } finally {
    loading.value = false
  }
}
onMounted(load)

async function remove(row: RadacctView) {
  if (!confirm(t('common.confirmDelete'))) return
  try {
    await api.del(`/api/admin/radacct/${row.id}`)
    toast.success(t('common.delete'))
    await load()
  } catch (e) {
    toast.error((e as Error).message)
  }
}

function openCreate() {
  Object.assign(createForm, emptyForm())
  showCreate.value = true
}

async function submitCreate() {
  saving.value = true
  try {
    await api.post('/api/admin/radacct', { ...createForm })
    toast.success(t('common.create'))
    showCreate.value = false
    await load()
  } catch (e) {
    toast.error((e as Error).message)
  } finally {
    saving.value = false
  }
}

function changePage(n: number) {
  page.value = n
  load()
}
</script>

<template>
  <div>
    <div class="toolbar">
      <h1 class="page-heading" style="margin:0;flex:1">{{ t('nav.radacct') }}</h1>
      <button class="btn btn-sm btn-primary" @click="openCreate">{{ t('common.create') }}</button>
      <button class="btn btn-sm btn-secondary" @click="load">{{ t('common.refresh') }}</button>
    </div>

    <div class="table-wrap">
      <table class="data-table">
        <thead>
          <tr>
            <th>{{ t('fields.username') }}</th>
            <th>{{ t('fields.startTime') }}</th>
            <th>{{ t('fields.stopTime') }}</th>
            <th>{{ t('fields.sessionTime') }}</th>
            <th>{{ t('fields.input') }}</th>
            <th>{{ t('fields.output') }}</th>
            <th>{{ t('fields.nasIp') }}</th>
            <th>{{ t('fields.framedIp') }}</th>
            <th class="center">{{ t('common.actions') }}</th>
          </tr>
        </thead>
        <tbody>
          <tr v-if="loading"><td colspan="9" class="center muted">{{ t('common.loading') }}</td></tr>
          <tr v-else-if="rows.length === 0"><td colspan="9" class="center muted empty-cell">{{ t('common.empty') }}</td></tr>
          <tr v-for="r in rows" :key="r.id" :class="{ 'flag-on': r.online }">
            <td class="mono-cell">{{ r.username }}</td>
            <td class="mono-cell">{{ datetime(r.startTime) }}</td>
            <td class="mono-cell">{{ r.online ? t('common.online') : datetime(r.stopTime) }}</td>
            <td>{{ duration(r.sessionTime) }}</td>
            <td>{{ bytes(r.inputOctets) }}</td>
            <td>{{ bytes(r.outputOctets) }}</td>
            <td class="mono-cell">{{ r.nasIpAddress }}</td>
            <td class="mono-cell">{{ r.framedIp || '—' }}</td>
            <td class="center">
              <span class="table-link danger" @click="remove(r)">{{ t('common.delete') }}</span>
            </td>
          </tr>
        </tbody>
      </table>
    </div>

    <Pagination :page="meta.page" :page-size="meta.pageSize" :total="meta.total" @update:page="changePage" />

    <Modal v-if="showCreate" :title="t('common.create')" @close="showCreate = false">
      <div class="form-grid">
        <label class="form-label">{{ t('fields.username') }}</label>
        <input class="form-input" v-model="createForm.username" />
        <label class="form-label">{{ t('fields.nasIp') }}</label>
        <input class="form-input" v-model="createForm.nasIpAddress" />
        <label class="form-label">{{ t('fields.framedIp') }}</label>
        <input class="form-input" v-model="createForm.framedIp" />
        <label class="form-label">{{ t('fields.mac') }}</label>
        <input class="form-input" v-model="createForm.callingMac" />
        <label class="form-label">{{ t('fields.startTime') }}</label>
        <input class="form-input" type="datetime-local" v-model="createForm.startTime" />
        <label class="form-label">{{ t('fields.stopTime') }}</label>
        <input class="form-input" type="datetime-local" v-model="createForm.stopTime" />
        <label class="form-label">{{ t('fields.input') }}</label>
        <input class="form-input" type="number" min="0" v-model.number="createForm.inputOctets" />
        <label class="form-label">{{ t('fields.output') }}</label>
        <input class="form-input" type="number" min="0" v-model.number="createForm.outputOctets" />
      </div>
      <template #footer>
        <button class="btn btn-secondary" @click="showCreate = false">{{ t('common.cancel') }}</button>
        <button class="btn btn-primary" :disabled="saving" @click="submitCreate">{{ t('common.save') }}</button>
      </template>
    </Modal>
  </div>
</template>
