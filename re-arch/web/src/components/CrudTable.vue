<script setup lang="ts">
import { ref, reactive, onMounted } from 'vue'
import { useI18n } from 'vue-i18n'
import { api, ApiException, type Meta } from '../api/client'
import { useToast } from '../composables/useToast'
import Modal from './Modal.vue'
import Pagination from './Pagination.vue'

export interface Column {
  key: string
  label: string
  mono?: boolean
}
export interface Field {
  key: string
  label: string
  type?: 'text' | 'number' | 'op'
}

const props = defineProps<{
  title: string
  resource: string // e.g. /api/admin/radcheck
  columns: Column[]
  fields: Field[]
  canCreate?: boolean
}>()

const { t } = useI18n()
const toast = useToast()

type Row = Record<string, any>

const rows = ref<Row[]>([])
const meta = ref<Meta>({ page: 1, pageSize: 20, total: 0 })
const loading = ref(false)
const page = ref(1)

const OPS = ['==', ':=', '+=', '=', '!=', '>', '>=', '<', '<=', '=~', '!~', '=*', '!*']

async function load() {
  loading.value = true
  try {
    const { data, meta: m } = await api.get<Row[]>(`${props.resource}?page=${page.value}&pageSize=${meta.value.pageSize}`)
    rows.value = data || []
    if (m) meta.value = m
  } catch (e) {
    toast.error((e as Error).message)
  } finally {
    loading.value = false
  }
}

onMounted(load)

// --- create / edit modal ---
const showModal = ref(false)
const editingId = ref<number | null>(null)
const form = reactive<Row>({})
const fieldErrors = ref<Record<string, string>>({})

function openCreate() {
  editingId.value = null
  fieldErrors.value = {}
  for (const f of props.fields) form[f.key] = f.type === 'number' ? 0 : f.type === 'op' ? '==' : ''
  showModal.value = true
}

function openEdit(row: Row) {
  editingId.value = row.id
  fieldErrors.value = {}
  for (const f of props.fields) form[f.key] = row[f.key] ?? (f.type === 'number' ? 0 : '')
  showModal.value = true
}

async function submit() {
  const payload: Row = {}
  for (const f of props.fields) {
    payload[f.key] = f.type === 'number' ? Number(form[f.key]) : form[f.key]
  }
  try {
    if (editingId.value === null) {
      await api.post(props.resource, payload)
      toast.success(t('common.create'))
    } else {
      await api.put(`${props.resource}/${editingId.value}`, payload)
      toast.success(t('common.save'))
    }
    showModal.value = false
    await load()
  } catch (e) {
    if (e instanceof ApiException && e.fields) {
      fieldErrors.value = e.fields
    } else {
      toast.error((e as Error).message)
    }
  }
}

async function remove(row: Row) {
  if (!confirm(t('common.confirmDelete'))) return
  try {
    await api.del(`${props.resource}/${row.id}`)
    toast.success(t('common.delete'))
    await load()
  } catch (e) {
    toast.error((e as Error).message)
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
      <h1 class="page-heading" style="margin:0;flex:1">{{ title }}</h1>
      <button class="btn btn-sm btn-secondary" @click="load">{{ t('common.refresh') }}</button>
      <button v-if="canCreate !== false" class="btn btn-sm btn-primary" @click="openCreate">{{ t('common.create') }}</button>
    </div>

    <div class="table-wrap">
      <table class="data-table">
        <thead>
          <tr>
            <th v-for="c in columns" :key="c.key">{{ c.label }}</th>
            <th class="center">{{ t('common.actions') }}</th>
          </tr>
        </thead>
        <tbody>
          <tr v-if="loading"><td :colspan="columns.length + 1" class="center muted">{{ t('common.loading') }}</td></tr>
          <tr v-else-if="rows.length === 0"><td :colspan="columns.length + 1" class="center muted empty-cell">{{ t('common.empty') }}</td></tr>
          <tr v-for="row in rows" :key="row.id">
            <td v-for="c in columns" :key="c.key" :class="{ 'mono-cell': c.mono }">{{ row[c.key] }}</td>
            <td class="center">
              <div class="row-actions" style="justify-content:center">
                <span class="table-link" @click="openEdit(row)">{{ t('common.edit') }}</span>
                <span class="sep">·</span>
                <span class="table-link danger" @click="remove(row)">{{ t('common.delete') }}</span>
              </div>
            </td>
          </tr>
        </tbody>
      </table>
    </div>

    <Pagination :page="meta.page" :page-size="meta.pageSize" :total="meta.total" @update:page="changePage" />

    <Modal v-if="showModal" :title="editingId === null ? t('common.create') : t('common.edit')" @close="showModal = false">
      <div class="modal-form">
        <div v-for="f in fields" :key="f.key" class="form-field">
          <label class="form-label">{{ f.label }}</label>
          <select v-if="f.type === 'op'" v-model="form[f.key]" class="input">
            <option v-for="op in OPS" :key="op" :value="op">{{ op }}</option>
          </select>
          <input v-else-if="f.type === 'number'" v-model.number="form[f.key]" type="number" class="input" />
          <input v-else v-model="form[f.key]" type="text" class="input" />
          <span v-if="fieldErrors[f.key]" class="text-muted" style="color:var(--danger);font-size:.78rem">{{ fieldErrors[f.key] }}</span>
        </div>
      </div>
      <template #footer>
        <button class="btn btn-secondary" @click="showModal = false">{{ t('common.cancel') }}</button>
        <button class="btn btn-primary" @click="submit">{{ t('common.save') }}</button>
      </template>
    </Modal>
  </div>
</template>
