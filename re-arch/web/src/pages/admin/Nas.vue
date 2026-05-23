<script setup lang="ts">
import { useI18n } from 'vue-i18n'
import CrudTable, { type Column, type Field } from '../../components/CrudTable.vue'
const { t } = useI18n()
const columns: Column[] = [
  { key: 'id', label: 'ID' },
  { key: 'nasname', label: t('fields.nasname'), mono: true },
  { key: 'shortname', label: t('fields.shortname') },
  { key: 'type', label: t('fields.type') },
  { key: 'ports', label: t('fields.ports') },
  { key: 'server', label: t('fields.server') },
  { key: 'description', label: t('fields.description') },
]
const fields: Field[] = [
  { key: 'nasname', label: t('fields.nasname') },
  { key: 'shortname', label: t('fields.shortname') },
  { key: 'type', label: t('fields.type') },
  { key: 'ports', label: t('fields.ports'), type: 'number' },
  { key: 'secret', label: t('fields.secret') },
  { key: 'server', label: t('fields.server') },
  { key: 'community', label: t('fields.community') },
  { key: 'description', label: t('fields.description') },
]
</script>
<template>
  <CrudTable :title="t('nav.nas')" resource="/api/admin/nas" :columns="columns" :fields="fields" />
</template>
