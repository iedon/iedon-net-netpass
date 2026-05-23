<script setup lang="ts">
import { useI18n } from 'vue-i18n'
import CrudTable, { type Column, type Field } from '../../components/CrudTable.vue'
const { t } = useI18n()
const columns: Column[] = [
  { key: 'id', label: 'ID' },
  { key: 'username', label: t('fields.username') },
  { key: 'groupname', label: t('fields.groupname') },
  { key: 'priority', label: t('fields.priority') },
]
const fields: Field[] = [
  { key: 'username', label: t('fields.username') },
  { key: 'groupname', label: t('fields.groupname') },
  { key: 'priority', label: t('fields.priority'), type: 'number' },
]
</script>
<template>
  <CrudTable :title="t('nav.radusergroup')" resource="/api/admin/radusergroup" :columns="columns" :fields="fields" />
</template>
