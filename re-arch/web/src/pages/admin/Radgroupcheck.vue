<script setup lang="ts">
import { useI18n } from 'vue-i18n'
import CrudTable, { type Column, type Field } from '../../components/CrudTable.vue'
const { t } = useI18n()
const columns: Column[] = [
  { key: 'id', label: 'ID' },
  { key: 'groupname', label: t('fields.groupname') },
  { key: 'attribute', label: t('fields.attribute') },
  { key: 'op', label: t('fields.op') },
  { key: 'value', label: t('fields.value'), mono: true },
]
const fields: Field[] = [
  { key: 'groupname', label: t('fields.groupname') },
  { key: 'attribute', label: t('fields.attribute') },
  { key: 'op', label: t('fields.op'), type: 'op' },
  { key: 'value', label: t('fields.value') },
]
</script>
<template>
  <CrudTable :title="t('nav.radgroupcheck')" resource="/api/admin/radgroupcheck" :columns="columns" :fields="fields" />
</template>
