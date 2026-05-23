<script setup lang="ts">
import { computed } from 'vue'
import { useI18n } from 'vue-i18n'

const props = defineProps<{ page: number; pageSize: number; total: number }>()
const emit = defineEmits<{ 'update:page': [n: number] }>()
const { t } = useI18n()

const pages = computed(() => Math.max(1, Math.ceil(props.total / props.pageSize)))

function go(n: number) {
  if (n >= 1 && n <= pages.value) emit('update:page', n)
}
</script>

<template>
  <div class="pagination">
    <span class="pagination-info">{{ t('common.total') }} {{ total }} · {{ page }} / {{ pages }}</span>
    <div class="pagination-controls">
      <button class="page-btn" :disabled="page <= 1" @click="go(page - 1)">‹</button>
      <button class="page-btn active">{{ page }}</button>
      <button class="page-btn" :disabled="page >= pages" @click="go(page + 1)">›</button>
    </div>
  </div>
</template>
