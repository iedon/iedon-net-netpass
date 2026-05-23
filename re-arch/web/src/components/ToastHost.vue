<script setup lang="ts">
import { useToast } from '../composables/useToast'
const { items, dismiss } = useToast()
</script>

<template>
  <div class="toast-container">
    <div v-for="t in items" :key="t.id" :class="['toast', 'toast-' + t.kind]" @click="dismiss(t.id)">
      <div>
        <span v-if="t.title" class="toast-title">{{ t.title }}</span>
        <span class="toast-msg">{{ t.message }}</span>
      </div>
    </div>
  </div>
</template>
