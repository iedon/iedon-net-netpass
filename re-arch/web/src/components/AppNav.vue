<script setup lang="ts">
import { useI18n } from 'vue-i18n'
import { session } from '../session'
import { useTheme } from '../composables/useTheme'
import { setLocale } from '../i18n'

defineProps<{ onToggleSidebar: () => void }>()

const { t, locale } = useI18n()
const { theme, toggle } = useTheme()

const locales = [
  { v: 'en-US', label: 'English' },
  { v: 'zh-CN', label: '简体中文' },
  { v: 'zh-TW', label: '繁體中文' },
  { v: 'ja-JP', label: '日本語' },
]

function onLocale(e: Event) {
  setLocale((e.target as HTMLSelectElement).value)
}
</script>

<template>
  <nav class="nav-bar">
    <div class="nav-inner">
      <button class="nav-toggle" @click="onToggleSidebar"><span></span><span></span><span></span></button>
      <a class="nav-brand" href="/"><span class="brand-name">NetPass</span></a>
      <div class="nav-actions">
        <select class="locale-select" :value="locale" @change="onLocale">
          <option v-for="l in locales" :key="l.v" :value="l.v">{{ l.label }}</option>
        </select>
        <button class="theme-toggle" :title="theme" @click="toggle">
          <svg v-if="theme === 'dark'" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="5"/><path d="M12 1v2M12 21v2M4.2 4.2l1.4 1.4M18.4 18.4l1.4 1.4M1 12h2M21 12h2M4.2 19.8l1.4-1.4M18.4 5.6l1.4-1.4"/></svg>
          <svg v-else viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M21 12.8A9 9 0 1111.2 3 7 7 0 0021 12.8z"/></svg>
        </button>
        <span class="user-chip" v-if="session.me">
          <span class="user-asn">{{ session.me.displayName || session.me.username }}</span>
        </span>
        <a class="btn btn-sm btn-secondary" href="/auth/logout">{{ t('nav.logout') }}</a>
      </div>
    </div>
  </nav>
</template>
