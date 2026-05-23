<script setup lang="ts">
import { computed } from 'vue'
import { useI18n } from 'vue-i18n'
import { useRoute } from 'vue-router'
import { session } from '../session'

defineProps<{ onNavigate: () => void }>()

const { t } = useI18n()
const route = useRoute()
const admin = computed(() => session.me?.role === 'admin')

const personalItems = [
  { to: '/account', key: 'account' },
  { to: '/usage', key: 'usage' },
]
const adminItems = [
  { to: '/dashboard', key: 'dashboard' },
  { to: '/admin/nas', key: 'nas' },
  { to: '/admin/radacct', key: 'radacct' },
  { to: '/admin/radcheck', key: 'radcheck' },
  { to: '/admin/radreply', key: 'radreply' },
  { to: '/admin/radgroupcheck', key: 'radgroupcheck' },
  { to: '/admin/radgroupreply', key: 'radgroupreply' },
  { to: '/admin/radusergroup', key: 'radusergroup' },
  { to: '/admin/sync', key: 'sync' },
]
</script>

<template>
  <nav class="sidebar-nav">
    <div class="nav-drawer-category">{{ t('nav.personal') }}</div>
    <router-link
      v-for="item in personalItems"
      :key="item.to"
      :to="item.to"
      class="sidebar-item"
      :class="{ active: route.path === item.to }"
      @click="onNavigate"
    >{{ t('nav.' + item.key) }}</router-link>

    <template v-if="admin">
      <div class="nav-drawer-category">{{ t('nav.admin') }}</div>
      <router-link
        v-for="item in adminItems"
        :key="item.to"
        :to="item.to"
        class="sidebar-item"
        :class="{ active: route.path === item.to }"
        @click="onNavigate"
      >{{ t('nav.' + item.key) }}</router-link>
    </template>
  </nav>
</template>
