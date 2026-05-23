<script setup lang="ts">
import { ref } from 'vue'
import AppNav from './components/AppNav.vue'
import AppSidebar from './components/AppSidebar.vue'
import ToastHost from './components/ToastHost.vue'

const sidebarOpen = ref(false)
const toggle = () => (sidebarOpen.value = !sidebarOpen.value)
const close = () => (sidebarOpen.value = false)
</script>

<template>
  <div class="app-root">
    <AppNav :on-toggle-sidebar="toggle" />
    <div class="sidebar-layout">
      <aside class="sidebar" :class="{ visible: sidebarOpen }">
        <AppSidebar :on-navigate="close" />
      </aside>
      <div class="sidebar-backdrop" :class="{ visible: sidebarOpen }" @click="close"></div>
      <main class="sidebar-content" id="layout-content">
        <router-view v-slot="{ Component }">
          <transition name="page-transition" mode="out-in">
            <component :is="Component" />
          </transition>
        </router-view>
      </main>
    </div>
    <button class="sidebar-toggle" @click="toggle" aria-label="menu">
      <svg viewBox="0 0 24 24" width="20" height="20" fill="none" stroke="currentColor" stroke-width="2"><path d="M3 12h18M3 6h18M3 18h18"/></svg>
    </button>
    <ToastHost />
  </div>
</template>
