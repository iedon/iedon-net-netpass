<script setup lang="ts">
import { ref, onMounted } from 'vue'
import { useI18n } from 'vue-i18n'
import { api, ApiException } from '../api/client'
import type { PasswordInfo } from '../api/types'
import { session } from '../session'
import { useToast } from '../composables/useToast'

const { t } = useI18n()
const toast = useToast()

const info = ref<PasswordInfo | null>(null)
const password = ref('')
const saving = ref(false)
const fieldError = ref('')

async function load() {
  const { data } = await api.get<PasswordInfo>('/api/account/password')
  info.value = data
  password.value = data.password
}
onMounted(load)

async function save() {
  saving.value = true
  fieldError.value = ''
  try {
    await api.put('/api/account/password', { password: password.value })
    toast.success(password.value === '' ? t('account.cleared') : t('account.saved'))
    await load()
  } catch (e) {
    if (e instanceof ApiException && e.fields?.password) fieldError.value = e.fields.password
    else toast.error((e as Error).message)
  } finally {
    saving.value = false
  }
}
</script>

<template>
  <div class="account-wrap">
    <h1 class="page-heading">{{ t('account.title') }}</h1>

    <div class="card account-info" v-if="session.me">
      <div class="account-avatar">{{ (session.me.displayName || session.me.username).charAt(0).toUpperCase() }}</div>
      <div>
        <div class="account-name">{{ session.me.displayName || session.me.username }}</div>
        <div class="account-asn">{{ session.me.email }}</div>
        <div style="margin-top:6px;display:flex;gap:6px;flex-wrap:wrap">
          <span class="badge badge-accent">{{ session.me.role }}</span>
          <span v-for="g in session.me.groups" :key="g" class="badge badge-muted">{{ g }}</span>
        </div>
      </div>
    </div>

    <div class="card form-card" style="margin-top:20px">
      <div class="card-title">{{ t('account.password') }}</div>

      <div v-if="info && !info.canWrite" class="alert alert-error">{{ t('account.readonly') }}</div>

      <div class="field">
        <label>{{ t('account.newPassword') }}</label>
        <input
          v-model="password"
          type="text"
          class="mono-input"
          :disabled="!info?.canWrite"
          :placeholder="info && !info.hasPassword ? t('account.noPassword') : ''"
        />
        <span v-if="fieldError" style="color:var(--danger);font-size:.78rem">{{ fieldError }}</span>
      </div>

      <p class="text-muted" style="font-size:.82rem;margin-bottom:16px">
        {{ info ? t('account.rules', { min: info.rules.minLength }) : '' }}<br />
        {{ t('account.emptyToClear') }}
      </p>

      <button class="btn btn-primary" :disabled="!info?.canWrite || saving" @click="save">{{ t('common.save') }}</button>
    </div>
  </div>
</template>
