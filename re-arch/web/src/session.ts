import { reactive } from 'vue'
import { api } from './api/client'
import type { Me } from './api/types'

interface SessionState {
  me: Me | null
  loaded: boolean
}

export const session = reactive<SessionState>({ me: null, loaded: false })

// load fetches /api/me once. On 401 the api client redirects to login.
export async function loadSession(): Promise<Me | null> {
  if (session.loaded) return session.me
  const { data } = await api.get<Me>('/api/me')
  session.me = data
  session.loaded = true
  return data
}

export function isAdmin(): boolean {
  return session.me?.role === 'admin'
}
