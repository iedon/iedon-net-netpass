import { createRouter, createWebHistory, type RouteRecordRaw } from 'vue-router'
import { loadSession, session } from '../session'

const routes: RouteRecordRaw[] = [
  { path: '/account', component: () => import('../pages/Account.vue') },
  { path: '/usage', component: () => import('../pages/Usage.vue') },
  { path: '/dashboard', component: () => import('../pages/Dashboard.vue'), meta: { admin: true } },
  { path: '/admin/nas', component: () => import('../pages/admin/Nas.vue'), meta: { admin: true } },
  { path: '/admin/radacct', component: () => import('../pages/admin/Radacct.vue'), meta: { admin: true } },
  { path: '/admin/radcheck', component: () => import('../pages/admin/Radcheck.vue'), meta: { admin: true } },
  { path: '/admin/radreply', component: () => import('../pages/admin/Radreply.vue'), meta: { admin: true } },
  { path: '/admin/radgroupcheck', component: () => import('../pages/admin/Radgroupcheck.vue'), meta: { admin: true } },
  { path: '/admin/radgroupreply', component: () => import('../pages/admin/Radgroupreply.vue'), meta: { admin: true } },
  { path: '/admin/radusergroup', component: () => import('../pages/admin/Radusergroup.vue'), meta: { admin: true } },
  { path: '/admin/sync', component: () => import('../pages/admin/Sync.vue'), meta: { admin: true } },
  { path: '/:pathMatch(.*)*', component: () => import('../pages/NotFound.vue') },
]

export const router = createRouter({
  history: createWebHistory(),
  routes,
  scrollBehavior: () => ({ top: 0 }),
})

router.beforeEach(async (to) => {
  try {
    await loadSession()
  } catch {
    return false // api client already redirected to /auth/login on 401
  }
  const me = session.me
  if (!me) return false

  if (to.path === '/') {
    return me.role === 'admin' ? '/dashboard' : '/account'
  }
  if (to.meta.admin && me.role !== 'admin') {
    return '/account'
  }
  return true
})
