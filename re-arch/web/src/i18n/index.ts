import { createI18n } from 'vue-i18n'

const messages = {
  'en-US': {
    nav: {
      account: 'My Account',
      usage: 'My Usage',
      dashboard: 'Dashboard',
      nas: 'NAS Clients',
      radacct: 'Accounting',
      radcheck: 'Check Rules',
      radreply: 'Reply Rules',
      radgroupcheck: 'Group Check',
      radgroupreply: 'Group Reply',
      radusergroup: 'User Groups',
      sync: 'User Sync',
      logout: 'Sign out',
      admin: 'Administration',
      personal: 'Personal',
    },
    common: {
      save: 'Save', cancel: 'Cancel', create: 'Create', edit: 'Edit', delete: 'Delete',
      confirm: 'Confirm', actions: 'Actions', search: 'Search', loading: 'Loading…',
      empty: 'No records', yes: 'Yes', no: 'No', online: 'Online', offline: 'Offline',
      total: 'Total', page: 'Page', refresh: 'Refresh', confirmDelete: 'Delete this record?',
    },
    account: {
      title: 'Personal Center',
      password: 'Network Password',
      currentPassword: 'Current password',
      newPassword: 'New password',
      emptyToClear: 'Leave empty and save to clear your password.',
      rules: 'At least {min} characters, with upper & lower case and a digit.',
      saved: 'Password updated.',
      cleared: 'Password cleared.',
      readonly: 'Your account is read-only; you can view records but cannot set a password.',
      noPassword: 'No password set.',
    },
    usage: {
      title: 'My Usage', today: 'Today', month: 'This Month',
      upload: 'Upload', download: 'Download', sessions: 'Sessions',
      recent: 'Recent Sessions', trend: 'Traffic Trend',
      granularity: 'Granularity', hour: 'Hourly', day: 'Daily', monthly: 'Monthly',
    },
    dash: {
      title: 'Dashboard', totalUsers: 'Users', totalNas: 'NAS', online: 'Online Now',
      todayAuth: 'Auth Today', accepted: 'Accepted', rejected: 'Rejected',
      topUsers: 'Top Users (30d)', dailyTraffic: 'Daily Traffic (30d)', recent: 'Recent Connections',
    },
    sync: {
      title: 'User Sync', run: 'Run Now', status: 'Status', lastRun: 'Last run',
      remote: 'Remote users', local: 'Local users', deleted: 'Deleted', triggered: 'Sync triggered.',
    },
    fields: {
      username: 'Username', groupname: 'Group', attribute: 'Attribute', op: 'Operator',
      value: 'Value', priority: 'Priority', nasname: 'NAS Name', shortname: 'Short Name',
      type: 'Type', ports: 'Ports', secret: 'Secret', server: 'Server', community: 'Community',
      description: 'Description', startTime: 'Start', stopTime: 'Stop', sessionTime: 'Duration',
      input: 'Upload', output: 'Download', nasIp: 'NAS IP', framedIp: 'IP', mac: 'MAC',
      service: 'Service', protocol: 'Protocol', cause: 'Cause', reply: 'Reply', authDate: 'Date',
    },
  },
  'zh-CN': {
    nav: {
      account: '个人中心', usage: '上网记录', dashboard: '仪表板', nas: 'NAS 客户端',
      radacct: '记账信息', radcheck: '验证规则', radreply: '响应规则', radgroupcheck: '组验证规则',
      radgroupreply: '组响应规则', radusergroup: '用户组绑定', sync: '用户同步', logout: '退出登录',
      admin: '管理', personal: '个人',
    },
    common: {
      save: '保存', cancel: '取消', create: '新建', edit: '编辑', delete: '删除',
      confirm: '确认', actions: '操作', search: '搜索', loading: '加载中…',
      empty: '暂无记录', yes: '是', no: '否', online: '在线', offline: '离线',
      total: '共', page: '页', refresh: '刷新', confirmDelete: '删除这条记录？',
    },
    account: {
      title: '个人中心', password: '上网口令', currentPassword: '当前口令', newPassword: '新口令',
      emptyToClear: '留空并保存即清空口令。', rules: '至少 {min} 位，需含大小写字母和数字。',
      saved: '口令已更新。', cleared: '口令已清空。',
      readonly: '您的账户为只读，可查看记录但无法设置口令。', noPassword: '尚未设置口令。',
    },
    usage: {
      title: '上网记录', today: '今日', month: '本月', upload: '上传', download: '下载',
      sessions: '会话数', recent: '最近会话', trend: '流量趋势',
      granularity: '粒度', hour: '小时', day: '天', monthly: '月',
    },
    dash: {
      title: '仪表板', totalUsers: '用户数', totalNas: 'NAS 数', online: '当前在线',
      todayAuth: '今日认证', accepted: '通过', rejected: '拒绝',
      topUsers: 'Top 用户（30天）', dailyTraffic: '日流量（30天）', recent: '最近连接',
    },
    sync: {
      title: '用户同步', run: '立即同步', status: '状态', lastRun: '上次运行',
      remote: '远端用户', local: '本地用户', deleted: '已删除', triggered: '同步已触发。',
    },
    fields: {
      username: '用户名', groupname: '组', attribute: '属性', op: '操作符', value: '值',
      priority: '优先级', nasname: 'NAS 名称', shortname: '简称', type: '类型', ports: '端口',
      secret: '密钥', server: '服务器', community: '团体名', description: '描述',
      startTime: '开始', stopTime: '结束', sessionTime: '时长', input: '上传', output: '下载',
      nasIp: 'NAS IP', framedIp: 'IP', mac: 'MAC', service: '服务', protocol: '协议',
      cause: '原因', reply: '结果', authDate: '时间',
    },
  },
}

const supported = ['en-US', 'zh-CN', 'zh-TW', 'ja-JP']

function detect(): string {
  const stored = localStorage.getItem('netpass-locale')
  if (stored && supported.includes(stored)) return stored
  const nav = navigator.language
  if (supported.includes(nav)) return nav
  const prefix = nav.split('-')[0]
  const match = supported.find((s) => s.startsWith(prefix))
  return match || 'en-US'
}

export const i18n = createI18n({
  legacy: false,
  locale: detect(),
  fallbackLocale: 'en-US',
  messages,
})

export function setLocale(locale: string) {
  ;(i18n.global.locale as unknown as { value: string }).value = locale
  localStorage.setItem('netpass-locale', locale)
}
