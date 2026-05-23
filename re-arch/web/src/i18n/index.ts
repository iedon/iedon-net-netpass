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
      username: '用户名', groupname: '组', attribute: '属性', op: '操作符', value: '値',
      priority: '优先级', nasname: 'NAS 名称', shortname: '简称', type: '类型', ports: '端口',
      secret: '密鑰', server: '服务器', community: '团体名', description: '描述',
      startTime: '开始', stopTime: '结束', sessionTime: '时长', input: '上传', output: '下载',
      nasIp: 'NAS IP', framedIp: 'IP', mac: 'MAC', service: '服务', protocol: '协议',
      cause: '原因', reply: '结果', authDate: '时间',
    },
  },
  'zh-TW': {
    nav: {
      account: '個人中心', usage: '上網記錄', dashboard: '儀表板', nas: 'NAS 客戶端',
      radacct: '計費資訊', radcheck: '驗證規則', radreply: '回應規則', radgroupcheck: '群組驗證規則',
      radgroupreply: '群組回應規則', radusergroup: '用戶群組綁定', sync: '用戶同步', logout: '登出',
      admin: '管理', personal: '個人',
    },
    common: {
      save: '儲存', cancel: '取消', create: '新增', edit: '編輯', delete: '刪除',
      confirm: '確認', actions: '操作', search: '搜尋', loading: '載入中…',
      empty: '暫無記錄', yes: '是', no: '否', online: '線上', offline: '離線',
      total: '共', page: '頁', refresh: '重新整理', confirmDelete: '刪除這筆記錄？',
    },
    account: {
      title: '個人中心', password: '上網密碼', currentPassword: '目前密碼', newPassword: '新密碼',
      emptyToClear: '留空並儲存即清除密碼。', rules: '至少 {min} 位，需含大小寫字母和數字。',
      saved: '密碼已更新。', cleared: '密碼已清除。',
      readonly: '您的帳號為唯讀，可查看記錄但無法設定密碼。', noPassword: '尚未設定密碼。',
    },
    usage: {
      title: '上網記錄', today: '今日', month: '本月', upload: '上傳', download: '下載',
      sessions: '連線數', recent: '最近連線', trend: '流量趨勢',
      granularity: '粒度', hour: '小時', day: '天', monthly: '月',
    },
    dash: {
      title: '儀表板', totalUsers: '用戶數', totalNas: 'NAS 數', online: '目前上線',
      todayAuth: '今日認證', accepted: '通過', rejected: '拒絕',
      topUsers: 'Top 用戶（30天）', dailyTraffic: '日流量（30天）', recent: '最近連線',
    },
    sync: {
      title: '用戶同步', run: '立即同步', status: '狀態', lastRun: '上次執行',
      remote: '遠端用戶', local: '本地用戶', deleted: '已刪除', triggered: '同步已觸發。',
    },
    fields: {
      username: '用戶名', groupname: '群組', attribute: '屬性', op: '連算子', value: '値',
      priority: '優先級', nasname: 'NAS 名稱', shortname: '簡稱', type: '類型', ports: '連接埠',
      secret: '金鑰', server: '伺服器', community: '社群名稱', description: '描述',
      startTime: '開始', stopTime: '結束', sessionTime: '時長', input: '上傳', output: '下載',
      nasIp: 'NAS IP', framedIp: 'IP', mac: 'MAC', service: '服務', protocol: '協定',
      cause: '原因', reply: '結果', authDate: '時間',
    },
  },
  'ja-JP': {
    nav: {
      account: 'マイアカウント', usage: '利用記録', dashboard: 'ダッシュボード', nas: 'NAS クライアント',
      radacct: 'アカウンティング', radcheck: '認証ルール', radreply: '応答ルール',
      radgroupcheck: 'グループ認証', radgroupreply: 'グループ応答', radusergroup: 'ユーザーグループ',
      sync: 'ユーザー同期', logout: 'サインアウト', admin: '管理', personal: '個人',
    },
    common: {
      save: '保存', cancel: 'キャンセル', create: '作成', edit: '編集', delete: '削除',
      confirm: '確認', actions: '操作', search: '検索', loading: '読み込み中…',
      empty: 'データなし', yes: 'はい', no: 'いいえ', online: 'オンライン', offline: 'オフライン',
      total: '合計', page: 'ページ', refresh: '更新', confirmDelete: 'このレコードを削除しますか？',
    },
    account: {
      title: 'マイアカウント', password: 'ネットワークパスワード', currentPassword: '現在のパスワード',
      newPassword: '新しいパスワード', emptyToClear: '空白のまま保存するとパスワードを削除します。',
      rules: '{min}文字以上、大文字・小文字・数字を含む必要があります。',
      saved: 'パスワードを更新しました。', cleared: 'パスワードを削除しました。',
      readonly: 'このアカウントは読み取り専用です。パスワードを設定できません。',
      noPassword: 'パスワード未設定。',
    },
    usage: {
      title: '利用記録', today: '今日', month: '今月', upload: 'アップロード', download: 'ダウンロード',
      sessions: 'セッション数', recent: '最近のセッション', trend: 'トラフィック推移',
      granularity: '粒度', hour: '時間', day: '日', monthly: '月',
    },
    dash: {
      title: 'ダッシュボード', totalUsers: 'ユーザー数', totalNas: 'NAS 数', online: '現在オンライン',
      todayAuth: '今日の認証', accepted: '承認', rejected: '拒否',
      topUsers: 'Top ユーザー（30日）', dailyTraffic: '日次トラフィック（30日）', recent: '最近の接続',
    },
    sync: {
      title: 'ユーザー同期', run: '今すぐ同期', status: 'ステータス', lastRun: '最終実行',
      remote: 'リモートユーザー', local: 'ローカルユーザー', deleted: '削除済み', triggered: '同期を開始しました。',
    },
    fields: {
      username: 'ユーザー名', groupname: 'グループ', attribute: '属性', op: '演算子', value: '値',
      priority: '優先度', nasname: 'NAS 名', shortname: '略称', type: 'タイプ', ports: 'ポート',
      secret: '秘密鍵', server: 'サーバー', community: 'コミュニティ', description: '説明',
      startTime: '開始', stopTime: '終了', sessionTime: '時間', input: 'アップロード', output: 'ダウンロード',
      nasIp: 'NAS IP', framedIp: 'IP', mac: 'MAC', service: 'サービス', protocol: 'プロトコル',
      cause: '原因', reply: '結果', authDate: '日時',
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

const initialLocale = detect()

export const i18n = createI18n({
  legacy: false,
  locale: initialLocale,
  fallbackLocale: 'en-US',
  messages,
})

document.documentElement.lang = initialLocale

export function setLocale(locale: string) {
  ;(i18n.global.locale as unknown as { value: string }).value = locale
  localStorage.setItem('netpass-locale', locale)
  document.documentElement.lang = locale
}
