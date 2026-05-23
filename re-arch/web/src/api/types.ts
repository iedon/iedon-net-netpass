export type Role = 'admin' | 'user'

export interface Me {
  username: string
  displayName: string
  email: string
  groups: string[]
  role: Role
  canWrite: boolean
}

export interface PasswordRules {
  minLength: number
  requireLower: boolean
  requireUpper: boolean
  requireDigit: boolean
  requireSymbol: boolean
}

export interface PasswordInfo {
  password: string
  hasPassword: boolean
  canWrite: boolean
  rules: PasswordRules
}

export interface RadacctView {
  id: number
  username: string
  startTime: string | null
  stopTime: string | null
  sessionTime: number | null
  inputOctets: number
  outputOctets: number
  nasIpAddress: string
  framedIp: string
  framedIpv6: string
  callingMac: string
  calledStation: string
  serviceType: string
  framedProtocol: string
  terminateCause: string
  online: boolean
}

export interface UsageSummary {
  todayInput: number
  todayOutput: number
  monthInput: number
  monthOutput: number
  online: boolean
  onlineCount: number
  recent: RadacctView[]
}

export interface Bucket {
  bucket: string
  inputOctets: number
  outputOctets: number
  sessions: number
}

export interface TopUser {
  username: string
  inputOctets: number
  outputOctets: number
  totalOctets: number
}

export interface DailyTraffic {
  date: string
  inputOctets: number
  outputOctets: number
}

export interface Dashboard {
  totalUsers: number
  totalNas: number
  onlineCount: number
  todayAuth: { total: number; accepted: number; rejected: number }
  topUsers: TopUser[]
  dailyTraffic: DailyTraffic[]
  recentSessions: RadacctView[]
}

export interface SyncStatus {
  startedAt: string
  finishedAt: string
  remoteUsers: number
  localUsers: number
  deleted: number
  skipped: boolean
  status: string
  error?: string
}
