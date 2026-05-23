import dayjs from 'dayjs'

export function bytes(n: number | null | undefined): string {
  const v = Number(n || 0)
  if (v < 1024) return `${v} B`
  const units = ['KB', 'MB', 'GB', 'TB', 'PB']
  let x = v / 1024
  let i = 0
  while (x >= 1024 && i < units.length - 1) {
    x /= 1024
    i++
  }
  return `${x.toFixed(2)} ${units[i]}`
}

export function datetime(s: string | null | undefined): string {
  if (!s) return '—'
  return dayjs(s).format('YYYY-MM-DD HH:mm:ss')
}

export function duration(sec: number | null | undefined): string {
  const s = Number(sec || 0)
  if (s <= 0) return '—'
  const h = Math.floor(s / 3600)
  const m = Math.floor((s % 3600) / 60)
  const ss = s % 60
  if (h > 0) return `${h}h ${m}m`
  if (m > 0) return `${m}m ${ss}s`
  return `${ss}s`
}
