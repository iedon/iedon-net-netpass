import { reactive } from 'vue'

export type ToastKind = 'success' | 'error' | 'warning' | 'info'

export interface Toast {
  id: number
  kind: ToastKind
  title?: string
  message: string
}

const state = reactive<{ items: Toast[] }>({ items: [] })
let seq = 0

export function useToast() {
  function push(kind: ToastKind, message: string, title?: string) {
    const id = ++seq
    state.items.push({ id, kind, message, title })
    setTimeout(() => dismiss(id), 4000)
  }
  function dismiss(id: number) {
    const i = state.items.findIndex((t) => t.id === id)
    if (i >= 0) state.items.splice(i, 1)
  }
  return {
    items: state.items,
    dismiss,
    success: (m: string, t?: string) => push('success', m, t),
    error: (m: string, t?: string) => push('error', m, t),
    warning: (m: string, t?: string) => push('warning', m, t),
    info: (m: string, t?: string) => push('info', m, t),
  }
}
