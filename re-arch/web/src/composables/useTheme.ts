import { ref } from 'vue'

type Theme = 'dark' | 'light'

const stored = (localStorage.getItem('netpass-theme') as Theme | null) || 'dark'
const theme = ref<Theme>(stored)

function apply(t: Theme) {
  document.documentElement.setAttribute('data-theme', t)
}
apply(theme.value)

export function useTheme() {
  function toggle() {
    theme.value = theme.value === 'dark' ? 'light' : 'dark'
    localStorage.setItem('netpass-theme', theme.value)
    apply(theme.value)
  }
  return { theme, toggle }
}
