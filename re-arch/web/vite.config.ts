import { defineConfig } from 'vite'
import vue from '@vitejs/plugin-vue'

// SPA build. Output to dist/ which the Go binary embeds. During dev, proxy
// /api and /auth to the Go server on :8080.
export default defineConfig({
  plugins: [vue()],
  server: {
    port: 5173,
    proxy: {
      '/api': { target: 'http://127.0.0.1:8080', changeOrigin: false },
      '/auth': { target: 'http://127.0.0.1:8080', changeOrigin: false },
    },
  },
  build: {
    outDir: 'dist',
    emptyOutDir: true,
    chunkSizeWarningLimit: 1500,
  },
})
