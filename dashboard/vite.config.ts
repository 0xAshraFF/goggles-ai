import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'
import tailwindcss from '@tailwindcss/vite'

const API = 'http://localhost:8000'

export default defineConfig({
  plugins: [react(), tailwindcss()],
  server: {
    port: 5173,
    proxy: {
      '/scan': API,
      '/history': API,
      '/stats': API,
      '/health': API,
      '/docs': API,
      '/redoc': API,
      '/openapi.json': API,
      '/ws': { target: 'ws://localhost:8000', ws: true },
    },
  },
})
