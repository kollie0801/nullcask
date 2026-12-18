import tailwindcss from '@tailwindcss/vite';
import react from '@vitejs/plugin-react';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { defineConfig, type Plugin } from 'vite';
import { VitePWA } from 'vite-plugin-pwa';

const rootDir = path.dirname(fileURLToPath(import.meta.url));

function normalizeBasePath(raw: string): string {
  const trimmed = raw.trim() || '/';
  const withLeading = trimmed.startsWith('/') ? trimmed : `/${trimmed}`;
  return withLeading.endsWith('/') ? withLeading : `${withLeading}/`;
}

/**
 * Removes `'unsafe-inline'` from `style-src` in production builds only,
 * keeping Vite's dev-mode `<style>` injection working under `npm run dev`.
 */
function tightenProductionCsp(): Plugin {
  return {
    name: 'nullcask-tighten-prod-csp',
    apply: 'build',
    transformIndexHtml(html) {
      return html.replace("style-src 'self' 'unsafe-inline'", "style-src 'self'");
    },
  };
}

export default defineConfig(() => {
  const base = normalizeBasePath(process.env.VITE_BASE_PATH || '/');

  return {
    base,
    plugins: [
      react(),
      tailwindcss(),
      tightenProductionCsp(),
      VitePWA({
        registerType: 'prompt',
        includeManifestIcons: false,
        manifest: {
          id: base,
          lang: 'zh-Hant',
          name: 'NullCask',
          short_name: 'NullCask',
          description:
            '本機零知識 AES-256-GCM 加密密碼管理器，支援指紋解鎖、自動上鎖、剪貼簿定時清除與加密備份匯出。',
          theme_color: '#090B10',
          background_color: '#090B10',
          display: 'standalone',
          orientation: 'portrait-primary',
          start_url: base,
          scope: base,
          categories: ['security', 'utilities', 'productivity'],
          icons: [
            {
              src: `${base}pwa-192x192.png`,
              sizes: '192x192',
              type: 'image/png',
              purpose: 'any',
            },
            {
              src: `${base}pwa-512x512.png`,
              sizes: '512x512',
              type: 'image/png',
              purpose: 'any',
            },
            {
              src: `${base}pwa-maskable-512x512.png`,
              sizes: '512x512',
              type: 'image/png',
              purpose: 'maskable',
            },
          ],
        },
        workbox: {
          globPatterns: ['**/*.{js,css,html,ico,png,svg,woff,woff2}'],
          globIgnores: ['og-preview.png'],
        },
        devOptions: {
          enabled: process.env.VITE_PWA_DEV === 'true',
          type: 'module',
        },
      }),
    ],
    build: {
      rolldownOptions: {
        output: {
          codeSplitting: {
            groups: [
              {
                name: 'react-vendor',
                test: /[\\/]node_modules[\\/](react|react-dom|scheduler)[\\/]/,
              },
            ],
          },
        },
      },
    },
    resolve: {
      alias: {
        '@': path.resolve(rootDir, '.'),
      },
    },
  };
});
