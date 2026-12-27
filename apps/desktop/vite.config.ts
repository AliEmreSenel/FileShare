import { readFileSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { defineConfig, type Plugin } from 'vite';
import { svelte } from '@sveltejs/vite-plugin-svelte';

const host = process.env.TAURI_DEV_HOST;

/** Tags that make the browser build an installable web app. */
const pwa: Plugin = {
  name: 'fileshare-pwa',
  transformIndexHtml: (html) => ({
    // Unlike the app, a page can be zoomed.
    html: html.replace(', maximum-scale=1.0, user-scalable=no', ''),
    tags: [
      { tag: 'link', attrs: { rel: 'manifest', href: '/manifest.webmanifest' }, injectTo: 'head' },
      { tag: 'link', attrs: { rel: 'icon', type: 'image/png', href: '/icon-192.png' }, injectTo: 'head' },
      { tag: 'link', attrs: { rel: 'apple-touch-icon', href: '/apple-touch-icon.png' }, injectTo: 'head' },
      { tag: 'meta', attrs: { name: 'theme-color', content: '#0a1026' }, injectTo: 'head' },
      { tag: 'meta', attrs: { name: 'apple-mobile-web-app-capable', content: 'yes' }, injectTo: 'head' },
      { tag: 'meta', attrs: { name: 'mobile-web-app-capable', content: 'yes' }, injectTo: 'head' },
      { tag: 'meta', attrs: { name: 'apple-mobile-web-app-status-bar-style', content: 'black-translucent' }, injectTo: 'head' },
    ],
  }),
  // The service worker keeps all files of this version, and forgets others.
  writeBundle: ({ dir }, bundle) => {
    const worker = `${dir}/sw.js`;
    const built = Object.keys(bundle).filter((file) => file !== 'index.html');
    writeFileSync(
      worker,
      readFileSync(worker, 'utf8')
        .replace('VERSION', `${Date.now()}`)
        .replace('BUILT = []', `BUILT = ${JSON.stringify(built.map((file) => `/${file}`))}`),
    );
  },
};

export default defineConfig(({ mode }) => {
  // `vite build --mode web`: the browser build the server embeds.
  const web = mode === 'web';
  return {
    plugins: web ? [svelte(), pwa] : [svelte()],
    clearScreen: false,
    publicDir: web ? 'web-public' : 'public',
    resolve: {
      alias: { $host: fileURLToPath(new URL(web ? 'src/web/page.ts' : 'src/lib/tauri.ts', import.meta.url)) },
    },
    build: web ? { outDir: 'dist-web', emptyOutDir: true, target: 'es2022' } : undefined,
    worker: { format: 'es' },
    server: {
      port: 1420,
      strictPort: true,
      host: host || false,
      // Threads need these. The server sends them as well (fileshare-server).
      headers: web
        ? { 'Cross-Origin-Opener-Policy': 'same-origin', 'Cross-Origin-Embedder-Policy': 'require-corp' }
        : undefined,
      proxy: web ? { '/v2': { target: 'http://localhost:8080', ws: true } } : undefined,
      hmr: host
        ? {
            protocol: 'ws',
            host,
            port: 1421,
          }
        : undefined,
      watch: {
        ignored: ['**/src-tauri/**'],
      },
    },
    test: {
      environment: 'node',
      include: ['src/**/*.test.ts'],
      // Other tests may keep the machine busy.
      testTimeout: 30_000,
    },
  };
});
