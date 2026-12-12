import tailwindcss from '@tailwindcss/vite';
import react from '@vitejs/plugin-react';
import fs from 'fs';
import type { IncomingMessage, ServerResponse } from 'http';
import path from 'path';
import { defineConfig, type Plugin } from 'vite';
import { VitePWA } from 'vite-plugin-pwa';

function virusTotalMiddleware(req: IncomingMessage, res: ServerResponse, next: () => void): void {

  if (!req.url?.startsWith('/api/virustotal') || req.method !== 'POST') {
    next();
    return;
  }

  let body = '';
  let size = 0;
  req.on('data', (chunk: Buffer) => {
    size += chunk.length;
    if (size > 4096) {
      res.statusCode = 413;
      res.end(JSON.stringify({ ok: false, status: 413, error: 'Payload quá lớn.' }));
      req.destroy();
      return;
    }
    body += chunk.toString('utf8');
  });

  req.on('end', async () => {
    res.setHeader('Content-Type', 'application/json; charset=utf-8');
    try {
      const parsed = JSON.parse(body || '{}') as { sha256?: unknown; apiKey?: unknown };
      const sha256 = typeof parsed.sha256 === 'string' ? parsed.sha256.trim().toLowerCase() : '';
      const apiKey = typeof parsed.apiKey === 'string' ? parsed.apiKey.trim() : '';

      if (!/^[a-f0-9]{64}$/.test(sha256) || !apiKey || apiKey.length > 256) {
        res.statusCode = 400;
        res.end(JSON.stringify({ ok: false, status: 400, malicious: 0, suspicious: 0, undetected: 0, harmless: 0, total: 0, error: 'SHA-256 hoặc API key không hợp lệ.' }));
        return;
      }

      const vtRes = await fetch(`https://www.virustotal.com/api/v3/files/${sha256}`, {
        method: 'GET',
        headers: {
          'x-apikey': apiKey,
          Accept: 'application/json',
        },
      });

      if (vtRes.status === 404) {
        res.statusCode = 200;
        res.end(JSON.stringify({ ok: true, status: 404, malicious: 0, suspicious: 0, undetected: 0, harmless: 0, total: 0, error: 'Chưa có mẫu này trên VirusTotal (404).' }));
        return;
      }

      if (!vtRes.ok) {
        res.statusCode = 200;
        res.end(JSON.stringify({
          ok: false,
          status: vtRes.status,
          malicious: 0,
          suspicious: 0,
          undetected: 0,
          harmless: 0,
          total: 0,
          error: vtRes.status === 401 ? 'Khóa VirusTotal API không hợp lệ (401).' : vtRes.status === 429 ? 'Vượt giới hạn tốc độ VirusTotal (429).' : `VirusTotal trả mã lỗi ${vtRes.status}.`,
        }));
        return;
      }

      const json = (await vtRes.json()) as { data?: { attributes?: { last_analysis_stats?: Record<string, number> } } };
      const stats = json?.data?.attributes?.last_analysis_stats || {};
      const malicious = Number(stats.malicious || 0);
      const suspicious = Number(stats.suspicious || 0);
      const undetected = Number(stats.undetected || 0);
      const harmless = Number(stats.harmless || 0);
      const total = malicious + suspicious + undetected + harmless;

      res.statusCode = 200;
      res.end(JSON.stringify({ ok: true, status: 200, malicious, suspicious, undetected, harmless, total }));
    } catch {
      res.statusCode = 500;
      res.end(JSON.stringify({ ok: false, status: 500, malicious: 0, suspicious: 0, undetected: 0, harmless: 0, total: 0, error: 'Không thể kết nối tới VirusTotal API.' }));
    }
  });
}

function virusTotalApiPlugin(): Plugin {
  return {
    name: 'ducanh-virustotal-proxy',
    configureServer(server) {
      server.middlewares.use(virusTotalMiddleware);
    },
    configurePreviewServer(server) {
      server.middlewares.use(virusTotalMiddleware);
    },
  };
}

export default defineConfig(() => {
  return {
    base: './',
    plugins: [
      react(),
      tailwindcss(),
      virusTotalApiPlugin(),
      VitePWA({
        registerType: 'autoUpdate',
        includeAssets: ['brand-logo.png', 'DucAnhSuperZip.ico', 'apple-touch-icon.png', 'pwa-192x192.png', 'pwa-512x512.png', 'pwa-maskable-512x512.png'],
        manifest: {
          id: './',
          name: 'Đức Anh SuperZip — Nén & Giải nén dữ liệu',
          short_name: 'SuperZip',
          description: 'Phần mềm nén & giải nén dữ liệu Đức Anh SuperZip. Tác giả: Nguyễn Đức Anh · 098.232.9393.',
          theme_color: '#0f172a',
          background_color: '#ffffff',
          display: 'standalone',
          start_url: './',
          scope: './',
          icons: [
            {
              src: 'pwa-192x192.png',
              sizes: '192x192',
              type: 'image/png',
              purpose: 'any',
            },
            {
              src: 'pwa-512x512.png',
              sizes: '512x512',
              type: 'image/png',
              purpose: 'any',
            },
            {
              src: 'pwa-maskable-512x512.png',
              sizes: '512x512',
              type: 'image/png',
              purpose: 'maskable',
            },
          ],
        },
        workbox: {
          globPatterns: ['**/*.{js,css,html,ico,png,svg,wasm,woff,woff2}'],
          maximumFileSizeToCacheInBytes: 6 * 1024 * 1024,
        },
        devOptions: {
          enabled: true,
          type: 'module',
        },
      }),
      // Copies src/assets into dist/ so root-relative URLs like
      // "/src/assets/images/..." (e.g. generate_image output) still resolve
      // in production builds. Do not remove.
      {
        name: 'copy-unbundled-src-assets',
        apply: 'build',
        closeBundle(error?: Error): void {
          if (error) {
            return;
          }
          const distDir = path.resolve(__dirname, 'dist');
          const srcAssets = path.resolve(__dirname, 'src/assets');
          const distAssets = path.resolve(distDir, 'src/assets');
          if (fs.existsSync(distDir) && fs.existsSync(srcAssets)) {
            fs.cpSync(srcAssets, distAssets, { recursive: true, force: true });
          }
        },
      },
    ],
    resolve: {
      alias: {
        '@': path.resolve(__dirname, '.'),
      },
    },
    server: {
      host: '0.0.0.0',
      port: 3000,
      allowedHosts: true as const,
      // HMR is disabled in AI Studio via DISABLE_HMR env var.
      // Do not modify—file watching is disabled to prevent flickering during agent edits.
      hmr: process.env.DISABLE_HMR !== 'true',
      // Disable file watching when DISABLE_HMR is true to save CPU during agent edits.
      watch: process.env.DISABLE_HMR === 'true' ? null : {},
    },
  };
});
