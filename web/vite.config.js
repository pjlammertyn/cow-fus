import { fileURLToPath } from 'node:url';
import { defineConfig } from 'vitest/config';

const entry = (name) => fileURLToPath(new URL(name, import.meta.url));

export default defineConfig({
  base: '/static/',
  build: {
    outDir: 'dist',
    emptyOutDir: true,
    assetsDir: '',
    rollupOptions: {
      input: {
        login: entry('login.js'),
        app: entry('app.js'),
        retry: entry('retry.js'),
        debug: entry('debug.js'),
        style: entry('style.css'),
      },
      output: {
        entryFileNames: '[name].js',
        chunkFileNames: 'chunks/[name]-[hash].js',
        assetFileNames: '[name][extname]',
      },
    },
  },
  test: {
    environment: 'happy-dom',
  },
});
