import { defineConfig } from 'vite';
import pyodideAssets from 'crypto-lab-hidden-bit/vite-pyodide';
import pythonKit from 'crypto-lab-hidden-bit/vite-python-kit';

export default defineConfig({
  base: '/crypto-lab-oram-vault/',
  plugins: [
    pyodideAssets(),
    pythonKit({
      fileName: 'oram-vault-python-kit.zip',
      prefix: 'oram-vault-python-kit',
    }),
  ],
  worker: {
    format: 'es',
  },
  build: {
    target: 'es2022',
    sourcemap: true,
    rollupOptions: { input: { index: 'index.html' } },
  },
});
