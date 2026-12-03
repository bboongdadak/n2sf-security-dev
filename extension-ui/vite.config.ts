import { defineConfig } from 'vite';
import tailwindcss from '@tailwindcss/vite';

export default defineConfig({
  plugins: [tailwindcss()],
  publicDir: false,
  define: { 'process.env.NODE_ENV': JSON.stringify('production') },
  build: {
    target: 'chrome106',
    license: { fileName: 'THIRD-PARTY-LICENSES.md' },
    outDir: '../extension/src/compiled',
    emptyOutDir: false,
    lib: {
      entry: 'src/popup.tsx',
      formats: ['es'],
      fileName: () => 'popup.js',
      cssFileName: 'popup',
    },
  },
});
