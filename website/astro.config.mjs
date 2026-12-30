import { defineConfig } from 'astro/config';
export default defineConfig({
  site: 'https://www.bootloaders.io',
  output: 'static',
  trailingSlash: 'always',
  server: { host: '0.0.0.0' },
  build: { format: 'directory' },
});
