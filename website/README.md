# Bootloaders.io — Astro site

Static Astro site inspired by LOLDrivers. It builds from repository YAML plus the pinned normalized upstream revocations snapshot. No runtime database or third-party requests are needed.

## Local preview

Use Node 24 (minimum 22.19) and npm:

```sh
npm ci --prefix website
npm run build --prefix website
npm run verify:build --prefix website
npm run preview --prefix website -- --host 127.0.0.1
```

The build preserves `/bootloaders/<UUID>/`, the full no-JavaScript directory, catalog search, `/api/bootloaders.json`, `/api/bootloaders.csv` and legacy `drivers` aliases. It also emits a compact search index, separately typed raw and PE SHA-256 text feeds, and certificate/SVN provenance. Unknown hash fields are null (JSON) or empty (CSV). Legacy command fields retain their keys but do not republish execution instructions. No binary artifacts are copied into the site. The legacy Hugo source remains in the repository until migration review.

Scheduled DBX checks are separate from the site. Publishing is a manual, main-only workflow with the GitHub Pages deployment environment. The site is not published during review.
