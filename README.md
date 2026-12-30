# Bootloaders.io

Bootloaders.io is a community-maintained catalog of published bootloader-image revocations and documented boot threats. It supports defensive inventory, monitoring and research with stable catalog records, typed digest evidence, and source provenance.

A revocation is **not** proof that an image is malicious. PE Authenticode SHA-256 digests are **not** raw file SHA-256 hashes. The catalog preserves the distinction; unknown hashes are not inferred.

## Explore

The production site is [bootloaders.io](https://www.bootloaders.io/). The Astro migration in this checkout is a **local review build** until approved and deployed.

- **Image catalog:** stable UUID detail pages, architecture and classification filters, hash evidence, full static directory.
- **Revocation intelligence:** canonical Microsoft Secure Boot Objects provenance and separately represented image, certificate and security-version evidence.
- **Defensive resources:** separately typed digest lists and existing monitoring resources. Review source evidence and validate compatibility in your environment.
- **API:** legacy `/api/bootloaders.json` and `/api/bootloaders.csv` plus `/api/drivers.json` and `/api/drivers.csv` aliases remain available. Unknown digest fields are null in JSON and empty in CSV. The legacy command field remains present for structural compatibility, without republishing execution examples.

## Source data

Catalog records live in `yaml/`. The UEFI Forum refers readers to Microsoft's [Secure Boot Objects repository](https://github.com/microsoft/secureboot_objects) as the canonical source. The pinned upstream snapshot retains its attribution and license. See [data/README.md](data/README.md) for import, reconciliation, provenance, tests and refresh guidance.

## Build and review the Astro site

Use Node 24 (minimum 22.19) and npm:

```sh
npm ci --prefix website
npm run build --prefix website
npm run verify:build --prefix website
npm run preview --prefix website -- --host 127.0.0.1
```

The site builds into `website/dist/`. See [website/README.md](website/README.md) for details. The former Hugo implementation and generated detail pages in `bootloaders.io/` remain historical during the migration; they are no longer the Astro build's rendering source. The compatibility JSON/CSV copies in the legacy API directory are refreshed for downstream consumers.

## CI and publishing

Catalog and Astro checks run for changes and PRs. The upstream revocation watch reports differences for review, without committing unreviewed updates. The deployment workflow is independent and requires a manual dispatch from the reviewed `main` branch and the GitHub Pages environment. The metadata release workflow creates a review artifact, not a live release.

No production publishing or PR submission happens as part of a local build.

## Contributing

We welcome community corrections, evidence and defensive research. Open an [issue](https://github.com/magicsword-io/bootloaders/issues) or contribute via the [contribution guide](CONTRIBUTING.md). Please include a credible source, relevant dates and distinction between raw and PE digest fields; never invent missing sample hashes.

## License

The project is Apache 2.0. Upstream Microsoft Secure Boot Objects data retains its separate BSD-2-Clause-Patent license and attribution; see the bundled upstream license and source metadata.
