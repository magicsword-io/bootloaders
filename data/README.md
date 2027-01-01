# Secure Boot revocation data

This defensive catalog describes published Microsoft Secure Boot DBX revocations. Revoked firmware images are not necessarily malware. A source listing does not establish whether a device has applied a revocation, and this catalog is not a substitute for OEM firmware or official Secure Boot servicing guidance.

The UEFI Forum [redirects its historical revocation list to Microsoft](https://uefi.org/revocationlistfile). The retained snapshot, `upstream/dbx-v1.7.2.json`, is from the [v1.7.2 published firmware release](https://github.com/microsoft/secureboot_objects/releases/tag/v1.7.2) (November 2, 2026; pinned commit `9137849307f5f2e121256bff1010d6b7abba03c8`, Git blob `c982f5f9f1ec5fb81ff6c99153e33b9f7514c58e`). The matching upstream [BSD-2-Clause-Patent license](upstream/LICENSE-Microsoft-Secure-Boot-Objects.txt) and original copyright notice are retained.

## What the formats mean

- `secureboot-revocations.json` contains normalized source provenance, image digest records (677 architecture-specific rows, 676 distinct Authenticode SHA256 digests), a separate revoked certificate record and three Security Version Number records. Certificates and SVN floors are **not** file hashes.
- YAML entries retain their existing public UUIDs. The refresh adds 159 new image entries (82 historical backfill entries from 2018; 44 from 2024, 16 from 2025, 17 from 2026). Existing records whose Authenticode digest differed from the canonical source are reconciled in place, retaining prior values separately as legacy metadata rather than exporting them as source-verified digests.
- `Revocation` records the canonical digest type, source release, architecture, source date, vendor and signer metadata. `upstreamRecords` preserves all matching architecture rows. Unknown or unavailable raw digests are null; 66 new entries have source SHA256, 11 have source SHA1, and 82 have neither. The upstream `flatHash` field contains varying algorithms and is explicitly typed based on its hex length. A PE Authenticode SHA256 digest is not a raw file digest and must never be substituted for one.
- `Verified` retains the historic string-valued compatibility field. For these imported records, it means verified against the published upstream metadata, not verified by executing or downloading a binary, or proof of malicious intent. Follow [Microsoft's official servicing guidance](https://support.microsoft.com/en-us/servicing/os/windows/2025/02/enterprise-deployment-guidance-for-cve-2023-24932).

## Local review workflow

Run from the repository root (Python 3.11+ with PyYAML, Jinja2 and jsonschema):

```sh
python bin/import_dbx.py --report /tmp/dbx-review.json
python bin/validate.py
python -m unittest discover -s tests -v
python bin/gen-files.py --metadata-only
python bin/site.py -o /tmp/bootloaders-legacy-review
```

The first command reconciles in memory; it writes no catalog entries unless `--apply` is given. The source is pinned and verified by Git blob identity. The generator exports sorted, algorithm-separated digest lists; missing values do not become blank lines, fake hashes or the string `None`. The generated PE SHA256 set exactly matches all 676 upstream identities. The whole-file SHA256 set includes all 581 unique source-published SHA256 values and two historical file variants retained from the existing catalog. The raw SHA1 set includes 11 explicitly published SHA1 digests and 137 historical catalog values; the latter are not attributed to the current upstream release. All output is local. The weekly upstream review CI compares the pinned source to both the latest published stable release and main, produces a count-based report artifact, and does not change the repository or publish. Review source changes and update the release pin plus tests explicitly before any import. There are no automatic PRs or deployment from this check.

Optional VirusTotal correlation accepts only known whole-file hashes (SHA256/SHA1) from the normalized source. It uses file metadata GET requests, skips PE-only rows, checks the response identity, caps queries and spaces requests by at least 16 seconds. It stops on authentication, quota or transport failure and can resume a private report. Pass `VT_API_KEY` only through the process environment; never place it in the repository, logs or commands. Example:

```sh
python bin/enrich_dbx_vt.py --year 2026 --max-queries 4 --report /tmp/dbx-vt-private.json --resume
```

A SHA1-correlated cross-reference to a new SHA256 is not an upstream-published SHA256. VirusTotal metadata is separate from the authoritative source. Its reputation verdict is not a malware classification, and reports are private; do not redistribute third-party metadata without checking its terms.

The active web build is Astro (`website/`). Existing Hugo-generated individual detail pages remain historical, not active or canonical. Tracked legacy JSON/CSV compatibility copies in `bootloaders.io/content/api/` retain their field names (including the distinct historical `Driver Description` header in `drivers.csv`) and are generated from the current reviewed YAML, with operational command text omitted.

## Historical Windows SkuSiPolicy research (separate from DBX)

[Wack0's pinned list](https://gist.github.com/Wack0/b8a0a0bf7ac4dbbb87d281926fd57132/06b1fb4540e91462d7839c6d081fa6805f13ea28) and [issue #5 provenance](https://github.com/magicsword-io/bootloaders/issues/5#issuecomment-8258999975) describe a policy distributed approximately May 2023–April 2024. [Microsoft’s explanation provided to the UEFI Forum](https://uefi.org/sites/default/files/resources/dbx_release_info.pdf) corroborates the Windows-specific mechanism; [Rufus logs from April 2024](https://github.com/pbatard/rufus/issues/2453) corroborate the count, not each digest. The original signed policy is not yet independently verified. The contributor's source text is pinned by SHA-256; no policy binary, bootloader samples, execution instructions or inferred file hashes are included.

The Astro site generates `/api/historical-skusipolicy.json` as a provenance-aware research export and `/api/explorer.json` as the unified search index. The homepage and catalog search include both kinds of evidence in the same table; the historical-only rows have no synthetic catalog UUID or raw-file hash. At DBX v1.7.2, 152 of 2,351 unique historical values also appear in the pinned source; 2,199 do not. The build recomputes this overlap. Entries link existing catalog UUIDs for exact PE digest matches, without adding to YAML or canonical digest feeds. All records are community-reported historical PE Authenticode SHA-256 values, not raw file SHA-256, current revocations, or malware classifications. The reported policy file hash identifies the policy itself, not a bootloader. Do not enforce these research data without independent validation.
