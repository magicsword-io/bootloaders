#!/usr/bin/env python3
"""Reconcile read-only Microsoft DBX metadata, never retrieve or execute samples."""
import argparse
import collections
import copy
import hashlib
import json
import re
import uuid
from datetime import date
from pathlib import Path

import yaml

PIN = {
    'repository': 'https://github.com/microsoft/secureboot_objects',
    'release': 'v1.7.2',
    'sourceCommit': '9137849307f5f2e121256bff1010d6b7abba03c8',
    'sourceBlobSha': 'c982f5f9f1ec5fb81ff6c99153e33b9f7514c58e',
    'sourceUrl': 'https://github.com/microsoft/secureboot_objects/blob/v1.7.2/PreSignedObjects/DBX/dbx_info_msft_latest.json',
    'license': 'BSD-2-Clause-Patent',
    'licenseUrl': 'https://github.com/microsoft/secureboot_objects/blob/v1.7.2/License.txt',
    'publishedAt': '2026-11-02',
}
ROOT = Path(__file__).resolve().parents[1]
ARCH = {'x64': '64-bit', 'ia32': '32-bit', 'aarch64': '64-bit ARM', 'arm': '32-bit ARM'}
NS = uuid.UUID('b27771c6-60b3-5efd-9261-e70e2fda2faa')
SHA256 = re.compile(r'^[a-f0-9]{64}$', re.IGNORECASE)
SHA1 = re.compile(r'^[a-f0-9]{40}$', re.IGNORECASE)
DATE = re.compile(r'^\d{4}-\d{2}-\d{2}$')


def normalize_hash(value):
    if value in (None, '', '-'):
        return None
    if not isinstance(value, str) or not SHA256.fullmatch(value.strip()):
        raise ValueError('Invalid SHA256 in revocation metadata')
    return value.strip().lower()


def normalize_flat_hash(value):
    if value in (None, '', '-'):
        return None, None
    if not isinstance(value, str):
        raise ValueError('Invalid type for published flat digest')
    value = value.strip().lower()
    if SHA256.fullmatch(value):
        return value, None
    if SHA1.fullmatch(value):
        return None, value
    raise ValueError('Unexpected published flat digest algorithm')


def git_blob_sha(content):
    return hashlib.sha1(f'blob {len(content)}\0'.encode('ascii') + content).hexdigest()


def read_snapshot(path, verify_pin=True):
    content = Path(path).read_bytes()
    if verify_pin and git_blob_sha(content) != PIN['sourceBlobSha']:
        raise ValueError('Microsoft source blob does not match reviewed release pin')
    data = json.loads(content)
    if set(data) != {'images', 'certificates', 'svns'} or set(data['images']) != set(ARCH):
        raise ValueError('Unexpected Microsoft DBX source schema')
    images = []
    for arch, records in data['images'].items():
        for item in records:
            if item['hashType'].upper() != 'SHA256' or not DATE.fullmatch(item['dateOfAddition']):
                raise ValueError('Unexpected digest type or date in upstream image entry')
            auth = normalize_hash(item['authenticodeHash'])
            if not auth:
                raise ValueError('Authenticode SHA256 must be present')
            flat256, flat1 = normalize_flat_hash(item['flatHash'])
            images.append({
                'architecture': arch,
                'authenticodeSha256': auth,
                'flatSha256': flat256, 'flatSha1': flat1,
                'filename': item['filename'].strip(),
                'vendor': item['companyName'].strip(),
                'description': item['description'].strip(),
                'dateOfAddition': item['dateOfAddition'],
                'signingAuthority': item['signingAuthority'].strip(),
            })
    # The version entries encode revocation floors; never export them as hashes.
    for item in data['certificates']:
        if not DATE.fullmatch(item['dateOfAddition']) or not item['thumbprint'] or not item['subjectName']:
            raise ValueError('Invalid certificate revocation record')
    for item in data['svns']:
        if not DATE.fullmatch(item['dateOfLastChange']) or not item['filename'] or not item['version']:
            raise ValueError('Invalid SVN revocation record')
    return {'source': dict(PIN), 'images': images,
            'certificates': data['certificates'], 'svns': data['svns']}


def read_catalog(directory):
    result = {}
    for file in sorted(Path(directory).glob('*.yaml')):
        obj = yaml.safe_load(file.read_text(encoding='utf-8'))
        if file.stem != obj['Id'] or obj['Id'] in result:
            raise ValueError(f'Invalid/duplicate existing catalog UUID: {file.name}')
        result[obj['Id']] = obj
    return result


def indexes(catalog):
    auth, flat = collections.defaultdict(set), collections.defaultdict(set)
    for key, item in catalog.items():
        for sample in item.get('KnownVulnerableSamples', []):
            a = normalize_hash(sample.get('Authentihash', {}).get('SHA256'))
            f = normalize_hash(sample.get('SHA256'))
            if a:
                auth[a].add(key)
            if f:
                flat[f].add(key)
    return auth, flat


def new_sample(image):
    # Never substitute a PE digest for the raw whole-file SHA256.
    return {
        'Filename': image['filename'], 'MachineType': ARCH[image['architecture']],
        'SHA256': image['flatSha256'], 'MD5': None, 'SHA1': image['flatSha1'],
        'Authentihash': {'SHA256': image['authenticodeSha256'], 'MD5': None, 'SHA1': None},
        'Company': image['vendor'], 'Publisher': image['signingAuthority'],
        'Description': image['description'],
        'HashProvenance': 'Microsoft Secure Boot Objects ' + PIN['release'],
    }


def new_entry(image):
    entry_id = str(uuid.uuid5(NS, image['authenticodeSha256']))
    return {
        'Id': entry_id, 'Author': 'Michael Haag', 'Created': date.today().isoformat(), 'MitreID': 'T1542',
        'Category': 'Revoked Bootloaders', 'Verified': 'TRUE',
        'Commands': {'Command': '', 'Description': 'Listed in Microsoft Secure Boot DBX published revocation metadata.',
                     'Usecase': '', 'Privileges': '', 'OperatingSystem': ARCH[image['architecture']]},
        'Resources': [PIN['sourceUrl'], 'https://uefi.org/revocationlistfile'],
        'Acknowledgement': {'Person': '', 'Handle': ''}, 'Detection': [{'type': '', 'value': ''}],
        'KnownVulnerableSamples': [new_sample(image)],
        'Tags': [image['filename'] or entry_id],
        'CVE': sorted(set(re.findall(r'CVE-\d{4}-\d+', image['description'])))
    }


def attach_record(record, image):
    metadata = record.setdefault('Revocation', {'type': 'image-authenticode-sha256', 'sources': [],
                                                   'verification': 'published-upstream-metadata'})
    metadata['sources'] = [PIN['sourceUrl']]
    metadata['sourceRelease'] = PIN['release']
    metadata['sourceCommit'] = PIN['sourceCommit']
    metadata['sourceBlobSha'] = PIN['sourceBlobSha']
    observed = metadata.setdefault('upstreamRecords', [])
    if image not in observed:
        observed.append(copy.deepcopy(image))
    # For UI compatibility expose the first canonical record fields directly.
    for field in ('architecture','dateOfAddition','vendor','signingAuthority','description','authenticodeSha256','flatSha256','flatSha1'):
        metadata[field] = observed[0][field]
    if PIN['sourceUrl'] not in record['Resources']:
        record['Resources'].append(PIN['sourceUrl'])
    cves = re.findall(r'CVE-\d{4}-\d+', image['description'])
    record['CVE'] = list(dict.fromkeys([*record['CVE'], *cves]))


def reconcile(catalog, snapshot):
    result = copy.deepcopy(catalog)
    auth_index, flat_index = indexes(catalog)
    counts = collections.Counter()
    added_ids = []
    for image in snapshot['images']:
        ad, fd = image['authenticodeSha256'], image['flatSha256']
        auth_ids, flat_ids = set(auth_index.get(ad, set())), set(flat_index.get(fd, set())) if fd else set()
        if auth_ids and flat_ids and auth_ids.isdisjoint(flat_ids):
            # A conflicting legacy pairing needs review; use its matching PE record,
            # retain prior IDs and capture an explicit diagnostic, never merge silently.
            counts['conflicting_flat_and_pe'] += 1
        if auth_ids:
            ids = auth_ids
            counts['matched_authenticode_rows'] += 1
        elif flat_ids:
            ids = flat_ids
            counts['authenticode_reconciliations'] += 1
            for key in ids:
                record = result[key]
                for sample in record['KnownVulnerableSamples']:
                    if normalize_hash(sample.get('SHA256')) != fd:
                        continue
                    previous = sample['Authentihash'].copy()
                    if normalize_hash(previous.get('SHA256')) != ad:
                        sample.setdefault('LegacyAuthentihash', previous)
                        sample['Authentihash'] = {'SHA256': ad, 'MD5': None, 'SHA1': None}
                        old = normalize_hash(previous.get('SHA256'))
                        if old:
                            auth_index[old].discard(key)
                auth_index[ad].add(key)
        else:
            new = new_entry(image)
            key = new['Id']
            if key in result:
                raise ValueError('Stable UUID collision for new DBX entry')
            result[key] = new
            ids = {key}
            added_ids.append(key)
            auth_index[ad].add(key)
            if fd:
                flat_index[fd].add(key)
            counts['new_image_entries'] += 1
            counts['new_with_flat_sha256' if fd else ('new_with_flat_sha1' if image['flatSha1'] else 'new_without_flat_hash')] += 1
        for key in sorted(ids):
            record = result[key]
            attach_record(record, image)
            if fd and not any(normalize_hash(s.get('SHA256')) == fd for s in record['KnownVulnerableSamples']):
                # Preserve previously collected file variants, but add the independently
                # published upstream flat digest as another sample with its own metadata.
                record['KnownVulnerableSamples'].append(new_sample(image))
                flat_index[fd].add(key)
                counts['flat_digest_variants_added'] += 1
    # Preserve all legacy public IDs and historical entries absent from source.
    counts['existing_catalog_entries'] = len(catalog)
    counts['result_catalog_entries'] = len(result)
    counts['upstream_image_rows'] = len(snapshot['images'])
    counts['upstream_unique_pe_sha256'] = len({i['authenticodeSha256'] for i in snapshot['images']})
    counts['upstream_certificates'] = len(snapshot['certificates'])
    counts['upstream_svn_records'] = len(snapshot['svns'])
    counts['legacy_entries_without_current_upstream_match'] = sum('Revocation' not in v for v in result.values())
    counts['updated_existing_entries'] = sum(result[k] != catalog[k] for k in catalog)
    return result, dict(sorted(counts.items())), added_ids


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--source', type=Path, default=ROOT / 'data/upstream/dbx-v1.7.2.json')
    p.add_argument('--catalog', type=Path, default=ROOT / 'yaml')
    p.add_argument('--output', type=Path, default=ROOT / 'data/secureboot-revocations.json')
    p.add_argument('--report', type=Path)
    p.add_argument('--apply', action='store_true', help='Write reconciled local YAML and canonical normalized JSON. No publishing.')
    args = p.parse_args()
    source = read_snapshot(args.source)
    catalog = read_catalog(args.catalog)
    updated, counts, new_ids = reconcile(catalog, source)
    report = {'source': source['source'], 'counts': counts}
    if args.apply:
        for key, data in updated.items():
            if catalog.get(key) != data:
                (args.catalog / f'{key}.yaml').write_text(yaml.safe_dump(data, sort_keys=False, allow_unicode=True), encoding='utf-8')
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(source, indent=2, ensure_ascii=False) + '\n', encoding='utf-8')
    if args.report:
        args.report.parent.mkdir(parents=True, exist_ok=True)
        args.report.write_text(json.dumps(report, indent=2) + '\n', encoding='utf-8')
    print(json.dumps(report, indent=2))


if __name__ == '__main__':
    main()
