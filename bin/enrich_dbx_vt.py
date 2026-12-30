#!/usr/bin/env python3
"""Optional private metadata correlation for published whole-file DBX digests.

Never queries PE/Authenticode digests or retrieves files. A matching SHA1 lookup is
an observed correlation, not proof that a returned SHA256 was published upstream.
Keep the report private; do not redistribute third-party data without permission.
"""
import argparse
from collections import Counter
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import time
import urllib.error
import urllib.request


def candidates(source, year):
    seen = set()
    for x in sorted(source['images'], key=lambda r:r['dateOfAddition'], reverse=True):
        if year and not x['dateOfAddition'].startswith(str(year)):
            continue
        identifier = x.get('flatSha256') or x.get('flatSha1')
        algo = 'sha256' if x.get('flatSha256') else 'sha1'
        expected = 64 if algo == 'sha256' else 40
        if not identifier or not re.fullmatch(f'[0-9a-f]{{{expected}}}', identifier):
            continue
        if identifier in seen:
            continue
        seen.add(identifier)
        yield identifier, algo, x['architecture']


def get_metadata(identifier, algo, key):
    detail = {'lookupDigest': identifier, 'lookupAlgorithm': algo}
    try:
        request = urllib.request.Request('https://www.virustotal.com/api/v3/files/' + identifier,
                                        headers={'x-apikey': key, 'accept': 'application/json'})
        with urllib.request.urlopen(request, timeout=20) as response:
            body = json.load(response)
        data = body.get('data', {}).get('attributes', {})
        if str(data.get(algo, '')).lower() != identifier:
            detail['status'] = 'identity_mismatch'
        else:
            detail['status'] = 'matched'
            for k, n in (('sha256', 64), ('sha1', 40), ('md5', 32)):
                value = str(data.get(k, '')).lower()
                if re.fullmatch(f'[a-f0-9]{{{n}}}', value):
                    detail[k] = value
            if isinstance(data.get('size'), int):
                detail['size'] = data['size']
    except urllib.error.HTTPError as err:
        detail['status'] = f'HTTP {err.code}'
    except (urllib.error.URLError, TimeoutError, OSError):
        detail['status'] = 'network_error'
    except (ValueError, TypeError):
        detail['status'] = 'response_error'
    return detail


def save(path, report):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    os.fchmod(fd, 0o600)
    with os.fdopen(fd, 'w') as handle:
        json.dump(report, handle, indent=2)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source', type=Path, default=Path(__file__).resolve().parents[1] / 'data/secureboot-revocations.json')
    parser.add_argument('--report', type=Path, required=True, help='Private local path outside the repository')
    parser.add_argument('--year', type=int, default=2026)
    parser.add_argument('--max-queries', type=int, default=4)
    parser.add_argument('--interval', type=int, default=16)
    parser.add_argument('--resume', action='store_true')
    args = parser.parse_args()
    repo = Path(__file__).resolve().parents[1]
    if args.report.resolve().is_relative_to(repo):
        parser.error('Private metadata report must be outside the repository')
    if args.interval < 16 or args.max_queries < 0:
        parser.error('Allow at least 16 seconds between requests and a bounded nonnegative count')
    key = os.environ.get('VT_API_KEY')
    if not key:
        parser.error('Set VT_API_KEY in the process environment')
    source = json.loads(args.source.read_text())
    report = {'metadataOnly': True, 'queries': []}
    if args.resume and args.report.is_file():
        report = json.loads(args.report.read_text())
    # Earlier SHA256-only reports used `sha256` as the lookup identifier.
    previous = {r.get('lookupDigest', r.get('sha256')) for r in report['queries']}
    pending = [(i, a, arch) for i, a, arch in candidates(source, args.year) if i not in previous][:args.max_queries]
    report['lastPassAt'] = datetime.now(timezone.utc).isoformat()
    for n, (identifier, algo, arch) in enumerate(pending):
        # Wait before the first resume request as well, in case a prior call just completed.
        if n or args.resume:
            time.sleep(args.interval)
        detail = get_metadata(identifier, algo, key)
        detail['architecture'] = arch
        report['queries'].append(detail)
        save(args.report, report)
        if detail['status'] in {'HTTP 429', 'HTTP 401', 'HTTP 403', 'network_error', 'response_error'}:
            break
    print('VT metadata-only result counts:', dict(Counter(r['status'] for r in report['queries'])))


if __name__ == '__main__':
    main()
