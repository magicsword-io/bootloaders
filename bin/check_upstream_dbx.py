#!/usr/bin/env python3
"""Report upstream DBX changes without modifying or publishing the catalog."""
import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import re
import tempfile
import urllib.request

from import_dbx import ROOT, PIN, git_blob_sha, read_snapshot


def fetch(url, limit=8 * 1024 * 1024):
    req = urllib.request.Request(url, headers={'Accept': 'application/json', 'User-Agent': 'bootloaders-db-review'})
    with urllib.request.urlopen(req, timeout=60) as resp:
        data = resp.read(limit + 1)
    if len(data) > limit:
        raise ValueError('Upstream metadata exceeds review size limit')
    return data


def compare(pinned, observed):
    def key(row):
        return row['architecture'], row['authenticodeSha256']
    baseline = {key(r): r for r in pinned['images']}
    candidate = {key(r): r for r in observed['images']}
    a, b = set(baseline), set(candidate)
    def identities(rows):
        return {r['authenticodeSha256'] for r in rows}
    old, new = identities(pinned['images']), identities(observed['images'])
    changed = [k for k in a & b if baseline[k] != candidate[k]]
    return {
        'new_image_architecture_pairs': len(b-a),
        'removed_image_architecture_pairs': len(a-b),
        'changed_image_metadata': len(changed),
        'new_unique_pe_digests': len(new-old),
        'removed_unique_pe_digests': len(old-new),
        'certificate_metadata_changed': pinned['certificates'] != observed['certificates'],
        'svn_metadata_changed': pinned['svns'] != observed['svns'],
    }


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--candidate',type=Path,help='Compare a local candidate rather than query GitHub')
    p.add_argument('--report',type=Path,required=True)
    args=p.parse_args()
    pinned=read_snapshot(ROOT/'data/upstream/dbx-v1.7.2.json')
    report={'checkedAt': datetime.now(timezone.utc).isoformat(), 'pinned': PIN}
    if args.candidate:
        data=args.candidate.read_bytes()
        report['candidate']={'kind':'local','blob':git_blob_sha(data),'changes':compare(pinned,read_snapshot(args.candidate,False))}
    else:
        repo='https://api.github.com/repos/microsoft/secureboot_objects'
        raw='https://raw.githubusercontent.com/microsoft/secureboot_objects/'
        releases=json.loads(fetch(repo+'/releases?per_page=30'))
        stable=[r for r in releases if not r.get('draft') and not r.get('prerelease') and re.fullmatch(r'v\d+\.\d+\.\d+',r.get('tag_name',''))]
        if not stable:
            raise ValueError('No published Microsoft unsigned firmware release found')
        latest=max(stable,key=lambda r:tuple(map(int,r['tag_name'][1:].split('.'))))
        for label,ref in [('publishedRelease',latest['tag_name']),('unreleasedMain','main')]:
            data=fetch(raw+ref+'/PreSignedObjects/DBX/dbx_info_msft_latest.json')
            with tempfile.NamedTemporaryFile() as tmp:
                tmp.write(data);tmp.flush()
                observed=read_snapshot(tmp.name,False)
            report[label]={'ref':ref,'blob':git_blob_sha(data),'changes':compare(pinned,observed)}
        report['publishedRelease']['publishedAt']=latest['published_at']
    args.report.parent.mkdir(parents=True,exist_ok=True)
    args.report.write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(report,indent=2))


if __name__=='__main__':
    main()
