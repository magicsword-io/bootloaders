import collections
import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import unittest

import yaml

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'bin'))
from import_dbx import read_snapshot, normalize_flat_hash, read_catalog, reconcile, new_entry
from check_upstream_dbx import compare
from enrich_dbx_vt import candidates

spec=importlib.util.spec_from_file_location('gen_files', ROOT/'bin/gen-files.py')
exports=importlib.util.module_from_spec(spec)
spec.loader.exec_module(exports)


class Datasets(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.snapshot=read_snapshot(ROOT/'data/upstream/dbx-v1.7.2.json')
        cls.catalog=read_catalog(ROOT/'yaml')

    def test_pinned_source_and_types(self):
        snap=self.snapshot
        self.assertEqual(len(snap['images']),677)
        self.assertEqual(len({i['authenticodeSha256'] for i in snap['images']}),676)
        self.assertEqual(len(snap['certificates']),1)
        self.assertEqual(len(snap['svns']),3)
        self.assertEqual(sum(bool(r['flatSha1']) for r in snap['images']),11)
        self.assertEqual(json.loads((ROOT/'data/secureboot-revocations.json').read_text()),snap)
        self.assertEqual(compare(snap,snap)['new_unique_pe_digests'],0)

    def test_normalization_and_missing_digest(self):
        self.assertEqual(normalize_flat_hash('A'*64+' '),('a'*64,None))
        self.assertEqual(normalize_flat_hash('B'*40),(None,'b'*40))
        self.assertEqual(normalize_flat_hash(''),(None,None))
        with self.assertRaises(ValueError): normalize_flat_hash('bogus')
        rows=[r for r in self.snapshot['images'] if not r['flatSha256']]
        for row in rows:
            sample=new_entry(row)['KnownVulnerableSamples'][0]
            self.assertIsNone(sample['SHA256'])
            self.assertEqual(sample['SHA1'],row['flatSha1'])
            self.assertEqual(sample['Authentihash']['SHA256'],row['authenticodeSha256'])

    def test_catalog_provenance_and_idempotence(self):
        self.assertEqual(len(self.catalog),679)
        reconciled,counts,added=reconcile(self.catalog,self.snapshot)
        self.assertEqual(added,[])
        self.assertEqual(counts.get('updated_existing_entries'),0)
        self.assertEqual(reconciled,self.catalog)
        # Every source PE digest has a matching canonical metadata entry, with
        # previously public UUIDs preserved separately even for duplicates.
        source_pe={r['authenticodeSha256'] for r in self.snapshot['images']}
        present={s['Authentihash']['SHA256'].lower() for r in self.catalog.values() for s in r['KnownVulnerableSamples'] if s['Authentihash'].get('SHA256')}
        self.assertFalse(source_pe-present)

    def test_no_pe_to_raw_hash_fallback(self):
        rows=[r for r in self.snapshot['images'] if not r['flatSha256'] and not r['flatSha1']]
        self.assertTrue(rows)
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp,'fixture.yaml').write_text(yaml.safe_dump(new_entry(rows[0])))
            oldpath=exports.path_to_yml
            try:
                exports.path_to_yml=tmp
                self.assertEqual(exports.gen_hashes_lists('Revoked Bootloaders'),([],[],[]))
                self.assertEqual(exports.gen_authentihash_lists('Revoked Bootloaders')[2],[rows[0]['authenticodeSha256']])
            finally:
                exports.path_to_yml=oldpath

    def test_vt_candidates_raw_only(self):
        values=list(candidates(self.snapshot,2026))
        self.assertEqual(collections.Counter(a for _,a,_ in values),{'sha256':6,'sha1':11})
        all_raw={r['flatSha256'] or r['flatSha1'] for r in self.snapshot['images']}
        self.assertTrue(all(v in all_raw for v,_,_ in values))


if __name__=='__main__': unittest.main()
