import { readFile } from 'node:fs/promises';
import { join } from 'node:path';
import { createHash } from 'node:crypto';

// Historical community-reported PE digest data, not a current DBX source.
const source = {
  id: 'windows-skusipolicy-2023-historical',
  status: 'community-reported-historical',
  digestType: 'PE Authenticode SHA-256',
  reportedPolicyFilename: 'SkuSiPolicy.p7b',
  reportedPolicySha256: '1f3cbf019707c38daebe790f3bc25709562c5a173aa7efea1d6ee1c085ce9cd7',
  reportedDistributionPeriod: 'Approximately May 2023–April 2024',
  sourceUrl: 'https://gist.github.com/Wack0/b8a0a0bf7ac4dbbb87d281926fd57132/06b1fb4540e91462d7839c6d081fa6805f13ea28',
  sourceFileSha256: '9518765ffdc4069c9b84da7adc9f9505810eacc4e414dc17296a122517d4b801',
  provenance: 'https://github.com/magicsword-io/bootloaders/issues/5#issuecomment-8258999975',
  officialContext: 'https://uefi.org/sites/default/files/resources/dbx_release_info.pdf',
  officialScope: 'https://github.com/microsoft/secureboot_objects/issues/43',
  corroboratingCount: 'https://github.com/pbatard/rufus/issues/2453',
  verification: 'Exact contributor text pinned; format, uniqueness and current DBX/canonical-catalog overlap verified. Independent historical logs corroborate the count, not each value. Signed policy bytes and signature have not been independently verified.',
  currentPolicy: false,
  malwareClassification: false,
};

export async function loadHistoricalSkuSiPolicy(root, revocations, catalog) {
  const bytes=await readFile(join(root,'data','historical','skusipolicy-2023-source.txt'));
  if(createHash('sha256').update(bytes).digest('hex')!==source.sourceFileSha256)throw new Error('Historical source checksum mismatch');
  const lines=bytes.toString('utf8').trimEnd().split(/\r?\n/);
  if(lines.length!==2351||lines.some(x=>!(/^[0-9a-f]{64}$/i.test(x))))throw new Error('Invalid historical PE digest list');
  const hashes=lines.map(x=>x.toLowerCase()).sort();
  if(new Set(hashes).size!==hashes.length)throw new Error('Duplicate historical PE digests');
  const dbx=new Set((revocations.images??[]).map(x=>x.authenticodeSha256?.toLowerCase()).filter(Boolean));
  const byDigest=new Map();
  for(const entry of catalog)for(const digest of new Set(entry.peHashes)){
    if(!byDigest.has(digest))byDigest.set(digest,[]);
    byDigest.get(digest).push(entry.id);
  }
  const records=hashes.map(authenticodeSha256=>({authenticodeSha256,inPinnedDbx:dbx.has(authenticodeSha256),catalogIds:byDigest.get(authenticodeSha256)??[]}));
  const overlap=records.filter(x=>x.inPinnedDbx).length;
  return {source,dbxRelease:revocations.source?.release??null,counts:{total:records.length,inPinnedDbx:overlap,notInPinnedDbx:records.length-overlap,inCatalog:records.filter(x=>x.catalogIds.length).length},records};
}
