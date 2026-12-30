import assert from 'node:assert/strict';
import { readFile, readdir, access } from 'node:fs/promises';
import { dirname, resolve, join } from 'node:path';
import { fileURLToPath } from 'node:url';
const site=resolve(dirname(fileURLToPath(import.meta.url)),'..');
const dist=join(site,'dist');
const read=(f)=>readFile(join(dist,f),'utf8');
const legacy=JSON.parse(await read('api/bootloaders.json'));
const index=JSON.parse(await read('api/catalog.json'));
const ids=new Set(legacy.map(e=>e.Id));
const files=(await readdir(join(site,'..','yaml'))).filter(f=>/\.ya?ml$/i.test(f));
assert.equal(ids.size,files.length,'Every YAML UUID must be exported once');
assert.equal(index.length,legacy.length);
assert.equal(legacy.length,ids.size);
assert.equal(await read('api/drivers.json'),await read('api/bootloaders.json'));
assert.equal(await read('api/drivers.csv'),(await read('api/bootloaders.csv')).replace(/^([^\n]*)bootloader Description/,'$1Driver Description'));
assert.match(await read('api/drivers.csv'),/^Id,.*Driver Description,/);
assert.match(await read('api/bootloaders.csv'),/^Id,Author,Created,Command,/);
const pe=new Set();const raw=new Set();
let sha1Only=0,peOnly=0;
for(const record of legacy){
 assert.ok(!record.Commands?.Command,'No operational content should be exported');
 assert.ok(!record.Command,'No operational content should be exported');
 const peAvailable=record.KnownVulnerableSamples.some(s=>s.Authentihash?.SHA256);
 const sha1Available=record.KnownVulnerableSamples.some(s=>s.SHA1);
 const rawAvailable=record.KnownVulnerableSamples.some(s=>s.SHA256);
 const md5Available=record.KnownVulnerableSamples.some(s=>s.MD5);
 if(sha1Available&&!rawAvailable)sha1Only++;
 if(peAvailable&&!rawAvailable&&!sha1Available&&!md5Available)peOnly++;
 for(const s of record.KnownVulnerableSamples){
  for(const [value,n] of [[s.SHA256,64],[s.SHA1,40],[s.MD5,32],[s.Authentihash?.SHA256,64]])assert.ok(value==null||new RegExp('^[0-9a-f]{'+n+'}$').test(value),'Digest type/length invariant');
  if(s.SHA256)raw.add(s.SHA256);
  if(s.Authentihash?.SHA256)pe.add(s.Authentihash.SHA256);
 }
 const page=await read('bootloaders/'+record.Id+'/index.html');
 assert.ok(page.includes(record.Id),'Stable detail route missing UUID');
 assert.ok(page.includes('PE Authenticode SHA-256'),'Detail digest semantics missing');
 assert.ok(!page.includes('bcdedit /copy'),'Operational command must not appear on detail pages');
}
assert.equal(await read('api/hashes/flat-sha256.txt'),[...raw].sort().join('\n')+'\n');
assert.equal(await read('api/hashes/pe-authenticode-sha256.txt'),[...pe].sort().join('\n')+'\n');
for(const path of ['index.html','search/index.html','bootloaders/index.html','api/index.html','revocations/index.html','detections/index.html','about/index.html'])await access(join(dist,path));
const upstream=JSON.parse(await read('api/revocations.json'));
if(upstream.source){
 assert.ok(upstream.source.release,'Release provenance required');
 await access(join(dist,'api/UPSTREAM-LICENSE.txt'));
}
const directories=await readdir(join(dist,'bootloaders'),{withFileTypes:true});
assert.equal(directories.filter(d=>d.isDirectory()).length,ids.size);
console.log(JSON.stringify({records:ids.size,detailRoutes:ids.size,rawSha256:raw.size,peSha256:pe.size,sha1OnlyRecords:sha1Only,peOnlyRecords:peOnly,sourceRelease:upstream.source?.release,sourceImageRows:upstream.imageCount,certificates:upstream.certificates.length,svns:upstream.svns.length,legacyAliases:true},null,2));
