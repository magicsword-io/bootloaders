import { readFile, readdir, mkdir, writeFile, cp, rm } from 'node:fs/promises';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parse } from 'yaml';
import { loadHistoricalSkuSiPolicy } from './historical-skusipolicy.mjs';

const here=dirname(fileURLToPath(import.meta.url));
const root=resolve(here,'../..');
const site=resolve(here,'..');
const generated=join(site,'src','generated');
const publicDir=join(site,'public');
const api=join(publicDir,'api');
await mkdir(generated,{recursive:true});
await mkdir(join(api,'hashes'),{recursive:true});
const onlyHash=(value,n=64)=>typeof value==='string'&&new RegExp('^[a-fA-F0-9]{'+n+'}$').test(value.trim())?value.trim().toLowerCase():null;
const asArray=v=>Array.isArray(v)?v:typeof v==='string'&&v.trim()?[v.trim()]:[];
const obj=v=>v&&typeof v==='object'&&!Array.isArray(v)?v:{};
const clean=v=>typeof v==='string'&&v.trim()&&!['n/a','unknown','not available'].includes(v.trim().toLowerCase())?v.trim():null;
const entries=[];
const fileNames=(await readdir(join(root,'yaml'))).filter(f=>/\.ya?ml$/i.test(f)).sort();
for(const filename of fileNames){
  const raw=parse(await readFile(join(root,'yaml',filename),'utf8'));
  const id=raw?.Id;
  if(typeof id!=='string'||!/^[\da-f]{8}-(?:[\da-f]{4}-){3}[\da-f]{12}$/i.test(id))throw new Error('Invalid record ID in '+filename);
  const rev=obj(raw.Revocation);
  const command=obj(raw.Commands);
  // Preserve legacy API keys while excluding executable operational examples.
  const safe={...raw};
  if(raw.Commands) safe.Commands={...command,Command:''};
  if('Command' in safe) safe.Command='';
  const samples=asArray(raw.KnownVulnerableSamples).filter(s=>s&&typeof s==='object').map(s=>({...s,
    SHA256:onlyHash(s.SHA256),SHA1:onlyHash(s.SHA1,40),MD5:onlyHash(s.MD5,32),
    Authentihash:{...obj(s.Authentihash),
      SHA256:onlyHash(s.Authentihash?.SHA256),SHA1:onlyHash(s.Authentihash?.SHA1,40),MD5:onlyHash(s.Authentihash?.MD5,32)}
  }));
  safe.KnownVulnerableSamples=samples;
  const originalCategory=clean(raw.Category)||'Unclassified';
  const classification=/revok/i.test(originalCategory)?'Revoked image':/malicious/i.test(originalCategory)?'Malicious':/vulnerab/i.test(originalCategory)?'Vulnerable':'Unclassified';
  const sampleNames=samples.map(s=>clean(s.Filename)).filter(Boolean);
  const isName=value=>clean(value)&&!/^\w{8}-(?:\w{4}-){3}\w{12}$/i.test(value);
  const name=asArray(raw.Tags).find(isName)||sampleNames.find(isName)||clean(rev.filename)||clean(raw.Name)||'Image digest only';
  const vendor=clean(rev.vendor)||samples.map(s=>clean(s.Publisher)||clean(s.Company)).find(Boolean)||null;
  const architecture=clean(rev.architecture)||samples.map(s=>clean(s.MachineType)).find(Boolean)||clean(command.OperatingSystem)||'Unknown';
  const added=clean(rev.dateOfAddition)||null;
  const hashes=[...new Set(samples.flatMap(s=>[s.SHA256,s.Authentihash?.SHA256,s.MD5,s.SHA1].filter(Boolean)))];
  entries.push({id,name,vendor,classification,category:originalCategory,architecture,
      date:added||clean(raw.Created)||'Unknown',dateKind:added?'Revoked':'Cataloged',
      fileHashes:samples.flatMap(s=>s.SHA256?[s.SHA256]:[]),
      fileSha1s:samples.flatMap(s=>s.SHA1?[s.SHA1]:[]),
      fileMd5s:samples.flatMap(s=>s.MD5?[s.MD5]:[]),
      peHashes:samples.flatMap(s=>s.Authentihash?.SHA256?[s.Authentihash.SHA256]:[]),
      description:clean(rev.description)||clean(command.Description)||clean(raw.Description)||null,
      cves:asArray(raw.CVE).filter(v=>typeof v==='string'),tags:asArray(raw.Tags).filter(v=>typeof v==='string'),hashes,
      record:safe});
}
if(new Set(entries.map(x=>x.id)).size!==entries.length)throw new Error('Duplicate record UUID');
entries.sort((a,b)=>b.date.localeCompare(a.date)||a.name.localeCompare(b.name)||a.id.localeCompare(b.id));
let revocations={source:null,images:[],certificates:[],svns:[]};
try{revocations=JSON.parse(await readFile(join(root,'data','secureboot-revocations.json'),'utf8'));}catch(e){if(e.code!=='ENOENT')throw e;}
const snapshot={source:revocations.source??null,certificates:revocations.certificates??[],svns:revocations.svns??[],imageCount:revocations.images?.length??0};
const rows=entries.map(({record,...summary})=>summary);
await writeFile(join(generated,'catalog.json'),JSON.stringify(entries));
await writeFile(join(generated,'revocations.json'),JSON.stringify(snapshot));
const historical=await loadHistoricalSkuSiPolicy(root,revocations,entries);
const historicalById=new Map();
for(const record of historical.records)for(const id of record.catalogIds){
  if(!historicalById.has(id))historicalById.set(id,[]);
  historicalById.get(id).push(record.authenticodeSha256);
}
const historicalOnly=historical.records.filter(r=>!r.catalogIds.length);
const explorer=[
  ...rows.map(r=>({...r,kind:'catalog',historicalPeDigests:historicalById.get(r.id)??[]})),
  ...historicalOnly.map(r=>({
    kind:'historical',id:null,name:r.authenticodeSha256,vendor:null,
    classification:'Historical policy',architecture:'Unknown',date:'',dateKind:'Reported 2023–24',
    fileHashes:[],fileSha1s:[],fileMd5s:[],peHashes:[r.authenticodeSha256],
    hashes:[r.authenticodeSha256],historicalPeDigests:[r.authenticodeSha256],
    inPinnedDbx:r.inPinnedDbx,description:'Community-reported historical Windows SkuSiPolicy PE digest; signed policy not independently verified.',
    cves:[],tags:['Windows','SkuSiPolicy','historical policy']
  }))
];
await writeFile(join(generated,'historical-skusipolicy.json'),JSON.stringify({
  source:historical.source,counts:historical.counts,dbxRelease:historical.dbxRelease,
  historicalOnlyCount:historicalOnly.length,searchableCount:explorer.length,overlapCatalogRecords:historicalById.size
}));
await writeFile(join(api,'explorer.json'),JSON.stringify(explorer));
await writeFile(join(api,'historical-skusipolicy.json'),JSON.stringify(historical,null,2)+'\n');
await writeFile(join(api,'catalog.json'),JSON.stringify(rows));
const legacy=entries.map(e=>e.record);
const json=JSON.stringify(legacy,null,2)+'\n';
const fields=['Id','Author','Created','Command','Description','Usecase','Category','Privileges','MitreID','OperatingSystem','Resources','bootloader Description','Person','Handle','Detection','KnownVulnerableSamples_MD5','KnownVulnerableSamples_SHA1','KnownVulnerableSamples_SHA256','KnownVulnerableSamples_Publisher','KnownVulnerableSamples_Date','KnownVulnerableSamples_Company','KnownVulnerableSamples_Description','KnownVulnerableSamples_Authentihash_MD5','KnownVulnerableSamples_Authentihash_SHA1','KnownVulnerableSamples_Authentihash_SHA256','Verified','Tags'];
const csvEscape=v=>'"'+(v==null?'':typeof v==='object'?JSON.stringify(v):String(v)).replaceAll('"','""')+'"';
const csvRows=legacy.map(record=>{
  const command=obj(record.Commands),ack=obj(record.Acknowledgement),samples=record.KnownVulnerableSamples;
  const sampleField=key=>samples.map(s=>s[key]).filter(v=>v!=null&&v!=='').join(', ');
  const peField=key=>samples.map(s=>s.Authentihash?.[key]).filter(Boolean).join(', ');
  return {...record,Command:'',Description:command.Description??record.Description??'',Usecase:command.Usecase??'',Privileges:command.Privileges??'',OperatingSystem:command.OperatingSystem??'',Person:ack.Person??'',Handle:ack.Handle??'','bootloader Description':record.Description??'',
    KnownVulnerableSamples_MD5:sampleField('MD5'),KnownVulnerableSamples_SHA1:sampleField('SHA1'),KnownVulnerableSamples_SHA256:sampleField('SHA256'),
    KnownVulnerableSamples_Publisher:sampleField('Publisher'),KnownVulnerableSamples_Date:sampleField('Date'),KnownVulnerableSamples_Company:sampleField('Company'),KnownVulnerableSamples_Description:sampleField('Description'),
    KnownVulnerableSamples_Authentihash_MD5:peField('MD5'),KnownVulnerableSamples_Authentihash_SHA1:peField('SHA1'),KnownVulnerableSamples_Authentihash_SHA256:peField('SHA256'),Tags:asArray(record.Tags).join(', ')};
});
const csv=fields.join(',')+'\n'+csvRows.map(r=>fields.map(f=>csvEscape(r[f])).join(',')).join('\n')+'\n';
for(const name of ['bootloaders','drivers']){
  await writeFile(join(api,name+'.json'),json);
  await writeFile(join(api,name+'.csv'),name==='drivers'?csv.replace(/^([^\n]*)bootloader Description/,'$1Driver Description'):csv);
}
await writeFile(join(api,'revocations.json'),JSON.stringify(snapshot,null,2)+'\n');
try{await cp(join(root,'data','upstream','LICENSE-Microsoft-Secure-Boot-Objects.txt'),join(api,'UPSTREAM-LICENSE.txt'));}catch(e){if(e.code!=='ENOENT')throw e;}
for(const [name,property] of [['flat-sha256.txt','fileHashes'],['pe-authenticode-sha256.txt','peHashes']]){
  const hashes=[...new Set(rows.flatMap(r=>r[property]))].sort();
  await writeFile(join(api,'hashes',name),hashes.join('\n')+'\n');
}
await cp(join(root,'bootloaders.io','static','favicons'),join(publicDir,'favicons'),{recursive:true});
await mkdir(join(publicDir,'images'),{recursive:true});
for(const name of ['michael-headshot.png','jose-headshot.png','nas-headshot.png']){
  await cp(join(root,'bootloaders.io','static','images',name),join(publicDir,'images',name));
}
// No binary samples or operational commands are copied to the built site.
console.log(`Prepared ${entries.length} unique UUIDs, ${snapshot.imageCount} source image rows, ${snapshot.certificates.length} certificate / ${snapshot.svns.length} version revocations.`);
