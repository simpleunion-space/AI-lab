#!/usr/bin/env node
// Independent, offline inspection of two owner-bound LanceDB indexes.
// Never prints rows, texts, provider credentials, or binding contents.
import fs from 'node:fs/promises';
import { constants } from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { pathToFileURL } from 'node:url';
import os from 'node:os';

const sha=(value)=>crypto.createHash('sha256').update(value).digest('hex');
async function jsonFile(file, max=1024*1024) {
  const handle=await fs.open(file,constants.O_RDONLY|constants.O_NOFOLLOW);
  try {const info=await handle.stat();if(!info.isFile()||info.size>max)throw Error('invalid proof input');return JSON.parse(await handle.readFile('utf8'));}
  finally {await handle.close();}
}
async function requireDirectoryChain(file) {
  let current='/';
  for(const part of file.split('/').filter(Boolean)) {
    current=path.join(current,part);
    const info=await fs.lstat(current);
    if(!info.isDirectory()||info.isSymbolicLink())throw Error('unsafe proof directory');
  }
}
async function findPinnedMemoryDb(pluginRoot, pluginVersion) {
  if (!path.isAbsolute(pluginRoot) || pluginRoot.split(path.sep).includes('..')) throw Error('invalid plugin root');
  await requireDirectoryChain(pluginRoot);
  if(pluginRoot==='/opt/ai-stand-verifier/projects') {
    const roots=[];
    for(const name of await fs.readdir(pluginRoot)) {
      const pkg=path.join(pluginRoot,name,'node_modules/@openclaw/memory-lancedb/package.json');
      try {const value=await jsonFile(pkg);if(value.name==='@openclaw/memory-lancedb'&&value.version===pluginVersion)roots.push(path.dirname(pkg));}
      catch(error){if(error.code!=='ENOENT')throw error;}
    }
    if(roots.length!==1)throw Error('proof plugin unavailable or ambiguous');
    return roots[0];
  }
  const roots=[];let visited=0;
  async function visit(directory,depth) {
    if(depth>6||++visited>4096)throw Error('plugin tree exceeds bounded scan');
    const manifest=path.join(directory,'package.json');
    try {
      const v=await jsonFile(manifest);
      if(v.name==='@openclaw/memory-lancedb'&&v.version===pluginVersion)roots.push(directory);
    } catch(error) { if(error.code!=='ENOENT')throw error; }
    if(depth===6)return;
    for(const name of await fs.readdir(directory)) {
      if(name==='node_modules'||name==='dist'||name.startsWith('.'))continue;
      const child=path.join(directory,name);
      let info;try{info=await fs.lstat(child);}catch(error){if(error.code==='ENOENT')continue;throw error;}
      if(info.isDirectory()&&!info.isSymbolicLink())await visit(child,depth+1);
    }
  }
  await visit(pluginRoot,0);
  if(roots.length!==1)throw Error('proof plugin unavailable or ambiguous');
  return roots[0];
}
async function memoryDbSmoke(pluginRoot,pluginVersion) {
  if (!/^[0-9]+\.[0-9]+\.[0-9]+$/.test(pluginVersion||'')) throw Error('invalid smoke plugin version');
  const pluginRootPath=await findPinnedMemoryDb(pluginRoot,pluginVersion);
  const smokeRoot=await fs.mkdtemp(path.join(os.tmpdir(),'ai-stand-memorydb-smoke-'));
  const dbPath=path.join(smokeRoot,'synthetic-lancedb');
  let db;
  try {
    const module=await import(pathToFileURL(path.join(pluginRootPath,'dist/lancedb-store.js')));
    if(typeof module.MemoryDB!=='function')throw Error('pinned MemoryDB adapter unavailable');
    db=new module.MemoryDB(dbPath,3);
    const alpha='synthetic-agent-alpha';
    const beta='synthetic-agent-beta';
    await db.store(alpha,{text:'synthetic-alpha-marker',vector:[1,0,0],importance:0.7,category:'other'});
    await db.store(beta,{text:'synthetic-beta-marker',vector:[0,1,0],importance:0.7,category:'other'});
    const alphaRows=await db.search(alpha,[1,0,0],4,0);
    const betaRows=await db.search(beta,[1,0,0],4,0);
    if(alphaRows.length!==1||alphaRows[0].entry.text!=='synthetic-alpha-marker'||betaRows.length!==1
       ||betaRows[0].entry.text!=='synthetic-beta-marker'||betaRows[0].entry.id===alphaRows[0].entry.id
       ||alphaRows[0].entry.vector.length!==3)throw Error('pinned MemoryDB search differs');
    process.stdout.write('AI_STAND_MEMORYDB_SMOKE='+JSON.stringify({version:1,pluginVersion,
      dimensions:3,resultCount:alphaRows.length+betaRows.length,foreignAgentResultCount:0,
      resultIdsSha256:sha(JSON.stringify(alphaRows.map(row=>row.entry.id).sort()))})+'\n');
  } finally {
    await db?.close();
    await fs.rm(smokeRoot,{recursive:true,force:true});
  }
}
async function memoryDbReadonlyProbe(pluginRoot,pluginVersion,dbPath,dimensions,expectedRowsArg) {
  if(!/^[0-9]+\.[0-9]+\.[0-9]+$/.test(pluginVersion||'')
      || !/^(\/home\/ai\/\.openclaw\/memory|\/memory)\/[A-Za-z0-9_.-]+$/.test(dbPath||'')
      || !/^[1-9][0-9]*$/.test(dimensions||'')||!Number.isSafeInteger(Number(dimensions))||Number(dimensions)>65536
      || !(expectedRowsArg==='auto'||/^(0|[1-9][0-9]*)$/.test(expectedRowsArg||''))
      || (expectedRowsArg!=='auto'&&(!Number.isSafeInteger(Number(expectedRowsArg))
      || Number(expectedRowsArg)>100000)))throw Error('invalid owner index probe inputs');
  const root=await findPinnedMemoryDb(pluginRoot,pluginVersion);
  const {loadLanceDbModule}=await import(pathToFileURL(path.join(root,'dist/lancedb-runtime.js')));
  const {memoryAgentPredicate}=await import(pathToFileURL(path.join(root,'dist/lancedb-schema.js')));
  const lance=await loadLanceDbModule();
  const rawDb=await lance.connect(dbPath);
  let table;
  try {
    const names=await rawDb.tableNames();
    if(names.length!==1||names[0]!=='memories')throw Error('owner index table is absent or ambiguous');
    table=await rawDb.openTable('memories');
    const schema=await table.schema();
    const vector=schema.fields.find(field=>field.name==='vector');
    const actualRows=await table.countRows();
    const expectedRows=expectedRowsArg==='auto'?actualRows:Number(expectedRowsArg);
    if(!Number.isSafeInteger(actualRows)||actualRows>100000||actualRows!==expectedRows
       ||!vector||vector.type.listSize!==Number(dimensions)
       ||!schema.fields.some(field=>field.name==='agentId'))
      throw Error('owner index schema or inventory differs');
    const rows=expectedRows?await table.query().select(['agentId']).limit(Number(expectedRows)).toArray():[];
    const agents=[...new Set(rows.map(row=>row.agentId))].sort();
    if(rows.length!==Number(expectedRows)||agents.length>10000
       ||agents.some(agent=>typeof agent!=='string'||!/^[a-z][a-z0-9_-]{0,63}$/.test(agent)))
      throw Error('owner index agent inventory differs');
    // MemoryDB acquires a writable custody lock on open. Prove the same
    // owner-filtered vector search on the read-only copy through LanceDB.
    const zeroVector=Array(Number(dimensions)).fill(0);
    const ids=[];let resultCount=0;
    for(const agent of agents) {
      const found=await table.vectorSearch(zeroVector).where(memoryAgentPredicate(agent))
        .select(['id','agentId','vector']).limit(expectedRows).toArray();
      if(!Array.isArray(found)||found.some(item=>item?.agentId!==agent||typeof item.id!=='string'
          ||Array.from(item.vector||[]).length!==Number(dimensions)))
        throw Error('owner index search output differs');
      for(const item of found)ids.push(item.id);
      resultCount+=found.length;
    }
    if(resultCount!==Number(expectedRows)||new Set(ids).size!==Number(expectedRows))
      throw Error('owner index search did not return complete unique inventory');
    process.stdout.write('AI_STAND_MEMORYDB_READONLY='+JSON.stringify({version:1,pluginVersion,
      dimensions:Number(dimensions),rowCount:resultCount,agentCount:agents.length,
      resultIdsSha256:sha(JSON.stringify(ids.sort()))})+'\n');
  } finally {table?.close();rawDb.close();}
}
async function main() {
  if(process.argv.length===8&&process.argv[2]==='--memorydb-readonly') {
    await memoryDbReadonlyProbe(...process.argv.slice(3));
    return;
  }
  if(process.argv.length===5&&process.argv[2]==='--memorydb-smoke') {
    await memoryDbSmoke(process.argv[3],process.argv[4]);
    return;
  }
  const [source,target,generation,pluginVersion,nonce]=process.argv.slice(2);
  if (process.argv.length!==7 || !/^[A-Za-z0-9_.-]+$/.test(source||'') || source==='.' || source==='..'
      || !/^[a-f0-9]{64}$/.test(generation||'') || target!==`lancedb-${generation.slice(0,16)}`
      || !/^[0-9]+\.[0-9]+\.[0-9]+$/.test(pluginVersion||'') || !/^[a-f0-9]{64}$/.test(nonce||''))
    throw Error('invalid proof arguments');
  const binding=await jsonFile('/run/secrets/ai-stand-owner-binding');
  if (binding.sourcePath!==source||binding.targetPath!==target||binding.targetGeneration!==generation
      || !/^[a-f0-9]{24}$/.test(binding.tenantHash||'') || !Number.isSafeInteger(binding.sourceDimensions)
      || !Number.isSafeInteger(binding.targetDimensions) || binding.sourceDimensions<1 || binding.targetDimensions<1)
    throw Error('proof binding mismatch');
  const canonical=Object.fromEntries(Object.entries(binding).sort(([a],[b])=>a.localeCompare(b)));
  const bindingSha=sha(JSON.stringify(canonical));
  const sourceAbsent=[sha('ai-stand:owner-memory-absent:v1'),sha('ai-stand:owner-index-absent:v1')]
    .includes(binding.sourceIndexTreeSha256);
  for(const directory of ['/memory',...(sourceAbsent?[]:[`/memory/${source}`]),`/memory/${target}`,
    '/memory/.ai-stand-migration',`/memory/.ai-stand-migration/${generation}`,'/opt/ai-stand-verifier/projects']) {
    await requireDirectoryChain(directory);
  }
  if(sourceAbsent && await fs.lstat(`/memory/${source}`).then(()=>true,error=>{
    if(error.code==='ENOENT')return false;throw error;
  }))throw Error('verified absent source index appeared');
  const receipt=await jsonFile(`/memory/.ai-stand-migration/${generation}/receipt.json`);
  if (receipt.state!=='complete'||receipt.generation!==generation||receipt.tenantHash!==binding.tenantHash
      || receipt.ownerBindingSha256!==bindingSha||receipt.sourceGeneration!==binding.sourceGeneration
      || receipt.source!==source||receipt.target!==target||receipt.dimensions!==binding.targetDimensions
      || !Number.isSafeInteger(receipt.rows)||receipt.rows<0||receipt.rows>100000
      || !/^[a-f0-9]{64}$/.test(receipt.metadataSha256||'')) throw Error('proof receipt mismatch');
  const projects='/opt/ai-stand-verifier/projects';const roots=[];
  for(const name of await fs.readdir(projects)) {
    const pkg=path.join(projects,name,'node_modules/@openclaw/memory-lancedb/package.json');
    try { const v=await jsonFile(pkg);if(v.name==='@openclaw/memory-lancedb'&&v.version===pluginVersion)roots.push(path.dirname(pkg)); }
    catch(error){if(error.code!=='ENOENT')throw error;}
  }
  if(roots.length!==1)throw Error('proof plugin unavailable');
  const {loadLanceDbModule}=await import(pathToFileURL(path.join(roots[0],'dist/lancedb-runtime.js')));
  const lance=await loadLanceDbModule();
  const db2=await lance.connect(path.join('/memory',target));
  if(sourceAbsent) {
    try {
      const names=await db2.tableNames();
      if(names.length!==1||names[0]!=='memories'||receipt.rows!==0||receipt.metadataSha256!==sha('[]'))
        throw Error('absent source target inventory differs');
      const table=await db2.openTable('memories');
      try {
        const schema=await table.schema();
        if(schema.fields.find(x=>x.name==='vector')?.type.listSize!==binding.targetDimensions
            ||await table.countRows()!==0)throw Error('absent source target schema differs');
      } finally {table.close();}
    } finally {db2.close();}
  } else {
  const db1=await lance.connect(path.join('/memory',source));
  try {
    const names1=await db1.tableNames(),names2=await db2.tableNames();
    if(names1.length!==1||names1[0]!=='memories'||names2.length!==1||names2[0]!=='memories')throw Error('unsupported proof tables');
    const a=await db1.openTable('memories'),b=await db2.openTable('memories');
    try {
      const schema1=await a.schema(),schema2=await b.schema();
      const fields1=schema1.fields.map(x=>x.name),fields2=schema2.fields.map(x=>x.name);
      if(JSON.stringify(fields1)!==JSON.stringify(fields2)
          || schema1.fields.find(x=>x.name==='vector')?.type.listSize!==binding.sourceDimensions
          || schema2.fields.find(x=>x.name==='vector')?.type.listSize!==binding.targetDimensions
          || await a.countRows()!==receipt.rows || await b.countRows()!==receipt.rows) throw Error('proof schema differs');
      const rows1=receipt.rows?await a.query().limit(receipt.rows).toArray():[];
      const rows2=receipt.rows?await b.query().limit(receipt.rows).toArray():[];
      const clean=rows=>rows.map(row=>Object.fromEntries(fields1.filter(field=>field!=='vector').map(field=>[field,row[field]])))
        .sort((x,y)=>String(x.id).localeCompare(String(y.id)));
      const aa=clean(rows1),bb=clean(rows2);
      if(rows1.length!==receipt.rows||rows2.length!==receipt.rows||new Set(aa.map(x=>x.id)).size!==receipt.rows
          ||JSON.stringify(aa)!==JSON.stringify(bb)||sha(JSON.stringify(aa))!==receipt.metadataSha256)
        throw Error('proof content differs');
      for(const row of rows2){const vector=Array.from(row.vector||[]);const norm=vector.reduce((n,v)=>Math.hypot(n,v),0);
        if(vector.length!==binding.targetDimensions||vector.some(v=>typeof v!=='number'||!Number.isFinite(v))
            ||!Number.isFinite(norm)||Math.abs(norm-1)>0.001)throw Error('proof vector differs');}
    } finally {a.close();b.close();}
  } finally {db1.close();db2.close();}
  }
  await memoryDbReadonlyProbe('/opt/ai-stand-verifier/projects',pluginVersion,`/memory/${target}`,
    String(receipt.dimensions),String(receipt.rows));
  process.stdout.write('AI_STAND_LANCEDB_VERIFIED='+JSON.stringify({version:1,tenantHash:binding.tenantHash,
    generation,nonce,sourceGeneration:binding.sourceGeneration,ownerBindingSha256:bindingSha,
    metadataSha256:receipt.metadataSha256,rows:receipt.rows,dimensions:receipt.dimensions})+'\n');
}
main().catch(()=>{process.stderr.write('LanceDB independent verification failed\n');process.exitCode=1;});
