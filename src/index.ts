import { zipSync, unzipSync, strToU8, strFromU8 } from 'fflate';
import type { Env, DriveRow, DriveType, Session } from './types';
import { INITIAL_SCHEMA_SQL } from './install-schema';
import { passwordHash, verifyPassword, signSession, verifySession, encryptSecret, decryptSecret, randomToken, sha256Hex } from './crypto';

const JSON_HEADERS = {'content-type':'application/json; charset=utf-8','cache-control':'no-store','x-content-type-options':'nosniff'};
const now = () => new Date().toISOString();
const json = (data:unknown,status=200,headers:Record<string,string>={}) => new Response(JSON.stringify(data),{status,headers:{...JSON_HEADERS,...headers}});
const err = (code:string,status=400,message='') => json({ok:false,error:code,message:message||code},status);
const text = (v:unknown, max=10000) => typeof v==='string'?v.slice(0,max):'';
const parseJson = <T>(v:string|undefined|null, fallback:T):T => {try{return v?JSON.parse(v) as T:fallback}catch{return fallback}};
const validId = (id:string) => /^[A-Z0-9]{32}$/.test(id);
const randomChars = (n:number) => {const chars='0123456789ABCDEFGHJKLMNPQRSTUVWXYZ';const a=new Uint8Array(n);crypto.getRandomValues(a);return [...a].map(x=>chars[x%chars.length]).join('')};
function makeId(prefix:string, folder:string){const d=new Date(Date.now()+8*3600000);const stamp=[d.getUTCFullYear(),String(d.getUTCMonth()+1).padStart(2,'0'),String(d.getUTCDate()).padStart(2,'0'),String(d.getUTCHours()).padStart(2,'0'),String(d.getUTCMinutes()).padStart(2,'0')].join('');return `${prefix}${stamp}${folder}${randomChars(14)}`;}
function getCookie(req:Request,name:string){const raw=req.headers.get('cookie')||'';for(const p of raw.split(';')){const [k,...v]=p.trim().split('=');if(k===name)return decodeURIComponent(v.join('='));}return '';}
async function log(env:Env,action:string,detail:unknown={},level='info',requestId=''){const enriched=detail&&typeof detail==='object'&&!Array.isArray(detail)?{actor:'admin',...(detail as Record<string,unknown>)}:{actor:'admin',detail};await env.DB.prepare('INSERT INTO logs(created_at,level,action,detail_json,request_id) VALUES(?,?,?,?,?)').bind(now(),level,action,JSON.stringify(enriched),requestId).run();}
async function userSession(req:Request,env:Env):Promise<Session|null>{const token=getCookie(req,'pdb_session');if(!token)return null;const secret=await runtimeSecret(env,'session');const s=await verifySession(token,secret) as Session|null;if(!s||!s.exp||s.exp<Date.now()/1000)return null;return s;}
async function requireSession(req:Request,env:Env){const s=await userSession(req,env);return s;}
async function requireSettings(req:Request,env:Env){const t=req.headers.get('x-settings-token')||req.headers.get('settings-token')||getCookie(req,'pdb_settings')||req.headers.get('authorization')?.replace(/^Bearer\s+/i,'')||new URL(req.url).searchParams.get('settings_token')||'';if(!t)return false;const secret=await runtimeSecret(env,'session');const s=await verifySession(t,secret) as (Session&{purpose?:string})|null;return !!s&&s.purpose==='settings'&&s.exp>Date.now()/1000;}
async function getSetting(env:Env,key:string,def=''){const r=await env.DB.prepare('SELECT value FROM app_settings WHERE key=?').bind(key).first<{value:string}>();return r?.value??def;}
async function setSetting(env:Env,key:string,value:string){await env.DB.prepare('INSERT INTO app_settings(key,value,updated_at) VALUES(?,?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value,updated_at=excluded.updated_at').bind(key,value,now()).run();}

async function runtimeSecret(env:Env,kind:'session'|'app'):Promise<string>{const envValue=kind==='session'?env.SESSION_SECRET:env.APP_SECRET;if(envValue)return envValue;const key=kind==='session'?'_runtime_session_secret':'_runtime_app_secret';let row=await env.DB.prepare('SELECT value FROM app_settings WHERE key=?').bind(key).first<{value:string}>();if(row?.value)return row.value;const generated=randomToken(48);await env.DB.prepare('INSERT OR IGNORE INTO app_settings(key,value,updated_at) VALUES(?,?,?)').bind(key,generated,now()).run();row=await env.DB.prepare('SELECT value FROM app_settings WHERE key=?').bind(key).first<{value:string}>();if(!row?.value)throw new Error(`RUNTIME_SECRET_INIT_FAILED:${kind}`);return row.value;}
async function driveRows(env:Env,type?:DriveType){const q=type?env.DB.prepare('SELECT * FROM drives WHERE enabled=1 AND drive_type=? ORDER BY priority ASC'):env.DB.prepare('SELECT * FROM drives WHERE enabled=1 ORDER BY priority ASC');const r=type?await q.bind(type).all<DriveRow>():await q.all<DriveRow>();return r.results||[];}
async function driveSecrets(env:Env,d:DriveRow){const secret=await runtimeSecret(env,'app');return {api:await decryptSecret(d.api_secret_enc,secret),sync:await decryptSecret(d.sync_secret_enc,secret)};}
function apiUrl(base:string,action:string,extra:Record<string,string>={}){const u=new URL(base);u.searchParams.set('action',action);for(const [k,v] of Object.entries(extra))u.searchParams.set(k,v);return u.toString();}
async function callDrive(env:Env,d:DriveRow,action:string,opts:RequestInit={},sync=false,query:Record<string,string>={}){const secrets=await driveSecrets(env,d);const domains=parseJson<string[]>(d.domains_json,[]);let last:unknown=null;for(const base of domains){try{const h=new Headers(opts.headers);h.set('X-Drive-Secret',sync?secrets.sync:secrets.api);const res=await fetch(apiUrl(base,action,query),{...opts,headers:h,signal:AbortSignal.timeout(action==='health'?12000:120000)});if(res.ok||res.status===409){return {response:res,domain:base};}last=new Error(`HTTP ${res.status} ${base}`);}catch(e){last=e;}}throw last||new Error('NO_DRIVE_DOMAIN');}
async function driveHealth(env:Env,d:DriveRow){try{const {response,domain}=await callDrive(env,d,'health',{},false);const body=await response.json() as any;const typeMatches=body.drive_type===d.drive_type;return {ok:response.ok&&body.ok===true&&typeMatches,domain,body,error:!response.ok?`HTTP ${response.status}`:(!typeMatches?`网盘类型不匹配：PHP=${body.drive_type} / Worker=${d.drive_type}`:'')};}catch(e){return {ok:false,domain:'',body:null,error:String(e)};}}
function checkClientStatus(client:any,d:DriveRow){const tested=Array.isArray(client?.[d.id]);const statuses=tested?client[d.id]:[];const domains=parseJson<string[]>(d.domains_json,[]);const available=domains.filter(x=>statuses.some((s:any)=>s.url===x&&s.ok===true));return {tested,all:domains.length>0&&available.length===domains.length,any:available.length>0,available,failed:domains.filter(x=>!available.includes(x))};}

const BACKUP_TABLES=['app_users','app_settings','drives','folders','files','articles','folder_migrations','logs','backup_runs','tags','login_attempts','id_registry'];
async function createBackupArchive(env:Env,maxBytes:number){
 const entries:Record<string,Uint8Array>={};for(const t of BACKUP_TABLES){const r=await env.DB.prepare(`SELECT * FROM ${t}`).all<any>();entries[`database/${t}.json`]=strToU8(JSON.stringify(r.results||[]));}
 const drives=await driveRows(env,'data');const indexedRows=await env.DB.prepare('SELECT file_id FROM files WHERE deleted_at IS NULL').all<any>();const indexedIds=new Set((indexedRows.results||[]).map(x=>x.file_id));const exportedIds=new Set<string>();let total=0;const driveManifest:any[]=[];
 for(const d of drives){const x=await callDrive(env,d,'sync-export',{},true);const manifest=await x.response.json() as any;if(!x.response.ok||!manifest.ok)throw new Error(`${d.name}: sync-export 失败`);driveManifest.push({drive_id:d.id,generation:manifest.generation,count:manifest.count,domain:x.domain});entries[`drive_records/${d.id}.json`]=strToU8(JSON.stringify(manifest.items||[]));for(const rec of manifest.items||[]){exportedIds.add(rec.file_id);const data=await fetchDriveBlob(env,d,rec.file_id);total+=data.blob.byteLength;if(total>maxBytes)throw new Error(`备份文件总大小超过 Worker 安全限制 ${(maxBytes/1024/1024).toFixed(0)} MiB`);entries[`drives/${d.id}/${rec.file_id}.blob`]=new Uint8Array(data.blob);}}
 const missing=[...indexedIds].filter(id=>!exportedIds.has(id));if(missing.length)throw new Error(`D1 中有 ${missing.length} 个有效文件未能从数据盘导出 blob，已停止备份，示例 ID：${missing.slice(0,5).join(',')}`);entries['manifest.json']=strToU8(JSON.stringify({format:'PDBACKUP1',created_at:now(),version:'1.0.0',drive_manifest:driveManifest,blob_bytes:total,includes_blobs:true}));const zipped=zipSync(entries,{level:0});if(zipped.byteLength>maxBytes)throw new Error(`压缩包超过 Worker 安全限制 ${(maxBytes/1024/1024).toFixed(0)} MiB`);return {zipped,driveManifest,blobBytes:total};
}
async function deliverBackup(env:Env,zipped:Uint8Array,name:string,selected:string[]=[]){const backups=await driveRows(env,'backup');const targets=selected.length?backups.filter(x=>selected.includes(x.id)):backups;const results:any[]=[];for(const d of targets){try{const form=new FormData();form.set('name',name);form.set('archive',new Blob([zipped.buffer as ArrayBuffer],{type:'application/zip'}),name);const r=await callDrive(env,d,'backup-upload',{method:'POST',body:form});const body=await r.response.json() as any;results.push({drive_id:d.id,ok:r.response.ok&&body.ok===true,body});}catch(e){results.push({drive_id:d.id,ok:false,error:String(e)});}}return results;}

async function performSync(env:Env,source:DriveRow,targets:DriveRow[],confirmEmpty=false,confirmShrink=false){
 const exp=await callDrive(env,source,'sync-export',{},true);const manifest=await exp.response.json() as any;if(!exp.response.ok||!manifest.ok)throw new Error('主数据盘 sync-export 失败');if((manifest.count||0)===0&&!confirmEmpty)throw new Error('EMPTY_SNAPSHOT_CONFIRMATION_REQUIRED');
 for(const target of targets){
  let currentCount=0;
  try{
   const st=await callDrive(env,target,'health',{},false);
   const status=await st.response.json() as any;
   currentCount=Number(status.file_count||0);
  }catch{currentCount=0;}
  if(currentCount>=3&&Number(manifest.count||0)<currentCount*0.5&&!confirmShrink)throw new Error(`SYNC_SHRINK_CONFIRMATION_REQUIRED: 备用盘 ${target.name} 当前 ${currentCount} 个文件，主盘清单仅 ${manifest.count} 个，疑似数据大幅减少；需要管理员明确确认后才能覆盖。`);
 }
 const results:any[]=[];
 for(const target of targets){const batch=randomToken(12);try{const start=await callDrive(env,target,'sync-start',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({batch_id:batch,expected_count:manifest.count,file_ids:(manifest.items||[]).map((x:any)=>x.file_id),source_generation:manifest.generation,confirm_empty_snapshot:confirmEmpty})},true);if(!start.response.ok)throw new Error(`sync-start HTTP ${start.response.status}`);for(const rec of manifest.items||[]){const downloaded=await fetchDriveBlob(env,source,rec.file_id);const f=new FormData();f.set('batch_id',batch);f.set('file_id',rec.file_id);f.set('record',JSON.stringify(rec));f.set('file',new Blob([downloaded.blob]),`${rec.file_id}.blob`);const uploaded=await callDrive(env,target,'sync-file',{method:'POST',body:f},true);if(!uploaded.response.ok)throw new Error(`sync-file ${rec.file_id} HTTP ${uploaded.response.status}`);}const commit=await callDrive(env,target,'sync-commit',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({batch_id:batch})},true);if(!commit.response.ok)throw new Error(`sync-commit HTTP ${commit.response.status}`);results.push({drive_id:target.id,ok:true,count:manifest.count});}catch(e){results.push({drive_id:target.id,ok:false,error:String(e)});}}
 return {source:source.id,generation:manifest.generation,count:manifest.count,results};
}
async function uploadToDrive(env:Env,d:DriveRow,id:string,blob:Blob,fields:{metadata:string;encrypted:string;mime:string;name:string}){const form=new FormData();form.set('file_id',id);form.set('file',blob,fields.name||`${id}.blob`);form.set('metadata',fields.metadata);form.set('encrypted',fields.encrypted);form.set('mime',fields.mime);const result=await callDrive(env,d,'upload',{method:'POST',body:form});const body=await result.response.json() as any;if(!result.response.ok||!body.ok)throw new Error(body.message||body.error||`UPLOAD_HTTP_${result.response.status}`);return {domain:result.domain,body};}
async function fetchDriveBlob(env:Env,d:DriveRow,id:string){const {response,domain}=await callDrive(env,d,'download',{},false,{file_id:id});if(!response.ok)throw new Error(`DOWNLOAD_HTTP_${response.status}`);return {blob:await response.arrayBuffer(),domain,headers:response.headers};}

// Real-time synchronization helper: triggers data -> replica sync
async function triggerRealtimeSync(env:Env){
 try{
  const sources=await driveRows(env,'data'),replicas=await driveRows(env,'replica');
  if(!sources.length||!replicas.length)return;
  await performSync(env,sources[0],replicas,true,true);
  await setSetting(env,'last_replica_sync_at',now());
  await setSetting(env,'needs_replica_sync','0');
  await log(env,'replica.realtime_sync',{status:'success',source:sources[0].id,target_count:replicas.length},'info');
 }catch(e){
  console.warn('REALTIME_SYNC_FAILED',e);
  await setSetting(env,'needs_replica_sync','1');
  await log(env,'replica.realtime_sync.failed',{error:String(e)},'warning');
 }
}

const REQUIRED_MIGRATIONS=['0001_init.sql','0002_seed.sql','0003_relations.sql','0004_settings_username.sql','0005_login_rate_limit.sql','0006_global_id_registry.sql'];
const REQUIRED_TABLES=['app_users','app_settings','drives','folders','files','articles','folder_migrations','logs','backup_runs','tags','login_attempts','id_registry'];
const REQUIRED_COLUMNS:Record<string,string[]>={
 app_users:['id','username','password_salt','password_hash','settings_salt','settings_hash','created_at','updated_at','settings_username'],
 app_settings:['key','value','updated_at'],
 drives:['id','name','drive_type','domains_json','api_secret_enc','sync_secret_enc','priority','enabled','last_health_json','last_checked_at','created_at','updated_at'],
 folders:['folder_code','name','description','created_at','updated_at'],
 files:['file_id','prefix','folder_code','extension','mime','created_at','bytes','sha256','encrypted','metadata_cipher','placements_json','deleted_at','related_ids_json','category','source_name','trashed_at'],
 articles:['article_id','folder_code','syntax','created_at','updated_at','content_cipher','attachment_ids_json','deleted_at'],
 folder_migrations:['id','folder_code','old_path','new_path','changed_at','note'],
 logs:['id','created_at','level','action','detail_json','request_id'],
 backup_runs:['id','created_at','status','filename','bytes','detail_json'],
 tags:['tag','usage_count','updated_at'],
 login_attempts:['id','ip_hash','attempted_at','success'],
 id_registry:['object_id','object_type','created_at']
};
const CLOUDFLARE_SYSTEM_TABLES=['_cf_KV'];
const INSTALLER_TABLES=['d1_migrations','_pdb_install_lock',...CLOUDFLARE_SYSTEM_TABLES,...REQUIRED_TABLES];
async function tableNames(env:Env){const t=await env.DB.prepare("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'").all<any>();return new Set<string>((t.results||[]).map((x:any)=>String(x.name)));}
async function tableColumns(env:Env,table:string){const r=await env.DB.prepare(`PRAGMA table_info(${table})`).all<any>();return new Set<string>((r.results||[]).map((x:any)=>String(x.name)));}
async function inspectInstallation(env:Env){
 if(!env.DB)return {db_bound:false,migrations_applied:false,initialized:false,installable:false,db_error:'D1 binding DB is missing'};
 try{
  const names=await tableNames(env);
  const unknown=[...names].filter(x=>!INSTALLER_TABLES.includes(x));
  let migrationNames:string[]=[];
  if(names.has('d1_migrations')){
   const cols=await tableColumns(env,'d1_migrations');
   if(!['id','name','applied_at'].every(x=>cols.has(x)))return {db_bound:true,migrations_applied:false,initialized:false,installable:false,existing_tables:[...names],missing_tables:REQUIRED_TABLES.filter(x=>!names.has(x)),db_error:'d1_migrations 表结构不兼容，未执行任何修改'};
   const m=await env.DB.prepare('SELECT name FROM d1_migrations').all<any>();migrationNames=(m.results||[]).map((x:any)=>String(x.name));
  }
  const missingTables=REQUIRED_TABLES.filter(x=>!names.has(x));
  const missingColumns:string[]=[];
  for(const table of REQUIRED_TABLES){if(!names.has(table))continue;const cols=await tableColumns(env,table);for(const col of REQUIRED_COLUMNS[table]||[])if(!cols.has(col))missingColumns.push(`${table}.${col}`);}
  const repairableColumns=new Set(['app_users.settings_username','files.related_ids_json','files.category','files.source_name','files.trashed_at']);
  const incompatibleColumns=missingColumns.filter(x=>!repairableColumns.has(x));
  const migrationsApplied=missingTables.length===0&&missingColumns.length===0&&REQUIRED_MIGRATIONS.every(x=>migrationNames.includes(x));
  const initialized=migrationsApplied?!!(await env.DB.prepare('SELECT id FROM app_users WHERE id=1').first<any>()):false;
  const installable=unknown.length===0&&incompatibleColumns.length===0&&!migrationsApplied;
  return {db_bound:true,migrations_applied:migrationsApplied,initialized,installable,existing_tables:[...names],missing_tables:missingTables,missing_columns:missingColumns,incompatible_columns:incompatibleColumns,unknown_tables:unknown,missing_migrations:REQUIRED_MIGRATIONS.filter(x=>!migrationNames.includes(x)),db_error:incompatibleColumns.length?`存在无法自动补齐的字段：${incompatibleColumns.join(', ')}`:unknown.length?`存在非本项目表：${unknown.join(', ')}`:''};
 }catch(e){return {db_bound:true,migrations_applied:false,initialized:false,installable:false,existing_tables:[],missing_tables:REQUIRED_TABLES,db_error:String(e)};}
}
async function acquireInstallLock(env:Env){
 await env.DB.prepare('CREATE TABLE IF NOT EXISTS _pdb_install_lock (lock_key TEXT PRIMARY KEY, token TEXT NOT NULL, expires_at INTEGER NOT NULL)').run();
 const token=randomToken(16),expires=Date.now()+5*60*1000;
 const lock=await env.DB.prepare("INSERT INTO _pdb_install_lock(lock_key,token,expires_at) VALUES('initial-install',?,?) ON CONFLICT(lock_key) DO UPDATE SET token=excluded.token,expires_at=excluded.expires_at WHERE _pdb_install_lock.expires_at < ?").bind(token,expires,Date.now()).run();
 if(Number((lock as any).meta?.changes||0)!==1)throw new Error('INSTALL_ALREADY_RUNNING');
 return token;
}
async function releaseInstallLock(env:Env,token:string){await env.DB.prepare("DELETE FROM _pdb_install_lock WHERE lock_key='initial-install' AND token=?").bind(token).run().catch(()=>{});}
async function applyInitialSchema(env:Env,heldToken?:string){
 const token=heldToken||await acquireInstallLock(env);
 try{
  const statements=INITIAL_SCHEMA_SQL.split(';').map(x=>x.replace(/^\s*--.*$/gm,'').trim()).filter(Boolean);
  for(const raw of statements){
   const alter=raw.match(/^ALTER\s+TABLE\s+([A-Za-z_][\w]*)\s+ADD\s+COLUMN\s+([A-Za-z_][\w]*)/i);
   if(alter){const cols=await tableColumns(env,alter[1]);if(cols.has(alter[2]))continue;}
   await env.DB.prepare(raw).run();
  }
  const state=await inspectInstallation(env);
  if(!state.migrations_applied)throw new Error(`INSTALL_VERIFY_FAILED tables=${(state.missing_tables||[]).join(',')} columns=${(state.missing_columns||[]).join(',')} migrations=${(state.missing_migrations||[]).join(',')}`);
  const seed=await env.DB.prepare("SELECT COUNT(*) AS n FROM app_settings").first<any>();
  if(Number(seed?.n||0)<5)throw new Error('INSTALL_VERIFY_FAILED_DEFAULT_SETTINGS');
  return state;
 }finally{
  if(!heldToken)await releaseInstallLock(env,token);
 }
}

async function api(req:Request,env:Env,ctx?:ExecutionContext):Promise<Response>{
 const url=new URL(req.url), path=url.pathname.replace(/\/+$/,'')||'/'; const method=req.method; const requestId=req.headers.get('cf-ray')||randomToken(8);
 if(method==='OPTIONS')return new Response(null,{status:204,headers:{'access-control-allow-methods':'GET,POST,PUT,DELETE,OPTIONS','access-control-allow-headers':'content-type,x-settings-token','access-control-max-age':'600'}});
 if(path==='/api/installation/status'&&method==='GET'){
  const state=await inspectInstallation(env);const secrets_ready=state.migrations_applied;
  const stage=!state.db_bound?'bind_database':state.migrations_applied?(state.initialized?'login':'create_admin'):(state.installable?'apply_migrations':'install_blocked');
  return json({ok:true,service:'personal-database-worker',version:'1.0.9',...state,secrets_ready,secrets_managed_automatically:true,stage});
 }
 if(path==='/api/installation/install'&&method==='POST'){
  if(!env.DB)return err('DATABASE_NOT_BOUND',503,'请先绑定 D1 数据库。');
  const origin=req.headers.get('origin');if(origin&&origin!==url.origin)return err('INSTALL_ORIGIN_FORBIDDEN',403,'安装请求必须来自当前 Worker 网站。');
  const body=await req.json().catch(()=>({})) as any;
  const force=body?.force===true;
  const state=await inspectInstallation(env);
  if(state.migrations_applied)return json({ok:true,already_installed:true,message:'数据库结构已经安装，无需重复执行。'});
  if(!force&&!state.installable)return err('DATABASE_SCHEMA_CONFLICT',409,'数据库存在无法识别的表或迁移结构。可使用强制安装进行非破坏性尝试；安装器不会删除其他表。');
  try{
   const verified=await applyInitialSchema(env);
   return json({ok:true,already_installed:false,migrations:REQUIRED_MIGRATIONS,message:force?'强制安装已执行，数据库结构验证成功。':'数据库结构已逐项创建并验证成功。',forced:force,verification:{tables:REQUIRED_TABLES.length,migrations:REQUIRED_MIGRATIONS.length,missing_tables:verified.missing_tables||[],missing_columns:verified.missing_columns||[]}});
  }catch(e){
   console.error('D1_AUTO_INSTALL_FAILED',e);
   const after=await inspectInstallation(env).catch(()=>null);
   return json({ok:false,error:'D1_AUTO_INSTALL_FAILED',message:String(e).includes('INSTALL_ALREADY_RUNNING')?'已有安装任务正在运行，请等待后重新检测。':'数据库初始化未全部完成；已保留成功步骤，修复原因后可安全重试。',detail:String(e),state:after},500);
  }
 }
 if(path==='/api/health')return json({ok:true,service:'personal-database-worker',version:'1.0.9',time:now(),database_bound:!!env.DB});
 if(!env.DB)return err('DATABASE_NOT_BOUND',503,'D1 尚未绑定。请按照安装向导绑定 D1 数据库后刷新页面。');
 if(path==='/api/setup'&&method==='POST'){
  const origin=req.headers.get('origin');if(origin&&origin!==url.origin)return err('SETUP_ORIGIN_FORBIDDEN',403,'初始化请求必须来自当前网站。');
  const b=await req.json().catch(()=>null);if(!b||!b.username||!b.password||!b.settings_username||!b.settings_password)return err('INVALID_SETUP',400,'请完整填写两套管理员账号和密码。');
  const exists=await env.DB.prepare('SELECT id FROM app_users WHERE id=1').first();if(exists)return err('ALREADY_INITIALIZED',409,'管理员账户已经创建，请直接登录。');
  const loginName=text(b.username,80).trim(),settingsName=text(b.settings_username,80).trim(),loginPass=text(b.password,300),settingsPass=text(b.settings_password,300);
  if(loginName.length<3||settingsName.length<3||loginPass.length<6||settingsPass.length<6)return err('WEAK_CREDENTIALS',400,'两个用户名至少 3 位，两套密码均至少 6 位。');if(loginName===settingsName||loginPass===settingsPass)return err('SECOND_CREDENTIALS_MUST_DIFFER',400,'网站设置二次验证账号和密码必须与登录凭据不同。');
  const sessionSecret=await runtimeSecret(env,'session');await runtimeSecret(env,'app');
  const p=await passwordHash(loginPass),s=await passwordHash(settingsPass);try{await env.DB.prepare('INSERT INTO app_users(id,username,password_salt,password_hash,settings_username,settings_salt,settings_hash,created_at,updated_at) VALUES(1,?,?,?,?,?,?,?,?)').bind(loginName,p.salt,p.hash,settingsName,s.salt,s.hash,now(),now()).run();}catch(e){const existsNow=await env.DB.prepare('SELECT id FROM app_users WHERE id=1').first().catch(()=>null);if(existsNow)return err('ALREADY_INITIALIZED',409,'管理员账户已经创建，请直接登录。');throw e;}await log(env,'system.setup',{username:loginName},'warning',requestId).catch(e=>console.warn('SETUP_AUDIT_LOG_FAILED',e));const ttl=Math.max(900,Math.min(86400,Number(env.SESSION_TTL_SECONDS||43200)));const token=await signSession({username:loginName,exp:Math.floor(Date.now()/1000)+ttl},sessionSecret);return json({ok:true,username:loginName,auto_login:true},200,{'set-cookie':`pdb_session=${encodeURIComponent(token)}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=${ttl}`});
 }
 if(path==='/api/login'&&method==='POST'){
  const sessionSecret=await runtimeSecret(env,'session');
  const b=await req.json().catch(()=>null);if(!b)return err('INVALID_JSON');const ip= req.headers.get('cf-connecting-ip')||'unknown';const ipHash=await sha256Hex(new TextEncoder().encode(ip));const since=new Date(Date.now()-15*60*1000).toISOString();const attempts=await env.DB.prepare('SELECT COUNT(*) AS n FROM login_attempts WHERE ip_hash=? AND success=0 AND attempted_at>=?').bind(ipHash,since).first<any>();if(Number(attempts?.n||0)>=10)return err('LOGIN_RATE_LIMITED',429,'登录尝试次数过多，请 15 分钟后再试');const u=await env.DB.prepare('SELECT * FROM app_users WHERE id=1').first<any>();if(!u)return err('NOT_INITIALIZED',409);
  if(text(b.username,80)!==u.username||!await verifyPassword(text(b.password,300),u.password_salt,u.password_hash)){await env.DB.prepare('INSERT INTO login_attempts(ip_hash,attempted_at,success) VALUES(?,?,0)').bind(ipHash,now()).run();await log(env,'auth.login.failed',{username:text(b.username,80)},'warning',requestId);return err('INVALID_CREDENTIALS',401);}
  await env.DB.prepare('DELETE FROM login_attempts WHERE ip_hash=?').bind(ipHash).run();await env.DB.prepare('INSERT INTO login_attempts(ip_hash,attempted_at,success) VALUES(?,?,1)').bind(ipHash,now()).run();const ttl=Math.max(900,Math.min(86400,Number(env.SESSION_TTL_SECONDS||43200)));const token=await signSession({username:u.username,exp:Math.floor(Date.now()/1000)+ttl},sessionSecret);await log(env,'auth.login',{username:u.username},'info',requestId);return json({ok:true,username:u.username},200,{'set-cookie':`pdb_session=${encodeURIComponent(token)}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=${ttl}`});
 }
 if(path==='/api/logout'&&method==='POST'){
  const res=json({ok:true},200);
  res.headers.append('set-cookie','pdb_session=; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=0');
  res.headers.append('set-cookie','pdb_settings=; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=0');
  return res;
 }
 if(path==='/api/session'&&method==='GET'){
  const s=await userSession(req,env);
  const u=await env.DB.prepare('SELECT id,username,settings_username FROM app_users WHERE id=1').first<any>();
  const isSettingsUnlocked=await requireSettings(req,env);
  return json({ok:true,initialized:!!u,authenticated:!!s,username:s?.username||'',settings_username:u?.settings_username||'settings-admin',settings_unlocked:isSettingsUnlocked});
 }
 const session=await requireSession(req,env);if(!session)return err('AUTH_REQUIRED',401,'需要登录后访问');
 if(path==='/api/settings/unlock'&&method==='POST'){
  const b=await req.json().catch(()=>null);const u=await env.DB.prepare('SELECT settings_username,settings_salt,settings_hash FROM app_users WHERE id=1').first<any>();if(!b||!u||text(b.username,80)!==u.settings_username||!await verifyPassword(text(b.password,300),u.settings_salt,u.settings_hash))return err('SETTINGS_PASSWORD_INVALID',403,'管理员设置专用账户或密码错误');
  const token=await signSession({username:session.username,purpose:'settings',exp:Math.floor(Date.now()/1000)+600},await runtimeSecret(env,'session'));
  const res=json({ok:true,token,expires_in:600},200);
  res.headers.append('set-cookie',`pdb_settings=${encodeURIComponent(token)}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=600`);
  return res;
 }
 if(path==='/api/settings/database/reinstall'&&method==='POST'){
  if(!await requireSettings(req,env))return err('SETTINGS_UNLOCK_REQUIRED',403,'重新安装数据库需要先解锁系统设置（需管理员二次密码验证）');
  const enabled=await getSetting(env,'allow_database_reinstall','0');if(enabled!=='1')return err('REINSTALL_DISABLED',403,'请先在后台系统设置中开启“允许重复安装数据库”。');
  const b=await req.json().catch(()=>null);if(!b||b.confirmation!=='RESET_DATABASE'||b.acknowledge_data_loss!==true)return err('REINSTALL_CONFIRMATION_REQUIRED',400,'必须输入 RESET_DATABASE 并明确确认数据将被清空。');
  let resetToken='';
  try{
   resetToken=await acquireInstallLock(env);
   for(const table of ['files','articles','folder_migrations','id_registry','tags','backup_runs','logs','login_attempts','drives','folders','app_settings','app_users','d1_migrations'])await env.DB.prepare(`DROP TABLE IF EXISTS ${table}`).run();
   await applyInitialSchema(env,resetToken);
   const verified=await inspectInstallation(env);if(!verified.migrations_applied)throw new Error('REINSTALL_VERIFY_FAILED');
   return json({ok:true,message:'数据库已重新初始化。原 D1 中的业务数据已清空，请重新创建管理员账号。'});
  }catch(e){console.error('D1_REINSTALL_FAILED',e);return err('D1_REINSTALL_FAILED',500,'重新安装失败。请检查 Worker 日志；确认备份后可以再次执行，系统会继续处理剩余步骤。');}
  finally{if(resetToken)await releaseInstallLock(env,resetToken);}
 }
 if(path==='/api/settings'&&method==='GET'){const r=await env.DB.prepare("SELECT key,value FROM app_settings WHERE key NOT LIKE '_runtime_%'").all<any>();return json({ok:true,settings:Object.fromEntries((r.results||[]).map(x=>[x.key,x.value]))});}
 if(path==='/api/vault/verifier'&&method==='GET'){const v=await getSetting(env,'vault_verifier','');return json({ok:true,verifier:v});}
 if(path==='/api/vault/verifier'&&method==='POST'){const v=await getSetting(env,'vault_verifier','');if(v)return err('VAULT_VERIFIER_ALREADY_SET',409,'保险库校验值已设置，不可重复设置');const b=await req.json().catch(()=>null);if(!b||!/^v1\.[A-Za-z0-9+/=]+\.[A-Za-z0-9+/=]+$/.test(text(b.verifier,10000)))return err('INVALID_VAULT_VERIFIER',400,'无效的保险库校验码');await setSetting(env,'vault_verifier',b.verifier);return json({ok:true});}
 if(path==='/api/settings'&&method==='POST'){
  if(!await requireSettings(req,env))return err('SETTINGS_UNLOCK_REQUIRED',403,'修改系统设置需要先解锁系统设置（需管理员二次密码验证）');const b=await req.json().catch(()=>null);if(!b||typeof b!=='object')return err('INVALID_SETTINGS',400,'系统设置参数格式错误');for(const [k,v] of Object.entries(b)){if(!/^[a-z0-9_]{1,80}$/.test(k)||k.startsWith('_runtime_'))continue;await setSetting(env,k,String(v));}await log(env,'settings.update',{keys:Object.keys(b)},'warning',requestId);return json({ok:true});
 }
 if(path==='/api/drives'&&method==='GET'){const r=await env.DB.prepare('SELECT id,name,drive_type,domains_json,priority,enabled,last_health_json,last_checked_at FROM drives ORDER BY priority').all<any>();return json({ok:true,items:(r.results||[]).map(x=>({...x,domains:parseJson(x.domains_json,[]),last_health:parseJson(x.last_health_json,null)}))});}
 if(path.startsWith('/api/drives/')&&path.endsWith('/sync-status')&&method==='GET'){
  const id=decodeURIComponent(path.split('/')[3]||'');const d=(await driveRows(env)).find(x=>x.id===id);if(!d)return err('DRIVE_NOT_FOUND',404,'未找到对应网盘');
  try{const r=await callDrive(env,d,'sync-status',{},true);const body=await r.response.json() as any;return json({ok:true,drive_id:id,status:body});}catch(e){return err('SYNC_STATUS_FAILED',502,String(e));}
 }
 if(path==='/api/drives'&&method==='POST'){
  if(!await requireSettings(req,env))return err('SETTINGS_UNLOCK_REQUIRED',403,'配置网盘需要先解锁系统设置（需管理员二次密码验证）');
  const b=await req.json().catch(()=>null);
  if(!b||!b.id||!['data','replica','backup'].includes(b.drive_type)||!Array.isArray(b.domains)||!b.domains.length||!b.api_secret)return err('INVALID_DRIVE',400,'网盘参数不完整：id、drive_type、domains、api_secret 为必填项');
  const syncSecret=b.drive_type==='backup'?(b.sync_secret||b.api_secret):b.sync_secret;
  if(!syncSecret)return err('INVALID_DRIVE',400,'数据盘与备用数据盘必须提供同步专用密钥');
  const id=text(b.id,40).toLowerCase().trim();if(!/^[a-z0-9_-]{2,40}$/.test(id))return err('INVALID_DRIVE_ID',400,'网盘 ID 格式错误：需为 2-40 位小写字母、数字或短横线/下划线');
  const domains=b.domains.map((x:string)=>text(x,300).trim().replace(/\/$/,'')).filter((x:string)=>{try{const u=new URL(x);return (u.protocol==='https:'||u.protocol==='http:')&&u.pathname.endsWith('api.php')}catch{return false}});if(!domains.length)return err('INVALID_DRIVE_DOMAINS',400,'域名需填写以 api.php 结尾的完整 HTTP/HTTPS 地址（如 https://example.com/public/api.php 或 https://example.com/api.php）');
  const existingDrive=await env.DB.prepare('SELECT drive_type FROM drives WHERE id=?').bind(id).first<any>();if(existingDrive&&existingDrive.drive_type!==b.drive_type&&existingDrive.drive_type==='data'){const used=await env.DB.prepare('SELECT COUNT(*) AS n FROM files WHERE deleted_at IS NULL AND placements_json LIKE ?').bind(`%${id}%`).first<any>();if(Number(used?.n||0)>0)return err('DRIVE_HAS_FILES',409,'此数据盘仍有文件，不能直接更改网盘类型');}
  const apiEnc=await encryptSecret(text(b.api_secret,500),await runtimeSecret(env,'app')),syncEnc=await encryptSecret(text(syncSecret,500),await runtimeSecret(env,'app'));
  await env.DB.prepare('INSERT INTO drives(id,name,drive_type,domains_json,api_secret_enc,sync_secret_enc,priority,enabled,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET name=excluded.name,drive_type=excluded.drive_type,domains_json=excluded.domains_json,api_secret_enc=excluded.api_secret_enc,sync_secret_enc=excluded.sync_secret_enc,priority=excluded.priority,enabled=excluded.enabled,updated_at=excluded.updated_at').bind(id,text(b.name||id,80),b.drive_type,JSON.stringify(domains),apiEnc,syncEnc,Number(b.priority)||100,b.enabled===false?0:1,now(),now()).run();
  await log(env,'drive.save',{id,drive_type:b.drive_type,domains});return json({ok:true,id});
 }
 if(path.startsWith('/api/drives/')&&method==='DELETE'){
  if(!await requireSettings(req,env))return err('SETTINGS_UNLOCK_REQUIRED',403,'删除网盘配置需要先解锁系统设置（需管理员二次密码验证）');const id=decodeURIComponent(path.split('/').pop()||'');const drive=await env.DB.prepare('SELECT drive_type FROM drives WHERE id=?').bind(id).first<any>();if(!drive)return err('DRIVE_NOT_FOUND',404,'未找到对应网盘');if(drive.drive_type==='data'){const used=await env.DB.prepare('SELECT COUNT(*) AS n FROM files WHERE deleted_at IS NULL AND placements_json LIKE ?').bind(`%${id}%`).first<any>();if(Number(used?.n||0)>0)return err('DRIVE_HAS_FILES',409,'此数据盘仍保存有效或回收站文件，请先迁移/清理文件再删除网盘配置');}await env.DB.prepare('DELETE FROM drives WHERE id=?').bind(id).run();await log(env,'drive.delete',{id},'warning');return json({ok:true});
 }
 if(path==='/api/drives/health'&&method==='POST'){
  const drives=await driveRows(env);const client=await req.json().catch(()=>({}));const items=[];for(const d of drives){const server=await driveHealth(env,d);const browser=checkClientStatus(client,d);let status='不可用';if(server.ok&&!browser.tested)status='用户端未检测';else if(server.ok&&browser.all)status='可用';else if(server.ok&&browser.any)status='部分域名不可用但仍有可用域名';else if(server.ok&&!browser.any)status='用户端无可用域名';else status='服务端 API 不可用';const item={id:d.id,name:d.name,drive_type:d.drive_type,status,server_ok:server.ok,server_domain:server.domain,server_error:server.error,client_tested:browser.tested,client_available:browser.available,client_failed:browser.failed,health:server.body};items.push(item);await env.DB.prepare('UPDATE drives SET last_health_json=?,last_checked_at=? WHERE id=?').bind(JSON.stringify(item),now(),d.id).run();}return json({ok:true,items});
 }
 if(path==='/api/folders'&&method==='GET'){
  const r=await env.DB.prepare(`SELECT f.folder_code, f.name, f.description, f.created_at, f.updated_at,
    (SELECT COUNT(*) FROM files WHERE folder_code=f.folder_code AND deleted_at IS NULL AND trashed_at IS NULL) as file_count,
    (SELECT COUNT(*) FROM articles WHERE folder_code=f.folder_code AND deleted_at IS NULL) as article_count
    FROM folders f ORDER BY f.created_at DESC`).all();
  return json({ok:true,items:r.results||[]});
 }
 if(path==='/api/folders'&&method==='POST'){
  if(!await requireSettings(req,env))return err('SETTINGS_UNLOCK_REQUIRED',403,'新建文件夹分类需要先解锁系统设置（需管理员二次密码验证）');
  const b=await req.json().catch(()=>null);
  const code=text(b?.folder_code,5).toUpperCase();
  if(!b||!/^[A-Z0-9]{5}$/.test(code)||!text(b.name,100))return err('INVALID_FOLDER',400,'板块编码必须为 5 位大写字母/数字，且名称不能为空');
  await env.DB.prepare('INSERT INTO folders(folder_code,name,description,created_at,updated_at) VALUES(?,?,?,?,?) ON CONFLICT(folder_code) DO UPDATE SET name=excluded.name,description=excluded.description,updated_at=excluded.updated_at').bind(code,text(b.name,100),text(b.description,500),now(),now()).run();
  await log(env,'folder.save',{folder_code:code,name:text(b.name,100)});
  return json({ok:true,folder_code:code});
 }
 if(path.startsWith('/api/folders/')&&method==='DELETE'){
  if(!await requireSettings(req,env))return err('SETTINGS_UNLOCK_REQUIRED',403,'删除文件夹分类需要先解锁系统设置（需管理员二次密码验证）');
  const code=decodeURIComponent(path.split('/').pop()||'').toUpperCase();
  const f=await env.DB.prepare('SELECT folder_code FROM folders WHERE folder_code=?').bind(code).first();
  if(!f)return err('FOLDER_NOT_FOUND',404,'未找到对应板块');
  const fileCount=await env.DB.prepare('SELECT COUNT(*) as n FROM files WHERE folder_code=? AND deleted_at IS NULL').bind(code).first<any>();
  const artCount=await env.DB.prepare('SELECT COUNT(*) as n FROM articles WHERE folder_code=? AND deleted_at IS NULL').bind(code).first<any>();
  const total=Number(fileCount?.n||0)+Number(artCount?.n||0);
  if(total>0&&url.searchParams.get('force')!=='true'){
   return err('FOLDER_NOT_EMPTY',409,`该板块下仍有 ${total} 个资源（${fileCount?.n||0} 个文件，${artCount?.n||0} 篇文章），请先迁移或清空资源后再删除板块。`);
  }
  await env.DB.prepare('DELETE FROM folders WHERE folder_code=?').bind(code).run();
  await log(env,'folder.delete',{folder_code:code},'warning',requestId);
  return json({ok:true,deleted:code});
 }
 if(path==='/api/folders/migrate'&&method==='POST'){
  if(!await requireSettings(req,env))return err('SETTINGS_UNLOCK_REQUIRED',403,'路径迁移需要先解锁系统设置（需管理员二次密码验证）');const b=await req.json().catch(()=>null);if(!b||!/^([A-Z0-9]{5})$/.test(b.folder_code||'')||!text(b.old_path,200)||!text(b.new_path,200))return err('INVALID_MIGRATION');const newCode=text(b.new_folder_code,5);if(newCode&&!/^[A-Z0-9]{5}$/.test(newCode))return err('INVALID_NEW_FOLDER_CODE');if(newCode){const exists=await env.DB.prepare('SELECT folder_code FROM folders WHERE folder_code=?').bind(newCode).first();if(!exists)return err('NEW_FOLDER_NOT_FOUND',404);await env.DB.prepare('UPDATE files SET folder_code=? WHERE folder_code=?').bind(newCode,b.folder_code).run();await env.DB.prepare('UPDATE articles SET folder_code=? WHERE folder_code=?').bind(newCode,b.folder_code).run();}await env.DB.prepare('INSERT INTO folder_migrations(folder_code,old_path,new_path,changed_at,note) VALUES(?,?,?,?,?)').bind(b.folder_code,text(b.old_path,200),text(b.new_path,200),now(),text(b.note,500)).run();await log(env,'folder.migrate',{...b,updated_folder_code:newCode||null},'warning');return json({ok:true,updated_folder_code:newCode||null});
 }
 if(path==='/api/files/id'&&method==='POST'){
  const b=await req.json().catch(()=>null);if(!b||!/^([A-Z0-9]{5})$/.test(b.folder_code||''))return err('INVALID_FOLDER_CODE');const folder=await env.DB.prepare('SELECT folder_code FROM folders WHERE folder_code=?').bind(b.folder_code).first();if(!folder)return err('FOLDER_NOT_FOUND',404);const map=parseJson<Record<string,string>>(await getSetting(env,'id_prefix_map','{}'),{});const ext=text(b.extension,16).toLowerCase().replace(/^\./,'');const kind=text(b.kind,20);const prefix=text(b.prefix||map[ext]||map[kind]||map.default||'B',1).toUpperCase();if(!/^[A-Z]$/.test(prefix))return err('INVALID_PREFIX');for(let i=0;i<8;i++){const id=makeId(prefix,b.folder_code);const r=await env.DB.prepare('INSERT OR IGNORE INTO id_registry(object_id,object_type,created_at) VALUES(?,?,?)').bind(id,'reserved',now()).run();if(r.meta.changes)return json({ok:true,file_id:id});}return err('ID_GENERATION_FAILED',500);
 }
 if(path==='/api/files'&&method==='GET'){
  const limit=Math.max(1,Math.min(500,Number(url.searchParams.get('limit')||200)));const offset=Math.max(0,Number(url.searchParams.get('offset')||0));const r=await env.DB.prepare('SELECT file_id,prefix,folder_code,extension,mime,created_at,bytes,sha256,encrypted,metadata_cipher,placements_json,related_ids_json,category,source_name,deleted_at,trashed_at FROM files WHERE deleted_at IS NULL AND trashed_at IS NULL ORDER BY created_at DESC LIMIT ? OFFSET ?').bind(limit,offset).all<any>();return json({ok:true,items:(r.results||[]).map(x=>({...x,placements:parseJson(x.placements_json,[]),related_ids:parseJson(x.related_ids_json,[])})),limit,offset});
 }
 if(path==='/api/files/upload'&&method==='POST'){
  const form=await req.formData();const file=form.get('file');if(!(file instanceof File))return err('FILE_REQUIRED');const folder=text(form.get('folder_code'),5),ext=text(form.get('extension'),16).toLowerCase().replace(/^\./,'');const category=text(form.get('category'),120);const metadataCipher=text(form.get('metadata_cipher'),1000000);const targets=parseJson<string[]>(text(form.get('targets'),4000),[]);const client=parseJson<any>(text(form.get('client_status'),20000),{});const confirm=form.get('confirm_partial')==='true';if(!/^[A-Z0-9]{5}$/.test(folder)||!category||!metadataCipher.startsWith('v1.')||!targets.length||!/^[a-z0-9]{1,16}$/.test(ext))return err('UPLOAD_FIELDS_REQUIRED');if(file.size<=0||file.size>49*1024*1024)return err('FILE_SIZE_LIMIT',413,'当前 Worker 转发单文件上限为 49 MiB；较大文件应使用后续分块上传扩展');const f=await env.DB.prepare('SELECT folder_code FROM folders WHERE folder_code=?').bind(folder).first();if(!f)return err('FOLDER_NOT_FOUND',404);
  const unique=[...new Set(targets)];const all=await driveRows(env,'data');const chosen=all.filter(d=>unique.includes(d.id));if(chosen.length!==unique.length)return err('INVALID_TARGET_DRIVE',400,'只能选择已配置的数据盘');const checks=[];for(const d of chosen){const server=await driveHealth(env,d);const browser=checkClientStatus(client,d);checks.push({drive:d,server,browser,available:server.ok&&browser.any});}
  const unavailable=checks.filter(x=>!x.available);if(unavailable.length&&!confirm){return json({ok:false,requires_confirmation:true,error:'TARGET_DRIVE_UNAVAILABLE',message:'存在不可用的已选网盘。未获得确认前不会上传任何文件。',drives:checks.map(x=>({id:x.drive.id,name:x.drive.name,available:x.available,server_ok:x.server.ok,server_error:x.server.error,client_available:x.browser.available,client_failed:x.browser.failed}))},409);}
  if(unavailable.length&&confirm&&checks.every(x=>!x.available))return err('NO_AVAILABLE_TARGET',409,'没有可上传的目标盘');
  const buf=await file.arrayBuffer();const signature=new Uint8Array(buf,0,Math.min(4,buf.byteLength));if(signature.length!==4||String.fromCharCode(...signature)!=='PDB1')return err('BROWSER_ENCRYPTION_REQUIRED',422,'文件必须先由浏览器端 AES-GCM 加密');const sha=await sha256Hex(buf);const map=parseJson<Record<string,string>>(await getSetting(env,'id_prefix_map','{}'),{});const kind=text(form.get('kind'),20);const prefix=text(form.get('prefix')||map[ext]||map[kind]||map.default||'B',1).toUpperCase();if(!/^[A-Z]$/.test(prefix))return err('INVALID_PREFIX');let id='';const requestedId=text(form.get('file_id'),32);if(requestedId){if(!validId(requestedId)||requestedId.slice(13,18)!==folder)return err('INVALID_RESERVED_FILE_ID');const r=await env.DB.prepare("UPDATE id_registry SET object_type='file' WHERE object_id=? AND object_type='reserved'").bind(requestedId).run();if(r.meta.changes)id=requestedId;else return err('FILE_ID_NOT_RESERVED',409,'指定 ID 未预留或已被其他对象使用');}else{for(let i=0;i<12;i++){const candidate=makeId(prefix,folder);const reserved=await env.DB.prepare('INSERT OR IGNORE INTO id_registry(object_id,object_type,created_at) VALUES(?,?,?)').bind(candidate,'file',now()).run();if(reserved.meta.changes){id=candidate;break;}}}if(!id)return err('ID_GENERATION_FAILED',500);const phpMeta=JSON.stringify({folder_code:folder,category,worker_encrypted_metadata:true});const results:any[]=[];for(const c of checks){if(!c.available){results.push({drive_id:c.drive.id,drive_name:c.drive.name,status:'skipped',reason:'用户确认仅上传到可用盘',user_confirmed:true});continue;}try{const blob=new Blob([buf],{type:'application/octet-stream'});const uploaded=await uploadToDrive(env,c.drive,id,blob,{metadata:phpMeta,encrypted:'1',mime:text(form.get('mime'),120)||'application/octet-stream',name:text(form.get('filename'),180)||`${id}.${ext||'bin'}`});results.push({drive_id:c.drive.id,drive_name:c.drive.name,status:'success',domain:uploaded.domain,sha256:uploaded.body.sha256,bytes:uploaded.body.bytes});}catch(e){results.push({drive_id:c.drive.id,drive_name:c.drive.name,status:'failed',reason:String(e),user_confirmed:false});}}
  const success=results.filter(x=>x.status==='success');const placements=success.map(x=>({drive_id:x.drive_id,domain:x.domain,sha256:x.sha256,bytes:x.bytes,status:'active'}));if(success.length===0)await env.DB.prepare('DELETE FROM id_registry WHERE object_id=?').bind(id).run();if(success.length>0)await env.DB.prepare('INSERT INTO files(file_id,prefix,folder_code,extension,mime,created_at,bytes,sha256,encrypted,metadata_cipher,placements_json,related_ids_json,category,source_name) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)').bind(id,prefix,folder,ext,text(form.get('mime'),120)||'application/octet-stream',now(),file.size,sha,1,metadataCipher,JSON.stringify(placements),JSON.stringify(parseJson<string[]>(text(form.get('related_ids'),5000),[]).filter(validId)),'','').run();
  await log(env,'file.upload',{file_id:id,selected:unique,results,partial:success.length!==unique.length},success.length===unique.length?'info':'warning',requestId);
  // Real-time synchronization: trigger replication to replica drives immediately
  if(success.length>0&&ctx){ctx.waitUntil(triggerRealtimeSync(env));}
  return json({ok:success.length===unique.length,partial:success.length!==unique.length,file_id:id,results,realtime_synced:success.length>0,summary:success.length===unique.length?'全部目标盘上传成功（已触发备用盘实时同步）':success.length===0?'全部目标盘上传失败':`部分成功：${success.length}/${unique.length} 个目标盘成功`},201);
 }
 if(path.startsWith('/api/files/')&&path.endsWith('/download')&&method==='GET'){
  const id=path.split('/')[3];if(!validId(id))return err('INVALID_FILE_ID');const row=await env.DB.prepare('SELECT placements_json,source_name FROM files WHERE file_id=? AND deleted_at IS NULL AND trashed_at IS NULL').bind(id).first<any>();if(!row)return err('FILE_NOT_FOUND',404);const placements=parseJson<any[]>(row.placements_json,[]);const requested=url.searchParams.get('drive')||'';const dataDrives=await driveRows(env,'data'),replicaDrives=await driveRows(env,'replica');const ordered:DriveRow[]=[...placements.map(p=>dataDrives.find(d=>d.id===p.drive_id)).filter((d):d is DriveRow=>!!d),...dataDrives].filter((d,i,a)=>a.findIndex(x=>x.id===d.id)===i);if(requested){ordered.sort((a,b)=>(a.id===requested?-1:b.id===requested?1:0));}const candidates=[...ordered,...replicaDrives];let lastError='';for(let i=0;i<candidates.length;i++){const d=candidates[i];try{const result=await fetchDriveBlob(env,d,id);if(i>0)await log(env,'file.download.failover',{file_id:id,requested_drive:requested||ordered[0]?.id,actual_drive:d.id},'warning',requestId);return new Response(result.blob,{status:200,headers:{'content-type':'application/octet-stream','content-disposition':`attachment; filename="${id}.blob"`,'cache-control':'no-store','x-file-id':id,'x-source-drive':d.id}});}catch(e){lastError=String(e);}}return err('DOWNLOAD_FAILED',502,lastError||'没有可用的数据盘或备用盘副本');
 }
 if(path.startsWith('/api/files/')&&path.endsWith('/metadata')&&method==='PUT'){
  const id=path.split('/')[3];if(!validId(id))return err('INVALID_FILE_ID');const b=await req.json().catch(()=>null);if(!b||!b.metadata_cipher)return err('INVALID_METADATA');const r=await env.DB.prepare('UPDATE files SET metadata_cipher=?,related_ids_json=?,category=? WHERE file_id=? AND deleted_at IS NULL AND trashed_at IS NULL').bind(text(b.metadata_cipher,1000000),JSON.stringify(Array.isArray(b.related_ids)?b.related_ids.filter((x:string)=>validId(x)):[]),'',id).run();if(!r.meta.changes)return err('FILE_NOT_FOUND',404);await log(env,'file.metadata.update',{file_id:id});if(ctx)ctx.waitUntil(triggerRealtimeSync(env));return json({ok:true});
 }
 if(path==='/api/trash'&&method==='GET'){const r=await env.DB.prepare('SELECT file_id,folder_code,extension,created_at,bytes,category,source_name,trashed_at,placements_json FROM files WHERE trashed_at IS NOT NULL AND deleted_at IS NULL ORDER BY trashed_at DESC').all<any>();return json({ok:true,items:(r.results||[]).map(x=>({...x,placements:parseJson(x.placements_json,[])}))});}
 if(path.startsWith('/api/files/')&&path.endsWith('/restore')&&method==='POST'){const id=path.split('/')[3];if(!validId(id))return err('INVALID_FILE_ID');const r=await env.DB.prepare('UPDATE files SET trashed_at=NULL WHERE file_id=? AND deleted_at IS NULL').bind(id).run();if(!r.meta.changes)return err('FILE_NOT_FOUND',404);await log(env,'file.restore',{file_id:id});if(ctx)ctx.waitUntil(triggerRealtimeSync(env));return json({ok:true});}
 if(path.startsWith('/api/files/')&&path.endsWith('/delete')&&method==='POST'){
  const id=path.split('/')[3];if(!validId(id))return err('INVALID_FILE_ID');const b=await req.json().catch(()=>({}));if(b.permanent===true&&!await requireSettings(req,env))return err('SETTINGS_UNLOCK_REQUIRED',403,'彻底删除文件需要先解锁系统设置（需管理员二次密码验证）');const row=await env.DB.prepare('SELECT placements_json FROM files WHERE file_id=? AND deleted_at IS NULL').bind(id).first<any>();if(!row)return err('FILE_NOT_FOUND',404);
  if(b.permanent===true){
   const placements=parseJson<any[]>(row.placements_json,[]);const drives=await driveRows(env,'data');const results=[];
   for(const p of placements){const d=drives.find(x=>x.id===p.drive_id);if(!d)continue;try{const r=await callDrive(env,d,'delete',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({file_id:id})});results.push({drive_id:d.id,ok:r.response.ok});}catch(e){results.push({drive_id:d.id,ok:false,error:String(e)});}}
   const allOk=results.every(x=>x.ok);
   if(allOk)await env.DB.prepare('UPDATE files SET deleted_at=? WHERE file_id=?').bind(now(),id).run();
   await log(env,'file.purge',{file_id:id,results,deleted:allOk},'warning',requestId);
   if(ctx)ctx.waitUntil(triggerRealtimeSync(env));
   return json({ok:allOk,deleted:allOk,results,message:allOk?'数据盘文件已删除，已触发备用盘实时同步':'部分数据盘删除失败，索引仍保留在回收站，请修复网盘后重试'});
  }
  await env.DB.prepare('UPDATE files SET trashed_at=? WHERE file_id=?').bind(now(),id).run();
  await log(env,'file.trash',{file_id:id},'warning',requestId);
  return json({ok:true,file_id:id,trashed:true,blob_retained:true});
 }
 if(path==='/api/articles'&&method==='GET'){const r=await env.DB.prepare('SELECT article_id,folder_code,syntax,created_at,updated_at,content_cipher,attachment_ids_json FROM articles WHERE deleted_at IS NULL ORDER BY updated_at DESC').all<any>();return json({ok:true,items:(r.results||[]).map(x=>({...x,attachment_ids:parseJson(x.attachment_ids_json,[])}))});}
 if(path==='/api/articles'&&method==='POST'){
  const b=await req.json().catch(()=>null);if(!b||!/^([A-Z0-9]{5})$/.test(b.folder_code||'')||!['markdown','html'].includes(b.syntax)||!b.content_cipher)return err('INVALID_ARTICLE');const folder=await env.DB.prepare('SELECT folder_code FROM folders WHERE folder_code=?').bind(b.folder_code).first();if(!folder)return err('FOLDER_NOT_FOUND',404);let id='';for(let i=0;i<12;i++){const candidate=makeId('A',b.folder_code);const reserved=await env.DB.prepare('INSERT OR IGNORE INTO id_registry(object_id,object_type,created_at) VALUES(?,?,?)').bind(candidate,'article',now()).run();if(reserved.meta.changes){id=candidate;break;}}if(!id)return err('ARTICLE_ID_GENERATION_FAILED',500);const at=now();await env.DB.prepare('INSERT INTO articles(article_id,folder_code,syntax,created_at,updated_at,content_cipher,attachment_ids_json) VALUES(?,?,?,?,?,?,?)').bind(id,b.folder_code,b.syntax,at,at,text(b.content_cipher,2000000),JSON.stringify((b.attachment_ids||[]).filter((x:string)=>validId(x)))).run();await log(env,'article.create',{article_id:id});return json({ok:true,article_id:id},201);
 }
 if(path.startsWith('/api/articles/')&&method==='PUT'){const id=path.split('/').pop()||'';if(!validId(id))return err('INVALID_ARTICLE_ID');const b=await req.json().catch(()=>null);if(!b||!['markdown','html'].includes(b.syntax)||!b.content_cipher)return err('INVALID_ARTICLE');await env.DB.prepare('UPDATE articles SET syntax=?,content_cipher=?,attachment_ids_json=?,updated_at=? WHERE article_id=? AND deleted_at IS NULL').bind(b.syntax,text(b.content_cipher,2000000),JSON.stringify((b.attachment_ids||[]).filter((x:string)=>validId(x))),now(),id).run();return json({ok:true});}
 if(path==='/api/relations'&&method==='GET'){const id=url.searchParams.get('file_id')||'';if(!validId(id))return err('INVALID_FILE_ID');const row=await env.DB.prepare('SELECT article_id,folder_code,syntax,updated_at,attachment_ids_json FROM articles WHERE deleted_at IS NULL AND attachment_ids_json LIKE ?').bind(`%${id}%`).all<any>();const related=await env.DB.prepare('SELECT file_id,category,related_ids_json FROM files WHERE file_id=? AND deleted_at IS NULL AND trashed_at IS NULL').bind(id).first<any>();const otherIds=new Set<string>();for(const a of row.results||[])for(const x of parseJson<string[]>(a.attachment_ids_json,[]))if(x!==id)otherIds.add(x);const direct=parseJson<string[]>(related?.related_ids_json,[]);for(const x of direct)if(x!==id)otherIds.add(x);let other:any[]=[];if(otherIds.size){const ids=[...otherIds].filter(validId).slice(0,100);if(ids.length){const qs=ids.map(()=>'?').join(',');const rr=await env.DB.prepare(`SELECT file_id,folder_code,extension,created_at,category,metadata_cipher FROM files WHERE file_id IN (${qs}) AND deleted_at IS NULL AND trashed_at IS NULL`).bind(...ids).all();other=rr.results||[];}}return json({ok:true,articles:(row.results||[]).map((a:any)=>({...a,attachment_ids:parseJson(a.attachment_ids_json,[])})),related_files:other,depth:1});}
 if(path==='/api/search/index'&&method==='GET'){const r=await env.DB.prepare('SELECT file_id,folder_code,extension,created_at,bytes,metadata_cipher,category,related_ids_json FROM files WHERE deleted_at IS NULL AND trashed_at IS NULL ORDER BY created_at DESC LIMIT 1000').all();const f=await env.DB.prepare('SELECT folder_code,name,description FROM folders').all();const tags=await env.DB.prepare('SELECT tag,usage_count FROM tags ORDER BY usage_count DESC LIMIT 1000').all();return json({ok:true,files:r.results||[],folders:f.results||[],tags:tags.results||[],note:'加密元数据仅在浏览器解密后搜索；此接口不返回明文。'});}
 if(path==='/api/events'&&method==='POST'){const b=await req.json().catch(()=>({}));await log(env,text(b.action,100)||'client.event',b.detail||{},text(b.level,20)||'info',requestId);return json({ok:true});}
 if(path==='/api/logs'&&method==='GET'){const limit=Math.max(1,Math.min(500,Number(url.searchParams.get('limit')||100)));const r=await env.DB.prepare('SELECT id,created_at,level,action,detail_json,request_id FROM logs ORDER BY id DESC LIMIT ?').bind(limit).all<any>();return json({ok:true,items:(r.results||[]).map(x=>({...x,details:parseJson(x.detail_json,{})}))});}
 if(path==='/api/backup/export'&&method==='POST'){
  if(!await requireSettings(req,env))return err('SETTINGS_UNLOCK_REQUIRED',403,'导出备份需要先解锁系统设置（需管理员二次密码验证）');const b=await req.json().catch(()=>({}));const maxBytes=Math.max(1024*1024,Math.min(50*1024*1024,Number(env.MAX_BACKUP_BYTES||41943040)));let archive;try{archive=await createBackupArchive(env,maxBytes);}catch(e){await log(env,'backup.export.failed',{error:String(e)},'error',requestId);return err('BACKUP_BUILD_FAILED',502,String(e));}const name=`BEIFEN${new Date(Date.now()+8*3600000).toISOString().replace(/[-:TZ.]/g,'').slice(0,12)}.zip`;const results=await deliverBackup(env,archive.zipped,name,Array.isArray(b.backup_drive_ids)?b.backup_drive_ids:[]);await env.DB.prepare('INSERT INTO backup_runs(created_at,status,filename,bytes,detail_json) VALUES(?,?,?,?,?)').bind(now(),results.length&&results.every(x=>x.ok)?'success':'partial',name,archive.zipped.byteLength,JSON.stringify({results,drive_manifest:archive.driveManifest,blob_bytes:archive.blobBytes})).run();await setSetting(env,'last_backup_run_at',now());await log(env,'backup.export',{name,bytes:archive.zipped.byteLength,results,blob_bytes:archive.blobBytes},'warning',requestId);return json({ok:results.length>0&&results.every(x=>x.ok),filename:name,bytes:archive.zipped.byteLength,blob_bytes:archive.blobBytes,results,manifest:archive.driveManifest},200);
 }
 if(path==='/api/backup/import'&&method==='POST'){
  if(!await requireSettings(req,env))return err('SETTINGS_UNLOCK_REQUIRED',403,'导入备份需要先解锁系统设置（需管理员二次密码验证）');const form=await req.formData();const z=form.get('archive');if(!(z instanceof File))return err('ARCHIVE_REQUIRED');const maxBytes=Math.max(1024*1024,Math.min(50*1024*1024,Number(env.MAX_BACKUP_BYTES||41943040)));if(z.size>maxBytes)return err('ARCHIVE_TOO_LARGE',413);let entries:Record<string,Uint8Array>;try{entries=unzipSync(new Uint8Array(await z.arrayBuffer()));}catch{return err('INVALID_ZIP',422);}const manifest=parseJson<any>(strFromU8(entries['manifest.json']||new Uint8Array()),null);if(!manifest||manifest.format!=='PDBACKUP1')return err('INVALID_BACKUP_FORMAT',422);if(form.get('confirm_replace')!=='true')return err('IMPORT_CONFIRMATION_REQUIRED',409,'导入会覆盖同名元数据，请明确确认 confirm_replace=true');
  const tableNames=['app_users','app_settings','drives','folders','files','articles','folder_migrations','tags','backup_runs','logs','login_attempts','id_registry'];const selectedTables=tableNames.filter(t=>parseJson<string[]>(text(form.get('tables'),5000),tableNames).includes(t));for(const t of selectedTables){const raw=entries[`database/${t}.json`];if(!raw)continue;const rows=parseJson<any[]>(strFromU8(raw),[]);if(t==='app_users'){for(const r of rows)await env.DB.prepare('INSERT OR REPLACE INTO app_users(id,username,password_salt,password_hash,settings_username,settings_salt,settings_hash,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?)').bind(r.id,r.username,r.password_salt,r.password_hash,r.settings_username||'settings-admin',r.settings_salt,r.settings_hash,r.created_at||now(),r.updated_at||now()).run();}else if(t==='app_settings'){for(const r of rows)await env.DB.prepare('INSERT OR REPLACE INTO app_settings(key,value,updated_at) VALUES(?,?,?)').bind(r.key,r.value,r.updated_at||now()).run();}else if(t==='drives'){for(const r of rows)await env.DB.prepare('INSERT OR REPLACE INTO drives(id,name,drive_type,domains_json,api_secret_enc,sync_secret_enc,priority,enabled,last_health_json,last_checked_at,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)').bind(r.id,r.name,r.drive_type,r.domains_json,r.api_secret_enc,r.sync_secret_enc,r.priority,r.enabled,r.last_health_json,r.last_checked_at,r.created_at||now(),r.updated_at||now()).run();}else if(t==='folders'){for(const r of rows)await env.DB.prepare('INSERT OR REPLACE INTO folders(folder_code,name,description,created_at,updated_at) VALUES(?,?,?,?,?)').bind(r.folder_code,r.name,r.description||'',r.created_at||now(),r.updated_at||now()).run();}else if(t==='files'){for(const r of rows)await env.DB.prepare('INSERT OR REPLACE INTO files(file_id,prefix,folder_code,extension,mime,created_at,bytes,sha256,encrypted,metadata_cipher,placements_json,related_ids_json,category,source_name,deleted_at,trashed_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)').bind(r.file_id,r.prefix,r.folder_code,r.extension,r.mime,r.created_at,r.bytes,r.sha256,r.encrypted,r.metadata_cipher,r.placements_json||'[]',r.related_ids_json||'[]',r.category||'',r.source_name||'',r.deleted_at,r.trashed_at).run();}else if(t==='articles'){for(const r of rows)await env.DB.prepare('INSERT OR REPLACE INTO articles(article_id,folder_code,syntax,created_at,updated_at,content_cipher,attachment_ids_json,deleted_at) VALUES(?,?,?,?,?,?,?,?)').bind(r.article_id,r.folder_code,r.syntax,r.created_at,r.updated_at,r.content_cipher,r.attachment_ids_json||'[]',r.deleted_at).run();}else if(t==='folder_migrations'){for(const r of rows)await env.DB.prepare('INSERT INTO folder_migrations(folder_code,old_path,new_path,changed_at,note) VALUES(?,?,?,?,?)').bind(r.folder_code,r.old_path,r.new_path,r.changed_at||now(),r.note||'').run();}else if(t==='tags'){for(const r of rows)await env.DB.prepare('INSERT OR REPLACE INTO tags(tag,usage_count,updated_at) VALUES(?,?,?)').bind(r.tag,r.usage_count||0,r.updated_at||now()).run();}else if(t==='backup_runs'){for(const r of rows)await env.DB.prepare('INSERT INTO backup_runs(created_at,status,filename,bytes,detail_json) VALUES(?,?,?,?,?)').bind(r.created_at,r.status,r.filename,r.bytes,r.detail_json||'{}').run();}else if(t==='logs'){for(const r of rows)await env.DB.prepare('INSERT INTO logs(created_at,level,action,detail_json,request_id) VALUES(?,?,?,?,?)').bind(r.created_at,r.level,r.action,r.detail_json||'{}',r.request_id||'').run();}else if(t==='login_attempts'){for(const r of rows)await env.DB.prepare('INSERT INTO login_attempts(ip_hash,attempted_at,success) VALUES(?,?,?)').bind(r.ip_hash,r.attempted_at,r.success||0).run();}else if(t==='id_registry'){for(const r of rows)await env.DB.prepare('INSERT OR IGNORE INTO id_registry(object_id,object_type,created_at) VALUES(?,?,?)').bind(r.object_id,r.object_type,r.created_at||now()).run();}}
  await env.DB.prepare("INSERT OR IGNORE INTO id_registry(object_id,object_type,created_at) SELECT file_id,'file',created_at FROM files").run();await env.DB.prepare("INSERT OR IGNORE INTO id_registry(object_id,object_type,created_at) SELECT article_id,'article',created_at FROM articles").run();const targetDrives=await driveRows(env,'data');const restoreResults:any[]=[];if(selectedTables.includes('files'))for(const dm of manifest.drive_manifest||[]){const target=targetDrives.find(x=>x.id===dm.drive_id);const records=parseJson<any[]>(strFromU8(entries[`drive_records/${dm.drive_id}.json`]||new Uint8Array()),[]);if(!target){restoreResults.push({drive_id:dm.drive_id,ok:false,error:'未配置同 ID 数据盘，跳过该盘文件恢复'});continue;}for(const rec of records){const blobBytes=entries[`drives/${dm.drive_id}/${rec.file_id}.blob`];if(!blobBytes){restoreResults.push({drive_id:dm.drive_id,file_id:rec.file_id,ok:false,error:'ZIP 缺少文件 blob'});continue;}try{const f=new FormData();f.set('file_id',rec.file_id);f.set('file',new Blob([blobBytes.buffer as ArrayBuffer]),rec.original_name||`${rec.file_id}.blob`);f.set('metadata',JSON.stringify(rec.metadata||{}));f.set('encrypted',rec.encrypted?'1':'0');f.set('mime',rec.mime||'application/octet-stream');const r=await callDrive(env,target,'upload',{method:'POST',body:f});const body=await r.response.json() as any;if(!r.response.ok||!body.ok)throw new Error(body.error||`HTTP ${r.response.status}`);restoreResults.push({drive_id:target.id,file_id:rec.file_id,ok:true});const row=await env.DB.prepare('SELECT placements_json FROM files WHERE file_id=?').bind(rec.file_id).first<any>();const placements=parseJson<any[]>(row?.placements_json,[]).filter(x=>x.drive_id!==target.id);placements.push({drive_id:target.id,domain:r.domain,status:'active',sha256:body.sha256,bytes:body.bytes});await env.DB.prepare('UPDATE files SET placements_json=? WHERE file_id=?').bind(JSON.stringify(placements),rec.file_id).run();}catch(e){restoreResults.push({drive_id:target.id,file_id:rec.file_id,ok:false,error:String(e)});}}}
  await log(env,'backup.import',{filename:z.name,bytes:z.size,manifest,restored:restoreResults},'warning',requestId);return json({ok:restoreResults.every(x=>x.ok),imported表的:selectedTables.filter(t=>!!entries[`database/${t}.json`]),restored_files:restoreResults,warning:'跨账号迁移时必须保留原 APP_SECRET，才能解密 D1 中加密保存的 PHP 网盘密钥；如果更换 APP_SECRET，请在恢复后重新录入所有网盘密钥。'});
 }
 if(path==='/api/backup/list'&&method==='GET'){const ds=await driveRows(env,'backup');const out=[];for(const d of ds){try{const x=await callDrive(env,d,'backup-list');const body=await x.response.json() as any;out.push({drive_id:d.id,name:d.name,ok:body.ok,items:body.items||[]});}catch(e){out.push({drive_id:d.id,name:d.name,ok:false,error:String(e)});}}return json({ok:true,drives:out});}
 if(path==='/api/backup/download'&&method==='GET'){const id=url.searchParams.get('drive_id')||'',name=url.searchParams.get('name')||'';if(!/^BEIFEN[0-9]{12}\.zip$/.test(name))return err('INVALID_BACKUP_NAME');const d=(await driveRows(env,'backup')).find(x=>x.id===id);if(!d)return err('BACKUP_DRIVE_NOT_FOUND',404);try{const r=await callDrive(env,d,'backup-download',{},false,{name});if(!r.response.ok)return err('BACKUP_DOWNLOAD_FAILED',r.response.status);return new Response(await r.response.arrayBuffer(),{headers:{'content-type':'application/zip','content-disposition':`attachment; filename=\"${name}\"`,'cache-control':'no-store'}});}catch(e){return err('BACKUP_DOWNLOAD_FAILED',502,String(e));}}

 // Sync status & trigger API
 if(path==='/api/sync/status'&&method==='GET'){
  const lastSync=await getSetting(env,'last_replica_sync_at','');
  const lastBackup=await getSetting(env,'last_backup_run_at','');
  const syncMinutes=Math.max(5,Number(await getSetting(env,'replica_sync_interval_minutes','60')));
  const backupDays=Math.max(1,Number(await getSetting(env,'backup_interval_days','5')));
  const needsSync=await getSetting(env,'needs_replica_sync','0');
  const dataDrives=await driveRows(env,'data');
  const replicaDrives=await driveRows(env,'replica');
  const backupDrives=await driveRows(env,'backup');
  return json({
   ok:true,
   last_replica_sync_at:lastSync,
   last_backup_run_at:lastBackup,
   replica_sync_interval_minutes:syncMinutes,
   backup_interval_days:backupDays,
   needs_replica_sync:needsSync==='1',
   data_drive_count:dataDrives.length,
   replica_drive_count:replicaDrives.length,
   backup_drive_count:backupDrives.length
  });
 }
 if(path==='/api/sync/auto'&&method==='POST'){
  let syncResult:any=null,backupResult:any=null;
  const sources=await driveRows(env,'data'),replicas=await driveRows(env,'replica'),backups=await driveRows(env,'backup');
  if(sources.length&&replicas.length){
   try{syncResult=await performSync(env,sources[0],replicas,false,false);await setSetting(env,'last_replica_sync_at',now());await setSetting(env,'needs_replica_sync','0');}catch(e){syncResult={ok:false,error:String(e)};}
  }
  if(backups.length){
   try{
    const maxBytes=Math.max(1024*1024,Math.min(50*1024*1024,Number(env.MAX_BACKUP_BYTES||41943040)));
    const archive=await createBackupArchive(env,maxBytes);
    const name=`BEIFEN${new Date(Date.now()+8*3600000).toISOString().replace(/[-:TZ.]/g,'').slice(0,12)}.zip`;
    const results=await deliverBackup(env,archive.zipped,name);
    await env.DB.prepare('INSERT INTO backup_runs(created_at,status,filename,bytes,detail_json) VALUES(?,?,?,?,?)').bind(now(),results.every(x=>x.ok)?'success':'partial',name,archive.zipped.byteLength,JSON.stringify({automated:true,results,drive_manifest:archive.driveManifest,blob_bytes:archive.blobBytes})).run();
    await setSetting(env,'last_backup_run_at',now());
    backupResult={ok:results.every(x=>x.ok),filename:name,bytes:archive.zipped.byteLength,results};
   }catch(e){backupResult={ok:false,error:String(e)};}
  }
  return json({ok:true,replica_sync:syncResult,system_backup:backupResult});
 }

 if(path==='/api/sync/run'&&method==='POST'){
  if(!await requireSettings(req,env))return err('SETTINGS_UNLOCK_REQUIRED',403,'执行副本同步需要先解锁系统设置（需管理员二次密码验证）');const b=await req.json().catch(()=>({}));const sources=await driveRows(env,'data'),replicas=await driveRows(env,'replica');const source=sources.find(x=>x.id===b.source_drive_id)||sources[0];if(!source||!replicas.length)return err('SYNC_DRIVE_MISSING',400);const targets=replicas.filter(x=>!Array.isArray(b.target_drive_ids)||b.target_drive_ids.includes(x.id));try{const result=await performSync(env,source,targets,b.confirm_empty_snapshot===true,b.confirm_shrink===true);await setSetting(env,'last_replica_sync_at',now());await setSetting(env,'needs_replica_sync','0');await log(env,'replica.sync',result,result.results.every((x:any)=>x.ok)?'info':'error',requestId);return json({ok:result.results.length>0&&result.results.every((x:any)=>x.ok),...result});}catch(e){return err(String(e).includes('EMPTY_SNAPSHOT')?'EMPTY_SNAPSHOT_CONFIRMATION_REQUIRED':String(e).includes('SYNC_SHRINK_CONFIRMATION_REQUIRED')?'SYNC_SHRINK_CONFIRMATION_REQUIRED':'SYNC_FAILED',409,String(e));}
 }
 return err('NOT_FOUND',404,`Unknown API route: ${path}`);
}

// Passive scheduler for virtual hosts & setups without cron jobs: runs on background traffic
let lastPassiveRunTime = 0;
async function passiveScheduler(env:Env){
 const currentTime=Date.now();
 if(currentTime-lastPassiveRunTime<60000)return; // throttle checks to at most once per minute
 lastPassiveRunTime=currentTime;
 try{
  // 1. Replica Sync Check
  const syncMinutes=Math.max(5,Number(await getSetting(env,'replica_sync_interval_minutes','60')));
  const lastSync=await getSetting(env,'last_replica_sync_at','');
  const needsSync=await getSetting(env,'needs_replica_sync','0');
  const syncDue=needsSync==='1'||(currentTime-Date.parse(lastSync||'1970-01-01')>=syncMinutes*60000);
  if(syncDue){
   const sources=await driveRows(env,'data'),replicas=await driveRows(env,'replica');
   if(sources.length&&replicas.length){
    try{
     const probe=await callDrive(env,sources[0],'sync-export',{},true);
     const m=await probe.response.json() as any;
     if(m.ok&&m.count>0){
      const result=await performSync(env,sources[0],replicas,false,false);
      await setSetting(env,'last_replica_sync_at',now());
      await setSetting(env,'needs_replica_sync','0');
      await log(env,'replica.passive_sync',result,result.results.every((x:any)=>x.ok)?'info':'warning');
     }
    }catch(e){
     await log(env,'replica.passive_sync.failed',{error:String(e)},'error');
    }
   }
  }

  // 2. System Backup Check (Program D1 & Data blobs -> System Backup drive)
  const interval=Math.max(1,Number(await getSetting(env,'backup_interval_days','5')));
  const lastBackup=await getSetting(env,'last_backup_run_at','');
  const backupDue=!lastBackup||(currentTime-Date.parse(lastBackup)>=interval*86400000);
  if(backupDue){
   const backupDrives=await driveRows(env,'backup');
   if(backupDrives.length){
    try{
     const maxBytes=Math.max(1024*1024,Math.min(50*1024*1024,Number(env.MAX_BACKUP_BYTES||41943040)));
     const archive=await createBackupArchive(env,maxBytes);
     const name=`BEIFEN${new Date(Date.now()+8*3600000).toISOString().replace(/[-:TZ.]/g,'').slice(0,12)}.zip`;
     const results=await deliverBackup(env,archive.zipped,name);
     await env.DB.prepare('INSERT INTO backup_runs(created_at,status,filename,bytes,detail_json) VALUES(?,?,?,?,?)').bind(now(),results.every(x=>x.ok)?'success':'partial',name,archive.zipped.byteLength,JSON.stringify({automated:true,results,drive_manifest:archive.driveManifest,blob_bytes:archive.blobBytes})).run();
     await setSetting(env,'last_backup_run_at',now());
     await log(env,'backup.passive_cron',{name,bytes:archive.zipped.byteLength,results},results.every(x=>x.ok)?'info':'warning');
    }catch(e){
     await log(env,'backup.passive_cron.failed',{error:String(e)},'error');
    }
   }
  }
 }catch(e){
  console.warn('PASSIVE_SCHEDULER_ERROR',e);
 }
}

async function cron(env:Env){
 if(!env.DB)return;
 await passiveScheduler(env);
}

export default {
 async fetch(req:Request,env:Env,ctx:ExecutionContext){
  const url=new URL(req.url);
  if(url.pathname.startsWith('/api/')){
   try{
    if(env.DB)ctx.waitUntil(passiveScheduler(env));
    return await api(req,env,ctx);
   }catch(e){
    console.error(e);
    if(env.DB)await log(env,'api.exception',{path:url.pathname,error:String(e)},'error').catch(()=>{});
    return err('INTERNAL_ERROR',500,'服务器处理请求失败，请检查 Worker 日志');
   }
  }
  if(env.DB)ctx.waitUntil(passiveScheduler(env));
  return env.ASSETS.fetch(req);
 },
 async scheduled(_event:ScheduledController,env:Env,ctx:ExecutionContext){
  ctx.waitUntil(cron(env));
 }
};
