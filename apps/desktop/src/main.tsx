import React, { useEffect, useMemo, useState } from 'react';
import { createRoot } from 'react-dom/client';
import { invoke } from '@tauri-apps/api/core';
import { open, save } from '@tauri-apps/plugin-dialog';
import RemotePanel from './RemotePanel';
import './styles.css';

type Lang = 'ru' | 'en';
type Page = 'home' | 'project' | 'releases' | 'settings' | 'servers' | 'transfer' | 'deployments';
type Settings = { app_id:string; release_id:string; release_sequence:number; display_version:string; target_runtime:string; profile:string; health_policy:string };
type FileRecord = { path:string; size:number; sha256:string };
type Preview = { files:FileRecord[]; excluded:string[]; digest:string; bytes:number };
type Manifest = { release_id:string; release_sequence:number; display_version:string; app_id:string; result_tree_digest:string; kind:string };
type Receipt = { path:string; manifest:Manifest; sha256:string; bytes:number };
type Saved = { lang:Lang; folder:string; settings:Settings; history:Receipt[] };
const storageKey='ssh-update.desktop.v1';
const initial:Saved={
 lang:navigator.language.startsWith('ru')?'ru':'en',folder:'',
 settings:{app_id:'',release_id:'release-1',release_sequence:1,display_version:'0.1.0',target_runtime:'node22',profile:'nextjs-systemd',health_policy:'http'},
 history:[],
};
function load():Saved {
 try {
  const saved=JSON.parse(localStorage.getItem(storageKey)||'null');
  if(saved && typeof saved.folder==='string' && saved.settings && Array.isArray(saved.history))
   return {...initial,...saved,settings:{...initial.settings,...saved.settings},lang:saved.lang==='en'?'en':'ru'};
 } catch {}
 return initial;
}
function size(n:number){return n<1024?n+' B':n<1024**2?(n/1024).toFixed(1)+' KB':n<1024**3?(n/1024**2).toFixed(1)+' MB':(n/1024**3).toFixed(2)+' GB'}
function basename(path:string){return path.split(/[\\/]/).pop()||path;}
const errors:Record<string,[string,string]>={
 VAULT_UNAVAILABLE:['Не удалось открыть защищённое хранилище ОС.','Could not open the operating system credential vault.'],
 INVALID_APP_ID:['Введите идентификатор проекта: латиница, цифры, точка, дефис или подчёркивание.','Enter an app ID with ASCII letters, digits, dot, dash or underscore.'],
 SIGNING_KEY_MISSING:['Сначала создайте или импортируйте ключ проекта.','Create or import the project signing key first.'],
 SIGNING_KEY_ALREADY_EXISTS:['Для этого ID уже сохранён другой ключ. Замена заблокирована.','This app ID already has a different key. Replacement is blocked.'],
 INVALID_SIGNING_KEY:['Необходимо 64 шестнадцатеричных символа Ed25519 seed.','An Ed25519 seed must contain 64 hexadecimal characters.'],
 INVALID_RELEASE_SETTINGS:['Проверьте параметры релиза и порядковый номер.','Check release settings and sequence.'],
 INVALID_OUTPUT_PATH:['Выберите новый файл .uli4 за пределами каталога проекта.','Select a new .uli4 file outside the source folder.'],
 PROJECT_CHANGED:['Файлы изменились после просмотра. Обновите список файлов.','The files changed after preview. Refresh the preview.'],
 PREVIEW_REQUIRED:['Сначала просмотрите файлы проекта.','Preview the project before creating a package.'],
 PREVIEW_CHANGED:['Просмотр устарел. Обновите список.','Preview has changed. Refresh it.'],
 FILE_IO_ERROR:['Не удалось прочитать или записать файл. Проверьте права и свободное место.','Could not read or write a file. Check permissions and available space.'],
 RELEASE_SEQUENCE_TOO_LOW:['Номер нового релиза должен быть выше базового.','The new sequence must exceed the base release sequence.'],
 ULI4_INCOMPATIBLE:['Пакет несовместим с параметрами проекта или ключом.','Package is incompatible with project settings or signing key.'],
 ULI4_SIGNATURE_INVALID:['Подпись пакета не прошла проверку.','Package signature verification failed.'],
};
function App(){
 const [saved,setSaved]=useState<Saved>(load);
 const [page,setPage]=useState<Page>('home');
 const [preview,setPreview]=useState<Preview|null>(null);
 const [publicKey,setPublicKey]=useState<string|null>(null);
 const [importSeed,setImportSeed]=useState('');
 const [showImport,setShowImport]=useState(false);
 const [basePaths,setBasePaths]=useState<string[]>([]);
 const [busy,setBusy]=useState('');
 const [message,setMessage]=useState<{error:boolean,text:string}|null>(null);
 const [filter,setFilter]=useState('');
 const [verified,setVerified]=useState<Manifest|null>(null);
 const [filePage,setFilePage]=useState(0);
 const {lang,folder,settings,history}=saved;
 const tr=(ru:string,en:string)=>lang==='ru'?ru:en;
 useEffect(()=>{try{localStorage.setItem(storageKey,JSON.stringify(saved));}catch{}document.documentElement.lang=lang},[saved,lang]);
 useEffect(()=>{
  let active=true;setPublicKey(null);
  if(settings.app_id)invoke<string|null>('signing_public_key',{appId:settings.app_id}).then(k=>{if(active)setPublicKey(k)}).catch(e=>{if(active)fail(e)});
  return ()=>{active=false};
 },[settings.app_id]);
 const filtered=useMemo(()=>preview?.files.filter(f=>f.path.toLowerCase().includes(filter.toLowerCase()))||[],[preview,filter]);
 function setSetting<K extends keyof Settings>(key:K,value:Settings[K]){setSaved(s=>({...s,settings:{...s.settings,[key]:value}}));setVerified(null)}
 function fail(e:unknown){const code=typeof e==='string'?e:'OPERATION_FAILED';const labels=errors[code];setMessage({error:true,text:(labels?tr(...labels):tr('Операция не выполнена.','Operation failed.'))+' ['+code+']'})}
 async function run(label:string,action:()=>Promise<void>){if(busy)return;setBusy(label);setMessage(null);try{await action()}catch(e){fail(e)}finally{setBusy('')}}
 async function refresh(path=folder){if(!path)throw 'PREVIEW_REQUIRED';setPreview(null);const data=await invoke<Preview>('inspect_project',{path});setPreview(data);setFilePage(0)}
 function chooseFolder(){void run(tr('Сканирование файлов','Scanning files'),async()=>{const path=await open({directory:true,multiple:false,title:tr('Выберите исходный проект','Select project source')});if(typeof path==='string'){setSaved(s=>({...s,folder:path}));await refresh(path);setPage('project')}})}
 function makeKey(importing=false){void run(tr('Защищённое хранилище','Credential vault'),async()=>{const pub=await invoke<string>('create_signing_key',{appId:settings.app_id,importedSeed:importing?importSeed:null});setPublicKey(pub);setImportSeed('');setShowImport(false);setMessage({error:false,text:tr('Ключ сохранён в защищённом хранилище ОС.','Key stored in the OS credential vault.')})})}
 function appendBase(){void run(tr('Выбор базы','Selecting base'),async()=>{const path=await open({multiple:false,filters:[{name:'ULI4',extensions:['uli4']}],title:tr('Выберите следующий базовый пакет','Choose the next base package')});if(typeof path==='string'&&!basePaths.includes(path))setBasePaths(s=>[...s,path])})}
 function createRelease(){void run(tr('Упаковка и проверка подписи','Packaging and signature verification'),async()=>{
  if(!preview)throw 'PREVIEW_REQUIRED';
  const path=await save({title:tr('Сохранить подписанный релиз','Save signed release'),defaultPath:(settings.release_id||'release')+'.uli4',filters:[{name:'ULI4',extensions:['uli4']}]});
  if(!path)return;
  const receipt=await invoke<Receipt>('build_release',{settings,expectedDigest:preview.digest,output:path,basePaths});
  const {app_id,release_id,release_sequence,display_version,result_tree_digest,kind}=receipt.manifest;
  const compactReceipt:Receipt={path:receipt.path,sha256:receipt.sha256,bytes:receipt.bytes,manifest:{app_id,release_id,release_sequence,display_version,result_tree_digest,kind}};
  setSaved(s=>({...s,history:[compactReceipt,...s.history].slice(0,100),settings:{...s.settings,release_sequence:s.settings.release_sequence+1,release_id:'release-'+(s.settings.release_sequence+1)}}));
  setMessage({error:false,text:tr('Подписанный пакет создан и проверен: ','Signed and verified package created: ')+basename(receipt.path)});setPage('releases');
 })}
 function verify(){void run(tr('Проверка пакета','Verifying package'),async()=>{const path=await open({multiple:false,title:tr('Выберите пакет для проверки','Choose package to verify'),filters:[{name:'ULI4',extensions:['uli4']}]});if(!path||typeof path!=='string')return;setVerified(await invoke<Manifest>('verify_package',{settings,package:path,basePaths}));setMessage({error:false,text:tr('Подпись, содержимое и совместимость подтверждены.','Signature, contents and compatibility verified.')})})}
 const menu:[Page,string,string,string][]=[['home','Главная','Overview','⌂'],['project','Создать релиз','Create release','◇'],['releases','Релизы','Releases','▤'],['servers','Серверы','Servers','▧'],['transfer','Отправка','Transfer','⇧'],['deployments','Установка и история','Jobs and history','◉'],['settings','Настройки','Settings','⚙']];
 const btnDisabled=!!busy;
 return <div className="shell">
  <aside className="sidebar">
   <div className="brand"><img src="/logo.png" alt=""/><div><strong>SSH Update</strong><span>TudjixLab</span></div></div>
   <div className="nav-label">{tr('РАБОЧАЯ ОБЛАСТЬ','WORKSPACE')}</div>
   <nav>{menu.map(([id,ru,en,icon])=><button key={id} className={page===id?'nav active':'nav'} disabled={btnDisabled} onClick={()=>{setPage(id);setMessage(null)}}><span className="nav-icon">{icon}</span>{tr(ru,en)}</button>)}</nav>
   <div className="sidebar-foot"><div className="online"><span className="dot"/>{tr('Локальный / SSH','Local / SSH')}</div><div className="version">SSH Update 0.1.0 · {tr('Тестовая сборка','Test build')}</div></div>
  </aside>
  <main>
   <header><div><span className="overline">{tr('УПРАВЛЕНИЕ ОБНОВЛЕНИЯМИ','SOFTWARE UPDATES')}</span><h1>{tr(...(menu.find(x=>x[0]===page)!.slice(1,3) as [string,string]))}</h1></div><button className="quiet language" disabled={btnDisabled} onClick={()=>setSaved(s=>({...s,lang:s.lang==='ru'?'en':'ru'}))}>{lang==='ru'?'RU / EN':'EN / RU'}</button></header>
   {busy&&<div className="notice busy" role="status"><span className="spinner"/>{busy}…</div>}
   {message&&<div className={'notice '+(message.error?'failure':'success')} role={message.error?'alert':'status'}>{message.text}<button aria-label={tr('Закрыть','Dismiss')} className="close" onClick={()=>setMessage(null)}>×</button></div>}
   {page==='home'&&<>
    <section className="hero"><div><span className="pill">{tr('ЛОКАЛЬНАЯ ПОДГОТОВКА РЕЛИЗОВ','LOCAL RELEASE PREPARATION')}</span><h2>{tr('Подготовьте новое обновление','Prepare your next update')}</h2><p>{tr('Выберите исходники, проверьте список файлов и создайте подписанный пакет .uli4.','Choose source files, review the inventory and create a signed .uli4 package.')}</p><button className="primary" disabled={btnDisabled} onClick={chooseFolder}>{tr('Выбрать проект','Choose project')} <span>→</span></button></div><img src="/logo.png" className="hero-logo" alt="SSH Update"/></section>
    <div className="metrics"><article><span>{tr('Проект','Project')}</span><strong className="truncate">{settings.app_id||'—'}</strong><small>{folder?basename(folder):tr('Не выбран','Not selected')}</small></article><article><span>{tr('Локальные релизы','Local releases')}</span><strong>{history.length}</strong><small>{tr('История создания','Creation history')}</small></article><article><span>{tr('Ключ проекта','Project key')}</span><strong className="small-value">{publicKey?tr('Сохранён','Stored'):'—'}</strong><small>{tr('Ed25519 · хранилище ОС','Ed25519 · OS vault')}</small></article></div>
    <section className="panel"><h2>{tr('Состояние продукта','Product state')}</h2><div className="state-row"><span>{tr('Подготовка и проверка пакетов','Package preparation and verification')}</span><span className="good">{tr('Доступно','Available')}</span></div><div className="state-row"><span>{tr('Отправка и развёртывание на сервере','Server transfer and deployment')}</span><span className="muted">{tr('Настройте SSH-подключение','Configure SSH connection')}</span></div></section>
   </>}
   {page==='project'&&<>
    <section className="panel"><div className="section-head"><div><h2>{tr('Исходники проекта','Project source')}</h2><p>{tr('Выберите папку и проверьте содержимое перед подписью.','Select a folder and review its contents before signing.')}</p></div><button className="secondary" disabled={btnDisabled} onClick={chooseFolder}>{tr('Выбрать папку','Choose folder')}</button></div><div className="path">{folder||tr('Папка не выбрана','No folder selected')}</div>
    {folder&&<button className="quiet" disabled={btnDisabled} onClick={()=>run(tr('Сканирование','Scanning'),()=>refresh())}>{tr('Обновить список файлов','Refresh file list')}</button>}
    {preview&&<><div className="summary"><span>{preview.files.length} {tr('файлов','files')}</span><span>{size(preview.bytes)}</span><span>{preview.excluded.length} {tr('исключено','excluded')}</span></div><input className="search" value={filter} placeholder={tr('Поиск по пути…','Search by path…')} onChange={e=>{setFilter(e.target.value);setFilePage(0)}}/><div className="file-table"><table><thead><tr><th>{tr('Путь','Path')}</th><th>{tr('Размер','Size')}</th></tr></thead><tbody>{filtered.slice(filePage*100,(filePage+1)*100).map(f=><tr key={f.path}><td>{f.path}</td><td>{size(f.size)}</td></tr>)}</tbody></table>{!filtered.length&&<p className="muted">{tr('Нет файлов','No files')}</p>}</div><div className="pager"><button className="quiet" disabled={!filePage||btnDisabled} onClick={()=>setFilePage(p=>p-1)}>←</button>{filtered.length?filePage*100+1:0}–{Math.min((filePage+1)*100,filtered.length)} / {filtered.length}<button className="quiet" disabled={(filePage+1)*100>=filtered.length||btnDisabled} onClick={()=>setFilePage(p=>p+1)}>→</button></div><details><summary>{tr('Исключённые пути','Excluded paths')} ({preview.excluded.length})</summary><div className="excluded">{preview.excluded.map(x=><div key={x}>{x}</div>)}</div></details></>}
    </section>
    <section className="panel"><h2>{tr('Параметры релиза','Release settings')}</h2><div className="fields">
     <label>{tr('ID проекта (app_id)','Project ID (app_id)')}<input disabled={btnDisabled} value={settings.app_id} onChange={e=>setSetting('app_id',e.target.value)} placeholder="my-project"/></label>
     <label>{tr('Версия','Version')}<input disabled={btnDisabled} value={settings.display_version} onChange={e=>setSetting('display_version',e.target.value)}/></label>
     <label>{tr('ID релиза','Release ID')}<input disabled={btnDisabled} value={settings.release_id} onChange={e=>setSetting('release_id',e.target.value)}/></label>
     <label>{tr('Порядковый номер','Sequence')}<input disabled={btnDisabled} type="number" min={1} value={settings.release_sequence} onChange={e=>setSetting('release_sequence',Number(e.target.value))}/></label>
     <label>{tr('Профиль','Profile')}<select disabled={btnDisabled} value={settings.profile} onChange={e=>setSaved(s=>({...s,settings:{...s.settings,profile:e.target.value,target_runtime:e.target.value==='static-files'?'none':'node22'}}))}><option value="nextjs-systemd">Next.js / systemd</option><option value="static-files">{tr('Статические файлы','Static files')}</option></select></label>
     <label>{tr('Среда выполнения','Runtime')}<select disabled={btnDisabled} value={settings.target_runtime} onChange={e=>setSetting('target_runtime',e.target.value)}>{(settings.profile==='static-files'?['none']:['node22','node24']).map(x=><option key={x} value={x}>{x}</option>)}</select></label>
     <label>{tr('Профиль проверки','Health policy ID')}<input disabled={btnDisabled} value={settings.health_policy} onChange={e=>setSetting('health_policy',e.target.value)}/></label>
     <label>{tr('Целевая система','Target')}<input readOnly value="Linux x86_64"/></label>
    </div><div className="section-head base"><div><h3>{basePaths.length?tr('Инкрементальный релиз','Incremental release'):tr('Полный релиз','Full release')}</h3><p>{tr('Для инкремента добавьте подписанные базовые пакеты по порядку, начиная с полного.','For an incremental release add signed base packages in order, starting with a full package.')}</p></div><button className="secondary" disabled={btnDisabled||basePaths.length>=16} onClick={appendBase}>{tr('Добавить базу','Add base')}</button></div>
    {basePaths.map((path,i)=><div className="base-row" key={path}><span>{i+1}. {basename(path)}</span><button className="quiet" disabled={btnDisabled} onClick={()=>setBasePaths(s=>s.filter(p=>p!==path))}>{tr('Удалить','Remove')}</button></div>)}
    <div className="actions"><button className="secondary" disabled={btnDisabled} onClick={()=>setPage('settings')}>{tr('Управление ключом','Signing key')}</button><button className="primary" disabled={btnDisabled||!preview||!publicKey} onClick={createRelease}>{tr('Создать .uli4','Create .uli4')} →</button></div></section>
   </>}
   {page==='releases'&&<><section className="panel"><div className="section-head"><div><h2>{tr('История создания','Creation history')}</h2><p>{tr('Пакеты, сохранённые на этом компьютере.','Packages created on this computer.')}</p></div><button className="secondary" disabled={btnDisabled||!publicKey} onClick={verify}>{tr('Проверить .uli4','Verify .uli4')}</button></div>
    {!history.length?<div className="empty">{tr('Нет созданных релизов','No releases created')}<button className="primary" disabled={btnDisabled} onClick={()=>setPage('project')}>{tr('Создать релиз','Create release')}</button></div>:history.map((r,i)=><article className="release" key={r.path+i}><div><span className="release-title">{r.manifest.app_id} · {r.manifest.display_version}</span><div className="muted">{r.manifest.release_id} · #{r.manifest.release_sequence} · {size(r.bytes)} · {r.manifest.kind}</div><div className="path small">{r.path}</div><details><summary>SHA-256</summary><code>{r.sha256}</code></details></div><span className="badge">{tr('Создан','Created')}</span></article>)}
    </section>{verified&&<section className="panel"><h2>{tr('Результат проверки','Verification result')}</h2><p>{verified.app_id} · {verified.display_version} · #{verified.release_sequence}</p><p className="good">{tr('Подпись и содержимое проверены','Signature and contents verified')}</p><code>{verified.result_tree_digest}</code></section>}</>}
   {page==='settings'&&<><section className="panel"><h2>{tr('Ключ подписи проекта','Project signing key')}</h2><p>{tr('Ключ хранится в защищённом хранилище операционной системы. Публичный ключ используется при настройке агента.','The key is stored in the operating system credential vault. Use its public key to configure the agent.')}</p><label>{tr('ID проекта','Project ID')}<input disabled={btnDisabled} value={settings.app_id} onChange={e=>setSetting('app_id',e.target.value)} placeholder="my-project"/></label>
    {publicKey?<><h3>{tr('Публичный ключ Ed25519','Ed25519 public key')}</h3><textarea className="key" readOnly value={publicKey} rows={2}/></>:<div className="actions"><button className="secondary" disabled={btnDisabled||!settings.app_id} onClick={()=>setShowImport(v=>!v)}>{tr('Импорт существующего','Import existing')}</button><button className="primary" disabled={btnDisabled||!settings.app_id} onClick={()=>makeKey()}>{tr('Создать ключ','Generate key')}</button></div>}
    {showImport&&!publicKey&&<div className="import"><label>{tr('Ed25519 seed (64 hex)','Ed25519 seed (64 hex)')}<input autoComplete="off" type="password" disabled={btnDisabled} value={importSeed} onChange={e=>setImportSeed(e.target.value)}/></label><button className="secondary" disabled={btnDisabled||importSeed.length!==64} onClick={()=>makeKey(true)}>{tr('Сохранить в хранилище','Store securely')}</button></div>}
    </section><section className="panel"><h2>{tr('Язык','Language')}</h2><div className="language-options"><button className={lang==='ru'?'secondary selected':'secondary'} disabled={btnDisabled} onClick={()=>setSaved(s=>({...s,lang:'ru'}))}>Русский</button><button className={lang==='en'?'secondary selected':'secondary'} disabled={btnDisabled} onClick={()=>setSaved(s=>({...s,lang:'en'}))}>English</button></div></section>
    <section className="panel"><h2>SSH Update 0.1.0</h2><p>TudjixLab · {tr('Тестовая сборка Desktop','Desktop test build')}</p><p>{tr('Формат пакетов ULI4 v1 · Ed25519 · SHA-256','ULI4 v1 packages · Ed25519 · SHA-256')}</p></section></>}
   <div hidden={!['servers','transfer','deployments'].includes(page)}><RemotePanel page={(['servers','transfer','deployments'].includes(page)?page:'servers') as 'servers'|'transfer'|'deployments'} lang={lang} settings={settings} basePaths={basePaths} history={history} publicKey={publicKey}/></div>
  </main>
 </div>
}
createRoot(document.getElementById('root')!).render(<App/>);
