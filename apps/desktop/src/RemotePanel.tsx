import React,{useEffect,useRef,useState} from 'react';
import {invoke} from '@tauri-apps/api/core';
import {listen} from '@tauri-apps/api/event';
import {open} from '@tauri-apps/plugin-dialog';

type Language='ru'|'en';
type RemotePage='servers'|'transfer'|'deployments';
type Profile={server_id:string;host:string;port:number;user:string;instance_id:string;fingerprint:string;auth:'password'|'key'};
type Job={job_id:string;release_id:string;previous_release_id:string|null;phase:string;terminal:boolean;error_code?:string|null};
type Exec={step?:string;failure?:string|null;recovery?:string};
type JobResponse={job:Job|null;execution?:Exec|null};
type AgentUpdate={request_id:string;phase?:string;code?:string;package_sha256?:string;active_agent_version?:string;attempted_agent_version?:string;agent_version?:string;completed?:boolean;error_code?:string|null};
type Info={official_update_supported?:boolean;official_update?:AgentUpdate|null;instance_id:string;app_id:string;agent_version:string;profile_id:string;active_release_id?:string|null;deployment_enabled:boolean;status:string;pending_job?:Job|null};
type Result={release_id:string;package_sha256:string;status:string;job:Job|null};
type Entry={server_id:string;package_path:string;release_id:string;sha256:string;created:string;status:string;job:Job|null;execution?:Exec|null};
type State={profiles:Profile[];selected:string;entries:Entry[];rollbackIntents?:Record<string,string>};
type Props={page:RemotePage;lang:Language;settings:{app_id:string;profile:string;target_runtime:string};basePaths:string[];history:{path:string;manifest:{app_id:string;display_version:string;release_id:string}}[];publicKey:string|null};
type Progress={phase:string;bytes:number;total:number};
const key='ssh-update.remote.v1';
function load():State{try{const v=JSON.parse(localStorage.getItem(key)||'null');if(v&&Array.isArray(v.profiles)&&Array.isArray(v.entries))return v;}catch{}return {profiles:[],selected:'',entries:[]};}
function blank():Profile{return {server_id:crypto.randomUUID().replaceAll('-',''),host:'',port:22,user:'',instance_id:'',fingerprint:'',auth:'key'};}
function name(p:Profile){return p.user+'@'+p.host+':'+p.port;}
function basename(p:string){return p.split(/[\\/]/).pop()||p;}
const labels:Record<string,[string,string]>={
 VERIFIED:['Проверен','Verified'],PREPARED:['Подготовлен','Prepared'],STOPPING_PROJECT:['Остановка приложения','Stopping application'],
 BOOTSTRAP_SWITCHING:['Переключение агента','Switching agent'],AGENT_READY:['Агент запущен','Agent ready'],MATERIALIZING_PROJECT:['Подготовка файлов','Preparing files'],
 RESOLVING_RUNTIME:['Подготовка среды','Preparing runtime'],BUILDING:['Зависимости и сборка','Dependencies and build'],
 STARTING_PROJECT:['Запуск приложения','Starting application'],HEALTH_CHECKING:['Проверка работоспособности','Health check'],
 COMMITTED:['Новая версия подтверждена','Release committed'],CLEANUP:['Успешно установлено','Deployment successful'],
 RECOVERING:['Восстановление','Recovering'],ROLLED_BACK:['Предыдущее состояние восстановлено','Previous state restored'],
 FAILED:['Не удалось установить','Deployment failed'],FAILED_RECOVERY:['Восстановление не удалось','Recovery failed'],
 UNCONFIRMED:['Нет подтверждения запроса','Request not confirmed'],REQUESTED:['Агент принял запрос обновления','Agent update requested'],DONE:['Обновление агента подтверждено','Agent update confirmed'],REJECTED:['Пакет агента отклонён','Agent image rejected'],
 NEEDS_OPERATOR:['Нужно вмешательство администратора','Operator required'],
 connecting:['Подключение','Connecting'],uploading:['Передача пакета','Uploading'],sealing:['Проверка полного файла','Sealing file'],
 validating:['Проверка подписи','Validating signature'],starting:['Запуск задания','Starting job'],JOB_ACCEPTED:['Задание принято','Job accepted'],
};
const descriptions:Record<string,[string,string]>={
 SSH_HOST_KEY_REJECTED:['Отпечаток SSH-хоста не совпал или рукопожатие не прошло. Не меняйте отпечаток без независимой проверки.','Host fingerprint did not match or the SSH handshake failed. Verify independently before changing the pin.'],
 SSH_AUTH_FAILED:['Сервер отклонил пароль или ключ.','Server rejected password or key.'],
 SSH_ENDPOINT_UNAVAILABLE:['SSH-подключение не предоставляет ограниченную команду SSH Update Agent.','SSH connection does not expose the SSH Update Agent restricted command.'],
 SSH_CREDENTIAL_MISSING:['Нет учётных данных в системном хранилище. Сохраните подключение повторно.','No credentials in OS vault. Save the connection again.'],
 SSH_PROFILE_CHANGED_SAVE_CREDENTIAL:['Параметры изменены. Повторно сохраните учётные данные.','Connection changed. Save credentials again.'],
 SSH_CONNECTION_INTERRUPTED:['Соединение прервано. Повторите операцию с тем же пакетом.','Connection interrupted. Retry with the same package.'],
 SSH_TRANSFER_INTERRUPTED:['Передача прервана. Повторная отправка продолжится с подтверждённого смещения.','Transfer interrupted. Retry resumes from the acknowledged offset.'],
 SSH_TRANSFER_CANCELLED:['Передача остановлена. Данные для возобновления сохранены сервером.','Transfer stopped. The server retains resumable data.'],
 SSH_PROJECT_MISMATCH:['Проект или профиль агента не совпадают.','Project or agent profile does not match.'],
 SSH_DEPLOYMENT_NOT_CONFIGURED:['На агенте не включён доверенный профиль развёртывания. Можно только загрузить и проверить пакет.','The agent does not have an enabled trusted deployment profile. Upload and verify only.'],
 INVALID_HOST_FINGERPRINT:['Введите SHA256-отпечаток SSH-сервера, подтверждённый владельцем.','Enter the server SHA256 host fingerprint, independently confirmed.'],
 VAULT_UNAVAILABLE:['Не удалось сохранить учётные данные в защищённом хранилище ОС.','Could not store credentials in the OS vault.'],
};
export default function RemotePanel(props:Props){
 const {lang,page,settings,basePaths,history,publicKey}=props;
 const tr=(r:string,e:string)=>lang==='ru'?r:e;
 const display=(s:string)=>labels[s]?tr(...labels[s]):s;
 const [data,setData]=useState<State>(load);
 const [draft,setDraft]=useState<Profile>(()=>data.profiles.find(p=>p.server_id===data.selected)||blank());
 const [secret,setSecret]=useState('');
 const [keyPath,setKeyPath]=useState<string|null>(null);
 const [busy,setBusy]=useState('');
 const [transferActive,setTransferActive]=useState(false);
 const [info,setInfo]=useState<Info|null>(null);
 const [notice,setNotice]=useState<{error:boolean;text:string}|null>(null);
 const [progress,setProgress]=useState<Progress|null>(null);
 const [packagePath,setPackagePath]=useState('');
 const [agentPath,setAgentPath]=useState('');
 const [agentUpdate,setAgentUpdate]=useState<AgentUpdate|null>(null);
 const [watchAgent,setWatchAgent]=useState(false);
 const expectedAgent=useRef<{request_id:string;package_sha256:string}|null>(null);
 const [agentPollError,setAgentPollError]=useState(false);
 const [pollError,setPollError]=useState('');
 const [events,setEvents]=useState<{event_id:number;job_id?:string;code:string;error_code?:string}[]>([]);
 const [eventCursor,setEventCursor]=useState(0);
 const [onlyErrors,setOnlyErrors]=useState(false);
 const selected=data.profiles.find(p=>p.server_id===data.selected);
 const polling=useRef(false);
 const dataRef=useRef(data);dataRef.current=data;
 useEffect(()=>{try{localStorage.setItem(key,JSON.stringify(data));}catch{}},[data]);
 useEffect(()=>{let alive=true;let unlisten:(()=>void)|undefined;listen<Progress>('ssh-update-transfer',event=>{if(alive)setProgress(event.payload)}).then(fn=>{if(alive)unlisten=fn;else fn()}).catch(()=>{});return()=>{alive=false;unlisten?.();}},[]);
 function error(e:unknown){const code=typeof e==='string'?e:'SSH_OPERATION_FAILED';setNotice({error:true,text:(descriptions[code]?tr(...descriptions[code]):tr('Операция не выполнена.','Operation failed.'))+' ['+code+']'});}
 async function run(label:string,action:()=>Promise<void>){if(busy)return;setBusy(label);setNotice(null);try{await action()}catch(e){error(e)}finally{setBusy('')}}
 function field<K extends keyof Profile>(k:K,v:Profile[K]){setDraft(p=>({...p,[k]:v}));}
 function select(id:string){setData(s=>({...s,selected:id}));const p=data.profiles.find(p=>p.server_id===id);if(p)setDraft(p);setSecret('');setKeyPath(null);setInfo(null);setAgentUpdate(null);expectedAgent.current=null;setWatchAgent(false);setAgentPollError(false);setEvents([]);setEventCursor(0)}
 function add(){setDraft(blank());setSecret('');setKeyPath(null);setInfo(null);}
 async function chooseKey(){const p=await open({multiple:false,title:tr('Импорт приватного SSH-ключа','Import private SSH key')});if(typeof p==='string')setKeyPath(p);}
 function saveProfile(){void run(tr('Сохранение учётных данных','Saving credentials'),async()=>{
  await invoke('save_server_credentials',{profile:draft,secret,keyPath});
  setData(s=>({...s,selected:draft.server_id,profiles:[...s.profiles.filter(p=>p.server_id!==draft.server_id),draft]}));setSecret('');setKeyPath(null);setInfo(null);
  setNotice({error:false,text:tr('Подключение сохранено. Ключ или пароль находится в хранилище ОС.','Connection saved. Key or password is in the OS vault.')});
 })}
 function test(){if(!selected)return;void run(tr('Проверка SSH','Checking SSH'),async()=>{const result=await invoke<Info>('server_info',{profile:selected});applyAgentStatus(result);setNotice({error:false,text:tr('Отпечаток, аутентификация и ответ агента подтверждены.','Host pin, authentication and agent response verified.')})})}
 function choosePackage(){void run(tr('Выбор пакета','Selecting package'),async()=>{const p=await open({multiple:false,filters:[{name:'ULI4',extensions:['uli4']}]});if(typeof p==='string')setPackagePath(p)})}
 function chooseAgentPackage(){void run(tr('Выбор официального пакета','Select official image'),async()=>{const p=await open({multiple:false,filters:[{name:'ULI4',extensions:['uli4']}]});if(typeof p==='string')setAgentPath(p)})}
 function sendAgent(){
  if(!selected||!agentPath)return;
  if(!window.confirm(tr('Обновить агент на '+name(selected)+'? Приложение может временно остановиться. Сервер проверит отдельную официальную подпись.','Update the agent on '+name(selected)+'? The application may stop temporarily. The server verifies the separate official signature.')))return;
  void run(tr('Передача официального обновления','Sending official agent update'),async()=>{
   setTransferActive(true);setProgress(null);setAgentPollError(false);setWatchAgent(false);expectedAgent.current=null;setAgentUpdate(null);
   try{
    const response=await invoke<{request_id:string;package_sha256:string;result:AgentUpdate}>('send_agent_update',{profile:selected,package:agentPath});
    expectedAgent.current={request_id:response.request_id,package_sha256:response.package_sha256};
    setAgentUpdate({...response.result,request_id:response.request_id,package_sha256:response.package_sha256,phase:response.result.phase||'REQUESTED'});
    setWatchAgent(true);
    setNotice({error:false,text:tr('Окончательное состояние запроса проверяется по данным сервера.','The final request status is checked against server data.')});
   }catch(e){throw e;}
   finally{setTransferActive(false)}
  })
 }
 function applyAgentStatus(result:Info){
  setInfo(result);setAgentPollError(false);
  const current=result.official_update;
  const expected=expectedAgent.current;
  if(expected&&(!current||current.request_id!==expected.request_id||current.package_sha256!==expected.package_sha256)){
   setAgentUpdate({...expected,phase:'UNCONFIRMED'});
   setWatchAgent(false);return;
  }
  setAgentUpdate(current||null);
  setWatchAgent(!!current&&!['DONE','ROLLED_BACK','REJECTED','NEEDS_OPERATOR'].includes(current.phase||''));
 }
 function refreshAgent(){
  if(!selected)return;
  void run(tr('Проверка состояния агента','Checking agent status'),async()=>{
   const result=await invoke<Info>('server_info',{profile:selected});
   applyAgentStatus(result);
  })
 }
 useEffect(()=>{
  if(!watchAgent||!selected)return;
  let live=true,inflight=false;
  const poll=async()=>{if(inflight)return;inflight=true;try{
   const result=await invoke<Info>('server_info',{profile:selected});
   if(!live)return;
   applyAgentStatus(result);
  }catch{if(live)setAgentPollError(true)}finally{inflight=false}};
  const timer=setInterval(()=>void poll(),3000);void poll();
  return()=>{live=false;clearInterval(timer)};
 },[watchAgent,selected]);
 function send(activate:boolean){if(!selected||!packagePath)return;void run(tr('Передача на сервер','Sending to server'),async()=>{
  setTransferActive(true);setProgress(null);
  try{
   const result=await invoke<Result>('send_release',{profile:selected,settings,package:packagePath,basePaths,activate});
   const entry:Entry={server_id:selected.server_id,package_path:packagePath,release_id:result.release_id,sha256:result.package_sha256,created:new Date().toISOString(),status:result.status,job:result.job};
   setData(s=>({...s,entries:[entry,...s.entries.filter(e=>!(e.server_id===entry.server_id&&e.sha256===entry.sha256&&e.job?.job_id===entry.job?.job_id))].slice(0,100)}));
   setNotice({error:false,text:result.job?tr('Задание принято агентом. Фактический результат появится в истории.','Agent accepted the job. Its real result will appear in history.'):tr('Пакет загружен и криптографически проверен сервером. Не установлен.','Package uploaded and cryptographically verified by server. Not installed.')});
  }finally{setTransferActive(false)}
 })}
 useEffect(()=>{
  let active=true;
  const timer=setInterval(async()=>{
   if(polling.current)return;
   const pending=dataRef.current.entries.find(e=>e.job&&!e.job.terminal);
   if(!pending)return;
   const profile=dataRef.current.profiles.find(p=>p.server_id===pending.server_id);
   if(!profile||!pending.job)return;
   polling.current=true;
   try{
    const result=await invoke<JobResponse>('remote_job',{profile,jobId:pending.job.job_id});
    if(!active)return;
    if(result.job){setData(s=>({...s,entries:s.entries.map(e=>e.server_id===pending.server_id&&e.job?.job_id===result.job?.job_id?{...e,job:result.job,execution:result.execution,status:result.job!.phase}:e)}));setPollError('');}
   }catch{if(active)setPollError(tr('Агент временно недоступен. Повторяю запрос статуса.','Agent temporarily unavailable. Retrying status.'))}
   finally{polling.current=false}
  },2500);
  return()=>{active=false;clearInterval(timer)}
 },[lang]);
 function rollback(entry:Entry){
  const profile=data.profiles.find(p=>p.server_id===entry.server_id);if(!profile)return;
  if(!window.confirm(tr('Восстановить файловый релиз '+entry.release_id+'? Базы данных и пользовательские файлы не откатываются.','Restore file release '+entry.release_id+'? Databases and user uploads are not rolled back.')))return;
  void run(tr('Запрос восстановления','Requesting rollback'),async()=>{
   const k=entry.server_id+':'+entry.release_id;
   const requestId=data.rollbackIntents?.[k]||('rollback-'+crypto.randomUUID().replaceAll('-',''));
   setData(s=>({...s,rollbackIntents:{...s.rollbackIntents,[k]:requestId}}));
   const result=await invoke<{job:Job}>('remote_rollback',{profile,releaseId:entry.release_id,requestId});
   if(!result.job)throw 'SSH_RESPONSE_INVALID';
   setData(s=>{const intents={...s.rollbackIntents};delete intents[k];return {...s,rollbackIntents:intents,entries:[{...entry,created:new Date().toISOString(),status:'JOB_ACCEPTED',job:result.job,execution:null},...s.entries.filter(e=>e.job?.job_id!==result.job.job_id)].slice(0,100)}});
   setNotice({error:false,text:tr('Запрос принят агентом. Ожидаю подтверждение восстановления.','Agent accepted the request. Awaiting verified recovery.')});
  })
 }
 function fetchEvents(reset:boolean,filter=onlyErrors){if(!selected)return;void run(tr('Чтение журнала','Reading log'),async()=>{
  const result=await invoke<{events:typeof events;next_after_event_id:number}>('remote_events',{profile:selected,after:reset?0:eventCursor,errorsOnly:filter});
  setEvents(s=>reset?result.events:[...s,...result.events].slice(-500));setEventCursor(result.next_after_event_id);
 })}
 const serverSelect=<label>{tr('Сохранённый сервер','Saved server')}<select disabled={!!busy} value={data.selected} onChange={e=>select(e.target.value)}><option value="">{tr('Выберите сервер','Choose server')}</option>{data.profiles.map(p=><option key={p.server_id} value={p.server_id}>{name(p)} · {p.instance_id}</option>)}</select></label>;
 return <div className="remote-content">
 {notice&&<div className={'notice '+(notice.error?'failure':'success')} role={notice.error?'alert':'status'}>{notice.text}<button className="close" onClick={()=>setNotice(null)}>×</button></div>}
 {busy&&<div className="notice busy"><span className="spinner"/>{busy}…{transferActive&&<button className="secondary" onClick={()=>void invoke('cancel_transfer')}>{tr('Остановить передачу','Stop transfer')}</button>}</div>}
 {page==='servers'&&<>
  <section className="panel"><div className="section-head"><div><h2>{tr('Серверы SSH','SSH servers')}</h2><p>{tr('Подключения к ограниченному SSH Update Agent. Отпечаток обязателен.','Connections to the restricted SSH Update Agent. A host fingerprint is mandatory.')}</p></div><button className="secondary" disabled={!!busy} onClick={add}>{tr('Новый сервер','New server')}</button></div>{serverSelect}
  <div className="actions"><button className="secondary" disabled={!!busy||!selected} onClick={test}>{tr('Проверить подключение','Test connection')}</button></div>
  {info&&<div className="remote-details"><div className="state-row"><span>{tr('Агент','Agent')}</span><strong>{info.agent_version}</strong></div><div className="state-row"><span>{tr('ID проекта','Project')}</span><code>{info.app_id}</code></div><div className="state-row"><span>{tr('Активный релиз','Active release')}</span><code>{info.active_release_id||'—'}</code></div><div className="state-row"><span>{tr('Развёртывание','Deployment')}</span><span className={info.deployment_enabled?'good':'muted'}>{info.deployment_enabled?tr('Профиль включён','Profile enabled'):tr('Профиль не настроен','Profile not configured')}</span></div></div>}
  </section>
  <section className="panel"><h2>{tr('Настройка подключения','Connection settings')}</h2><p>{tr('Укажите параметры сервера и подтверждённый SHA256-отпечаток host key. Приватный ключ и пароль не записываются в историю.','Enter server details and an independently confirmed SHA256 host key pin. Secrets are not stored in history.')}</p>
  <div className="fields">
    <label>{tr('Адрес или домен','IP address or domain')}<input disabled={!!busy} value={draft.host} onChange={e=>field('host',e.target.value)} placeholder="192.0.2.10"/></label>
    <label>{tr('SSH-порт','SSH port')}<input disabled={!!busy} type="number" min={1} max={65535} value={draft.port} onChange={e=>field('port',Number(e.target.value))}/></label>
    <label>{tr('SSH-пользователь','SSH user')}<input disabled={!!busy} value={draft.user} onChange={e=>field('user',e.target.value)} placeholder="site-update"/></label>
    <label>{tr('ID экземпляра агента','Agent instance ID')}<input disabled={!!busy} value={draft.instance_id} onChange={e=>field('instance_id',e.target.value)} placeholder="site"/></label>
    <label>{tr('Отпечаток хоста','Host fingerprint')}<input disabled={!!busy} value={draft.fingerprint} onChange={e=>field('fingerprint',e.target.value)} placeholder="SHA256:…"/></label>
    <label>{tr('Аутентификация','Authentication')}<select disabled={!!busy} value={draft.auth} onChange={e=>{field('auth',e.target.value as Profile['auth']);setSecret('');setKeyPath(null)}}><option value="key">{tr('SSH-ключ','SSH key')}</option><option value="password">{tr('Пароль','Password')}</option></select></label>
  </div>
  {draft.auth==='key'&&<div className="state-row"><span>{keyPath?basename(keyPath):tr('Выберите приватный ключ для импорта','Select private key to import')}</span><button className="secondary" disabled={!!busy} onClick={()=>void chooseKey()}>{tr('Выбрать ключ','Choose key')}</button></div>}
  <label>{draft.auth==='key'?tr('Фраза ключа (если есть)','Key passphrase (optional)'):tr('Пароль SSH','SSH password')}<input autoComplete="off" type="password" disabled={!!busy} value={secret} onChange={e=>setSecret(e.target.value)}/></label>
  <div className="actions"><button className="primary" disabled={!!busy||!draft.host||!draft.user||!draft.instance_id||!draft.fingerprint||(draft.auth==='key'&&!keyPath)||(draft.auth==='password'&&!secret)} onClick={saveProfile}>{tr('Сохранить в хранилище ОС','Save to OS vault')}</button></div>
  </section>
 </>}
 {page==='transfer'&&<>
  <section className="panel">
   <h2>{tr('Официальное обновление SSH Update Agent','Official SSH Update Agent update')}</h2>
   <p>{tr('При необходимости сначала обновите агент отдельным официальным .uli4. Проектный ключ не заменяет подпись TudjixLab. Ожидайте подтверждения агента перед установкой проекта.','If needed, update the agent first using a separate official .uli4. The project key does not replace the TudjixLab signature. Wait for verified agent readiness before deploying the project.')}</p>
   {serverSelect}
   <div className="state-row"><span className="path small">{agentPath||tr('Официальный пакет не выбран','No official image selected')}</span><button className="secondary" disabled={!!busy} onClick={chooseAgentPackage}>{tr('Выбрать .uli4 агента','Choose agent .uli4')}</button></div>
   <div className="actions"><button className="secondary" disabled={!!busy||!selected} onClick={refreshAgent}>{tr('Проверить состояние','Check status')}</button><button className="primary" disabled={!!busy||!selected||!agentPath} onClick={sendAgent}>{tr('Обновить агент','Update agent')}</button></div>
   {info&&<div className="state-row"><span>{tr('Текущая версия','Current version')}</span><strong>{info.agent_version}</strong></div>}
   {agentUpdate&&<div className="remote-details">
    <div className="state-row"><span>{tr('Последний запрос','Last request')}</span><strong>{display(agentUpdate.phase||'REQUESTED')}</strong></div>
    <div className="state-row"><span>{tr('Версия обновления','Update version')}</span><code>{agentUpdate.attempted_agent_version||agentUpdate.agent_version||'—'}</code></div>
    {agentUpdate.active_agent_version&&<div className="state-row"><span>{tr('Подтверждённая версия','Confirmed version')}</span><strong>{agentUpdate.active_agent_version}</strong></div>}
    {agentUpdate.error_code&&<div className="notice failure">{agentUpdate.error_code}</div>}
    {agentUpdate.phase==='UNCONFIRMED'&&<div className="notice">{tr('Проверьте состояние или повторно отправьте тот же пакет. Успех не подтверждён.','Check status or retry the same package. Success is not confirmed.')}</div>}
   </div>}
   {agentPollError&&<div className="notice">{tr('Агент временно недоступен. Повторяю проверку; не отправляйте новый релиз до подтверждения.','Agent temporarily unavailable. Retrying; do not deploy a project release until status is confirmed.')}</div>}
  </section>
  <section className="panel"><h2>{tr('Отправка подписанного релиза','Send signed release')}</h2><p>{tr('Не требуется вручную копировать файлы через FTP. При повторной отправке того же пакета передача продолжится с подтверждённого смещения.','No manual FTP copy is needed. Retrying the same package resumes at the last acknowledged offset.')}</p>
  {serverSelect}<div className="state-row"><span>{tr('Проект и профиль','Project and profile')}</span><code>{settings.app_id||'—'} · {settings.profile} · {settings.target_runtime}</code></div>
  <label>{tr('Локальные релизы проекта','Local project releases')}<select disabled={!!busy} value={history.some(r=>r.path===packagePath)?packagePath:''} onChange={e=>setPackagePath(e.target.value)}><option value="">{tr('Выберите из истории','Choose from history')}</option>{history.filter(r=>r.manifest.app_id===settings.app_id).map((r,i)=><option value={r.path} key={r.path+i}>{r.manifest.display_version} · {r.manifest.release_id}</option>)}</select></label>
  <div className="state-row"><span className="path small">{packagePath||tr('Пакет не выбран','No package selected')}</span><button className="secondary" disabled={!!busy} onClick={choosePackage}>{tr('Выбрать .uli4','Choose .uli4')}</button></div>
  <p>{tr('Для инкрементального релиза укажи базовые пакеты в разделе «Создать релиз» перед отправкой.','For an incremental release, select its base packages on Create release before sending.')} {tr('Базовых пакетов: ','Base packages: ')}{basePaths.length}.</p>
  {!publicKey&&<p className="muted">{tr('Нужен ключ подписи текущего проекта.','The signing key of this project is required.')}</p>}
  <div className="actions"><button className="secondary" disabled={!!busy||!selected||!packagePath||!publicKey} onClick={()=>send(false)}>{tr('Загрузить и проверить','Upload and verify')}</button><button className="primary" disabled={!!busy||watchAgent||agentUpdate?.phase==='UNCONFIRMED'||agentUpdate?.phase==='NEEDS_OPERATOR'||!selected||!packagePath||!publicKey} onClick={()=>send(true)}>{tr('Отправить и установить','Send and deploy')} →</button></div>
  {progress&&<div className="transfer-progress"><div className="state-row"><strong>{display(progress.phase)}</strong><span>{Math.round(progress.bytes/1048576*10)/10} / {Math.round(progress.total/1048576*10)/10} MB</span></div>{progress.total>0&&<progress value={progress.bytes} max={progress.total}/>}<p>{tr('Это подтверждённые байты передачи, не процент установки.','This is acknowledged transfer bytes, not deployment percentage.')}</p></div>}
  </section>
 </>}
 {page==='deployments'&&<>
  <section className="panel"><h2>{tr('История развёртываний','Deployment history')}</h2><p>{tr('Статусы и этапы поступают от агента. Отправка пакета не означает успешную установку.','Job stages come from the agent. A sent package is not a successful deployment.')}</p>{pollError&&<div className="notice">{pollError}</div>}
  {data.entries.length===0?<div className="empty">{tr('Нет отправленных релизов','No sent releases')}</div>:data.entries.map((e,i)=>{
   const p=data.profiles.find(p=>p.server_id===e.server_id);
   const phase=e.job?.phase||e.status;const succeeded=e.job?.terminal===true&&phase==='CLEANUP';
   return <article className="release" key={e.server_id+e.sha256+i}><div><span className="release-title">{e.release_id}</span><div className="muted">{p?name(p):e.server_id} · {new Date(e.created).toLocaleString(lang==='ru'?'ru-RU':'en-US')}</div>
   {e.job&&<div className="path small">{tr('Задание','Job')}: {e.job.job_id}</div>}
   <div>{display(phase)}</div>{e.execution?.step&&<div className="muted">{tr('Подэтап','Step')}: {e.execution.step}</div>}{e.job?.error_code&&<div className="notice failure">{e.job.error_code}</div>}
   <details><summary>SHA-256</summary><code>{e.sha256}</code></details>{succeeded&&p&&<button className="secondary" disabled={!!busy} onClick={()=>rollback(e)}>{tr('Восстановить этот релиз','Restore this release')}</button>}</div><span className={succeeded?'badge':'status-neutral'}>{succeeded?tr('Успех','Success'):e.job?.terminal?tr('Завершено','Finished'):e.job?tr('В работе','In progress'):tr('Не установлен','Not deployed')}</span></article>
  })}
  </section>
  <section className="panel"><h2>{tr('Журнал агента и ошибки','Agent events and errors')}</h2>{serverSelect}<div className="actions"><label className="inline"><input type="checkbox" checked={onlyErrors} disabled={!!busy} onChange={e=>{setOnlyErrors(e.target.checked);setEvents([]);setEventCursor(0)}}/>{tr('Только ошибки','Errors only')}</label><button className="secondary" disabled={!selected||!!busy} onClick={()=>fetchEvents(true)}>{tr('Обновить','Refresh')}</button><button className="secondary" disabled={!selected||!!busy||!events.length} onClick={()=>fetchEvents(false)}>{tr('Ещё','More')}</button></div>
  {events.map(e=><div className="state-row" key={e.event_id}><code>#{e.event_id} {e.code}</code><span className={e.error_code?'error-text':'muted'}>{e.error_code||e.job_id||''}</span></div>)}
  </section>
 </>}
 </div>
}
