import test, { before, after } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createServer } from 'node:net';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { resolve } from 'node:path';

let server, port, dataDir, adultToken, childToken, joinCode, childId, familyId, taskId, adultEmail;
const base=()=>`http://127.0.0.1:${port}`;
async function freePort(){return await new Promise((resolvePort,reject)=>{const probe=createServer();probe.once('error',reject);probe.listen(0,'127.0.0.1',()=>{const p=probe.address().port;probe.close(()=>resolvePort(p));});});}
async function call(path,{token,method='GET',body}={}){
  const response=await fetch(`${base()}${path}`,{method,headers:{...(token?{authorization:`Bearer ${token}`}:{ }),'content-type':'application/json'},...(body===undefined?{}:{body:JSON.stringify(body)})});
  const type=response.headers.get('content-type')||'';const result=type.includes('json')?await response.json():await response.arrayBuffer();return {status:response.status,data:result};
}
async function waitReady(){for(let i=0;i<80;i++){try{const r=await fetch(`${base()}/api/health`);if(r.ok)return;}catch{}await new Promise(r=>setTimeout(r,100));}throw new Error('API did not start');}
before(async()=>{dataDir=await mkdtemp(resolve(tmpdir(),'ugovorovka-test-'));port=await freePort();server=spawn(process.execPath,[resolve('server/index.mjs')],{cwd:process.cwd(),env:{...process.env,PORT:String(port),DATA_DIR:dataDir,FAMILY_TIME_ZONE:'Europe/Moscow'},stdio:'ignore'});await waitReady();});
after(async()=>{server?.kill('SIGTERM');await rm(dataDir,{recursive:true,force:true});});

test('web shell and runtime API configuration are served by the same process',async()=>{
  const page=await fetch(base());assert.equal(page.status,200);const html=await page.text();assert.match(html,/Уговорка/);assert.match(html,/app-config\.js/);
  const config=await fetch(`${base()}/app-config.js`);assert.equal(config.status,200);assert.match(await config.text(),/UGOVORKA_API_BASE/);
});

test('parent creates family, child joins by code, roles are server-enforced',async()=>{
  const sameOrigin=await fetch(`${base()}/api/session`,{headers:{origin:base()}});assert.equal(sameOrigin.status,401);
  const foreign=await fetch(`${base()}/api/session`,{headers:{origin:'https://untrusted.example'}});assert.equal(foreign.status,403);
  adultEmail=`parent-${Date.now()}@example.test`;
  const parent=await call('/api/auth/register',{method:'POST',body:{displayName:'Родитель',familyName:'Тестовая семья',email:adultEmail,password:'a-long-test-password'}});
  assert.equal(parent.status,201);adultToken=parent.data.token;joinCode=parent.data.joinCode;familyId=parent.data.user.familyId;
  assert.equal((await call('/api/auth/register',{method:'POST',body:{displayName:'Другой взрослый',familyName:'Другая семья',email:adultEmail,password:'another-long-password'}})).status,409);
  const empty=await call('/api/family',{token:adultToken});assert.equal(empty.status,200);assert.equal(empty.data.children.length,0);
  const child=await call('/api/auth/child',{method:'POST',body:{familyCode:joinCode,displayName:'Миша',pin:'123456'}});
  assert.equal(child.status,201);childToken=child.data.token;childId=child.data.user.id;assert.equal(child.data.user.role,'child');
  const childCannotCreate=await call('/api/tasks',{token:childToken,method:'POST',body:{childId,title:'bad',points:10}});assert.equal(childCannotCreate.status,403);
  const adultCannotReadPrivate=await call('/api/personal',{token:adultToken});assert.equal(adultCannotReadPrivate.status,403);
});

test('one-off task is accepted, submitted, reviewed, and credited exactly once',async()=>{
  const create=await call('/api/tasks',{token:adultToken,method:'POST',body:{childId,title:'Убрать книги',points:12,proofMode:'OFF'}});assert.equal(create.status,201);taskId=create.data.id;
  const accepted=await call(`/api/tasks/${taskId}`,{token:childToken,method:'PATCH',body:{action:'accept'}});assert.equal(accepted.status,200);
  assert.equal((await call(`/api/tasks/${taskId}`,{token:childToken,method:'PATCH',body:{action:'submit',note:'Готово'}})).status,200);
  assert.equal((await call(`/api/tasks/${taskId}`,{token:adultToken,method:'PATCH',body:{action:'approve'}})).status,200);
  assert.equal((await call(`/api/tasks/${taskId}`,{token:adultToken,method:'PATCH',body:{action:'approve'}})).status,409);
  const family=await call('/api/family',{token:childToken});assert.equal(family.data.balance,12);assert.equal(family.data.transactions.filter(x=>x.task_id===taskId||x.label==='Убрать книги').length,1);
});

test('required photo is private, checked, and can be returned with a comment',async()=>{
  const created=await call('/api/tasks',{token:adultToken,method:'POST',body:{childId,title:'Фото-пруф',points:3,proofMode:'REQUIRED'}});const id=created.data.id;
  await call(`/api/tasks/${id}`,{token:childToken,method:'PATCH',body:{action:'accept'}});
  assert.equal((await call(`/api/tasks/${id}`,{token:childToken,method:'PATCH',body:{action:'submit'}})).status,400);
  const png='data:image/png;base64,iVBORw0KGgo=';
  assert.equal((await call(`/api/tasks/${id}`,{token:childToken,method:'PATCH',body:{action:'submit',photoData:png}})).status,200);
  const proof=await call(`/api/proofs/${id}`,{token:adultToken});assert.equal(proof.status,200);assert.equal(proof.data.byteLength,8);
  assert.equal((await call(`/api/tasks/${id}`,{token:adultToken,method:'PATCH',body:{action:'return',note:'Покажи результат целиком'}})).status,200);
  assert.equal((await call(`/api/proofs/${id}`,{token:adultToken})).status,404);
  const childFamily=await call('/api/family',{token:childToken});const task=childFamily.data.tasks.find(x=>x.id===id);assert.equal(task.status,'RETURNED');assert.equal(task.review_note,'Покажи результат целиком');
});

test('recurring habit requires child acceptance and creates independently reviewable occurrence',async()=>{
  const created=await call('/api/tasks',{token:adultToken,method:'POST',body:{childId,title:'Полить цветы',points:5,proofMode:'OFF',recurring:true,cadence:'DAILY'}});assert.equal(created.status,201);
  assert.equal((await call('/api/family',{token:childToken})).data.series.find(x=>x.id===created.data.id).status,'OFFERED');
  assert.equal((await call(`/api/task-series/${created.data.id}`,{token:childToken,method:'PATCH',body:{action:'accept'}})).status,200);
  const family=await call('/api/family',{token:childToken});const occurrence=family.data.tasks.find(x=>x.series_id===created.data.id);assert.ok(occurrence);
  await call(`/api/tasks/${occurrence.id}`,{token:childToken,method:'PATCH',body:{action:'submit'}});
  await call(`/api/tasks/${occurrence.id}`,{token:adultToken,method:'PATCH',body:{action:'approve'}});
  const after=await call('/api/family',{token:childToken});assert.equal(after.data.balance,17);assert.equal(after.data.tasks.find(x=>x.id===occurrence.id).status,'APPROVED');
  assert.equal((await call(`/api/task-series/${created.data.id}`,{token:childToken,method:'PATCH',body:{action:'pause'}})).status,200);
});

test('child and parent requests show the right direction and status',async()=>{
  let result=await call('/api/requests',{token:childToken,method:'POST',body:{title:'Настолка вечером',detail:'Если будет время'}});assert.equal(result.status,201);let requestId=result.data.id;
  let adultFamily=await call(`/api/family?childId=${childId}`,{token:adultToken});assert.ok(adultFamily.data.requests.some(r=>r.id===requestId));
  await call(`/api/requests/${requestId}`,{token:adultToken,method:'PATCH',body:{action:'accept'}});
  let childFamily=await call('/api/family',{token:childToken});assert.equal(childFamily.data.requests.find(r=>r.id===requestId).status,'AGREED');
  assert.equal((await call(`/api/requests/${requestId}`,{token:adultToken,method:'PATCH',body:{action:'done'}})).status,200);
  childFamily=await call('/api/family',{token:childToken});assert.equal(childFamily.data.requests.find(r=>r.id===requestId).status,'DONE');
  result=await call('/api/requests',{token:adultToken,method:'POST',body:{childId,title:'Собрать рюкзак',detail:'До сна'}});requestId=result.data.id;
  childFamily=await call('/api/family',{token:childToken});assert.ok(childFamily.data.requests.some(r=>r.id===requestId));
  await call(`/api/requests/${requestId}`,{token:childToken,method:'PATCH',body:{action:'accept'}});
  adultFamily=await call(`/api/family?childId=${childId}`,{token:adultToken});assert.equal(adultFamily.data.requests.find(r=>r.id===requestId).status,'AGREED');
  for(let i=0;i<5;i++)assert.equal((await call('/api/requests',{token:childToken,method:'POST',body:{title:`Просьба ${i+1}`}})).status,201);
  assert.equal((await call('/api/requests',{token:childToken,method:'POST',body:{title:'Шестая просьба'}})).status,429);
});

test('private goals cannot be fetched by parent and duplicate same-day check is prevented',async()=>{
  const created=await call('/api/personal/goals',{token:childToken,method:'POST',body:{title:'Почитать',note:'В своём темпе'}});assert.equal(created.status,201);
  assert.equal((await call('/api/personal',{token:adultToken})).status,403);
  assert.equal((await call(`/api/personal/goals/${created.data.id}/complete`,{token:childToken,method:'POST',body:{}})).status,201);
  assert.equal((await call(`/api/personal/goals/${created.data.id}/complete`,{token:childToken,method:'POST',body:{}})).status,409);
  assert.equal((await call('/api/personal',{token:childToken})).data.goals[0].completed,1);
});

test('reward request is only charged on adult approval and cannot be charged twice',async()=>{
  const reward=await call('/api/rewards',{token:adultToken,method:'POST',body:{title:'Сок',description:'После прогулки',cost:5}});assert.equal(reward.status,201);
  const before=(await call('/api/family',{token:childToken})).data.balance;
  const request=await call('/api/reward-requests',{token:childToken,method:'POST',body:{rewardId:reward.data.id}});assert.equal(request.status,201);
  assert.equal((await call('/api/family',{token:childToken})).data.balance,before);
  assert.equal((await call(`/api/reward-requests/${request.data.id}`,{token:adultToken,method:'PATCH',body:{action:'approve'}})).status,200);
  assert.equal((await call(`/api/reward-requests/${request.data.id}`,{token:adultToken,method:'PATCH',body:{action:'approve'}})).status,409);
  const childFamily=await call('/api/family',{token:childToken});assert.equal(childFamily.data.balance,before-5);assert.equal(childFamily.data.rewardRequests.find(x=>x.id===request.data.id).status,'APPROVED');
});

test('rotating family code disables old-code child login',async()=>{
  assert.equal((await call(`/api/family/children/${childId}/reset-pin`,{token:adultToken,method:'POST',body:{pin:'789012'}})).status,200);
  assert.equal((await call('/api/auth/child',{method:'POST',body:{familyCode:joinCode,displayName:'Миша',pin:'123456'}})).status,401);
  assert.equal((await call('/api/auth/child',{method:'POST',body:{familyCode:joinCode,displayName:'Миша',pin:'789012'}})).status,201);
  const rotated=await call('/api/family/join-code',{token:adultToken,method:'POST',body:{}});assert.equal(rotated.status,200);
  assert.equal((await call('/api/auth/child',{method:'POST',body:{familyCode:joinCode,displayName:'Новый ребёнок',pin:'654321'}})).status,401);
  const newChild=await call('/api/auth/child',{method:'POST',body:{familyCode:rotated.data.joinCode,displayName:'Саша',pin:'654321'}});assert.equal(newChild.status,201);
});
