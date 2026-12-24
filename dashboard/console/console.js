'use strict';
const $ = id => document.getElementById(id);
const all = selector => [...document.querySelectorAll(selector)];
const make = (tag, text, name='') => {
  const node = document.createElement(tag);
  node.textContent = text;
  if (name) node.className = name;
  return node;
};
const labels = {ALLOW:'허용', MASK:'마스킹', BLOCK:'차단', HOLD:'보류', PENDING:'분석 중'};
const outcomes = {UPSTREAM_RESPONDED:'외부 응답', UPSTREAM_UNCONFIRMED:'응답 미확인',
  NOT_FORWARDED:'미전송', PENDING:'대기 중', BROWSER_ONLY:'브라우저 내 처리'};
const reasons = {
  open_grade_allowed:'공개정보 확인', combination_grade_restricted:'정보결합 위험',
  analysis_mismatch:'분석 정보 불일치', analysis_inconsistent:'분석 결과 모순',
  context_unverified:'사용자 정보 미확인', permission_denied:'전송 권한 없음', destination_denied:'미등록 목적지',
  classification_unresolved:'등급 미확정', analysis_incomplete:'분석 미완료',
  original_grade_restricted:'원문 보호등급 제한', replacement_approved:'마스킹 후 재검사 통과',
  mask_replacement_unverified:'교체문 검증 실패', mask_replacement_classification_unresolved:'교체문 등급 미확정',
  integration_analysis_timeout:'분석 시간 초과', integration_evidence_unavailable:'분석 근거 부족',
  paid_auth_unavailable:'분석 API 인증 실패', paid_budget_exceeded:'분석 API 사용 한도 초과',
  paid_validation_failed:'분석 API 응답 검증 실패', paid_review_unavailable:'분석 API 검사 실패',
  paid_history_unverified:'이전 전송 이력 검증 실패', paid_delivery_pending:'이전 전송 결과 확인 대기',
  history_unverified:'이전 전송 이력 검증 실패', delivery_pending:'이전 전송 결과 확인 대기',
  combination_review_required:'정보결합 추가 검토 필요', combination_input_invalid:'결합 검사 입력 조건 불충족',
  history_public_proof_mismatch:'이전 전송의 공개 등급 근거 불일치',
  pilot_chat_scope_unverified:'대화 확인 실패', pilot_grant_busy:'이전 전송 대기 중',
  analysis_busy:'다른 요청 분석 중', analysis_pending:'분석 진행 중', analysis_interrupted:'분석 중단',
  protection_lost:'확장 연결 끊김', ui_analysis_unavailable:'분석 실패',
  attachment_size_invalid:'첨부 용량 오류', attachment_too_long:'첨부 분석 한도 초과',
  attachment_empty:'추출한 내용 없음', attachment_format_mismatch:'첨부 형식 불일치',
  attachment_unsupported:'지원하지 않는 첨부', attachment_parse_failed:'첨부 변환 실패',
  attachment_invalid_container:'문서 구조 오류', attachment_multiple_tracks:'여러 미디어 트랙',
  attachment_speech_missing:'음성 인식 결과 없음', transcription_unavailable:'음성 전사 실패',
  jdoc_unavailable:'문서 변환 도구 없음', analysis_timeout:'분석 시간 초과',
  extension_signal_lost:'확장 응답 중단', proxy_route_unverified:'프록시 경로 확인 실패',
  wrong_offset:'모델이 지정한 근거 위치가 원문과 다릅니다.',
  quote_missing_component:'인용한 문장에 판단 근거가 일부 빠졌습니다.',
  claim_not_verified:'원문으로 확인되지 않은 내용이 있습니다.',
  ambiguous_text:'같은 문구가 여러 위치에 있습니다.', missing_text:'근거 문구를 찾지 못했습니다.',
  unresolved_coreference:'문장 속 지시 대상이 확인되지 않았습니다.',
  cross_context_quote:'근거가 서로 다른 문맥에 걸쳐 있습니다.',
  protection_not_ready:'확장 연결 대기 시간 초과', editor_too_long:'질문 길이 초과'
};
const kinds = {document:'문서',audio:'음성',video:'동영상'};
const titles = {overview:'요청 목록',graph:'결합 검사 내역',events:'차단, 마스킹, 보류 기록'};
const singlePrompt = row => !row.graph_status && row.reason_code==='classification_unresolved'
  && !row.combination?.calls && !row.combination?.history_count;
const graph = row => ({clear:'위험 미탐지',block:'결합 위험',hold:'판단 보류'}[row.graph_status] ||
  (row.review_incomplete && !singlePrompt(row) ? '검사 미완료' : row.graph_status ? '확인 필요' : '검사 미실시'));
const grade = row => (row.original_grade || '미확정')+' / '+(row.effective_grade || '미확정');
const outcome = row => (outcomes[row.transmission_status] || '미확인')+(row.http_status ? ' '+row.http_status : '');
const format = new Intl.DateTimeFormat('sv-SE',{timeZone:'Asia/Seoul',year:'numeric',month:'2-digit',day:'2-digit',
  hour:'2-digit',minute:'2-digit',second:'2-digit',hourCycle:'h23'});
const dateText = raw => raw ? format.format(new Date(raw)).replaceAll('-','.') : '미기록';
let skew=0, state='signedOut', view='overview', action='', query={}, page=0, selected=null, activeId=null;
let version=0, detailVersion=0, poll=null, revealTimer=null, currentRows=[];
let alarmTimer=null, checkingAlerts=false, audio=null, announced=null;
const pageSize=7;
const displayTime=() => { $('clock').textContent=dateText(Date.now()+skew)+' KST'; };
displayTime();
setInterval(displayTime,1000);

async function api(path, method='GET', data) {
  const opts={method,cache:'no-store',redirect:'error',credentials:'same-origin',signal:AbortSignal.timeout(10000)};
  if (data) {
    opts.headers={'Content-Type':'application/json'};
    opts.body=JSON.stringify(data);
  }
  const response=await fetch('/api/console'+path,opts);
  const body=await response.json();
  if (!response.ok) {
    if (response.status===401 && state==='signedIn') signOut('로그인 시간이 만료되었습니다.');
    throw Error(body.error || 'server_error');
  }
  return body;
}
function clearEvidence() {
  clearTimeout(revealTimer);
  activeId=null;
  $('evidence').replaceChildren();
  $('reasonForm').reset();
  $('reasonForm').hidden=false;
  $('subject').textContent=$('evidenceError').textContent='';
}
function signOut(message='') {
  state='signedOut';version++;detailVersion++;
  clearInterval(poll);
  clearInterval(alarmTimer);
  $('alert').hidden=$('pause').hidden=true;
  $('original').close();
  clearEvidence();
  $('username').textContent='';
  $('account').hidden=$('shell').hidden=$('detail').hidden=true;
  $('signin').hidden=false;
  $('filters').reset();
  $('login').reset();
  for (const id of ['rows','facts','links','timeline','accessList','incidentList','alert','pause','pauseList','rid','count','warning']) $(id).replaceChildren();
  for(const number of all('#metrics strong')) number.textContent='0';
  selected=null;currentRows=[];query={};action='';page=0;
  showActivity(null);
  $('loginError').textContent=message;
  $('user').focus();
}
function signIn(account) {
  $('username').textContent=account.username;
  $('signin').hidden=true;
  $('account').hidden=$('shell').hidden=false;
  state='signedIn';
  navigate('overview');
  checkAlerts();
  alarmTimer=setInterval(checkAlerts,1000);
  poll=setInterval(()=>{if (!document.hidden && !$('original').open) refresh();},5000);
}
$('login').onsubmit=async event=>{
  event.preventDefault();
  const button=$('login').querySelector('button');
  button.disabled=true;
  $('loginError').textContent='';
  try {
    const result=await api('/session','POST',{username:$('user').value.trim(),password:$('password').value});
    signIn(result);
  } catch (error) {
    $('loginError').textContent=({invalid_credentials:'아이디 또는 비밀번호를 확인하세요.',
      rate_limited:'로그인 시도가 많습니다. 1분 뒤 다시 시도하세요.',
      setup_required:'서버에서 관리자 계정을 먼저 등록하세요.'})[error.message] || '관제 서버에 연결할 수 없습니다.';
  } finally {
    $('password').value='';
    button.disabled=false;
  }
};
$('logout').onclick=async ()=>{
  try {await api('/session','DELETE');signOut();}
  catch {signOut('서버에서 로그아웃을 확인하지 못했습니다. 이 창을 닫으세요.');}
};
function navigate(next) {
  view=next;action='';page=0;selected=null;query={};
  showActivity(null);
  $('filters').reset();
  $('detail').hidden=true;
  $('rows').replaceChildren();
  for (const entry of all('nav button')) {
    if (entry.dataset.view===view) {
      entry.setAttribute('aria-current','page');$('title').textContent=entry.textContent.trim();
    } else entry.removeAttribute('aria-current');
  }
  $('listTitle').textContent=titles[view];
  $('incidents').hidden=true;
  if(view==='events')checkAlerts();
  $('metrics').hidden=view!=='overview';
  refresh();
}
for (const entry of all('nav button')) entry.onclick=()=>navigate(entry.dataset.view);
for (const button of all('#metrics button')) button.onclick=()=>{
  action=button.dataset.action;page=0;selected=null;refresh();
};
function applyFilters(){
  query={};
  for (const id of ['q','day','grade']) if ($(id).value.trim()) query[id]=$(id).value.trim();
  if ($('files').checked) query.files='true';
  page=0;selected=null;refresh();
}
$('filters').onsubmit=event=>{event.preventDefault();applyFilters();};
for(const id of ['day','grade','files'])$(id).onchange=applyFilters;
$('q').oninput=()=>{if(!$('q').value && query.q)applyFilters();};
$('previous').onclick=()=>{if(page>0){page--;selected=null;refresh();}};
$('next').onclick=()=>{page++;selected=null;refresh();};

function badge(code) {
  const el=make('span',labels[code] || '미확인','badge');
  el.dataset.action=code;
  return el;
}
function table(rows) {
  $('head').hidden=!rows.length;
  const changing={graph:'결합 분석',events:'판정 사유'};
  const headings=['요청 시각','배정자 / PC','첨부',changing[view] || '검사 결과','원문 / 적용','판정','ChatGPT 전송'];
  $('head').replaceChildren(...headings.map(s=>make('th',s)));
  $('rows').replaceChildren();
  for (const row of rows) {
    const tr=document.createElement('tr');
    tr.dataset.id=row.request_id;
    tr.classList.toggle('selected',row.request_id===selected);
    const key=make('button',dateText(row.received_at).slice(5),'request');
    key.setAttribute('aria-controls','detail');
    key.setAttribute('aria-expanded',String(row.request_id===selected));
    key.title=dateText(row.received_at)+' KST';
    const stamp=make('td','');stamp.append(key);
    const user=make('td',row.assignee,'user');
    user.append(make('span',row.device_id || '미등록'));
    user.title=[row.department,row.assignee,row.device_id].filter(Boolean).join(' / ');
    const reason=view==='graph' ? graph(row)+(row.related?.length?' / 연관 '+row.related.length+'건':'') :
      row.graph_status==='block' ? '정보결합 위험' : reasons[row.reason_code] || row.reason_code;
    const reasonCell=make('td',reason,'reason');reasonCell.title=row.reason_code;
    const verdict=make('td','','verdict');verdict.append(badge(row.action));
    const attachments=row.attachment_count==null ? '미기록' : row.attachment_count ? row.attachment_count+'개' : '없음';
    tr.append(stamp,user,make('td',attachments,'attachments'),
              reasonCell,make('td',grade(row),'grade'),verdict,make('td',outcome(row),'delivery'));
    tr.onclick=()=>select(selected===row.request_id ? null : row.request_id, true);
    $('rows').append(tr);
  }
}
for(const event of ['pointerdown','keydown']) window.addEventListener(event,async ()=>{
  if(!window.AudioContext)return;
  try {
    audio??=new AudioContext();
    if(audio.state!=='running')await audio.resume();
  } catch {audio=null;}
},{passive:true});
function chime(id) {
  if(audio?.state!=='running'||announced===id)return;
  announced=id;
  const tone=audio.createOscillator(),volume=audio.createGain();
  tone.connect(volume);volume.connect(audio.destination);
  tone.frequency.value=680;volume.gain.value=0.08;
  volume.gain.exponentialRampToValueAtTime(0.001,audio.currentTime+0.4);
  tone.start();tone.stop(audio.currentTime+0.4);
}
async function checkAlerts(){
  if(checkingAlerts||state!=='signedIn')return;
  checkingAlerts=true;
  try{
    const data=await api('/protection');
    if(state==='signedIn')drawAlerts(data);
  }catch{
    if(state==='signedIn'){
      $('alert').hidden=false;
      $('alert').textContent='확장 보호 경보를 조회할 수 없습니다.';
    }
  }finally{checkingAlerts=false;}
}
function drawAlerts(alerts) {
  const active=alerts.active;
  if(active)chime(active.id);
  $('alert').hidden=!active;
  const alertText=active ? '긴급 경보  |  '+(reasons[active.reason_code] || active.reason_code)+
    '  /  ChatGPT 연결 차단  /  '+dateText(active.detected_at) : '';
  if(alertText!==$('alert').textContent)$('alert').textContent=alertText;
  const paused=alerts.pauses.find(e=>!e.end_reason);
  $('pause').hidden=!paused;
  const note=paused?'관리자가 검사를 중지했습니다. 이 시간에는 질문과 첨부 원문이 기록되지 않습니다.  /  '+dateText(paused.started_at):'';
  if(note!==$('pause').textContent)$('pause').textContent=note;
  if (view==='events') {
    const list=alerts.recent.map(item=>make('p',dateText(item.detected_at)+'  /  '+
      (reasons[item.reason_code]||item.reason_code)+'  /  '+(item.resolved_at?'복구 '+dateText(item.resolved_at):'차단 중')));
    const end={manual:'관리자 재개',auto:'자동 복구',disconnected:'연결 종료',interrupted:'종료 시각 미확인'};
    const pauses=alerts.pauses.map(p=>make('p',dateText(p.started_at)+'  /  '+(end[p.end_reason]||'중지 중')+
      (p.ended_at?' '+dateText(p.ended_at):'')));
    $('incidents').hidden=!list.length && !pauses.length;
    for(const [id,items] of [['incidentList',list],['pauseList',pauses]]){
      const panel=$(id);
      panel.hidden=panel.previousElementSibling.hidden=!items.length;
      panel.replaceChildren(...items);
    }
  }
}
let activity=null;
function showActivity(data) {
  activity=data;
  $('activity').hidden=!data;
  if(!data){$('plot').replaceChildren();return;}
  $('period').textContent=query.day || '최근 24시간';
  $('activityTitle').textContent=action ? '시간대별 '+labels[action]+' 요청' : '시간대별 요청';
  drawActivity();
}
function drawActivity() {
  const plot=$('plot'), width=plot.clientWidth;
  if(!activity || !width)return;
  const {start,hours}=activity;
  const peak=Math.max(...hours.map(h=>h.total));
  const unit=10**Math.floor(Math.log10(Math.max(1,peak/4)));
  const step=unit*[1,2,5,10].find(n=>n*unit*4>=peak);
  const ticks=Math.ceil(peak/step) || 1;
  const left=peak ? 12+8*(step*ticks).toLocaleString('ko-KR').length : 0;
  const slot=(width-left)/hours.length, bar=Math.min(32,slot*0.58);
  const height=width<600 ? 96 : 116, base=height+9;
  const scale=value=>Math.max(1,height*value/(ticks*step));
  const svg=(tag,attrs,label)=>{
    const node=document.createElementNS('http://www.w3.org/2000/svg',tag);
    for(const [key,value] of Object.entries(attrs))node.setAttribute(key,value);
    if(label!=null)node.textContent=label;
    return node;
  };
  const times=hours.map((_,i)=>dateText(Date.parse(start)+i*3600000).slice(5,13));
  const describes=hours.map((h,i)=>times[i]+'시 요청 '+h.total+'건 중 차단 '+h.blocked+'건');
  const graph=svg('svg',{height:base+28,role:'img','aria-label':describes.join(', ')});
  for(let i=0;i<=ticks;i++){
    const y=base-height*i/ticks;
    graph.append(svg('line',{x1:left,x2:width,y1:y,y2:y,class:i?'':'axis'}));
    if(peak)graph.append(svg('text',{x:left-10,y:y+4,'text-anchor':'end'},(step*i).toLocaleString('ko-KR')));
  }
  const spacing=Math.ceil(36/slot);
  hours.forEach(({total,blocked},index)=>{
    const x=left+slot*(index+0.5);
    if(index%spacing===0){
      const label=times[index].slice(-2)+'시';
      graph.append(svg('text',{x:Math.max(12,Math.min(width-13,x)),y:base+21,'text-anchor':'middle'},label));
    }
    if(!total)return;
    const group=svg('g',{});
    group.append(svg('title',{},describes[index]));
    for(const [kind,count] of [['total',total],['blocked',blocked]]){
      if(count)group.append(svg('rect',{x:x-bar/2,y:base-scale(count),width:bar,height:scale(count),class:kind}));
    }
    group.append(svg('rect',{x:x-slot/2,y:0,width:slot,height:base,class:'target'}));
    graph.append(group);
  });
  plot.replaceChildren(graph);
  if(!peak){
    const empty=make('div','','no-data');
    empty.append(make('span','해당 시간대에 접수된 요청이 없습니다.'));
    plot.append(empty);
  }
}
new ResizeObserver(drawActivity).observe($('plot'));
async function refresh() {
  if(state!=='signedIn')return;
  const cycle=++version;
  try {
    const params=new URLSearchParams({...query,view,action,limit:pageSize,offset:page*pageSize});
    const data=await api('/requests?'+params);
    if(cycle!==version || state!=='signedIn')return;
    skew=Date.parse(data.now)-Date.now();displayTime();
    $('online').textContent='서버 연결됨';$('online').dataset.down='false';
    $('warning').hidden=true;
    showActivity(view==='overview' && data.total ? data.activity : null);
    for (const button of all('#metrics button')) {
      const code=button.dataset.action;
      button.setAttribute('aria-pressed',String(code===action));
      const count=code ? data.counts[code] : data.count;
      button.toggleAttribute('data-zero',!count);
      button.querySelector('strong').textContent=count.toLocaleString('ko-KR');
    }
    $('count').textContent=(action ? labels[action]+' ' : '')+data.total.toLocaleString('ko-KR')+'건';
    $('empty').hidden=!!data.total;
    $('empty').textContent=action || Object.keys(query).length ? '조회 조건에 맞는 기록이 없습니다.' : '요청 기록이 없습니다.';
    $('pages').hidden=data.total<=pageSize;
    $('page').textContent=(page+1)+' / '+Math.ceil(data.total/pageSize);
    $('previous').disabled=page===0;
    $('next').disabled=(page+1)*pageSize>=data.total;
    currentRows=data.items;
    table(currentRows);
    if(!data.total)selected=null;
    if(!selected){$('detail').hidden=true;detailVersion++;}
    else if(!$('original').open)await select(selected);
  } catch {
    if(cycle!==version || state!=='signedIn')return;
    $('online').textContent='연결 확인 필요';$('online').dataset.down='true';
    $('warning').hidden=false;$('warning').textContent='최신 기록을 가져오지 못했습니다. 표시된 정보가 이전 상태일 수 있습니다.';
  }
}
function drawDetail(row) {
  $('detail').hidden=false;
  $('rid').textContent=row.request_id;
  $('open').hidden=!row.original_available;
  $('facts').replaceChildren();
  const fact=(name,text,wide=false)=>$('facts').append(make('dt',name),make('dd',text || '미기록',wide?'wide':''));
  fact('배정 정보',[row.department,row.assignee,row.device_id].filter(Boolean).join(' / '));
  fact('목적지',row.destination_id);
  fact('판정 사유',(reasons[row.reason_code]?reasons[row.reason_code]+'  /  ':'')+row.reason_code);
  fact('판정 결과',labels[row.action]+'  /  ChatGPT '+outcome(row));
  fact('보안등급','원문 '+(row.original_grade || '미확정')+(row.action==='MASK'?'  /  교체문 '+(row.replacement_grade||'미확정'):'')+'  /  적용 '+(row.effective_grade||'미확정'));
  fact('정보결합',graph(row));
  if(row.policy_id)fact('적용 정책',row.policy_id);
  if(row.rule_ids?.length)fact('분류 규칙',row.rule_ids.join(', '));
  if(row.graph_rules?.length)fact('결합 규칙',row.graph_rules.join(', '));
  if(row.engine)fact('분석 엔진',row.engine);
  if(row.combination && !singlePrompt(row)) {
    const {calls,history_count,assets,checked,review_needed}=row.combination;
    if(Number.isInteger(calls))fact('분석 API',[row.model,calls?'호출 시도 '+calls+'회':'호출 없음'].filter(Boolean).join('  /  '));
    const status=[Number.isInteger(history_count)?'참조 이력 '+history_count+'건':'',
      checked?'검사 완료':row.graph_status?'검사 미완료':'',review_needed?'추가 검토 필요':''];
    if(status.some(Boolean))fact('결합 검토',status.filter(Boolean).join('  /  '));
    if(assets?.length)fact('결합 항목',assets.map(id=>[id,row.asset_names?.[id]].filter(Boolean).join(' ')).join(', '));
  } else if(row.model)fact('분석 모델',row.model);
  if(row.diagnostics?.length)fact('검증 사유',row.diagnostics.map(d=>
    (d.part==='original'?'원문':'교체문')+'  /  '+(reasons[d.reason]||d.stage)+'  ('+d.reason+', '+d.count+'건)').join('\n'),true);
  if(row.analysis_id)fact('분석 ID',row.analysis_id,true);
  const links=$('links');links.replaceChildren();
  links.hidden=!row.related?.length;
  if(row.related?.length) {
    links.append(make('strong','연관 요청'));
    for (const id of row.related) {
      const link=make('button',id);link.onclick=()=>select(id);links.append(link);
    }
  }
  if(!currentRows.some(r=>r.request_id===row.request_id)) {
    links.hidden=false;
    const back=make('button','목록으로 돌아가기');
    back.onclick=()=>{select(null);$('listTitle').scrollIntoView({block:'nearest'});};links.append(back);
  }
  $('timeline').replaceChildren();
  for (const [field,raw] of [['접수',row.received_at],['판정',row.decided_at],['프록시 기록',row.network_at]]){
    if (!raw)continue;
    const item=make('span',field);
    item.append(make('strong',dateText(raw).slice(5)));
    $('timeline').append(item);
  }
  const views=row.views.map(v=>make('p',[dateText(v.at),v.actor,v.reason].join('  /  ')));
  $('accessList').replaceChildren(...views);
  $('views').hidden=!row.original_available || !views.length;
}
async function select(id,fromList=false) {
  const cycle=++detailVersion;
  if(selected!==id){$('detail').hidden=true;$('views').open=false;}
  selected=id;
  for(const tr of all('#rows tr')) {
    tr.classList.toggle('selected',tr.dataset.id===selected);
    tr.querySelector('.request').setAttribute('aria-expanded',String(tr.dataset.id===selected));
  }
  if(!id)return;
  try {
    const row=await api('/requests/'+encodeURIComponent(id));
    if(cycle!==detailVersion || state!=='signedIn'||id!==selected)return;
    drawDetail(row);
    if(fromList)$('detail').scrollIntoView({block:'nearest'});
  } catch {
    if(cycle!==detailVersion || state!=='signedIn')return;
    $('detail').hidden=true;
    $('warning').hidden=false;$('warning').textContent='해당 요청의 상세 기록을 불러오지 못했습니다.';
  }
}
$('open').onclick=()=>{
  activeId=$('rid').textContent;
  $('subject').textContent='요청 ID  '+activeId;
  $('original').showModal();
  $('reason').focus();
};
$('close').onclick=()=>$('original').close();
$('original').onclose=()=>{
  clearEvidence();
  if(state==='signedIn' && selected)select(selected);
};
$('reasonForm').onsubmit=async event=>{
  event.preventDefault();
  const id=activeId;
  const button=$('reasonForm').querySelector('button');
  button.disabled=true;
  try{
    const data=await api('/requests/'+encodeURIComponent(id)+'/original','POST',{reason:$('reason').value.trim()});
    if(!$('original').open || id!==activeId || state!=='signedIn')return;
    $('reasonForm').hidden=true;
    $('evidenceError').textContent='';
    const box=$('evidence');
    box.replaceChildren(make('h3','질문 원문'),make('pre',data.prompt));
    for (const file of data.files) {
      box.append(make('h3',file.path));
      const blocks=[kinds[file.kind],file.format.toUpperCase(),file.language,
        file.size!=null?file.size.toLocaleString('ko-KR')+' 바이트':null].filter(Boolean);
      box.append(make('p',blocks.join(' / ')), make('pre',file.text ?? reasons[file.reason_code] ?? '내용 추출 전 보류'));
    }
    revealTimer=setTimeout(()=>$('original').close(),60000);
  } catch {
    $('evidenceError').textContent='열람 사유를 두 글자 이상 입력하고 다시 시도하세요. 원문이 없으면 열람할 수 없습니다.';
  } finally {button.disabled=false;}
};
document.addEventListener('visibilitychange',()=>{
  if(document.hidden && $('original').open)$('original').close();
  if(!document.hidden && state==='signedIn')refresh();
});
window.addEventListener('pagehide',()=>{if($('original').open){clearEvidence();$('original').close();}});
api('/session').then(signIn).catch(err=>signOut(err.message==='login_required'?'':'관제 서버에 연결할 수 없습니다.'));
