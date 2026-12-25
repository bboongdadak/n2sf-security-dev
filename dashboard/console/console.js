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
  admin_approved:'관리자 승인', admin_rejected:'관리자 거절', review_expired:'승인 대기 시간 만료',
  review_cancelled:'검토 취소', review_context_changed:'검토 중 전송 조건 변경',
  open_grade_allowed:'공개정보 확인', combination_grade_restricted:'정보결합 위험',
  general_query_allowed:'일반 질문 허용', public_proof_required:'공개 승인 근거 부족',
  analysis_unresolved:'분류 근거 부족', combination_review_incomplete:'정보결합 검사 미완료',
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
  attachment_tool_unavailable:'첨부 변환 도구 실행 실패', ocr_unavailable:'이미지 문자 인식 도구 또는 언어팩 없음',
  image_text_missing:'이미지에서 글자를 읽지 못함', image_size_invalid:'이미지 해상도 초과',
  image_multiple_frames:'움직이는 이미지 미지원',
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
const kinds = {document:'문서',image:'이미지',audio:'음성',video:'동영상'};
const titles = {overview:'요청 목록',reviews:'검토할 요청',graph:'결합 검사 내역',events:'차단, 마스킹, 보류 기록'};
const reviewStates = {WAITING:'승인 대기',APPROVED:'승인',REJECTED:'거절',EXPIRED:'만료',CANCELLED:'취소'};
const graph = row => ({clear:'위험 미탐지',block:'결합 위험',hold:'판단 보류'}[row.graph_status] ||
  (row.review_incomplete ? '검사 미완료' : row.graph_status ? '확인 필요' : '검사 미실시'));
const grade = row => row.general_category ? '일반 질문'+(row.effective_grade?' / '+row.effective_grade:'') :
  (row.original_grade || '미확정')+' / '+(row.effective_grade || '미확정');
const outcome = row => (outcomes[row.transmission_status] || '미확인')+(row.http_status ? ' '+row.http_status : '');
const format = new Intl.DateTimeFormat('sv-SE',{timeZone:'Asia/Seoul',year:'numeric',month:'2-digit',day:'2-digit',
  hour:'2-digit',minute:'2-digit',second:'2-digit',hourCycle:'h23'});
const dateText = raw => raw ? format.format(new Date(raw)).replaceAll('-','.') : '미기록';
let skew=0, state='signedOut', view='overview', action='', query={}, page=0, selected=null, activeEvidence=null;
let version=0, detailVersion=0, poll=null, revealTimer=null, currentRows=[];
let alarmTimer=null, checkingAlerts=false, audio=null, announced=null;
const pageSize=7;
const remaining=raw=>Math.max(0,Math.ceil((Date.parse(raw)-Date.now()-skew)/1000));
function countdown(raw) {
  const seconds=remaining(raw);
  return seconds ? Math.floor(seconds/60)+'분 '+String(seconds%60).padStart(2,'0')+'초' : '만료';
}
function displayTime() {
  $('clock').textContent=dateText(Date.now()+skew)+' KST';
  for(const node of all('.remaining'))node.textContent=countdown(node.dataset.expires);
  if(!$('reviewPanel').hidden) {
    const end=$('reviewPanel').dataset.expires;
    $('reviewTime').textContent=remaining(end)?'남은 시간 '+countdown(end):'승인 대기 시간 만료';
    if(!remaining(end))$('approve').disabled=$('reject').disabled=true;
  }
}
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
    throw Object.assign(Error(body.error || 'server_error'),{status:response.status});
  }
  return body;
}
function clearEvidence() {
  clearTimeout(revealTimer);
  activeEvidence=null;
  $('evidence').replaceChildren();
  $('reasonForm').reset();
  $('reasonForm').hidden=false;
  $('reasonForm').querySelector('button').disabled=false;
  $('reviewPanel').hidden=true;
  $('reviewPanel').dataset.expires='';
  $('reviewReason').value='';
  $('reviewReason').setCustomValidity('');
  $('reviewTime').textContent=$('reviewError').textContent='';
  $('subject').textContent=$('evidenceError').textContent='';
}
function signOut(message='') {
  state='signedOut';version++;detailVersion++;
  clearInterval(poll);
  clearInterval(alarmTimer);
  $('alert').hidden=$('pause').hidden=true;
  $('reviewNotice').hidden=$('reviewCount').hidden=true;
  $('reviewNotice').textContent=$('reviewCount').textContent='';
  $('original').close();
  clearEvidence();
  $('username').textContent='';
  $('account').hidden=$('shell').hidden=$('detail').hidden=true;
  $('signin').hidden=false;
  $('filters').reset();
  $('login').reset();
  for (const id of ['rows','facts','links','timeline','accessList','responseAccessList','incidentList','alert','pause','pauseList','rid','count','warning']) $(id).replaceChildren();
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
  $('reviewNotice').hidden=true;
  showActivity(null);
  $('filters').reset();
  $('detail').hidden=true;
  $('rows').replaceChildren();
  for (const entry of all('nav button')) {
    if (entry.dataset.view===view) {
      entry.setAttribute('aria-current','page');$('title').textContent=(entry.querySelector('span') || entry).textContent.trim();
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
  const changing={graph:'결합 분석',events:'판정 사유',reviews:'보류 사유'};
  const headings=['요청 시각','배정자 / PC','첨부',changing[view] || '검사 결과','원문 / 적용','판정',
                  view==='reviews'?'남은 시간':'ChatGPT 전송'];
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
      row.graph_status==='block' ? '정보결합 위험' : row.review?.status==='APPROVED' && row.action==='HOLD' ?
      '관리자 승인 후 사용자 확인 대기' : row.review?.status==='CANCELLED' ? '검토 취소' :
      row.review?.status==='EXPIRED' ? '기한 만료' : reasons[row.reason_code] || row.reason_code;
    const reasonCell=make('td',reason,'reason');reasonCell.title=row.reason_code;
    const verdict=make('td','','verdict');verdict.append(badge(row.action));
    const attachments=row.attachment_count==null ? '미기록' : row.attachment_count ? row.attachment_count+'개' : '없음';
    const last=make('td',outcome(row),'delivery');
    if(view==='reviews' && row.review?.status==='WAITING') {
      last.classList.add('remaining');
      last.dataset.expires=row.review.expires_at;
      last.textContent=countdown(row.review.expires_at);
    }
    tr.append(stamp,user,make('td',attachments,'attachments'),reasonCell,make('td',grade(row),'grade'),verdict,last);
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
let activity=null, selectedHour=null;
function showActivity(data) {
  if(activity?.start!==data?.start)selectedHour=null;
  activity=data;
  $('activity').hidden=!data;
  if(!data){
    const plot=$('plot');
    plot.replaceChildren();$('legend').replaceChildren();
    plot.onpointermove=plot.onpointerdown=plot.onfocus=plot.onkeydown=plot.onpointerleave=plot.onblur=null;
    plot.removeAttribute('aria-valuetext');
    return;
  }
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
  const left=15+8*(step*ticks).toLocaleString('ko-KR').length;
  const right=width-14, last=hours.length-1, slot=(right-left)/last;
  const height=Math.max(126,Math.min(182,Math.round(width/7))), base=height+10;
  const x=i=>left+slot*i, y=value=>base-height*value/(ticks*step);
  const svg=(tag,attrs,label)=>{
    const node=document.createElementNS('http://www.w3.org/2000/svg',tag);
    for(const [key,value] of Object.entries(attrs))node.setAttribute(key,value);
    if(label!=null)node.textContent=label;
    return node;
  };
  const times=hours.map((_,i)=>dateText(Date.parse(start)+i*3600000).slice(5,13)+'시');
  const series=action ? [[action==='HOLD'?'held':action==='BLOCK'?'blocked':'total',labels[action]]] :
    [['total','전체'],['held','보류 발생'],['blocked','차단']];
  const count=n=>n.toLocaleString('ko-KR')+'건';
  $('legend').replaceChildren(...series.map(([key,label])=>{
    const item=make('span',label,key);
    item.append(make('strong',count(hours.reduce((sum,h)=>sum+h[key],0))));
    return item;
  }));
  const graph=svg('svg',{height:base+28,'aria-hidden':'true'});
  for(let i=0;i<=ticks;i++){
    const row=y(step*i);
    graph.append(svg('line',{x1:left,x2:right,y1:row,y2:row,class:i?'':'axis'}));
    if(peak)graph.append(svg('text',{x:left-10,y:row+4,'text-anchor':'end'},(step*i).toLocaleString('ko-KR')));
  }
  const spacing=[1,2,3,4,6,8,12].find(n=>n*slot>=44) || last;
  for(let i=last;i>=0;i-=spacing) {
    graph.append(svg('text',{x:x(i),y:base+22,'text-anchor':'middle'},times[i].slice(-3)));
  }
  plot.replaceChildren(graph);
  plot.tabIndex=peak?0:-1;
  plot.setAttribute('aria-disabled',String(!peak));
  if(!peak){
    const empty=make('div','','no-data');
    empty.append(make('span','해당 시간대에 접수된 요청이 없습니다.'));
    plot.append(empty);
    plot.setAttribute('aria-valuetext','요청 없음');
    plot.onpointermove=plot.onpointerdown=plot.onfocus=plot.onkeydown=plot.onpointerleave=plot.onblur=null;
    return;
  }
  for(const [key] of series) {
    if(!hours.some(h=>h[key]))continue;
    let d='M'+left+' '+y(hours[0][key]);
    for(let i=1;i<=last;i++){
      const mid=x(i-.5);
      d+=' C'+mid+' '+y(hours[i-1][key])+' '+mid+' '+y(hours[i][key])+' '+x(i)+' '+y(hours[i][key]);
    }
    const fill=svg('linearGradient',{id:'shade-'+key,class:key,x1:0,x2:0,y1:0,y2:1});
    fill.append(svg('stop',{offset:0,'stop-opacity':key==='held' ? .22 : .13}),svg('stop',{offset:1,'stop-opacity':.015}));
    graph.append(fill,svg('path',{d:d+' L'+right+' '+base+' H'+left+' Z',fill:'url(#shade-'+key+')'}),
                 svg('path',{d,class:'trace '+key}));
  }
  const cursor=svg('line',{y1:8,y2:base,class:'cursor'});
  const tip=make('div','','tooltip');
  tip.setAttribute('aria-hidden','true');
  graph.append(cursor);
  plot.append(tip);
  const inspect=i=>{
    selectedHour=i;
    const index=i??last;
    plot.setAttribute('aria-valuenow',index);
    plot.setAttribute('aria-valuetext',[times[index],...series.map(([key,label])=>label+' '+count(hours[index][key]))].join(', '));
    cursor.setAttribute('visibility',i===null?'hidden':'visible');
    tip.hidden=i===null;
    if(tip.hidden)return;
    cursor.setAttribute('x1',x(i));cursor.setAttribute('x2',x(i));
    tip.replaceChildren(make('strong',times[i]));
    for(const [key,label] of series) {
      const item=make('span',label);
      item.append(make('strong',count(hours[i][key])));
      tip.append(item);
    }
    const pos=x(i)+tip.offsetWidth+12>width?x(i)-tip.offsetWidth-12:x(i)+12;
    tip.style.left=Math.max(0,pos)+'px';
  };
  plot.onpointermove=plot.onpointerdown=event=>{
    const i=Math.round((event.clientX-plot.getBoundingClientRect().left-left)/slot);
    if(i!==selectedHour)inspect(Math.max(0,Math.min(last,i)));
  };
  plot.onpointerleave=event=>{if(event.pointerType!=='touch')inspect(null);};
  plot.onblur=()=>inspect(null);
  plot.onfocus=()=>inspect(selectedHour??last);
  plot.onkeydown=event=>{
    const i=selectedHour??last;
    const next={ArrowLeft:i-1,ArrowDown:i-1,ArrowRight:i+1,ArrowUp:i+1,Home:0,End:last}[event.key];
    if(next===undefined)return;
    event.preventDefault();
    inspect(Math.max(0,Math.min(last,next)));
  };
  inspect(selectedHour);
}
new ResizeObserver(drawActivity).observe($('plot'));
async function refresh() {
  if(state!=='signedIn')return;
  const cycle=++version;
  try {
    const params=new URLSearchParams({...query,view,action,limit:pageSize,offset:page*pageSize});
    const data=await api('/requests?'+params);
    if(cycle!==version || state!=='signedIn')return;
    if(page && page*pageSize>=data.total) {
      page=Math.max(0,Math.ceil(data.total/pageSize)-1);selected=null;
      return refresh();
    }
    skew=Date.parse(data.now)-Date.now();displayTime();
    $('online').textContent='서버 연결됨';$('online').dataset.down='false';
    $('warning').hidden=true;
    $('reviewCount').hidden=!data.review_count;
    $('reviewCount').textContent=data.review_count?data.review_count.toLocaleString('ko-KR')+'건':'';
    showActivity(view==='overview' ? data.activity : null);
    for (const button of all('#metrics button')) {
      const code=button.dataset.action;
      button.setAttribute('aria-pressed',String(code===action));
      const count=code ? data.counts[code] : data.count;
      button.toggleAttribute('data-zero',!count);
      button.querySelector('strong').textContent=count.toLocaleString('ko-KR');
    }
    $('count').textContent=(action ? labels[action]+' ' : '')+data.total.toLocaleString('ko-KR')+'건';
    $('empty').hidden=!!data.total;
    $('empty').textContent=action || Object.keys(query).length ? '조회 조건에 맞는 기록이 없습니다.' :
      view==='reviews'?'승인 대기 중인 요청이 없습니다.':'요청 기록이 없습니다.';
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
  $('openResponse').hidden=row.response_available!==true;
  const review=row.review;
  const waiting=view==='reviews' && review?.status==='WAITING';
  $('open').dataset.expires=waiting?review.expires_at:'';
  $('open').textContent=waiting?'원문 열람 및 검토':'원문 열람';
  $('facts').replaceChildren();
  const fact=(name,text,wide=false)=>$('facts').append(make('dt',name),make('dd',text || '미기록',wide?'wide':''));
  fact('배정 정보',[row.department,row.assignee,row.device_id].filter(Boolean).join(' / '));
  fact('목적지',row.destination_id);
  fact('판정 사유',(reasons[row.reason_code]?reasons[row.reason_code]+'  /  ':'')+row.reason_code);
  fact('판정 결과',labels[row.action]+'  /  ChatGPT '+outcome(row));
  if(review) {
    let status=reviewStates[review.status];
    if(review.status==='APPROVED' && row.action==='HOLD')status='승인 후 사용자 확인 대기';
    if(review.actor && ['CANCELLED','EXPIRED'].includes(review.status))status='승인 후 '+status;
    fact('관리자 검토',[status,review.actor,review.decided_at && dateText(review.decided_at)].filter(Boolean).join(' / '),true);
    if(review.initial_reason && review.initial_reason!==row.reason_code)
      fact('최초 보류 사유',reasons[review.initial_reason] || review.initial_reason,true);
    if(review.reason)fact('처리 사유',review.reason,true);
    if(waiting)fact('검토 기한',dateText(review.expires_at)+' KST');
  }
  if(row.diagnostics?.length)fact('검증 사유',row.diagnostics.map(d=>{
    const part=d.part==='original'?'원문':'마스킹 후 재검사';
    if(d.message) {
      const stage={hold_reason:'등급 분류',general_review:'일반 질문 심사',issues:'근거 검증'}[d.stage];
      return part+' / '+stage+'  '+d.message+' ('+d.reason+')';
    }
    return part+'  /  '+(reasons[d.reason]||d.stage)+'  ('+d.reason+', '+d.count+'건)';
  }).join('\n'),true);
  if(row.general_category) {
    fact('원문 분류','일반 질문 (GENERAL)  /  '+row.general_name);
    if(row.effective_grade)fact('적용 등급',row.effective_grade);
  } else fact('보안등급','원문 '+(row.original_grade || '미확정')+(row.action==='MASK'?'  /  교체문 '+(row.replacement_grade||'미확정'):'')+'  /  적용 '+(row.effective_grade||'미확정'));
  fact('정보결합',graph(row));
  if(row.policy_id)fact('적용 정책',row.policy_id);
  const assetLabel=id=>[id,row.asset_names?.[id]].filter(Boolean).join(' ');
  if(row.rule_ids?.length)fact('분류 규칙',row.rule_ids.map(assetLabel).join(', '));
  if(row.graph_rules?.length)fact('결합 규칙',row.graph_rules.join(', '));
  if(row.engine)fact('분석 엔진',row.engine);
  if(row.combination) {
    const {calls,history_count,assets,checked,review_needed}=row.combination;
    if(Number.isInteger(calls))fact('분석 API',[row.model,calls?'호출 시도 '+calls+'회':'호출 없음'].filter(Boolean).join('  /  '));
    const status=[Number.isInteger(history_count) && history_count>0?'참조 이력 '+history_count+'건':'',
      checked?'검사 완료':row.graph_status?'검사 미완료':'',review_needed?'추가 검토 필요':''];
    if(status.some(Boolean))fact('결합 검토',status.filter(Boolean).join('  /  '));
    if(assets?.length)fact('결합 항목',assets.map(assetLabel).join(', '));
  } else if(row.model)fact('분석 모델',row.model);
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
  for(const [section,list,entries] of [['views','accessList',row.views],['responseViews','responseAccessList',row.response_views]]) {
    const views=(entries || []).map(v=>make('p',[dateText(v.at),v.actor,v.reason].join('  /  ')));
    $(list).replaceChildren(...views);
    $(section).hidden=!views.length;
  }
}
async function select(id,fromList=false) {
  const cycle=++detailVersion;
  if(fromList)$('reviewNotice').hidden=true;
  if(selected!==id){
    if($('original').open)$('original').close();
    $('detail').hidden=true;
    $('views').open=$('responseViews').open=false;
  }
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
function openEvidence(kind) {
  const id=$('rid').textContent;
  if(!id || id!==selected || state!=='signedIn' || $('original').open || document.hidden)return;
  clearEvidence();
  activeEvidence={id,kind};
  const review=kind==='original' && $('open').dataset.expires;
  if(review)$('reviewPanel').dataset.expires=review;
  $('evidenceTitle').textContent=kind==='response'?'ChatGPT 응답':review?'전송 승인 검토':'제출 원문';
  $('subject').textContent='요청 ID  '+id;
  $('original').showModal();
  $('reason').focus();
}
function currentEvidence(item) {
  return item && item===activeEvidence && item.id===selected && $('original').open &&
    !document.hidden && state==='signedIn';
}
$('open').onclick=()=>openEvidence('original');
$('openResponse').onclick=()=>openEvidence('response');
$('close').onclick=()=>$('original').close();
$('original').onclose=()=>{
  if($('original').open)return;
  clearEvidence();
  if(state==='signedIn')refresh();
};
$('reasonForm').onsubmit=async event=>{
  event.preventDefault();
  const item=activeEvidence;
  const button=$('reasonForm').querySelector('button');
  if(!currentEvidence(item) || button.disabled || $('reasonForm').hidden)return;
  const reason=$('reason').value.trim();
  if([...reason].length<2) {
    $('evidenceError').textContent='열람 사유를 두 글자 이상 입력하세요.';
    $('reason').focus();
    return;
  }
  button.disabled=true;
  $('evidenceError').textContent='';
  try{
    const data=await api('/requests/'+encodeURIComponent(item.id)+'/'+item.kind,'POST',{reason});
    if(!currentEvidence(item))return;
    if(data.request_id!==item.id)throw Error('evidence_mismatch');
    const box=$('evidence');
    if(item.kind==='response') {
      if(typeof data.text!=='string' || !data.text.trim())throw Error('response_unavailable');
      box.replaceChildren(make('pre',data.text));
    } else {
      box.replaceChildren(make('h3','질문 원문'),make('pre',data.prompt));
      for (const file of data.files) {
        box.append(make('h3',file.path));
        const blocks=[kinds[file.kind],file.format.toUpperCase(),file.language,
          file.size!=null?file.size.toLocaleString('ko-KR')+' 바이트':null].filter(Boolean);
        box.append(make('p',blocks.join(' / ')), make('pre',file.text ?? reasons[file.reason_code] ?? '내용 추출 전 보류'));
      }
      if($('reviewPanel').dataset.expires) {
        $('reviewPanel').hidden=false;
        $('approve').disabled=$('reject').disabled=false;
        displayTime();
      }
    }
    $('reasonForm').hidden=true;
    revealTimer=setTimeout(()=>$('original').close(),60000);
  } catch(error) {
    if(!currentEvidence(item))return;
    const subject=item.kind==='response'?'응답':'원문';
    $('evidenceError').textContent=error.status===400?'열람 사유를 확인하세요.':
      error.status===404?'저장된 '+subject+'이 없습니다.':subject+'을 불러오지 못했습니다. 다시 시도하세요.';
  } finally {if(activeEvidence===item)button.disabled=false;}
};
$('reviewReason').oninput=()=>$('reviewReason').setCustomValidity('');
async function decideReview(decision) {
  const item=activeEvidence, field=$('reviewReason');
  if(!currentEvidence(item) || item.kind!=='original' || $('reviewPanel').hidden || $('approve').disabled)return;
  const reason=field.value.trim();
  field.setCustomValidity([...reason].length<2?'처리 사유를 두 글자 이상 입력하세요.':'');
  if(!field.reportValidity())return;
  $('approve').disabled=$('reject').disabled=true;
  $('reviewError').textContent='';
  try {
    const data=await api('/requests/'+encodeURIComponent(item.id)+'/review','POST',{decision,reason});
    if(!currentEvidence(item))return;
    $('reviewNotice').textContent=data.review.status==='APPROVED'?
      '승인했습니다. 사용자가 같은 탭에서 다시 보내야 전송됩니다.':
      data.review.status==='REJECTED'?'거절했습니다. 요청은 전송되지 않습니다.':'대기가 종료되어 전송되지 않습니다.';
    $('reviewNotice').hidden=false;
    selected=null;detailVersion++;
    $('detail').hidden=true;
    $('original').close();
  } catch(error) {
    if(!currentEvidence(item))return;
    $('reviewError').textContent=({409:'대기 시간이 끝났거나 이미 처리된 요청입니다.',
      403:'원문을 다시 열람한 뒤 처리하세요.',400:'처리 사유를 확인하세요.'})[error.status] ||
      '처리 결과를 확인하지 못했습니다. 목록에서 최신 상태를 확인하세요.';
    if(error.status===400 && remaining($('reviewPanel').dataset.expires))
      $('approve').disabled=$('reject').disabled=false;
  }
}
$('approve').onclick=()=>decideReview('APPROVE');
$('reject').onclick=()=>decideReview('REJECT');
document.addEventListener('visibilitychange',()=>{
  if(document.hidden && $('original').open)$('original').close();
  if(!document.hidden && state==='signedIn')refresh();
});
window.addEventListener('pagehide',()=>{if($('original').open){clearEvidence();$('original').close();}});
api('/session').then(signIn).catch(err=>signOut(err.message==='login_required'?'':'관제 서버에 연결할 수 없습니다.'));
