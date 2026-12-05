'use strict';
const $=id=>document.getElementById(id);
const tabs=['Overview','Findings','Engagements','Agents','Tasks','Hosts','Chains','Credentials','POC Verification','Evidence','Reports','Trash','Audit History','Settings'];
const endpoint={Engagements:'engagements',Agents:'agents',Tasks:'tasks',Hosts:'hosts',Chains:'chains',Credentials:'credentials','POC Verification':'poc',Evidence:'evidence',Reports:'reports','Audit History':'audit',Settings:'settings'};
const iconPaths={grid:'M3 3h7v7H3z M14 3h7v7h-7z M3 14h7v7H3z M14 14h7v7h-7z',findings:'M5 3h14v18H5z M9 8h6 M9 12h6 M9 16h3',folder:'M3 6h6l2 2h10v12H3z M3 6V4h7l2 2',agents:'M8 4h8v3H8z M5 9h14v11H5z M9 13v2 M15 13v2 M9 18h6 M2 12v5 M22 12v5',tasks:'M9 5h12 M9 12h12 M9 19h12 M3 5l1 1 2-3 M3 12l1 1 2-3 M3 19l1 1 2-3',hosts:'M3 3h18v6H3z M3 15h18v6H3z M7 6h1 M7 18h1 M12 9v6',chain:'M10 14l4-4 M8 16l-1 1a4 4 0 0 1-6-6l4-4a4 4 0 0 1 6 0 M16 8l1-1a4 4 0 0 1 6 6l-4 4a4 4 0 0 1-6 0',key:'M15 3a6 6 0 1 0 6 6 6 6 0 0 0-6-6 M11 13l-8 8 M3 17l4 4 M6 14l4 4 M16 7h.01',shield:'M12 3l8 3v6c0 5-8 9-8 9s-8-4-8-9V6z M9 12l2 2 4-4',evidence:'M8 3h8l4 4v14H4V3z M14 3v6h6 M8 13h8 M8 17h5',report:'M5 3h14v18H5z M8 17v-4 M12 17V8 M16 17v-6',trash:'M3 6h18 M9 6V3h6v3 M5 6l1 15h12l1-15 M10 10v7 M14 10v7',clock:'M12 3a9 9 0 1 0 9 9 9 9 0 0 0-9-9 M12 7v6l4 2',settings:'M4 7h16 M4 17h16 M8 4v6 M16 14v6',check:'M5 12l4 4L19 6',activity:'M2 12h5l3-8 4 16 3-8h5',arrow:'M5 12h14 M14 7l5 5-5 5'};
const tabIcons={Overview:'grid',Findings:'findings',Engagements:'folder',Agents:'agents',Tasks:'tasks',Hosts:'hosts',Chains:'chain',Credentials:'key','POC Verification':'shield',Evidence:'evidence',Reports:'report',Trash:'trash','Audit History':'clock',Settings:'settings'};
function icon(name){const svg=document.createElementNS('http://www.w3.org/2000/svg','svg');svg.setAttribute('viewBox','0 0 24 24');svg.setAttribute('width','24');svg.setAttribute('height','24');svg.setAttribute('fill','none');svg.setAttribute('stroke','currentColor');svg.setAttribute('stroke-width','1.8');svg.setAttribute('stroke-linecap','round');svg.setAttribute('stroke-linejoin','round');svg.setAttribute('aria-hidden','true');svg.setAttribute('focusable','false');const path=document.createElementNS(svg.namespaceURI,'path');path.setAttribute('d',iconPaths[name]||iconPaths.findings);svg.append(path);return svg;}
function navigationIcon(name){const image=document.createElement('img');image.src='/assets/icons/'+name+'.svg';image.width=18;image.height=18;image.alt='';image.draggable=false;image.setAttribute('aria-hidden','true');return image;}
const severityColors={critical:'#ed748d',high:'#db8795',medium:'#d6b176',low:'#7e9fdc',info:'#719f9b',unset:'#53617a',unknown:'#53617a'};
const TRIAGE_BATCH_LIMIT=100,TRIAGE_BODY_LIMIT=32768;
const REPORT_POLL_INTERVAL=1500,REPORT_POLL_LIMIT=60000;
const reportStateLabels={not_generated:'Not generated',queued:'Queued',running:'Preparing report',ready:'Report ready',error:'Report error',unavailable:'Unavailable'};
let findings=[],visible=[],chosen=new Set(),active='Findings',undo=null,action=null,updating=false,selectionGeneration=0;
let viewGeneration=0,refreshGeneration=0,viewController=null,refreshController=null;
let reviewFinding=null,reviewRevision=null,reviewGeneration=0,reviewController=null,reviewSaving=false,reviewNeedsReload=false;
let reportRows=[],reportApproval=null,reportPollTimer=null,reportPollUntil=0,pageActive=true;
let reportDialogGeneration=0,reportDialogController=null;
const reportRequests=new Set(),reportRequestErrors=new Map();
const node=(tag,txt,cls)=>{const e=document.createElement(tag);if(txt!==undefined)e.textContent=txt===null?'—':String(txt);if(cls)e.className=cls;return e;};
const api=async(url,signal)=>{const r=await fetch(url,{cache:'no-store',signal});const j=await r.json();if(!r.ok)throw Error(j.error||'HTTP '+r.status);return j;};
let toastGeneration=0;
function toast(msg){const current=++toastGeneration,t=$('toast');t.textContent=msg;t.style.display='block';setTimeout(()=>{if(current===toastGeneration)t.style.display='none';},3500);}
function setSelect(id,values){const select=$(id),cur=select.value,labels={engagement:'All engagements',severity:'All severities',status:'All statuses'};select.replaceChildren(node('option',labels[id]||'All sources'));select.firstElementChild.value='';[...new Set(values.filter(Boolean))].sort().forEach(x=>{const o=node('option',String(x).replaceAll('_',' '));o.value=x;select.append(o);});select.value=cur;}
function paintStats(s){
  const approved=findings.filter(f=>f.source==='V4'&&f.status==='approved'&&!f.trashed).length;
  const validated=findings.filter(f=>f.source==='V4'&&f.status==='specialist_validated'&&!f.trashed).length;
  const cards=[['Total findings',s.total_findings,'All connected records','findings'],['Specialist validated',validated,'Awaiting the next review stage','activity'],['PoC verified status',s.verified_pocs,'Recorded framework state','shield'],['Human approved',approved,'Decisions recorded by a reviewer','check']];
  $('stats').replaceChildren(...cards.map(([label,value,caption,glyph])=>{const card=node('div',undefined,'stat'),head=node('div',undefined,'stat-top'),mark=node('span',undefined,'stat-icon');mark.append(icon(glyph));head.append(node('span',label),mark);card.append(head,node('b',value==null?'—':value,'stat-value'),node('small',caption,'stat-foot'));return card;}));
  const metrics=[['Engagements',s.engagements,'folder'],['Hosts',s.hosts,'hosts'],['Pending tasks',s.pending_tasks,'clock'],['Running tasks',s.running_tasks,'activity']];
  $('workspaceMetrics').replaceChildren(...metrics.map(([label,value,glyph])=>{const el=node('span',undefined,'metric'),mark=node('span',undefined,'metric-icon');mark.append(icon(glyph));el.append(mark,node('b',value==null?'—':value),node('span',label));return el;}),node('span','Your workspace, at a glance','metrics-end'));
  paintSeverity();
}
function paintSeverity(){
  const counts={};for(const item of findings.filter(f=>!f.trashed)){const severity=String(item.severity||'unset').toLowerCase();counts[severity]=(counts[severity]||0)+1;}
  const total=Object.values(counts).reduce((a,b)=>a+b,0);$('severityTotal').textContent=total+' records';$('severityBar').replaceChildren();$('severityLegend').replaceChildren();
  for(const severity of ['critical','high','medium','low','info','unset','unknown']){if(!counts[severity])continue;const segment=node('span',undefined,'severity-segment');segment.style.flex=String(counts[severity]);segment.style.background=severityColors[severity];segment.title=severity+': '+counts[severity];$('severityBar').append(segment);const label=node('span'),dot=node('i');dot.style.background=severityColors[severity];label.append(dot,document.createTextNode(severity+' '+counts[severity]));$('severityLegend').append(label);}
  if(!total)$('severityLegend').append(node('span','No findings yet'));
}
function findingTab(){return ['Findings','Trash','Overview'].includes(active);}
function stopReportPolling(){if(reportPollTimer!==null)clearTimeout(reportPollTimer);reportPollTimer=null;}
function invalidateView(){viewGeneration++;if(viewController)viewController.abort();stopReportPolling();}
function invalidateRefresh(){refreshGeneration++;if(refreshController)refreshController.abort();}
async function refresh(){
  invalidateRefresh();const current=refreshGeneration,request=new AbortController();refreshController=request;
  try{
    const [s,f]=await Promise.all([api('/api/summary',request.signal),api('/api/findings',request.signal)]);
    if(current!==refreshGeneration)return false;
    findings=f;paintStats(s);setSelect('engagement',f.map(x=>x.engagement));setSelect('severity',f.map(x=>x.severity));setSelect('status',f.map(x=>x.status));
    $('connection').textContent='Local dashboard';$('connection').className='indicator';
    if(findingTab())showFinding();return true;
  }catch(err){if(current===refreshGeneration&&err.name!=='AbortError'){$('connection').textContent=err.message;$('connection').className='indicator bad';toast(err.message);}return false;}
}
function render(){invalidateView();if(findingTab())showFinding();else if(active==='Reports')return showReports();else return showOther();}
function paintSelection(){
  $('selection').textContent=chosen.size+' selected';
  $('selectAll').checked=visible.length>0&&visible.every(x=>chosen.has(x.key));
  $('selectAll').indeterminate=visible.some(x=>chosen.has(x.key))&&!$('selectAll').checked;
}
function setBusy(value){updating=value;for(const id of ['selectAll','trashBtn','restoreBtn','candidateBtn','rejectBtn','undoBtn','confirmAction'])$(id).disabled=value;}
function showFinding(){
  $('findingSection').hidden=false;$('otherSection').hidden=true;$('reportsSection').hidden=true;
  const q=$('search').value.toLowerCase().trim();
  visible=findings.filter(x=>(active==='Trash'?x.trashed:active==='Findings'?(!$('hideTrash').checked||!x.trashed):!x.trashed)&&(!$('source').value||x.source===$('source').value)&&(!$('engagement').value||x.engagement===$('engagement').value)&&(!$('severity').value||x.severity===$('severity').value)&&(!$('status').value||x.status===$('status').value)&&[x.title,x.target,x.family,x.engagement].join(' ').toLowerCase().includes(q));
  $('liveCount').textContent=visible.length+' findings';$('resultCount').textContent='Showing '+visible.length+' of '+findings.length+' findings';$('findingsTitle').textContent=active==='Trash'?'Trashed findings':'All findings';paintSelection();const body=$('rows');body.replaceChildren();
  for(const f of visible){
    const tr=document.createElement('tr'),ck=document.createElement('input');ck.type='checkbox';ck.checked=chosen.has(f.key);ck.disabled=updating;ck.setAttribute('aria-label','Select '+f.title);
    ck.addEventListener('change',()=>{if(updating)return;ck.checked?chosen.add(f.key):chosen.delete(f.key);paintSelection();});
    const chk=document.createElement('td');chk.append(ck);tr.append(chk);
    const findingCell=node('td'),meta=node('div',undefined,'finding-meta');meta.append(node('span',f.source,'source-label'),node('span',String(f.family||'legacy record').replaceAll('-',' ')),node('span','·','meta-divider'),node('span',f.engagement));findingCell.append(node('span',f.title,'finding-name'),meta);tr.append(findingCell);
    for(const field of ['severity','status']){const cell=node('td'),value=String(f[field]||'unset');cell.append(node('span',value.replaceAll('_',' '),'pill '+(f.trashed?'trash':value.toLowerCase())));tr.append(cell);}
    const target=node('td'),targetText=node('span',f.target||'Legacy record','target-text');targetText.title=f.target||'';target.append(targetText);tr.append(target);
    const verification=node('td'),proof=node('span',f.source==='V4'?'Inspect evidence':'Legacy record','proof-label');proof.prepend(icon('shield'));proof.title=f.verification||'';verification.append(proof);tr.append(verification);
    const actions=document.createElement('td'),wrap=node('div','','actions'),det=node('button','Details');det.addEventListener('click',()=>details(f));
    const tog=node('button',f.trashed?'Restore':'Trash',f.trashed?'':'danger');tog.disabled=updating;tog.addEventListener('click',()=>confirmAction(f.trashed?'restore':'trash',[f.key]));
    wrap.append(det,tog);
    if(f.source==='V4'){const review=node('button','Review / Approve','review-button');review.addEventListener('click',()=>openReview(f));wrap.append(review);}
    actions.append(wrap);tr.append(actions);body.append(tr);
  }
  if(!visible.length){const tr=document.createElement('tr'),td=node('td',undefined,'empty');td.append(node('strong','No matching findings'),node('span','Try another filter, or check back when evidence is available.'));td.colSpan=7;tr.append(td);body.append(tr);}
}
function details(f){const b=$('detailBody');b.replaceChildren();for(const [k,v] of Object.entries(f)){const d=node('div','','kv');d.append(node('strong',k.replace(/_/g,' ')),node('span',typeof v==='object'?JSON.stringify(v):v));b.append(d);}$('details').showModal();}
async function openReview(f){
  if(reviewSaving)return;const current=++reviewGeneration;
  if(reviewController)reviewController.abort();reviewController=new AbortController();reviewFinding=null;reviewRevision=null;reviewNeedsReload=false;
  $('reviewForm').reset();$('reviewSummary').textContent=f.title;$('reviewProof').textContent='Loading evidence and verification context…';
  $('reviewEvidence').textContent='';$('reviewEvidenceCards').replaceChildren();$('reviewMeta').replaceChildren();$('reviewProof').className='proof-banner';$('reviewNotice').textContent='';$('reloadReview').hidden=true;$('saveReview').disabled=true;
  if(!$('reviewDialog').open)$('reviewDialog').showModal();
  try{
    const result=await api('/api/review/'+encodeURIComponent(f.id),reviewController.signal);
    if(current!==reviewGeneration||!$('reviewDialog').open)return;
    reviewFinding=result.finding;reviewRevision=result.review_revision;
    $('reviewSummary').textContent=result.finding.title+' · '+result.finding.target;
    $('reviewProof').textContent=result.independently_verified?'Independent owned-canary proof recorded.':result.replay_stable?'Independent HTTP signature replay recorded; impact requires human assessment.':'No independent impact proof recorded. Review the verification outcome and evidence below.';
    $('reviewProof').classList.toggle('proof-confirmed',result.independently_verified===true);
    for(const value of [result.finding.severity,result.finding.family,result.finding.status]){if(value)$('reviewMeta').append(node('span',String(value).replaceAll('_',' '),'pill '+String(value)));}
    const cards=$('reviewEvidenceCards');
    const outcome=node('div',undefined,'evidence-card'),outcomeHead=node('div',undefined,'evidence-card-head');outcomeHead.append(node('h4','Independent verification'),node('span',result.independent_job?String(result.independent_job.status).replaceAll('_',' '):'No recorded job','evidence-label warning'));outcome.append(outcomeHead,node('p',result.independent_job?result.independent_job.reason:'No independent verification outcome is recorded.'));cards.append(outcome);
    for(const [i,item] of (result.evidence||[]).entries()){const card=node('div',undefined,'evidence-card'),head=node('div',undefined,'evidence-card-head');head.append(node('h4',i===0?'Specialist evidence':'Independent evidence'),node('span',item.integrity==='verified'?'Integrity verified':String(item.integrity).replaceAll('_',' '),'evidence-label'+(item.integrity==='verified'?'':' warning')));card.append(head);if(item.preview!==undefined)card.append(node('pre',typeof item.preview==='string'?item.preview:JSON.stringify(item.preview,null,2)));else card.append(node('p','Preview unavailable. Inspect the recorded integrity state before deciding.'));cards.append(card);}
    if(!(result.evidence||[]).length){const card=node('div',undefined,'evidence-card');card.append(node('h4','No artifact preview'),node('p','The full record below contains the available finding and verification context.'));cards.append(card);}
    $('reviewEvidence').textContent=JSON.stringify(result,null,2);$('saveReview').disabled=false;
  }catch(err){if(current===reviewGeneration&&err.name!=='AbortError')$('reviewNotice').textContent='Unable to load review: '+err.message;}
}
function closeReview(){
  if(reviewSaving)return;reviewGeneration++;if(reviewController)reviewController.abort();reviewFinding=null;reviewRevision=null;$('reviewDialog').close();
}
async function saveReview(event){
  event.preventDefault();if(reviewSaving||!reviewFinding||reviewNeedsReload)return;
  const form=event.target;if(!form.reportValidity())return;
  const fields=new FormData(form),finding=reviewFinding,decision=fields.get('decision');
  if(!window.confirm((decision==='approved'?'Approve':'Reject')+' this finding after your human review?'))return;
  reviewSaving=true;$('saveReview').disabled=true;$('cancelReview').disabled=true;$('reviewNotice').textContent='Saving…';
  try{
    const result=await fetch('/api/review',{method:'POST',headers:{'Content-Type':'application/json','X-Pentest-Dash':'1','X-Pentest-Review':'acknowledged'},credentials:'same-origin',cache:'no-store',body:JSON.stringify({finding_id:finding.id,engagement_id:finding.engagement_id,decision,note:fields.get('note'),manual_confirmation:fields.get('confirmed')==='on',review_revision:reviewRevision})});
    const data=await result.json();if(!result.ok){if(result.status===409&&data.reload_required===true){reviewNeedsReload=true;$('reloadReview').hidden=false;}throw Error(data.error||'Review failed');}
    if(data.status!=='ok'||data.finding_id!==finding.id||data.decision!==decision)throw Error('Review outcome uncertain; check Audit History before retrying');
    reviewSaving=false;closeReview();
    if(decision==='approved'){
      reportApproval={finding_id:finding.id,title:finding.title,status:reportState(data.report_status)};reportRows=[];
      toast('Approval saved. Follow your report in Reports.');choose('Reports');
    }else toast('Human decision saved: '+decision);
    await refresh();
  }catch(err){$('reviewNotice').textContent='Review failed: '+err.message;}
  finally{reviewSaving=false;$('saveReview').disabled=reviewNeedsReload;$('cancelReview').disabled=false;}
}
function confirmAction(next,selected){
  if(updating)return toast('An update is already in progress');if(!selected.length)return toast('Select findings first');
  action={next,keys:[...new Set(selected)]};$('confirmTitle').textContent=next==='trash'?'Move to Trash?':next==='restore'?'Restore findings?':'Set local '+next+' annotation?';
  $('confirmText').textContent=action.keys.length+' finding(s), in batches of at most '+TRIAGE_BATCH_LIMIT+'. The original evidence and verification states will not change. This is a dashboard-only action.';$('confirm').showModal();
}
function triageBatches(next,selected){
  const batches=[],encoder=new TextEncoder();let batch=[];
  const size=keys=>encoder.encode(JSON.stringify({action:next,keys})).length;
  for(const key of selected){
    if(batch.length&&(batch.length===TRIAGE_BATCH_LIMIT||size([...batch,key])>TRIAGE_BODY_LIMIT)){batches.push(batch);batch=[];}
    if(size([key])>TRIAGE_BODY_LIMIT)throw Error('Finding key exceeds the request size limit');batch.push(key);
  }
  if(batch.length)batches.push(batch);return batches;
}
async function commit(){
  if(!action||updating)return;const a=action,selection=selectionGeneration;action=null;$('confirm').close();
  const reversible=new Set(findings.filter(f=>a.next==='trash'?!f.trashed:a.next==='restore'?f.trashed:false).map(f=>f.key));
  const updated=[];let failure=null;setBusy(true);invalidateRefresh();if(findingTab())showFinding();
  try{
    for(const batch of triageBatches(a.next,a.keys)){
      const r=await fetch('/api/triage',{method:'POST',headers:{'Content-Type':'application/json','X-Pentest-Dash':'1'},body:JSON.stringify({action:a.next,keys:batch}),credentials:'same-origin'});
      const x=await r.json();if(!r.ok)throw Error(x.error||'Update failed');
      if(x.ok!==true||x.updated!==batch.length||x.action!==a.next)throw Error('Update outcome uncertain; check the audit before retrying');
      updated.push(...batch);
      for(const key of batch){if(selection===selectionGeneration)chosen.delete(key);const f=findings.find(row=>row.key===key);if(f){if(a.next==='trash'||a.next==='restore')f.trashed=a.next==='trash';else f.annotation=a.next;}}
    }
  }catch(err){failure=err;}
  finally{setBusy(false);}
  const remaining=a.keys.slice(updated.length);
  if(failure&&selection===selectionGeneration)for(const key of remaining)chosen.add(key);
  if(updated.length)undo={next:a.next==='trash'?'restore':a.next==='restore'?'trash':null,keys:updated.filter(key=>reversible.has(key))};
  if(findingTab())showFinding();await refresh();
  toast(failure?'Updated '+updated.length+' of '+a.keys.length+'. '+remaining.length+(selection===selectionGeneration?' remain selected. ':' were not confirmed. ')+failure.message:'Updated '+updated.length+' finding(s)');
}
async function showOther(){
  const tab=active,t=endpoint[tab],current=viewGeneration;if(!t)return;
  if(viewController)viewController.abort();const request=new AbortController();viewController=request;
  const isCurrent=()=>current===viewGeneration&&tab===active;
  $('findingSection').hidden=true;$('reportsSection').hidden=true;$('otherSection').hidden=false;$('otherTitle').textContent=tab;$('otherNote').textContent='Loading…';$('otherTable').replaceChildren();
  try{
    const out=await api('/api/tab/'+t,request.signal);if(!isCurrent())return;
    $('otherNote').textContent=out.note||'';const table=$('otherTable'),rows=out.rows||[];table.replaceChildren();
    if(!rows.length){table.append(node('caption','No records available in the connected data stores.'));return;}
    const columns=[...new Set([...(out.columns||[]),...rows.flatMap(row=>Object.keys(row))])];
    const head=document.createElement('thead'),hr=document.createElement('tr');columns.forEach(k=>hr.append(node('th',k)));head.append(hr);table.append(head);
    const body=document.createElement('tbody');for(const row of rows.slice(0,1000)){const tr=document.createElement('tr');columns.forEach(k=>tr.append(node('td',row[k]!=null&&typeof row[k]==='object'?JSON.stringify(row[k]):row[k])));body.append(tr);}table.append(body);
  }catch(err){if(isCurrent()&&err.name!=='AbortError'){$('otherNote').textContent='Unable to load records: '+err.message;toast(err.message);}}
}
function reportState(value){return ['not_generated','queued','running','ready','error'].includes(value)?value:'unavailable';}
function reportIDValid(value){return typeof value==='string'&&/^[a-f0-9]{32}$/i.test(value);}
function reportViewCurrent(current){return pageActive&&active==='Reports'&&current===viewGeneration;}
function reportDownload(link,findingID){link.href='/api/reports/'+encodeURIComponent(findingID)+'/download';link.download='agntx-report-'+findingID+'.md';}
function paintReportApproval(){
  const notice=$('reportApprovalNotice');notice.hidden=!reportApproval;if(!reportApproval)return;
  const messages={not_generated:'Use Generate report below to prepare a draft.',queued:'Your report is queued.',running:'Preparing report.',ready:'Report ready. View or download the draft below.',error:'Report preparation failed. Use Retry below; your approval is saved.',unavailable:'Refresh to check current report availability.'};
  notice.textContent='Approval saved for “'+reportApproval.title+'”. '+messages[reportApproval.status];
}
function paintReportRows(){
  const body=$('reportRows');body.replaceChildren();$('reportCount').textContent=reportRows.length+' approved finding'+(reportRows.length===1?'':'s');
  for(const row of reportRows){
    const id=row.finding_id,state=reportState(row.status),pending=reportRequests.has(id),valid=reportIDValid(id),tr=node('tr');
    tr.dataset.findingId=String(id||'');
    const finding=node('td',undefined,'report-finding');finding.append(node('span',row.title||'Untitled finding','finding-name'));tr.append(finding,node('td',row.engagement||'—'));
    const status=node('td'),badge=node('span',pending?'Queueing report…':reportStateLabels[state],'report-state '+(pending?'queued':state));status.append(badge);
    const error=reportRequestErrors.get(id)||(state==='error'?(row.error||'The report could not be prepared. Use Retry to try again.'):row.error);
    if(error)status.append(node('p',error,'report-error'));
    tr.append(status,node('td',row.verification_tier?String(row.verification_tier).replaceAll('_',' '):'Not recorded'),node('td',row.updated_at||'—'));
    const actions=node('td'),wrap=node('div',undefined,'report-actions');
    if(valid&&state==='ready'){
      const view=node('button','View report','secondary');view.type='button';view.addEventListener('click',()=>openReport(row));
      const download=node('a','Download .md','report-download');reportDownload(download,id);wrap.append(view,download);
    }else if(valid&&['not_generated','error'].includes(state)){
      const generate=node('button',pending?'Queueing…':state==='error'?'Retry report':'Generate report','primary');generate.type='button';generate.disabled=pending;generate.addEventListener('click',()=>queueReport(id));wrap.append(generate);
    }else wrap.append(node('span',state==='queued'?'Waiting to prepare':state==='running'?'Preparing report…':'Report unavailable','report-wait'));
    actions.append(wrap);tr.append(actions);body.append(tr);
  }
  if(!reportRows.length){const tr=node('tr'),td=node('td',undefined,'empty');td.colSpan=6;td.append(node('strong','No approved findings available'),node('span','Approve a finding after human review to prepare its report draft.'));tr.append(td);body.append(tr);}
  paintReportApproval();
}
async function showReports(){
  $('findingSection').hidden=true;$('otherSection').hidden=true;$('reportsSection').hidden=false;
  $('reportsNotice').className='hint';$('reportsNotice').textContent='Loading approved findings…';$('reportPollNote').textContent='';
  reportRows=[];$('reportRows').replaceChildren();$('reportCount').textContent='Loading reports';paintReportApproval();reportPollUntil=Date.now()+REPORT_POLL_LIMIT;
  await loadReports(viewGeneration);
}
function scheduleReportPoll(current){
  stopReportPolling();if(!reportViewCurrent(current))return;
  if(!reportRows.some(row=>['queued','running'].includes(row.status))){$('reportPollNote').textContent='';return;}
  const remaining=reportPollUntil-Date.now();
  if(remaining<=0){$('reportPollNote').textContent='Automatic checks paused. Use Refresh to check again.';return;}
  $('reportPollNote').textContent='Checking report progress for up to one minute…';
  reportPollTimer=setTimeout(()=>{
    reportPollTimer=null;if(!reportViewCurrent(current))return;
    if(Date.now()>=reportPollUntil){$('reportPollNote').textContent='Automatic checks paused. Use Refresh to check again.';return;}
    loadReports(current);
  },Math.min(REPORT_POLL_INTERVAL,remaining));
}
async function loadReports(current){
  if(!reportViewCurrent(current))return;
  if(viewController)viewController.abort();const request=new AbortController();viewController=request;let timedOut=false;
  const timeout=setTimeout(()=>{timedOut=true;request.abort();},Math.min(10000,Math.max(1,reportPollUntil-Date.now())));
  try{
    const out=await api('/api/tab/reports',request.signal);if(!reportViewCurrent(current))return;
    if(!Array.isArray(out.rows))throw Error('Report list unavailable');
    reportRows=out.rows;
    for(const row of reportRows)if(['queued','running','ready'].includes(row.status))reportRequestErrors.delete(row.finding_id);
    if(reportApproval){const approved=reportRows.find(row=>row.finding_id===reportApproval.finding_id);reportApproval.status=approved?reportState(approved.status):'unavailable';}
    $('reportsNotice').className='hint';$('reportsNotice').textContent=out.note||'';paintReportRows();scheduleReportPoll(current);
  }catch(err){
    if(reportViewCurrent(current)&&(timedOut||err.name!=='AbortError')){
      $('reportsNotice').className='hint report-error';$('reportsNotice').textContent='Unable to load reports: '+(timedOut?'Request timed out.':err.message)+' Use Refresh to check again.';
      $('reportPollNote').textContent='Automatic checks paused.';if(!reportRows.length){$('reportRows').replaceChildren();$('reportCount').textContent='Reports unavailable';}
    }
  }finally{clearTimeout(timeout);}
}
async function queueReport(findingID){
  const row=reportRows.find(item=>item.finding_id===findingID);
  if(!pageActive||active!=='Reports'||!row||!reportIDValid(findingID)||!['not_generated','error'].includes(row.status)||reportRequests.has(findingID))return;
  reportRequests.add(findingID);reportRequestErrors.delete(findingID);paintReportRows();
  const request=new AbortController();let timedOut=false,requested=false;
  const timeout=setTimeout(()=>{timedOut=true;request.abort();},15000);
  try{
    const response=await fetch('/api/reports',{method:'POST',headers:{'Content-Type':'application/json','X-Pentest-Dash':'1'},credentials:'same-origin',cache:'no-store',signal:request.signal,body:JSON.stringify({finding_id:findingID})});
    const data=await response.json();if(!response.ok)throw Error(data.error||'HTTP '+response.status);
    if(data.finding_id!==undefined&&data.finding_id!==findingID)throw Error('Report request outcome uncertain. Refresh before retrying.');
    requested=true;
  }catch(err){reportRequestErrors.set(findingID,'Unable to confirm report request: '+(timedOut?'Request timed out.':err.message)+' Refresh to check the current status before retrying.');}
  finally{
    clearTimeout(timeout);reportRequests.delete(findingID);
    if(pageActive&&active==='Reports'){
      if(requested){toast('Report requested. Checking preparation status…');render();}
      else paintReportRows();
    }
  }
}
async function openReport(row){
  if(!pageActive||active!=='Reports'||!reportIDValid(row.finding_id))return;
  const current=++reportDialogGeneration;if(reportDialogController)reportDialogController.abort();const request=new AbortController();reportDialogController=request;
  $('reportDialogTitle').textContent=row.title||'Report preview';$('reportDialogVerification').textContent='';$('reportDialogNotice').className='';$('reportDialogNotice').textContent='Loading report…';
  $('reportMarkdown').textContent='';$('reportMarkdown').hidden=true;$('reportDialogDownload').hidden=true;$('reportDialogDownload').removeAttribute('href');
  if(!$('reportDialog').open)$('reportDialog').showModal();
  let timedOut=false;const timeout=setTimeout(()=>{timedOut=true;request.abort();},10000);
  try{
    const out=await api('/api/reports/'+encodeURIComponent(row.finding_id),request.signal);
    if(!pageActive||current!==reportDialogGeneration||!$('reportDialog').open)return;
    if(out.finding_id!==row.finding_id||out.status!=='ready'||typeof out.markdown!=='string'||!out.markdown.trim())throw Error(out.error||'The report is not ready or is no longer available. Refresh Reports to check its current status.');
    $('reportDialogTitle').textContent=out.title||row.title||'Report preview';$('reportDialogVerification').textContent='Verification tier: '+(out.verification_tier?String(out.verification_tier).replaceAll('_',' '):'Not recorded');
    $('reportMarkdown').textContent=out.markdown;$('reportMarkdown').hidden=false;$('reportDialogNotice').textContent='Report ready. This is a reviewable draft.';
    reportDownload($('reportDialogDownload'),row.finding_id);$('reportDialogDownload').hidden=false;
  }catch(err){if(pageActive&&current===reportDialogGeneration&&$('reportDialog').open&&(timedOut||err.name!=='AbortError')){$('reportDialogNotice').className='report-error';$('reportDialogNotice').textContent='Unable to open report: '+(timedOut?'Request timed out.':err.message);}}
  finally{clearTimeout(timeout);}
}
function closeReport(){reportDialogGeneration++;if(reportDialogController)reportDialogController.abort();$('reportMarkdown').textContent='';$('reportMarkdown').hidden=true;$('reportDialogDownload').hidden=true;$('reportDialogDownload').removeAttribute('href');if($('reportDialog').open)$('reportDialog').close();}
function choose(tab){
  closeReport();active=tabs.includes(tab)?tab:'Findings';chosen.clear();selectionGeneration++;
  $('pageTitle').textContent=active;$('breadcrumbPage').textContent=active;
  const descriptions={Findings:'A clear view of your evidence, priorities, and decisions.',Overview:'Your findings and evidence in one focused workspace.',Trash:'Restore records or keep your workspace focused.','POC Verification':'Follow independent verification and recorded outcomes.',Agents:'Explore the roles available in your workspace.',Evidence:'Trace the artifacts behind your findings.',Reports:'Follow report preparation, then view or download your draft.','Audit History':'A record of local actions and human decisions.',Settings:'The configuration of your local workspace.'};$('pageDescription').textContent=descriptions[active]||'Explore the records connected to your security workspace.';
  document.querySelectorAll('#tabs button').forEach(x=>{const selected=x.dataset.tab===active;x.classList.toggle('active',selected);if(selected)x.setAttribute('aria-current','page');else x.removeAttribute('aria-current');});return render();
}
for(const t of tabs){if(['POC Verification','Trash'].includes(t))$('tabs').append(node('div',undefined,'nav-separator'));const b=node('button');b.dataset.tab=t;const mark=node('span',undefined,'nav-icon');mark.setAttribute('aria-hidden','true');mark.append(navigationIcon(tabIcons[t]));b.append(mark,node('span',t));b.addEventListener('click',()=>choose(t));$('tabs').append(b);}
for(const i of ['search','source','engagement','severity','status','hideTrash'])$(i).addEventListener(i==='search'?'input':'change',render);
$('selectAll').addEventListener('change',e=>{if(updating)return;visible.forEach(f=>e.target.checked?chosen.add(f.key):chosen.delete(f.key));render();});
for(const [id,a] of [['trashBtn','trash'],['restoreBtn','restore'],['candidateBtn','candidate'],['rejectBtn','reject']])$(id).addEventListener('click',()=>confirmAction(a,[...chosen]));
$('undoBtn').addEventListener('click',()=>{if(!undo||!undo.next)return toast('No reversible action available');confirmAction(undo.next,undo.keys);});
$('cancelAction').addEventListener('click',()=>{action=null;$('confirm').close();});$('confirmAction').addEventListener('click',commit);
$('closeDetails').addEventListener('click',()=>$('details').close());$('closeDetails2').addEventListener('click',()=>$('details').close());
$('reviewForm').addEventListener('submit',saveReview);$('cancelReview').addEventListener('click',closeReview);
$('reloadReview').addEventListener('click',()=>{if(reviewFinding)openReview(reviewFinding);});
$('reviewDialog').addEventListener('cancel',event=>{event.preventDefault();closeReview();});
$('closeReport').addEventListener('click',closeReport);$('closeReport2').addEventListener('click',closeReport);
$('reportDialog').addEventListener('cancel',event=>{event.preventDefault();closeReport();});
$('refreshBtn').addEventListener('click',async()=>{if($('refreshBtn').disabled)return;$('refreshBtn').disabled=true;try{await refresh();if(!findingTab())await render();}finally{$('refreshBtn').disabled=false;}});
document.addEventListener('keydown',event=>{if(event.key==='/'&&!event.ctrlKey&&!event.metaKey&&!event.altKey&&!['INPUT','TEXTAREA','SELECT'].includes(document.activeElement.tagName)&&!document.querySelector('dialog[open]')){event.preventDefault();if(!findingTab())choose('Findings');$('search').focus();}});
window.addEventListener('pagehide',()=>{pageActive=false;invalidateView();invalidateRefresh();closeReport();reviewGeneration++;if(reviewController)reviewController.abort();});
window.addEventListener('pageshow',event=>{pageActive=true;if(event.persisted){render();refresh();}});
window.addEventListener('hashchange',()=>{if(pageActive&&window.location.hash.toLowerCase()==='#reports'&&active!=='Reports')choose('Reports');});
choose(window.location.hash.toLowerCase()==='#reports'?'Reports':'Findings');refresh();
