"""Read existing evidence stores and record explicit local V4 human reviews.

Triage writes only to the overlay. Final V4 decisions use the framework review
gateway; legacy findings remain read-only. Identifiers stay namespaced.
"""
from __future__ import annotations

from contextlib import closing
import hashlib
import json
import re
import sqlite3
import time
from pathlib import Path
from ..framework.response_redaction import redact_response

PENTEST = Path(__file__).resolve().parents[1]
LEGACY = PENTEST / 'findings.db'
V4 = PENTEST / 'framework-v4.db'
OVERLAY = PENTEST / 'dashboard-local.db'
REGISTRY = PENTEST / 'agents' / 'v4-index.json'
LOCAL_REVIEW_ACTOR = 'Local Dashboard user'
TRIAGE_BATCH_LIMIT = 100
TAB_COLUMNS = {
    'agents': ('name','status'),
    'tasks': ('task_id','engagement_id','family','target','status','attempt','lease_until','started_at','completed_at','lease_state'),
    'engagements': ('id','source','status','created_at'),
    'hosts': ('source','id','hostname','ip','host','http_status','technology'),
    'poc': ('record_type','finding_id','verdict','reason','created_at','attempt','lease_until'),
    'evidence': ('id','engagement_id','sha256','bytes','created_at'),
    'audit': ('source','key','action','event','engagement_id','created_at'),
    'chains': ('id','engagement_id','name','status','finding_count'),
    'reports': ('finding_id','title','engagement','status','updated_at','error','verification_tier'),
    'credentials': (), 'settings': ('setting','value'),
}


def _conn(path: Path):
    if not path.is_file(): return None
    db = sqlite3.connect(path.resolve().as_uri()+'?mode=ro', uri=True, timeout=5)
    db.row_factory = sqlite3.Row
    return db


def _query(path: Path, sql: str, args=()):
    db = _conn(path)
    if db is None: return []
    try:
        return [dict(r) for r in db.execute(sql, args)]
    except sqlite3.OperationalError as exc:
        # Older optional stores may lack a table/column. Corruption, locking and
        # I/O errors must reach the dashboard as failures, not false empty data.
        if str(exc).startswith(('no such table:','no such column:')):return []
        raise
    finally:
        db.close()


def _tables(path: Path):
    return {x['name'] for x in _query(path, "SELECT name FROM sqlite_master WHERE type='table'")}


def _cols(path: Path, table: str):
    if table not in _tables(path): return set()
    return {r['name'] for r in _query(path, f'PRAGMA table_info({table})')}


def _field(cols, name, default="NULL"):
    return name if name in cols else f'{default} AS {name}'


def _safe_field(v, n=3000):
    if v is None: return None
    if isinstance(v, (str,bytes)):
        return redact_response(v)[:n]
    return v


def findings():
    result=[]
    if 'vulns' in _tables(LEGACY):
        cs=_cols(LEGACY,'vulns')
        wanted=['id','engagement_id','title','severity','status','description','created_at','host_id']
        sql='SELECT '+', '.join(_field(cs,k) for k in wanted)+' FROM vulns ORDER BY id DESC LIMIT 3000'
        for r in _query(LEGACY,sql):
            result.append({'key':f'legacy:{r["id"]}', 'source':'Legacy','id':r['id'],
               'engagement':_safe_field(r['engagement_id']), 'title':_safe_field(r['title']),
               'severity':_safe_field(r['severity']) or 'unknown','status':_safe_field(r['status']) or 'new',
               'verification':'Legacy status (not V4 verified)', 'family':None,
               'target':None, 'description':_safe_field(r['description']),
               'evidence':'Legacy original record (read-only)', 'created_at':r['created_at']})
    if 'findings' in _tables(V4):
        cs=_cols(V4,'findings')
        wanted=['id','engagement_id','title','severity','status','family','target','root_cause','evidence_id','created_at']
        sql='SELECT '+', '.join(_field(cs,k) for k in wanted)+' FROM findings ORDER BY created_at DESC LIMIT 3000'
        for r in _query(V4,sql):
            result.append({'key':f'v4:{r["id"]}', 'source':'V4','id':r['id'],
                'engagement':_safe_field(r['engagement_id']), 'title':_safe_field(r['title']),
                'severity':_safe_field(r['severity']) or 'unset','status':_safe_field(r['status']) or 'candidate',
                'verification':'V4 status only (inspect independent evidence before review)',
                'human_decision':_safe_field(r['status']) if r['status'] in ('approved','rejected') else None,
                'family':_safe_field(r['family']),
                'target':_safe_field(r['target']), 'description':_safe_field(r['root_cause']),
                'evidence':_safe_field(r['evidence_id']), 'created_at':r['created_at']})
    overlay = _query(OVERLAY, 'SELECT key,trashed,annotation FROM finding_overlay')
    mapping={r['key']:r for r in overlay}
    for item in result:
        local=mapping.get(item['key'],{})
        # Distinguish the pre-existing Legacy trash state from the UI overlay.
        # An explicit overlay restore only changes local display, not source DB.
        original_trash=(item['source']=='Legacy' and str(item['status']).lower() in {'trash','trashed'})
        item['trashed']=bool(local['trashed']) if 'trashed' in local else original_trash
        item['annotation']=local.get('annotation')
    return result


def agents():
    # No simulated live status: registry means installed, not executing.
    try:
        data=json.loads(REGISTRY.read_text(encoding='utf-8'))
    except (OSError, ValueError): return []
    records=[]
    def traverse(obj):
        if isinstance(obj,dict):
            if 'agent' in obj and isinstance(obj['agent'],str): records.append(obj['agent'])
            for v in obj.values(): traverse(v)
        elif isinstance(obj,list):
            for v in obj: traverse(v)
    traverse(data)
    # Registry schema varies between releases. Populate named catalog only as registered definitions.
    default=['offsec-v4-operator','offsec-v4-recon-agent','offsec-v4-poc-agent',
        'offsec-v4-code-auditor','offsec-v4-ctf-solver','offsec-v4-enterprise','offsec-v4-malware-analyst'] + [
        'offsec-family-'+x for x in ('injection','client-side','access-auth','request-forgery','file-path','business-logic','infra','api','llm-security')]
    # Some entries (notably poc_agent) are registry string fields, not nested
    # objects with an 'agent' key. Cross-check against on-disk definitions.
    roots=[PENTEST.parent/'.opencode'/'agents',PENTEST.parent/'agents']
    records.extend(x for x in default if any((base/(x+'.md')).is_file() for base in roots))
    return [{'name':x,'status':'definition installed / live status not measured'} for x in dict.fromkeys(records)]


def overview():
    ff=findings(); live=[f for f in ff if not f['trashed']]
    legacy_live={'confirmed','verified'}
    n_reportable=sum(f['status'] in (legacy_live if f['source']=='Legacy' else {'poc_verified','manual_review','approved'}) for f in live)
    legacy_engs={f['engagement'] for f in ff if f['source']=='Legacy' and f['engagement']}
    if 'engagements' in _tables(LEGACY):
        legacy_engs.update(r['id'] for r in _query(LEGACY,'SELECT id FROM engagements'))
    v4_engs={r['id'] for r in _query(V4,'SELECT id FROM engagements')} if 'engagements' in _tables(V4) else set()
    tasks=_query(V4,'SELECT status,COUNT(*) AS n FROM tasks GROUP BY status')
    tc={r['status']:r['n'] for r in tasks}
    hosts = sum(r['n'] for r in _query(LEGACY,'SELECT COUNT(*) AS n FROM hosts')) + sum(r['n'] for r in _query(V4,'SELECT COUNT(*) AS n FROM assets'))
    return {'total_findings':len(ff),'live_reportable':n_reportable,'trash':len(ff)-len(live),
       'engagements':len(legacy_engs)+len(v4_engs),'hosts':hosts,
       'chains':len(_query(LEGACY,'SELECT id FROM chains')) if 'chains' in _tables(LEGACY) else None,
       'verified_pocs':sum(f['source']=='V4' and f['status']=='poc_verified' for f in ff),
       'pending_tasks':tc.get('pending',0),'running_tasks':tc.get('running',0),
       'failed_tasks':tc.get('failed',0),'blocked_tasks':tc.get('blocked',0),'submitted_reports':None}


def _tab_data(tab):
    allowed={'engagements','agents','tasks','hosts','chains','credentials','poc','evidence','reports','audit','settings'}
    if tab not in allowed: return {'error':'unknown_tab'}
    if tab=='agents': return {'rows':agents(),'note':'Registered definitions; live process status cannot be inferred from registry.'}
    if tab=='tasks':
        rows=_query(V4,'SELECT task_id,engagement_id,family,target,status,attempt,lease_until,started_at,completed_at FROM tasks ORDER BY rowid DESC LIMIT 1000')
        now=int(time.time())
        for r in rows:
            r['lease_state']=('expired_unreconciled' if r.get('status')=='running' and r.get('lease_until') and r['lease_until']<=now
                              else 'active_lease' if r.get('status')=='running' else 'not_running')
        return {'rows':[{k:_safe_field(v) for k,v in r.items()} for r in rows],
                'note':'Expired leases are observations, NOT permission to restart workers. Check actual process ownership first.'}
    if tab=='engagements':
        rows=_query(V4,'SELECT id,status,created_at FROM engagements ORDER BY created_at DESC LIMIT 1000')
        legacy={f['engagement'] for f in findings() if f['source']=='Legacy' and f['engagement']}
        if 'engagements' in _tables(LEGACY):
            legacy.update(r['id'] for r in _query(LEGACY,'SELECT id FROM engagements'))
        legacy=sorted(legacy)
        return {'rows':[{'id':_safe_field(x),'source':'Legacy','status':'scope must be checked'} for x in legacy]+[{k:_safe_field(v) for k,v in {**x,'source':'V4'}.items()} for x in rows]}
    if tab=='hosts':
        rows=[{'source':'Legacy',**r} for r in _query(LEGACY,'SELECT id,hostname,ip FROM hosts LIMIT 1000')]+[{'source':'V4',**r} for r in _query(V4,'SELECT id,host,http_status,technology FROM assets LIMIT 1000')]
        return {'rows':[{k:_safe_field(v) for k,v in row.items()} for row in rows]}
    if tab=='poc':
        verified=[{**row,'record_type':'independent_verification'} for row in _query(V4,'SELECT finding_id,verdict,reason,created_at FROM verification_runs ORDER BY created_at DESC LIMIT 1000')]
        queued=[{'finding_id':row['finding_id'],'verdict':row['status'],'reason':row['reason'],
                 'created_at':row['created_at'],'record_type':'poc_queue',
                 'attempt':row['attempt'],'lease_until':row['lease_until']}
                for row in _query(V4,'SELECT finding_id,status,reason,attempt,lease_until,created_at FROM poc_dispatch_jobs ORDER BY created_at DESC LIMIT 1000')]
        return {'rows':[{k:_safe_field(v) for k,v in row.items()} for row in queued+verified],
                'note':'Queue outcomes never establish a PoC. Only the independent impact validator can set poc_verified; unsupported means no trusted positive validator.'}
    if tab=='evidence':
        return {'rows':_query(V4,'SELECT id,engagement_id,sha256,bytes,created_at FROM evidence ORDER BY created_at DESC LIMIT 1000'),
                'note':'Evidence bodies are deliberately not exposed in the tokenless interface.'}
    if tab=='audit':
        rows=_query(OVERLAY,'SELECT source,key,action,created_at FROM dashboard_audit ORDER BY id DESC LIMIT 200')
        rows += _query(V4,'SELECT event,engagement_id,created_at FROM audit ORDER BY id DESC LIMIT 200')
        return {'rows':[{k:_safe_field(v) for k,v in row.items()} for row in rows]}
    if tab=='chains':return {'rows':_query(LEGACY,'SELECT id,engagement_id,name,status,finding_count FROM chains ORDER BY id DESC LIMIT 1000') if 'chains' in _tables(LEGACY) else [], 'note':'Legacy chain status is not independent V4 POC verification.'}
    if tab=='credentials':return {'rows':[], 'note':'Credentials are deliberately unavailable in tokenless mode. Open the original protected workflow.'}
    if tab=='reports':return reports()
    if tab=='settings':return {'rows':[{'setting':'Binding','value':'127.0.0.1 only'}, {'setting':'Authentication','value':'Tokenless single-machine mode — no local-user isolation'}, {'setting':'Original records','value':'Legacy read-only; V4 decisions use the audited review gateway'}, {'setting':'Final human approval','value':'No token or name field; explicit confirmation and reason required'}]}
    return {'rows':[]}


def tab_data(tab):
    out=_tab_data(tab)
    if 'rows' not in out:return out
    # Stable common columns include both stores. Preserve additional fields if a
    # supported schema gains metadata instead of projecting the first row only.
    columns=list(TAB_COLUMNS.get(tab,()))
    for row in out['rows']:
        for key in row:
            if key not in columns:columns.append(key)
    return {**out,'columns':columns,
            'rows':[{key:row.get(key) for key in columns} for row in out['rows']]}


def init_overlay(path=None):
    path = Path(path) if path is not None else OVERLAY
    path.parent.mkdir(parents=True, exist_ok=True)
    with closing(sqlite3.connect(path)) as db,db:
        db.execute('PRAGMA journal_mode=WAL')
        db.executescript('''CREATE TABLE IF NOT EXISTS finding_overlay(
          key TEXT PRIMARY KEY, trashed INTEGER NOT NULL DEFAULT 0,
          annotation TEXT, updated_at TEXT DEFAULT CURRENT_TIMESTAMP);
          CREATE TABLE IF NOT EXISTS dashboard_audit(
          id INTEGER PRIMARY KEY AUTOINCREMENT, source TEXT NOT NULL,key TEXT NOT NULL,
          action TEXT NOT NULL, created_at TEXT DEFAULT CURRENT_TIMESTAMP);''')


def reports():
    from ..framework import report_jobs
    db=_conn(V4)
    rows=[]
    if db is not None:
        try:
            db.execute('BEGIN')
            if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='findings'").fetchone():
                rows=report_jobs.list_reports(db,V4.parent/'output-v4')
        finally:db.close()
    return {'rows':rows, 'note':'Local report generation assembles redacted stored facts after human approval. '
            'No model or target request runs. Optional reporting-agent prose polishing is a separate step. '
            'Errors require an explicit retry; interrupted running work requires ownership reconciliation.'}


def report_details(finding_id):
    from ..framework import report_jobs
    report_jobs.finding_id(finding_id)
    db=_conn(V4)
    if db is None:raise KeyError(finding_id)
    try:
        db.execute('BEGIN')
        return report_jobs.details(db,V4.parent/'output-v4',finding_id)
    finally:db.close()


def queue_report(payload):
    from ..framework import report_jobs
    if not isinstance(payload,dict) or set(payload)!={'finding_id'}:
        raise ValueError('invalid_report_payload')
    report_jobs.finding_id(payload['finding_id'])
    if not V4.is_file():raise KeyError(payload['finding_id'])
    result=report_jobs.queue(V4,payload['finding_id'])
    return {'status':'ok','finding_id':result['finding_id'],'report_status':result['status']}


def overlay_write(action, keys, path=None):
    path = Path(path) if path is not None else OVERLAY
    if action not in ('trash','restore','candidate','reject'): raise ValueError('invalid_action')
    if (not isinstance(keys,list) or not 1<=len(keys)<=TRIAGE_BATCH_LIMIT
        or not all(isinstance(key,str) for key in keys) or len(set(keys))!=len(keys)): raise ValueError('invalid_keys')
    universe={f['key'] for f in findings()}
    if not all(isinstance(x,str) and x in universe for x in keys): raise ValueError('unknown_key')
    init_overlay(path)
    with closing(sqlite3.connect(path)) as db,db:
        for key in keys:
            kind=key.partition(':')[0]
            if action in ('trash','restore'):
                db.execute('INSERT INTO finding_overlay(key,trashed) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET trashed=excluded.trashed,updated_at=CURRENT_TIMESTAMP',(key,1 if action=='trash' else 0))
            else:
                db.execute('INSERT INTO finding_overlay(key,annotation) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET annotation=excluded.annotation,updated_at=CURRENT_TIMESTAMP',(key,action))
            db.execute('INSERT INTO dashboard_audit(source,key,action) VALUES(?,?,?)',(kind,key,action))
    return {'ok':True,'updated':len(keys),'action':action,'audit':'dashboard-local.db'}


class StaleReviewError(ValueError):
    pass


def _review_artifact(db,evidence_id,engagement_id):
    """Bounded, redacted evidence preview with the actual artifact identity."""
    if not evidence_id:return None
    row=db.execute('SELECT id,engagement_id,relative_path,sha256,bytes FROM evidence WHERE id=?',(evidence_id,)).fetchone()
    if row is None or row['engagement_id']!=engagement_id:
        return {'id':evidence_id,'integrity':'missing'}
    result={'id':evidence_id,'sha256':row['sha256'],'bytes':row['bytes'],'integrity':'unavailable'}
    try:
        root=(V4.parent/'output-v4').resolve()
        path=(root/row['relative_path']).resolve()
        if not path.is_relative_to(root) or not path.is_file():return result
        # Avoid unbounded reads of a malformed or replaced local artifact.
        with path.open('rb') as stream:raw=stream.read(2_000_001)
        if len(raw)>2_000_000:
            result['integrity']='preview_too_large';return result
        result['observed_sha256']=hashlib.sha256(raw).hexdigest()
        if result['observed_sha256']!=row['sha256']:
            result['integrity']='hash_mismatch';return result
        result['integrity']='verified'
        from ..framework.store import redact_evidence
        try:result['preview']=redact_evidence(json.loads(raw))
        except (ValueError,UnicodeError,RecursionError):result['preview']='Binary or unsupported evidence format'
    except (OSError,ValueError,TypeError):pass
    return result


def _review_context(db,finding_id):
    row=db.execute('SELECT * FROM findings WHERE id=?',(finding_id,)).fetchone()
    if row is None:raise KeyError(finding_id)
    finding=dict(row)
    verifications=[dict(r) for r in db.execute(
        'SELECT id,verdict,evidence_id,reason,created_at FROM verification_runs WHERE finding_id=? ORDER BY created_at,rowid',(finding_id,))]
    reviews=[dict(r) for r in db.execute(
        'SELECT reviewer,decision,note,created_at FROM reviews WHERE finding_id=? ORDER BY created_at,rowid',(finding_id,))]
    job=db.execute('SELECT status,reason FROM poc_dispatch_jobs WHERE finding_id=?',(finding_id,)).fetchone()
    artifacts=[_review_artifact(db,evidence_id,finding['engagement_id']) for evidence_id in
               dict.fromkeys([finding['evidence_id']]+[r['evidence_id'] for r in verifications]) if evidence_id]
    from ..framework.dashboard import _verification_state
    proof={'validator':None,'verification_tier':None,'independently_verified':False,'replay_stable':False}
    if artifacts and all(item['integrity']=='verified' for item in artifacts):
        proof=_verification_state(db,V4.parent/'output-v4',finding,verifications)
    context={'finding':finding,'verifications':verifications,'reviews':reviews,
             'independent_job':dict(job) if job else None,'evidence':artifacts,**proof}
    from ..framework.store import digest
    context['review_revision']=digest(context)
    return context


def review_details(finding_id):
    """Read a coherent snapshot of the finding and its evidence for human review."""
    if not isinstance(finding_id,str) or not re.fullmatch(r'[a-fA-F0-9]{32}',finding_id):
        raise ValueError('invalid_finding_id')
    db=_conn(V4)
    if db is None:raise KeyError(finding_id)
    try:
        db.execute('BEGIN')
        return _review_context(db,finding_id)
    finally:db.close()


def final_review(payload):
    """Persist one human decision atomically through existing review validation."""
    fields={'finding_id','engagement_id','decision','note','manual_confirmation','review_revision'}
    if not isinstance(payload,dict) or set(payload)!=fields:raise ValueError('invalid_review_payload')
    if payload['manual_confirmation'] is not True:raise ValueError('manual_confirmation_required')
    for field,maximum in (('finding_id',32),('engagement_id',300),('note',6000)):
        value=payload[field]
        if not isinstance(value,str) or not value.strip() or len(value)>maximum:
            raise ValueError('invalid_'+field)
    if not re.fullmatch(r'[a-fA-F0-9]{32}',payload['finding_id']):raise ValueError('invalid_finding_id')
    if not isinstance(payload['review_revision'],str) or not re.fullmatch(r'[a-f0-9]{64}',payload['review_revision']):
        raise ValueError('invalid_review_revision')
    if payload['decision'] not in ('approved','rejected'):raise ValueError('invalid_decision')
    if not V4.is_file():raise ValueError('framework_database_missing')
    from ..framework.store import connect,audit
    from ..framework.validation import review
    with connect(V4) as db:
        db.execute('PRAGMA busy_timeout=2000')
        db.execute('BEGIN IMMEDIATE')
        current=_review_context(db,payload['finding_id'])
        if current['finding']['engagement_id']!=payload['engagement_id']:raise KeyError(payload['finding_id'])
        if current['review_revision']!=payload['review_revision']:
            raise StaleReviewError('Finding or evidence changed. Reload the review and inspect it before confirming again.')
        report_job=review(db,payload['engagement_id'],payload['finding_id'],payload['decision'],
                          LOCAL_REVIEW_ACTOR,payload['note'].strip())
        audit(db,'dashboard_human_review',payload['engagement_id'],
              {'finding_id':payload['finding_id'],'decision':payload['decision'],
                'reviewer':LOCAL_REVIEW_ACTOR,'mode':'local_tokenless_manual',
                'review_revision':payload['review_revision']})
    result={'status':'ok','finding_id':payload['finding_id'],'decision':payload['decision']}
    if report_job is not None:result['report_status']=report_job['status']
    return result
