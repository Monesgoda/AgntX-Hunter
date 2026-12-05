"""Evidence-driven specialist and independent verification handoffs."""
import json
import uuid
from pathlib import Path
from .store import evidence_add,transition,finding,audit,require_gateway_observations
from .scope import require_target
from .catalog import family_for


def validate_record(record):
    mandatory=('family','target','title','baseline','observations','verdict')
    if not isinstance(record,dict) or any(k not in record for k in mandatory):raise ValueError('missing evidence contract fields')
    if family_for(record['family']) is None:raise ValueError('invalid family')
    if record['verdict'] not in ('confirmed','not_reproduced','blocked','inconclusive','error'):
        raise ValueError('invalid verdict')
    for field in ('baseline','observations'):
        if not isinstance(record[field],(dict,list)):raise ValueError('invalid '+field)
    if record['verdict'] in ('confirmed','not_reproduced'):
        if not isinstance(record['observations'],list) or len(record['observations'])<2:
            raise ValueError('confirmed requires >=2 observations')
        if not record.get('reproduction'):
            raise ValueError('confirmed requires specific reproducible procedure')
        if not record.get('execution_id') or not record.get('performed_by'):
            raise ValueError('confirmed requires execution_id and performed_by')
    return True


def validate_replay_baseline(record):
    """A 'confirmed' claim going through the generic replay validator (no
    owned canary applies) must demonstrate a genuine difference between the
    claimed-vulnerable condition and a control -- otherwise an independent
    replay of a page that simply never changes would trivially "match
    itself" for literally any claim. The owned-canary path has its own,
    separate differential (test canary vs control_url in scope.json) and
    does not go through this. Called only from specialist_submit, only when
    preflight_canary says no canary applies to this family/target."""
    if not isinstance(record.get('baseline'),dict) or not isinstance(record['baseline'].get('url'),str) or not record['baseline']['url']:
        raise ValueError("confirmed requires baseline={'url': <a real, different, in-scope control URL>, ...} "
                          "when no owned canary applies to this family/target")
    if record['baseline']['url']==record['target']:
        raise ValueError('baseline url must differ from target -- a finding cannot be its own control')
    from urllib.parse import urlsplit
    t_parts,b_parts=urlsplit(record['target']),urlsplit(record['baseline']['url'])

    def _origin_and_path(parts):
        scheme=(parts.scheme or '').lower()
        hostname=(parts.hostname or '').lower().rstrip('.')
        try:
            port=parts.port
        except ValueError as exc:
            raise ValueError('baseline/target URL contains an invalid port') from exc
        if port is None:
            port={'http':80,'https':443}.get(scheme)
        path=parts.path or '/'
        return scheme,hostname,port,path

    if _origin_and_path(t_parts)!=_origin_and_path(b_parts):
        raise ValueError('baseline must use the SAME scheme, hostname, effective port, and path as target, '
                          'differing only in query/fragment -- another origin or path is not a valid control')
    ids=record.get('baseline_observation_ids',[])
    if not isinstance(ids,list) or len(set(ids))!=len(ids) or len(ids)<2 or len(ids)>10:
        raise ValueError('confirmed requires at least two unique gateway-fenced baseline observation receipts '
                          'when no owned canary applies to this family/target')


def specialist_submit(db,out,eid,entry,record,task_id,lease_token=None):
    validate_record(record);require_target(entry,record['target'])
    row=db.execute('SELECT status,family,engagement_id,scope_hash,lease_until FROM tasks WHERE task_id=?',(task_id,)).fetchone()
    family=family_for(record['family'])
    if not row or row['engagement_id']!=eid or row['family']!=family:
        raise ValueError('task not registered for family and engagement')
    task=db.execute('SELECT payload_json FROM tasks WHERE task_id=?',(task_id,)).fetchone()
    allowed_urls={x['url'] for x in json.loads(task['payload_json']).get('endpoints',[]) if isinstance(x,dict) and 'url' in x}
    if record['target'] not in allowed_urls:raise ValueError('finding target not in registered task endpoints')
    current=db.execute('SELECT scope_hash FROM engagements WHERE id=?',(eid,)).fetchone()
    if not current or row['scope_hash']!=current['scope_hash']:raise ValueError('task authorization snapshot superseded')
    from .store import require_task_fence
    require_task_fence(db,task_id,lease_token)
    real_target_receipts=None
    real_baseline_receipts=None
    if record['verdict']=='confirmed':
        import time
        if row['status']!='running' or row['lease_until']<=int(time.time()):
            raise ValueError('confirmed submission requires a live claimed task')
        # Real, server-captured receipts only -- never the agent's self-reported
        # 'observations'/'baseline' JSON, which the submission gate does not (and
        # cannot fully) cross-check field-by-field. These are what every later
        # check (independent replay, not_reproduced) compares against.
        real_target_receipts=require_gateway_observations(db,eid,'specialist',task_id,record['target'],record,lease_token=lease_token)
        from .impact_checks import preflight_canary, require_get_receipts
        canary_ok,_=preflight_canary(entry,family,record['target'])
        if not canary_ok:
            # No owned canary applies to this family/target, so the generic
            # replay validator will be the only option later -- it needs a
            # genuine, independently-fenced differential now, at submission
            # time, or it would later trivially "match" any claim at all.
            validate_replay_baseline(record)
            baseline_url=record['baseline']['url']
            # B4: the control must be in scope and match the target's scheme,
            # hostname, effective port, and path. It does not need separate
            # task-endpoint registration; the target itself remains endpoint-bound.
            require_target(entry,record['target'],method='GET')
            require_target(entry,baseline_url,method='GET')
            # The claimed-HTTP-observation cross-check inside require_gateway_observations
            # compares record['observations'] against receipts for whichever target it
            # is given; those claims describe the TARGET, not the baseline, so pass an
            # empty observations list here -- we still get the real server-captured
            # baseline receipts, which is what the differential check below needs.
            baseline_record={'gateway_observation_ids':record['baseline_observation_ids'],'observations':[]}
            real_baseline_receipts=require_gateway_observations(db,eid,'specialist',task_id,baseline_url,baseline_record,lease_token=lease_token)
            require_get_receipts(real_target_receipts)
            require_get_receipts(real_baseline_receipts)
            if any(r.get('response_truncated') for r in real_target_receipts+real_baseline_receipts):
                raise ValueError('a gateway receipt was truncated past the capture limit; cannot trust it as an exact-match signature')
            def _sig(r):return (r.get('status_code'),r.get('body_sha256'))
            if any(_sig(r)!=_sig(real_target_receipts[0]) for r in real_target_receipts[1:]):
                raise ValueError('the two target gateway receipts disagree with each other -- this endpoint is not '
                                  'stable enough for an exact-match replay comparison')
            if any(_sig(r)!=_sig(real_baseline_receipts[0]) for r in real_baseline_receipts[1:]):
                raise ValueError('the two baseline gateway receipts disagree with each other -- this endpoint is not '
                                  'stable enough for an exact-match replay comparison')
            t_sig=_sig(real_target_receipts[-1]); b_sig=_sig(real_baseline_receipts[-1])
            if t_sig==b_sig:
                raise ValueError('target and baseline gateway receipts are identical -- no demonstrated difference from a control; '
                                  'a page that responds identically either way cannot be confirmed this way')
    sealed=dict(record)
    # These fields belong to the gateway. Agent JSON cannot enroll a request
    # profile, substitute a captured receipt, or supply an impact proof.
    for key in ('gateway_verified_impact','_gateway_captured_target_receipts',
                '_gateway_captured_baseline_receipts','_gateway_captured_independent_receipts'):
        sealed.pop(key,None)
    if real_target_receipts is not None:
        sealed['_gateway_captured_target_receipts']=real_target_receipts
        if real_baseline_receipts is not None:
            sealed['_gateway_captured_baseline_receipts']=real_baseline_receipts
    evid=evidence_add(db,out,eid,json.dumps(sealed,ensure_ascii=False,sort_keys=True).encode(),task_id=task_id,lease_token=lease_token)
    fid=finding(db,eid,task_id,family,record['target'],record['title'],evid)
    db.execute('INSERT INTO test_runs(id,task_id,verdict,baseline_json,observations_json,evidence_id) VALUES(?,?,?,?,?,?)', (uuid.uuid4().hex,task_id,record['verdict'],json.dumps(record['baseline']),json.dumps(record['observations']),evid))
    # Fill structured report fields without destroying previous populated metadata.
    db.execute('''UPDATE findings SET severity=COALESCE(severity,?), cwe=COALESCE(cwe,?),
        impact=COALESCE(impact,?), reproduction_steps=COALESCE(reproduction_steps,?),
        affected_parameter=COALESCE(affected_parameter,?), http_method=COALESCE(http_method,?),
        root_cause=COALESCE(root_cause,?) WHERE id=?''',
        (record.get('severity'),record.get('cwe'),record.get('impact'),record.get('reproduction'),
         record.get('affected_parameter'),record.get('method'),record.get('root_cause'),fid))
    if record['verdict']=='confirmed':
        db.execute('UPDATE findings SET evidence_id=? WHERE id=?',(evid,fid))
        current=db.execute('SELECT status FROM findings WHERE id=?',(fid,)).fetchone()['status']
        if current=='candidate':transition(db,fid,'specialist_validated','specialist provided reproducible comparative observations')
    if record['verdict'] == 'confirmed':
        # Central, durable Specialist -> PoC handoff. Every family is recorded;
        # only a validated owned canary may launch automated positive checks.
        # The queue is idempotent and uses this same SQLite transaction.
        from . import poc_queue
        poc_queue.enqueue(db, out, eid, entry)
    require_task_fence(db,task_id,lease_token)
    audit(db,'specialist_submission',eid,{'id':fid,'verdict':record['verdict']})
    return fid


def independent_verify(db,out,eid,entry,fid,record,lease_token=None):
    """Receive a separate verification execution record; never copy specialist verdict."""
    finding_row=db.execute('SELECT * FROM findings WHERE id=? AND engagement_id=?',(fid,eid)).fetchone()
    if not finding_row or finding_row['status']!='specialist_validated':raise ValueError('requires specialist_validated finding')
    validate_record(record)
    from .poc_queue import require_fence
    require_fence(db,fid,lease_token)
    if record['target']!=finding_row['target'] or family_for(record['family'])!=finding_row['family']:
        raise ValueError('independent verification must match original target/family')
    require_target(entry,record['target'])
    registered=db.execute('SELECT scope_hash FROM engagements WHERE id=?',(eid,)).fetchone()
    original=db.execute('SELECT scope_hash FROM tasks WHERE task_id=?',(finding_row['task_id'],)).fetchone()
    from .store import digest
    if not registered or registered['scope_hash']!=digest(entry) or not original or original['scope_hash']!=registered['scope_hash']:
        raise ValueError('verification belongs to superseded authorization')
    independent_receipts=None
    if record['verdict'] in ('confirmed','not_reproduced'):
        independent_receipts=require_gateway_observations(db,eid,'independent',fid,record['target'],record,lease_token=lease_token)
    source=db.execute('SELECT evidence_id FROM findings WHERE id=?',(fid,)).fetchone()['evidence_id']
    if not record.get('independent_operator') or not record.get('execution_id') or not record.get('performed_by'):
        raise ValueError('independent operator, performed_by and new execution id required')
    if record['independent_operator']!=record['performed_by']:
        raise ValueError('verification operator must match the actual performed_by identity')
    old_evidence=db.execute('SELECT relative_path FROM evidence WHERE id=?',(source,)).fetchone()
    if old_evidence is None:raise ValueError('primary evidence missing')
    first=json.loads((Path(out)/old_evidence['relative_path']).read_bytes())
    if first.get('execution_id')==record['execution_id']:
        raise ValueError('verification requires a different execution id')
    if first.get('performed_by')==record['independent_operator']:
        raise ValueError('verifier must differ from primary tester')
    impact_proof=None
    canary_tier=False
    transition_reason=None
    if record['verdict']=='not_reproduced':
        # A canary negative control proves denial of a DIFFERENT, owned asset;
        # it says nothing about whether the originally reported behavior is
        # gone. Only the replay validator -- re-fetching the exact reported
        # URL and objectively observing a different signature -- can support
        # a negative result; otherwise retain the lead for review rather than
        # falsely dismissing a possible finding.
        from .impact_checks import preflight_replay, independently_verify_replay, require_get_receipts
        require_get_receipts(independent_receipts)
        ok,reason=preflight_replay(db,out,entry,record['target'],fid)
        if not ok:
            raise ValueError('not_reproduced requires a supported objective negative-control validator; use inconclusive ('+reason+')')
        impact_proof=independently_verify_replay(db,out,entry,record['target'],fid,expect_match=False,
                                               claim_guard=lambda:require_fence(db,fid,lease_token))
        transition_reason='independent gateway replay no longer reproduced the originally recorded HTTP signature'
    if record['verdict']=='confirmed':
        from .impact_checks import preflight_canary, independently_verify_canary, preflight_replay, independently_verify_replay
        canary_ok,_=preflight_canary(entry,finding_row['family'],record['target'])
        if canary_ok:
            impact_proof=independently_verify_canary(db,entry,finding_row['family'],record['target'],
                                                   claim_guard=lambda:require_fence(db,fid,lease_token))
            # Independently check the gateway's actual request-profile receipts
            # before persisting proof or selecting the stronger verification tier.
            from .probe import require_unauthenticated_receipt
            require_unauthenticated_receipt(impact_proof.get('observed_response'),record['target'])
            require_unauthenticated_receipt(impact_proof.get('control_response'),entry['impact_validation_profiles'][record['target']]['control_url'])
            canary_tier=True
            transition_reason='gateway reproduced a scoped, disposable protected canary and control denial'
        else:
            from .impact_checks import require_get_receipts
            require_get_receipts(independent_receipts)
            replay_ok,replay_reason=preflight_replay(db,out,entry,record['target'],fid)
            if not replay_ok:
                raise ValueError('no supported impact validator for this finding: '+replay_reason)
            impact_proof=independently_verify_replay(db,out,entry,record['target'],fid,expect_match=True,
                                                   claim_guard=lambda:require_fence(db,fid,lease_token))
            transition_reason='independent gateway replay reproduced the specialist-recorded HTTP signature (not an owned-canary proof)'
    # Canary/replay network checks can run longer than a lease. Fence AGAIN
    # after external execution and before inserting the verified result.
    require_fence(db,fid,lease_token)
    sealed=dict(record)
    for key in ('gateway_verified_impact','_gateway_captured_target_receipts',
                '_gateway_captured_baseline_receipts','_gateway_captured_independent_receipts'):
        sealed.pop(key,None)
    if independent_receipts is not None:sealed['_gateway_captured_independent_receipts']=independent_receipts
    if impact_proof is not None:sealed['gateway_verified_impact']=impact_proof
    evidence_id=evidence_add(db,out,eid,json.dumps(sealed,ensure_ascii=False,sort_keys=True).encode())
    if evidence_id == source: raise ValueError('identical evidence is not independent reproduction')
    already=db.execute('SELECT id FROM verification_runs WHERE finding_id=? AND evidence_id=?',(fid,evidence_id)).fetchone()
    if already:raise ValueError('verification already submitted')
    db.execute('INSERT INTO verification_runs(id,finding_id,verdict,evidence_id,reason) VALUES(?,?,?,?,?)',(uuid.uuid4().hex,fid,record['verdict'],evidence_id,record.get('reproduction','independent review')))
    if record['verdict']=='confirmed':
        # Owned canary remains the only path to poc_verified. Generic HTTP replay
        # is objective but weaker (a reproduced signature, not demonstrated
        # impact), so it gets its own reviewable status.
        transition(db,fid,'poc_verified' if canary_tier else 'replay_stable',transition_reason)
    else:transition(db,fid,'not_reproduced' if record['verdict']=='not_reproduced' else ('blocked' if record['verdict']=='blocked' else 'inconclusive'), transition_reason or ('independent verification '+record['verdict']))
    audit(db,'independent_reproduction',eid,{'finding_id':fid,'verdict':record['verdict']})
    return record['verdict']


def review(db,eid,fid,decision,reviewer,note):
    if decision not in ('approved','rejected'):raise ValueError('invalid decision')
    # Validate every human-supplied field BEFORE any state transition. A malformed
    # reviewer/note (e.g. reviewer: 123 from the dashboard) must leave the finding
    # untouched, not strand it in manual_review.
    if not isinstance(reviewer,str) or not reviewer.strip():raise ValueError('reviewer required')
    if not isinstance(note,str) or not note.strip():raise ValueError('note required')
    row=db.execute('SELECT status FROM findings WHERE id=? AND engagement_id=?',(fid,eid)).fetchone()
    if not row:raise KeyError(fid)
    # poc_verified findings have gateway-reproduced owned-canary impact;
    # replay_stable findings have weaker but still independently observed HTTP replay.
    # specialist_validated findings can ALSO reach manual_review, but ONLY when
    # independent verification was actually attempted and concluded without a
    # result (poc_dispatch_jobs.status in unsupported/error/blocked/inconclusive)
    # -- never merely because the finding happens to still be at that status,
    # which could just as easily mean verification is still pending/running
    # and simply hasn't produced a result yet. Approving on "nothing has run
    # yet" would make the whole independent-verification pipeline optional.
    if row['status']=='poc_verified':
        transition(db,fid,'manual_review','queued for human review')
    elif row['status']=='specialist_validated':
        job=db.execute('SELECT status FROM poc_dispatch_jobs WHERE finding_id=?',(fid,)).fetchone()
        concluded_without_result=('unsupported','error','blocked','inconclusive')
        if not job or job['status'] not in concluded_without_result:
            raise ValueError('cannot move to manual review: independent verification has not concluded '
                              "without a result for this finding yet (poc_dispatch_jobs status="
                              +(job['status'] if job else 'missing')+'); run/await dispatch-poc first')
        transition(db,fid,'manual_review','queued for human review (independent verification concluded '+job['status']+' for this finding)')
    elif row['status'] in ('blocked','inconclusive','error'):
        # An independent check that ended without a result is still a real
        # outcome; a human may review it instead of discarding the finding.
        transition(db,fid,'manual_review','queued for human review after independent verification '+row['status'])
    elif row['status']=='replay_stable':
        transition(db,fid,'manual_review','queued for human review (replay-stable evidence, weaker than owned-canary proof)')
    transition(db,fid,decision,'manual review by '+reviewer)
    db.execute('INSERT INTO reviews(id,finding_id,reviewer,decision,note) VALUES(?,?,?,?,?)',(uuid.uuid4().hex,fid,reviewer,decision,note))
    if decision=='approved':
        item=db.execute('SELECT family,root_cause,title FROM findings WHERE id=?',(fid,)).fetchone()
        # Only after independent verification and human approval can a pattern
        # become reusable knowledge; it is not automatically re-confirmed later.
        db.execute('INSERT OR IGNORE INTO knowledge_entries(id,family,root_cause,summary,source_finding_id) VALUES(?,?,?,?,?)',(fid,item['family'],item['root_cause'] or item['title'],item['title'],fid))
        # Durable local reporting handoff in the SAME human-review transaction.
        # Rendering happens only after commit, so generation failure cannot undo
        # or conceal a successful approval. Rejected/failed reviews never queue.
        from .report_jobs import enqueue
        return enqueue(db,fid,eid)
