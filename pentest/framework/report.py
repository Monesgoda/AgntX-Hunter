"""Deterministic report assembly for an approved finding.

This module renders the FACTS of a report -- title, severity, target,
reproduction steps, evidence references, review trail -- purely from what is
already stored in SQLite and the evidence store. It never calls a model and
never invents a sentence; every field below is either a direct column value
or absent. An agent may add narrative polish around this skeleton later, but
must not change any fact in it (see offsec-v4-reporting-agent.md).
"""
from .response_redaction import redact_response
from .dashboard import _sealed_evidence, _verification_state


def redact_evidence(value):
    """Never call a clipped field a complete report; keep global redaction strict."""
    if isinstance(value,str) and len(value)>=20_000:
        raise ValueError('report_field_exceeds_size_limit (20000 characters); no complete report generated')
    masked=redact_response(value)
    if isinstance(masked,str) and len(masked)>=20_000:
        raise ValueError('redacted_report_field_exceeds_size_limit (20000 characters); no complete report generated')
    return masked


def _read_evidence(root, db, evidence_id, engagement_id=None):
    if not evidence_id:
        return None
    if engagement_id is None:
        row = db.execute('SELECT engagement_id FROM evidence WHERE id=?', (evidence_id,)).fetchone()
        if not row:return None
        engagement_id=row['engagement_id']
    return _sealed_evidence(db,root,evidence_id,engagement_id)


def gather(db, root, eid, fid):
    """Pure read: collect every stored fact about an approved finding.

    Raises ValueError if the finding does not exist, is not in this
    engagement, or has not reached 'approved'. Approval is a separate human
    decision; an approved finding may have a successful independent validator
    or a concluded blocked/inconclusive/unsupported attempt. The rendered
    report must distinguish those cases and never equate an attempted run
    with successful independent reproduction.
    """
    finding = db.execute(
        'SELECT * FROM findings WHERE id=? AND engagement_id=?', (fid, eid)).fetchone()
    if not finding:
        raise ValueError('finding not found in this engagement')
    if finding['status'] != 'approved':
        raise ValueError("report can only be assembled for an 'approved' finding, not '"
                          + finding['status'] + "'")

    reviews = db.execute(
        'SELECT reviewer,decision,note,created_at FROM reviews WHERE finding_id=? ORDER BY created_at,rowid',
        (fid,)).fetchall()
    verification_runs = db.execute(
        'SELECT verdict,evidence_id,reason,created_at FROM verification_runs WHERE finding_id=? ORDER BY created_at,rowid',
        (fid,)).fetchall()
    test_run = db.execute(
        'SELECT verdict,baseline_json,observations_json FROM test_runs WHERE task_id=? ORDER BY created_at DESC, rowid DESC LIMIT 1',
        (finding['task_id'],)).fetchone() if finding['task_id'] else None

    specialist_record = _read_evidence(root, db, finding['evidence_id'],eid)

    verification_evidence = None
    impact_proof = None
    if verification_runs:
        last_run = verification_runs[-1]
        verification_evidence = _read_evidence(root, db, last_run['evidence_id'],eid)
        if verification_evidence:
            impact_proof = verification_evidence.get('gateway_verified_impact')

    return {
        'finding': dict(finding),
        'reviews': [dict(r) for r in reviews],
        'verification_runs': [dict(r) for r in verification_runs],
        'test_run': dict(test_run) if test_run else None,
        'specialist_record': specialist_record,
        'verification_evidence': verification_evidence,
        'impact_proof': impact_proof,
        'verification_state': _verification_state(db,root,dict(finding),[dict(r) for r in verification_runs]),
    }


def render_markdown(facts):
    """Render the gathered facts as a Markdown skeleton. Every section is
    either a stored fact, verbatim, or an explicit '(not recorded)' --
    never a filled-in guess."""
    f = facts['finding']

    def line(label, value):
        shown = value if value not in (None, '') else '(not recorded)'
        return '**' + label + ':** ' + redact_evidence(str(shown))

    proof=facts['impact_proof'] if isinstance(facts.get('impact_proof'),dict) else {}
    validator = proof.get('validator', '(not recorded)')
    tier = ('Owned-canary impact proof' if validator=='public_protected_test_canary_v1'
            else 'Independent replay stability (weaker than owned canary; not proof of impact)'
            if validator=='independent_replay_v1' else '(not recorded)')
    reproduced = proof.get('impact', '(not recorded)')

    approval = facts['reviews'][-1] if facts['reviews'] else None
    approval_line = (
        f"Human decision recorded via the local Dashboard on {approval['created_at']}: {approval['note']}"
        if approval else '(no review on record -- this should not happen for an approved finding)')

    gw_ids = []
    if facts['specialist_record']:
        gw_ids = facts['specialist_record'].get('gateway_observation_ids') or []
        if not isinstance(gw_ids,list):gw_ids=[]
        gw_ids=[redact_evidence(str(value)) for value in gw_ids]

    latest_verification = facts['verification_runs'][-1] if facts['verification_runs'] else None
    accepted_validators = {'public_protected_test_canary_v1', 'independent_replay_v1'}
    was_independently_verified = bool(
        latest_verification
        and latest_verification.get('verdict') == 'confirmed'
        and isinstance(facts.get('impact_proof'), dict)
        and facts['impact_proof'].get('validator') in accepted_validators
        and (facts.get('verification_state',{}).get('independently_verified') is True
             or facts.get('verification_state',{}).get('replay_stable') is True)
    )
    verification_attempted_without_confirmation = bool(facts['verification_runs']) and not was_independently_verified
    latest_verdict = latest_verification.get('verdict') if latest_verification else None

    out = []
    out.append(f"# {redact_evidence(f['title'])}")
    out.append('')
    if was_independently_verified:
        out.append('> The gateway-verification fields below (Validator, Result, observation IDs) were')
        out.append('> independently reproduced by the framework\'s own gateway fetch, never taken on the')
        out.append('> specialist\'s word. Every OTHER field (root cause, impact, severity, CWE, reproduction')
        out.append('> steps) is the specialist\'s own assertion, stored as given and never independently')
        out.append('> fact-checked for accuracy -- only the HTTP-level reproduction was. Review all of it')
        out.append('> before submitting to any program. Secret-looking values have been redacted below;')
        out.append('> re-check the original evidence yourself before sending this anywhere.')
    else:
        if verification_attempted_without_confirmation and latest_verdict == 'confirmed':
            out.append('> ⚠ INDEPENDENT VERIFICATION RECORD INVALID. The latest run says `confirmed`,')
            out.append('> but it has no accepted gateway impact proof; the report therefore does not treat it as verified.')
        elif verification_attempted_without_confirmation:
            out.append('> ⚠ INDEPENDENT VERIFICATION DID NOT CONFIRM IMPACT. A verification run was recorded,')
            out.append('> but its latest verdict was ' + redact_evidence(str(latest_verdict)) + ' and no accepted gateway impact proof was stored.')
        else:
            out.append('> ⚠ NOT INDEPENDENTLY VERIFIED. No successful automatic validator is recorded for this family/target.')
        out.append('> A human reviewer approved this from the specialist evidence and the recorded review context.')
        out.append('> EVERY field below, including whether this is reproducible at all, remains specialist-asserted')
        out.append('> unless explicitly identified as gateway evidence. Verify it yourself before submitting to any')
        out.append('> program. Secret-looking values have been redacted below; re-check original evidence.')
    out.append('')
    out.append('## Summary')
    out.append(line('Vulnerability class (family)', f['family']))
    out.append(line('Affected target', redact_evidence(f['target'])))
    out.append(line('Affected parameter', f.get('affected_parameter')))
    out.append(line('HTTP method', f.get('http_method')))
    out.append(line('CWE', f.get('cwe')))
    out.append(line('Severity (as recorded by the specialist, not independently assessed)', f.get('severity')))
    out.append('')
    out.append('## Root cause (specialist-asserted)')
    out.append(redact_evidence(f.get('root_cause')) or '(not recorded)')
    out.append('')
    out.append('## Impact (specialist-asserted)')
    out.append(redact_evidence(f.get('impact')) or '(not recorded)')
    out.append('')
    out.append('## Steps to reproduce (specialist-asserted)')
    out.append(redact_evidence(f.get('reproduction_steps')) or '(not recorded)')
    out.append('')
    out.append('## Independent verification')
    if was_independently_verified:
        out.append(line('Verification tier', tier))
        out.append(line('Validator', validator))
        out.append(line('Result', reproduced))
        out.append(f"Gateway-fenced observation IDs (specialist stage): {', '.join(gw_ids) or '(none recorded)'}")
    else:
        if verification_attempted_without_confirmation and latest_verdict == 'confirmed':
            out.append('**NOT independently verified** -- the latest verification record claims `confirmed` '
                        'but contains no accepted gateway impact proof and is therefore invalid. '
                        'See the human review note below for the reviewer\'s own reasoning.')
        elif verification_attempted_without_confirmation:
            out.append('**NOT independently verified** -- a verification attempt was recorded with latest '
                         f"verdict `{redact_evidence(str(latest_verdict))}`, but it did not produce accepted gateway impact proof. "
                        'See the human review note below for the reviewer\'s own reasoning.')
        else:
            out.append('**NOT independently verified** -- no successful automatic validator (owned canary or '
                        'independent replay) is recorded for this family/target; see the human review note below '
                        'for the reviewer\'s own reasoning.')
    out.append('')
    out.append('## Human review')
    out.append(redact_evidence(approval_line))
    out.append('')
    out.append('## Evidence references')
    out.append(f"Specialist evidence id: {redact_evidence(str(f.get('evidence_id') or '(none)'))}")
    for run in facts['verification_runs']:
        out.append(redact_evidence(f"Verification run: verdict={run['verdict']}, evidence_id={run['evidence_id']}, "
                    f"recorded {run['created_at']}"))
    out.append('')
    out.append('## Timeline')
    out.append(line('Finding created', f.get('created_at')))
    out.append(line('Last updated', f.get('updated_at')))
    out.append('')
    out.append('---')
    out.append('*This section intentionally left for the reporter to add program-specific framing, *')
    out.append('*disclosure-policy language, or anything else that depends on the destination program. *')
    out.append('*Nothing here was removed or restricted by the framework -- add what your program needs.*')
    return '\n'.join(out) + '\n'
