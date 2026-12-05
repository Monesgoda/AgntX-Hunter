"""Durable, deterministic local reporting gateway; no models or target requests.

Approval and enqueue share the caller's transaction. Workers claim only queued
rows, render outside write transactions, and publish under the same claim and
approval snapshot. Running rows are never reclaimed, including after restart.
"""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import re
import sqlite3
import tempfile
import threading
import uuid

from . import store
from .response_redaction import redact_response

MAX_EVIDENCE_BYTES = 2_000_000
MAX_MARKDOWN_BYTES = 1_000_000
POLL_SECONDS = 0.5
BATCH_SIZE = 16
SCHEMA = '''CREATE TABLE IF NOT EXISTS report_jobs(
    finding_id TEXT PRIMARY KEY REFERENCES findings(id),
    engagement_id TEXT NOT NULL, approval_id TEXT NOT NULL,
    snapshot_sha256 TEXT NOT NULL,
    status TEXT NOT NULL CHECK(status IN ('queued','running','ready','error')),
    markdown TEXT, markdown_sha256 TEXT, verification_tier TEXT, error TEXT,
    attempt INTEGER NOT NULL DEFAULT 0, owner_id TEXT,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    started_at TEXT, completed_at TEXT)'''


def finding_id(value):
    if not isinstance(value, str) or not re.fullmatch(r'[a-fA-F0-9]{32}', value):
        raise ValueError('invalid_finding_id')
    return value


def connect(path, *, readonly=False):
    """Open an existing database only; never create an empty runtime store."""
    mode = 'ro' if readonly else 'rw'
    db = sqlite3.connect(Path(path).resolve().as_uri() + '?mode=' + mode,
                         uri=True, timeout=2, factory=store.ManagedConnection)
    db.row_factory = sqlite3.Row
    db.execute('PRAGMA foreign_keys=ON')
    db.execute('PRAGMA busy_timeout=2000')
    return db


def ensure(db):
    # Do not use executescript: it would commit a pending human review. This is
    # deliberately independent of store.init and its unrelated migrations.
    db.execute(SCHEMA)


def _has_jobs(db):
    return db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='report_jobs'").fetchone() is not None


def _snapshot(db, fid, eid=None):
    row = db.execute('SELECT * FROM findings WHERE id=?', (finding_id(fid),)).fetchone()
    if row is None or (eid is not None and row['engagement_id'] != eid):
        raise KeyError(fid)
    item = dict(row)
    if item['status'] != 'approved':
        raise ValueError('report_requires_approved_finding')
    reviews = [dict(r) for r in db.execute(
        'SELECT * FROM reviews WHERE finding_id=? ORDER BY created_at,rowid', (fid,))]
    if not reviews or reviews[-1]['decision'] != 'approved':
        raise ValueError('report_requires_recorded_human_approval')
    runs = [dict(r) for r in db.execute(
        'SELECT * FROM verification_runs WHERE finding_id=? ORDER BY created_at,rowid', (fid,))]
    test = db.execute('SELECT * FROM test_runs WHERE task_id=? ORDER BY created_at DESC,rowid DESC LIMIT 1',
                      (item['task_id'],)).fetchone() if item.get('task_id') else None
    test = dict(test) if test else None
    ids = [item.get('evidence_id')] + [r.get('evidence_id') for r in runs]
    if test:
        ids.append(test.get('evidence_id'))
    artifacts = []
    for evid in dict.fromkeys(value for value in ids if value):
        record = db.execute('SELECT * FROM evidence WHERE id=?', (evid,)).fetchone()
        artifacts.append(dict(record) if record else {'id': evid, 'missing': True})
    data = {'finding': item, 'reviews': reviews, 'verification_runs': runs,
            'test_run': test, 'evidence': artifacts}
    return data, store.digest(data)


def _check_artifacts(root, snapshot):
    root = Path(root).resolve()
    for record in snapshot['evidence']:
        if record.get('missing') or record.get('engagement_id') != snapshot['finding']['engagement_id']:
            raise ValueError('report_evidence_missing_or_mismatched')
        relative = record.get('relative_path')
        if not isinstance(relative, str) or Path(relative).is_absolute():
            raise ValueError('report_evidence_path_invalid')
        dest = (root / relative).resolve()
        if not dest.is_relative_to(root) or not dest.is_file():
            raise ValueError('report_evidence_unavailable_or_unsafe_path')
        with dest.open('rb') as stream:
            raw = stream.read(MAX_EVIDENCE_BYTES + 1)
        if len(raw) > MAX_EVIDENCE_BYTES:
            raise ValueError('report_evidence_exceeds_size_limit')
        if len(raw) != record['bytes'] or hashlib.sha256(raw).hexdigest() != record['sha256']:
            raise ValueError('report_evidence_integrity_failed')


def enqueue(db, fid, eid=None):
    """Queue/retry within the caller's transaction, without rendering or I/O.

    Only terminal errors can be retried. A retry cannot silently bind an old
    approval to changed facts/evidence; the original snapshot must still match.
    """
    finding_id(fid)
    # Acquire the writer lock before inspecting state, including for direct CLI
    # callers which did not BEGIN IMMEDIATE. No finding is actually updated.
    db.execute('UPDATE findings SET updated_at=updated_at WHERE id=? AND 0', (fid,))
    snapshot, signature = _snapshot(db, fid, eid)
    ensure(db)
    previous = db.execute('SELECT * FROM report_jobs WHERE finding_id=?', (fid,)).fetchone()
    if previous:
        if previous['snapshot_sha256'] != signature:
            raise ValueError('report_snapshot_changed; original approved report facts must be restored before retry')
        if previous['status'] != 'error':
            return {'finding_id': fid, 'status': previous['status']}
        db.execute('''UPDATE report_jobs SET status='queued',error=NULL,markdown=NULL,
            markdown_sha256=NULL,verification_tier=NULL,owner_id=NULL,started_at=NULL,
            completed_at=NULL,updated_at=CURRENT_TIMESTAMP WHERE finding_id=? AND status='error' ''', (fid,))
    else:
        db.execute('''INSERT INTO report_jobs(finding_id,engagement_id,approval_id,snapshot_sha256,status)
            VALUES(?,?,?,?, 'queued')''', (fid, snapshot['finding']['engagement_id'],
                                         snapshot['reviews'][-1]['id'], signature))
    store.audit(db, 'report_queued', snapshot['finding']['engagement_id'],
                {'finding_id': fid, 'retry': previous is not None})
    return {'finding_id': fid, 'status': 'queued'}


def queue(path, fid, eid=None, *, root=None):
    finding_id(fid)
    # GET cannot persist an integrity failure. An explicit generation request
    # may terminalize a damaged ready artifact before retrying it. Inspect files
    # outside the write transaction, and never rebind changed approval facts.
    damaged = None
    with connect(path, readonly=True) as db:
        db.execute('BEGIN')
        old = db.execute("SELECT * FROM report_jobs WHERE finding_id=? AND status='ready'", (fid,)).fetchone() if _has_jobs(db) else None
        if old:
            view = details(db, root or (Path(path).parent / 'output-v4'), fid)
            if view['status'] == 'error':
                damaged = (dict(old), view['error'])
    if damaged:
        old, error = damaged
        with connect(path) as db:
            db.execute('BEGIN IMMEDIATE')
            _, signature = _snapshot(db, fid, eid)
            if signature != old['snapshot_sha256']:
                raise ValueError('report_snapshot_changed; original approved report facts must be restored before retry')
            changed = db.execute('''UPDATE report_jobs SET status='error',error=?,markdown=NULL,
                markdown_sha256=NULL,verification_tier=NULL,updated_at=CURRENT_TIMESTAMP
                WHERE finding_id=? AND status='ready' AND attempt=? AND snapshot_sha256=?''',
                (error, fid, old['attempt'], signature))
            if changed.rowcount:
                store.audit(db, 'report_error', old['engagement_id'],
                            {'finding_id': fid, 'attempt': old['attempt'], 'error': error})
    with connect(path) as db:
        db.execute('BEGIN IMMEDIATE')
        return enqueue(db, fid, eid)


def _problem(exc):
    return redact_response(type(exc).__name__ + ': ' + str(exc))[:500]


def _claim(path, owner, fid=None):
    with connect(path) as db:
        db.execute('BEGIN IMMEDIATE')
        if not _has_jobs(db):
            return None
        sql = "SELECT * FROM report_jobs WHERE status='queued'"
        args = ()
        if fid is not None:
            sql += ' AND finding_id=?'
            args = (finding_id(fid),)
        row = db.execute(sql + ' ORDER BY created_at,finding_id LIMIT 1', args).fetchone()
        if row is None:
            return None
        db.execute('''UPDATE report_jobs SET status='running',attempt=attempt+1,owner_id=?,
            started_at=CURRENT_TIMESTAMP,updated_at=CURRENT_TIMESTAMP WHERE finding_id=? AND status='queued' ''',
                   (owner, row['finding_id']))
        job = dict(db.execute('SELECT * FROM report_jobs WHERE finding_id=?', (row['finding_id'],)).fetchone())
        store.audit(db, 'report_started', job['engagement_id'],
                    {'finding_id': job['finding_id'], 'attempt': job['attempt']})
        return job


def build(path, root, job):
    """Gather a coherent snapshot, then render after releasing the database."""
    from . import report
    with connect(path, readonly=True) as db:
        db.execute('BEGIN')
        snapshot, signature = _snapshot(db, job['finding_id'], job['engagement_id'])
        if signature != job['snapshot_sha256'] or snapshot['reviews'][-1]['id'] != job['approval_id']:
            raise ValueError('report_snapshot_changed; finding, approval or evidence metadata changed')
        _check_artifacts(root, snapshot)
        facts = report.gather(db, root, job['engagement_id'], job['finding_id'])
    markdown = report.render_markdown(facts)
    if not isinstance(markdown, str) or not markdown:
        raise ValueError('report_renderer_returned_no_markdown')
    if len(markdown.encode('utf-8')) > MAX_MARKDOWN_BYTES:
        raise ValueError('report_document_exceeds_size_limit (1000000 UTF-8 bytes); no complete report generated')
    _check_artifacts(root, snapshot)
    state = facts.get('verification_state') or {}
    tier = state.get('verification_tier') or 'unverified'
    return markdown, tier


def process_next(path, root, *, fid=None, owner=None):
    """Run at most one local job; errors are terminal until explicit queue()."""
    owner = owner or uuid.uuid4().hex
    job = _claim(path, owner, fid)
    if job is None:
        return False
    markdown = tier = problem = None
    try:
        markdown, tier = build(path, root, job)
    except Exception as exc:
        problem = _problem(exc)
    # No artifact I/O or rendering while holding this short write transaction.
    with connect(path) as db:
        db.execute('BEGIN IMMEDIATE')
        if problem is None:
            try:
                _, signature = _snapshot(db, job['finding_id'], job['engagement_id'])
                if signature != job['snapshot_sha256']:
                    raise ValueError('report_snapshot_changed during generation')
            except (ValueError, KeyError) as exc:
                problem = _problem(exc)
        status = 'error' if problem else 'ready'
        changed = db.execute('''UPDATE report_jobs SET status=?,markdown=?,markdown_sha256=?,
            verification_tier=?,error=?,owner_id=NULL,completed_at=CURRENT_TIMESTAMP,
            updated_at=CURRENT_TIMESTAMP WHERE finding_id=? AND status='running' AND owner_id=? AND attempt=?''',
            (status, markdown if not problem else None,
             hashlib.sha256(markdown.encode('utf-8')).hexdigest() if not problem else None,
             tier if not problem else None, problem, job['finding_id'], owner, job['attempt']))
        if changed.rowcount != 1:
            raise ValueError('report_worker_ownership_changed; result not published')
        store.audit(db, 'report_' + status, job['engagement_id'],
                    {'finding_id': job['finding_id'], 'attempt': job['attempt'], 'error': problem})
    return True


def details(db, root, fid):
    """Pure read; never expose a report after its approval/facts/artifacts change."""
    item = db.execute('SELECT * FROM findings WHERE id=?', (finding_id(fid),)).fetchone()
    if item is None:
        raise KeyError(fid)
    if item['status'] != 'approved':
        raise ValueError('report_requires_approved_finding')
    result = {'finding_id': fid, 'title': redact_response(item['title']),
              'status': 'not_generated', 'markdown': None, 'error': None,
              'verification_tier': None}
    job = db.execute('SELECT * FROM report_jobs WHERE finding_id=?', (fid,)).fetchone() if _has_jobs(db) else None
    if job is None:
        return result
    snapshot, signature = _snapshot(db, fid)
    result.update(status=job['status'], error=redact_response(job['error']),
                  verification_tier=job['verification_tier'])
    if job['status'] == 'running' and not result['error']:
        result['error'] = 'Local report generation is running. Interrupted workers require ownership reconciliation; they are never automatically retried.'
    if job['status'] != 'ready':
        return result
    try:
        if (signature != job['snapshot_sha256'] or snapshot['reviews'][-1]['id'] != job['approval_id']
                or item['engagement_id'] != job['engagement_id']):
            raise ValueError('report_snapshot_changed; stored report is unavailable')
        _check_artifacts(root, snapshot)
        text = job['markdown']
        if (not isinstance(text, str) or not text or len(text.encode('utf-8')) > MAX_MARKDOWN_BYTES
                or hashlib.sha256(text.encode('utf-8')).hexdigest() != job['markdown_sha256']):
            raise ValueError('report_markdown_integrity_failed')
        result['markdown'] = text
    except (OSError, ValueError, TypeError) as exc:
        result.update(status='error', markdown=None, error=_problem(exc), verification_tier=None)
    return result


def list_reports(db, root):
    """Approved V4 findings, including approvals made before the queue existed."""
    rows = []
    for row in db.execute("SELECT id,engagement_id,updated_at FROM findings WHERE status='approved' ORDER BY updated_at DESC,id LIMIT 1000").fetchall():
        try:
            report = details(db, root, row['id'])
        except ValueError as exc:
            item = db.execute('SELECT title FROM findings WHERE id=?', (row['id'],)).fetchone()
            report = {'finding_id': row['id'], 'title': redact_response(item['title']),
                      'status': 'error', 'error': _problem(exc), 'verification_tier': None}
        job = db.execute('SELECT updated_at FROM report_jobs WHERE finding_id=?', (row['id'],)).fetchone() if _has_jobs(db) else None
        rows.append({key: report.get(key) for key in ('finding_id', 'title', 'status', 'error', 'verification_tier')})
        rows[-1].update(engagement=redact_response(row['engagement_id']),
                        updated_at=job['updated_at'] if job else row['updated_at'])
    return rows


def export(path, root, fid):
    """Optional CLI export; engagement text is never a filesystem component."""
    with connect(path, readonly=True) as db:
        db.execute('BEGIN')
        report = details(db, root, fid)
    if report['status'] != 'ready':
        raise ValueError(report['error'] or 'report_not_ready: ' + report['status'])
    root = Path(root).resolve()
    directory = (root / 'reports').resolve()
    if not directory.is_relative_to(root):
        raise ValueError('report_output_path_invalid')
    directory.mkdir(parents=True, exist_ok=True)
    dest = directory / ('report-' + finding_id(fid) + '.md')
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(mode='wb', dir=directory, prefix='.report-', suffix='.tmp', delete=False) as stream:
            temporary = Path(stream.name)
            stream.write(report['markdown'].encode('utf-8'))
        os.replace(temporary, dest)
    finally:
        if temporary is not None and temporary.exists():
            temporary.unlink()
    return dest


class LocalReportWorker:
    """One server-owned thread, bounded batches, no automatic error retry."""
    def __init__(self, path, root):
        self.path, self.root = Path(path), Path(root)
        self.owner = uuid.uuid4().hex
        self.last_error = None
        self._stop = threading.Event()
        self._wake = threading.Event()
        self._thread = threading.Thread(target=self._run, name='local-report-worker', daemon=True)

    def start(self):
        self._thread.start()

    def wake(self):
        self._wake.set()

    def close(self):
        self._stop.set()
        self._wake.set()
        if self._thread.ident is not None:
            self._thread.join(timeout=5)

    def _run(self):
        prepared = False
        while not self._stop.is_set():
            try:
                if self.path.is_file():
                    if not prepared:
                        with connect(self.path) as db:
                            db.execute('BEGIN IMMEDIATE')
                            ensure(db)
                        prepared = True
                    for _ in range(BATCH_SIZE):
                        if self._stop.is_set() or not process_next(self.path, self.root, owner=self.owner):
                            break
                    self.last_error = None
            except Exception as exc:
                # An unpersistable completion remains running/ambiguous. Never
                # reclaim it or start another invocation for that finding.
                self.last_error = _problem(exc)
            self._wake.wait(POLL_SECONDS)
            self._wake.clear()
