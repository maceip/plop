"""Durable outpost jobs. Acceptance precedes side effects; results outlive contact."""
from __future__ import annotations
import base64
import json
import os
import sqlite3
import threading
import time
from pathlib import Path
from runtime_agent_server import BoundedArtifactWriter, NetworkDiscovery, RemoteExecutor
from runtime_channel import request_digest


class JobError(RuntimeError):
    pass


class RunningJob:
    def __init__(self, owner: "RemoteJobs", message: dict):
        self.owner = owner
        self.operation_id = message['operation_id']
        self.request_digest = message['request_digest']
        self.request = message['request']
        self.cancel = threading.Event()
        self.done = threading.Event()
        self.process = None
        self.thread = threading.Thread(target=self.run, daemon=True)

    def start(self):
        self.owner._dispatched(self.operation_id)
        self.thread.start()

    def run(self):
        try:
            if self.request['operation'] == 'exec':
                result = RemoteExecutor.execute(self.request, cancel=self.cancel.is_set,
                                               process_sink=self._child)
                # Keep the terminal result self-contained: exit_code is part of
                # the durable payload as well as the indexed SQL column.
                code = result.get('exit_code')
                ok = result.get('ok', False)
            elif self.request['operation'] == 'transfer-in':
                code = 0
                ok = True
                result = BoundedArtifactWriter.install_bytes(
                    self.request['local_path'], base64.b64decode(self.request['content_base64'], validate=True),
                    digest=self.request['sha256'], overwrite=self.request.get('overwrite', False),
                    mode=self.request.get('mode', 0o600))
                result['ok'] = True
            elif self.request['operation'] == 'discover':
                code = 0
                ok = True
                result = NetworkDiscovery.discover(
                    self.request, self.request.get('discovery', {}))
                result['ok'] = True
            else:
                raise JobError('unsupported job operation')
        except Exception as exc:
            code = None
            ok = False
            result = {'error': str(exc)[:1024], 'cancel_requested': self.cancel.is_set()}
        record = {'protocol': 'sapper-c2/1', 'type': 'RESULT', 'request_digest': self.request_digest,
                  'operation_id': self.operation_id, 'result_ref': 'obs_' + os.urandom(12).hex(),
                  'ok': ok, **result}
        self.owner.finish(self, record, code)
        self.done.set()

    def _child(self, process):
        self.process = process
        if self.cancel.is_set():
            RemoteExecutor.terminate(process)

    def request_cancel(self):
        self.cancel.set()
        if self.process and self.process.poll() is None:
            RemoteExecutor.terminate(self.process)
        return 'cancel_requested'


class RemoteJobs:
    """The outpost-side durable job ledger survives service and core loss."""
    def __init__(self, path):
        path = Path(path) if path else None
        self.mutex = threading.RLock()
        self.root = path
        if path:
            path.parent.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(str(path) if path else ':memory:', check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        self.db.execute('PRAGMA foreign_keys=ON')
        if path:
            path.chmod(0o600)
        self.db.execute('''CREATE TABLE IF NOT EXISTS jobs(
            operation_id TEXT PRIMARY KEY, request_digest TEXT NOT NULL,
            request_json TEXT NOT NULL, kind TEXT NOT NULL,
            state TEXT NOT NULL, result_json TEXT,
            exit_code INTEGER, created_at REAL NOT NULL,
            completed_at REAL,
            interrupted INTEGER NOT NULL DEFAULT 0)''')
        self.db.execute('''CREATE TABLE IF NOT EXISTS policy(singleton INTEGER PRIMARY KEY,
            next_wake REAL NOT NULL DEFAULT 0, last_contact_profile TEXT,
            last_authenticated_at REAL, attempts_window_started REAL,
            attempts_used INTEGER NOT NULL DEFAULT 0,
            config_revision INTEGER NOT NULL DEFAULT 0,
            config_json TEXT)''')
        columns = {row[1] for row in self.db.execute('PRAGMA table_info(policy)')}
        if 'config_revision' not in columns:
            self.db.execute('ALTER TABLE policy ADD COLUMN config_revision INTEGER NOT NULL DEFAULT 0')
        if 'config_json' not in columns:
            self.db.execute('ALTER TABLE policy ADD COLUMN config_json TEXT')
        self.db.execute('INSERT OR IGNORE INTO policy(singleton, next_wake, attempts_used) VALUES(1, 0, 0)')
        self.db.commit()
        self.running = {}
        self.reconcile_unfinished()

    def reconcile_unfinished(self):
        for operation in self.pending():
            if operation['state'] in ('accepted', 'dispatched'):
                self.db.execute('UPDATE jobs SET interrupted=1 WHERE operation_id=?', (operation['operation_id'],))
        self.db.commit()

    def get(self, operation_id):
        with self.mutex:
            record = self.db.execute('SELECT * FROM jobs WHERE operation_id=?', (operation_id,)).fetchone()
            return dict(record) if record else None

    def accept(self, message):
        operation_id = message.get('operation_id', '')
        request = message.get('request')
        if not isinstance(operation_id, str) or not operation_id.startswith('op_') or len(operation_id) > 64:
            raise JobError('bounded original operation ID required')
        if request_digest(request) != message.get('request_digest'):
            raise JobError('request content is not the declared operation')
        if not isinstance(request, dict) or request.get('operation') not in (
                'exec', 'transfer-in', 'relay', 'discover'):
            raise JobError('only narrow exec/transfer/relay/discover operation capabilities are authorized')
        with self.mutex:
            found = self.db.execute('SELECT request_digest,state FROM jobs WHERE operation_id=?', (operation_id,)).fetchone()
            if found:
                if not __import__('hmac').compare_digest(message['request_digest'], found['request_digest']):
                    raise JobError('operation ID conflicts with an already accepted request')
                return False
            self.db.execute('INSERT INTO jobs(operation_id,request_digest,request_json,kind,state,created_at) '
                            'VALUES(?, ?, ?, ?, ?, ?)',
                            (operation_id, message['request_digest'], json.dumps(request, sort_keys=True),
                             message['type'], 'accepted', time.time()))
            self.db.commit()
            return True

    def record_result(self, operation_id, request_digest_value, result):
        """Persist a terminal result for already accepted work."""
        with self.mutex:
            found = self.db.execute('SELECT request_digest FROM jobs WHERE operation_id=?',
                                    (operation_id,)).fetchone()
            if found is None:
                raise JobError('unknown original operation')
            if found['request_digest'] != request_digest_value:
                raise JobError('request digest mismatch')
            self.db.execute('UPDATE jobs SET result_json=?, completed_at=?, state=? WHERE operation_id=?',
                            (json.dumps(result, sort_keys=True), time.time(), 'result', operation_id))
            self.db.commit()
            self.running.pop(operation_id, None)

    def _dispatched(self, operation_id):
        with self.mutex:
            self.db.execute("UPDATE jobs SET state='dispatched' WHERE operation_id=? AND state='accepted'", (operation_id,))
            self.db.commit()

    def offer(self, message, *, wait_seconds=10):
        operation_id = message['operation_id']
        created = self.accept(message)
        record = self.get(operation_id)
        if record['state'] == 'result':
            return self.query(operation_id, message['request_digest'], wait_seconds=wait_seconds)
        with self.mutex:
            active = self.running.get(operation_id)
        if active is None:
            if record['state'] == 'dispatched':
                # The process restarted after dispatch. The side effect may or
                # may not have happened; report it as unresolved rather than
                # blindly executing it again.
                return self.query(operation_id, message['request_digest'],
                                  wait_seconds=wait_seconds)
            # Acceptance is committed before dispatch.  Only accepted work may
            # start here; an already dispatched result is queried above.
            job = RunningJob(self, message)
            with self.mutex:
                self.running[operation_id] = job
                job.start()
        return self.query(operation_id, message['request_digest'], wait_seconds=wait_seconds)

    def query(self, operation_id, request_digest=None, *, wait_seconds=0):
        found = self.get(operation_id)
        if not found:
            raise JobError('unknown original operation')
        if request_digest and request_digest != found['request_digest']:
            raise JobError('request digest mismatch')
        with self.mutex:
            active = self.running.get(operation_id)
        if active:
            active.done.wait(wait_seconds)
        found = self.get(operation_id)
        if found['state'] == 'result':
            result = json.loads(found['result_json'])
            return result
        return {'protocol': 'sapper-c2/1', 'type': 'OPEN_ACK', 'operation_id': operation_id,
                'request_digest': found['request_digest'], 'state': 'dispatched' if active else found['state'],
                'unresolved': bool(found['interrupted'])}

    def finish(self, operation, result, exit_code):
        with self.mutex:
            self.db.execute('UPDATE jobs SET result_json=?, exit_code=?, completed_at=?, state=? WHERE operation_id=?',
                            (json.dumps(result, sort_keys=True), exit_code, time.time(), 'result', operation.operation_id))
            self.db.commit()
            self.running.pop(operation.operation_id, None)

    def cancel(self, operation_id, *, wait_seconds=5):
        """Cancel accepted work or request process termination.

        Accepted-but-not-dispatched work is terminal and side-effect free.
        Dispatched work is terminated through its owned process group and the
        resulting terminal record is returned.  No new execution is started.
        """
        record = self.get(operation_id)
        if not record:
            return {'protocol': 'sapper-c2/1', 'type': 'RESULT',
                    'operation_id': operation_id,
                    'disposition': 'unknown_not_dispatched'}
        operation = self.running.get(operation_id)
        if operation:
            disposition = operation.request_cancel()
            # The worker thread persists the terminal result.  Wait briefly
            # for it so cancellation is observable, but do not re-execute.
            operation.done.wait(wait_seconds)
            result = self.query(operation_id, record['request_digest'])
            if result.get('type') == 'RESULT':
                result['disposition'] = disposition
                self.record_result(operation_id, record['request_digest'], result)
            else:
                result['disposition'] = disposition
            return result
        if record['state'] == 'result':
            result = json.loads(record['result_json'])
            result.setdefault('disposition', 'completed_before_cancel')
            return result
        if record['state'] == 'accepted':
            result = {
                'protocol': 'sapper-c2/1', 'type': 'RESULT',
                'request_digest': record['request_digest'],
                'operation_id': operation_id,
                'result_ref': 'obs_' + os.urandom(12).hex(),
                'ok': True, 'cancelled': True,
                'disposition': 'canceled_before_dispatch',
            }
            self.db.execute(
                'UPDATE jobs SET result_json=?, completed_at=?, state=? '
                'WHERE operation_id=?',
                (json.dumps(result, sort_keys=True), time.time(),
                 'result', operation_id))
            self.db.commit()
            return result
        return {'protocol': 'sapper-c2/1', 'type': 'OPEN_ACK',
                'operation_id': operation_id,
                'request_digest': record['request_digest'],
                'state': record['state'],
                'disposition': 'cancellation_persisted_operator_requested'}

    def pending(self):
        with self.mutex:
            return [dict(row) for row in self.db.execute(
                'SELECT operation_id,request_digest,kind,state,created_at,completed_at,exit_code,interrupted FROM jobs ORDER BY created_at DESC LIMIT 256').fetchall()]

    def schedule(self):
        row = self.db.execute('SELECT * FROM policy WHERE singleton=1').fetchone()
        return dict(row)

    def config_revision(self):
        return int(self.schedule().get('config_revision') or 0)

    def stored_config(self):
        raw = self.schedule().get('config_json')
        if not raw:
            return None
        try:
            value = json.loads(raw)
        except ValueError:
            raise JobError('stored configuration is corrupt')
        if not isinstance(value, dict):
            raise JobError('stored configuration must be an object')
        return value

    def store_config(self, revision, config):
        if type(revision) is not int or revision < 1:
            raise JobError('configuration revision must be positive')
        if not isinstance(config, dict):
            raise JobError('configuration must be an object')
        with self.mutex:
            current = self.config_revision()
            if revision < current:
                raise JobError('refusing to roll back configuration revision')
            self.db.execute(
                'UPDATE policy SET config_revision=?,config_json=? WHERE singleton=1',
                (revision, json.dumps(config, sort_keys=True)))
            self.db.commit()

    def set_schedule(self, **fields):
        if set(fields) - {'next_wake', 'last_contact_profile', 'last_authenticated_at', 'attempts_window_started', 'attempts_used'}:
            raise JobError('unknown schedule field')
        with self.mutex:
            self.db.execute('UPDATE policy SET next_wake=COALESCE(?,next_wake),last_contact_profile=COALESCE(?,last_contact_profile),'
                            'last_authenticated_at=COALESCE(?,last_authenticated_at),attempts_window_started=COALESCE(?,attempts_window_started),attempts_used=COALESCE(?,attempts_used) WHERE singleton=1',
                            (fields.get('next_wake'), fields.get('last_contact_profile'), fields.get('last_authenticated_at'),
                             fields.get('attempts_window_started'), fields.get('attempts_used')))
            self.db.commit()

    def claim_attempt(self, now, window, cap):
        """Consume one autonomous connection attempt in the current window.

        The budget bounds autonomous contact attempts.  A successful
        authenticated contact resets the window via ``reset_attempts`` so an
        outpost cannot exhaust its retry budget while it is healthy and then
        be unable to refill a result.
        """
        with self.mutex:
            current = self.schedule()
            start = current['attempts_window_started']
            if start is None or now - start >= window:
                start = now
                used = 0
            else:
                used = current['attempts_used']
            if used >= cap:
                raise JobError('bounded proactive connection budget exhausted for this window')
            self.set_schedule(attempts_window_started=start, attempts_used=used + 1)
            return used + 1

    def reset_attempts(self):
        """Clear retry accounting after an authenticated contact."""
        with self.mutex:
            self.db.execute(
                'UPDATE policy SET attempts_window_started=NULL,'
                'attempts_used=0 WHERE singleton=1')
            self.db.commit()

    def close(self):
        for operation in list(self.running.values()):
            operation.request_cancel()
        self.db.close()
