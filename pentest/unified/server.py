"""Tokenless single-user loopback dashboard.

Not an authentication boundary against other local processes. Reversible
annotations live in dashboard-local.db. Explicit human approval/rejection uses
the framework's audited review validator without a reviewer token. Legacy
findings stay read-only; no assessment or verifier is executed by a review.
"""
from __future__ import annotations

import argparse
import json
import re
import sqlite3
import sys
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit
from . import adapter
from ..framework.response_redaction import redact_response
from ..framework.report_jobs import LocalReportWorker

STATIC=(Path(__file__).parent/'static').resolve()
MIME={'.html':'text/html; charset=utf-8','.css':'text/css; charset=utf-8','.js':'text/javascript; charset=utf-8','.svg':'image/svg+xml'}
ICON_ASSETS=frozenset('/assets/icons/'+name+'.svg' for name in (
    'grid','findings','folder','agents','tasks','hosts','chain','key',
    'shield','evidence','report','trash','clock','settings'))
MAX_BODY=32768


class DashboardServer(ThreadingHTTPServer):
    def server_close(self):
        worker=getattr(self,'report_worker',None)
        if worker is not None:worker.close()
        super().server_close()


def create_server(port=5210):
    class Handler(BaseHTTPRequestHandler):
        server_version='UnifiedPentest/1.0'
        def log_message(self,fmt,*args):
            # Deliberately no URLs, headers or request payload in stdout.
            pass
        def headers_secure(self, content_type='application/json; charset=utf-8'):
            self.send_header('Content-Type',content_type)
            self.send_header('Cache-Control','no-store')
            self.send_header('X-Content-Type-Options','nosniff')
            self.send_header('X-Frame-Options','DENY')
            self.send_header('Referrer-Policy','no-referrer')
            self.send_header('Content-Security-Policy',"default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
        def reply(self,obj,status=200,*,stored_report=False):
            masked=redact_response(obj)
            if stored_report and isinstance(obj.get('markdown'),str):
                # The reporting gateway already redacts every field. Preserve
                # the canonical document exactly, including reports >20k chars;
                # the general scalar redactor would truncate the preview.
                masked['markdown']=obj['markdown']
            raw=json.dumps(masked,ensure_ascii=False,default=str).encode('utf-8')
            self.send_response(status);self.headers_secure();self.send_header('Content-Length',str(len(raw)));self.end_headers();self.wfile.write(raw)
        def guard_host(self):
            allowed={f'127.0.0.1:{self.server.server_port}',f'localhost:{self.server.server_port}'}
            if self.headers.get('Host','') not in allowed:
                self.reply({'error':'invalid_host'},403);return False
            return True
        def do_GET(self):
            try:return self.get_data()
            except (OSError,sqlite3.Error):return self.reply({'error':'local_data_unavailable'},503)
            except (ValueError,TypeError,RecursionError):return self.reply({'error':'invalid_local_data'},503)
        def get_data(self):
            if not self.guard_host():return
            try:p=urlsplit(self.path).path
            except ValueError:return self.reply({'error':'invalid_request_target'},400)
            if p=='/api/summary':return self.reply(adapter.overview())
            if p=='/api/findings':return self.reply(adapter.findings())
            if p.startswith('/api/reports/'):
                match=re.fullmatch(r'/api/reports/([a-fA-F0-9]{32})(/download)?',p)
                if match is None:return self.reply({'error':'invalid_finding_id'},400)
                try:report=adapter.report_details(match[1])
                except KeyError:return self.reply({'error':'finding_not_found'},404)
                except ValueError as exc:return self.reply({'error':str(exc)},409)
                if not match[2]:return self.reply(report,stored_report=True)
                if report['status']!='ready':
                    return self.reply({**report,'error':report['error'] or 'report_not_ready'},409)
                body=report['markdown'].encode('utf-8')
                self.send_response(200);self.headers_secure('text/markdown; charset=utf-8')
                self.send_header('Content-Disposition','attachment; filename="report-'+match[1]+'.md"')
                self.send_header('Content-Length',str(len(body)));self.end_headers();self.wfile.write(body)
                return
            if p.startswith('/api/review/'):
                finding_id=p[len('/api/review/'):]
                if not re.fullmatch(r'[a-fA-F0-9]{32}',finding_id):
                    return self.reply({'error':'invalid_finding_id'},400)
                try:return self.reply(adapter.review_details(finding_id))
                except KeyError:return self.reply({'error':'finding_not_found'},404)
            if p.startswith('/api/tab/'):
                tab=p[len('/api/tab/'):]
                if tab not in ('engagements','agents','tasks','hosts','chains','credentials','poc','evidence','reports','audit','settings'):
                    return self.reply({'error':'not_found'},404)
                return self.reply(adapter.tab_data(tab))
            if p in ('/','/index.html'):p='/index.html'
            if p not in ('/index.html','/assets/app.css','/assets/review.css','/assets/branding.css','/assets/app.js','/assets/agntx.svg') and p not in ICON_ASSETS:
                return self.reply({'error':'not_found'},404)
            path=(STATIC / p.lstrip('/')).resolve()
            if not path.is_relative_to(STATIC) or not path.is_file():return self.reply({'error':'not_found'},404)
            body=path.read_bytes()
            self.send_response(200);self.headers_secure(MIME.get(path.suffix,'.txt'));self.send_header('Content-Length',str(len(body)));self.end_headers();self.wfile.write(body)
        def do_POST(self):
            # Drain bounded request bodies before a rejection. Closing a socket
            # with unread POST bytes can reset the response on Windows.
            if self.headers.get('Transfer-Encoding') or len(self.headers.get_all('Content-Length',[]))!=1:
                return self.reply({'error':'invalid_body_framing'},400)
            try:
                length=int(self.headers['Content-Length'])
                if not 1<=length<=MAX_BODY:raise ValueError('invalid_body_size')
            except ValueError:return self.reply({'error':'invalid_body_size'},400)
            self.connection.settimeout(5)
            try:raw=self.rfile.read(length)
            except (OSError,TimeoutError):return self.reply({'error':'body_read_failed'},400)
            if len(raw)!=length:return self.reply({'error':'incomplete_body'},400)
            if not self.guard_host():return
            try:path=urlsplit(self.path).path
            except ValueError:return self.reply({'error':'invalid_request_target'},400)
            if path not in ('/api/triage','/api/review','/api/reports'):return self.reply({'error':'not_found'},404)
            # A tokenless localhost UI cannot distinguish local processes. These
            # checks are defense against browser CSRF, not local malware.
            origin=self.headers.get('Origin','')
            if origin!='http://'+self.headers.get('Host',''):
                return self.reply({'error':'origin_required'},403)
            if self.headers.get('Sec-Fetch-Site','same-origin')!='same-origin':
                return self.reply({'error':'cross_site_blocked'},403)
            if self.headers.get('X-Pentest-Dash','')!='1':return self.reply({'error':'csrf_header_required'},403)
            if path=='/api/review' and self.headers.get('X-Pentest-Review','')!='acknowledged':
                return self.reply({'error':'explicit_manual_review_required'},403)
            if self.headers.get('Content-Type','').split(';')[0].strip()!='application/json':return self.reply({'error':'json_required'},415)
            try:
                payload=json.loads(raw)
                if path=='/api/review':
                    if not isinstance(payload,dict):raise ValueError('invalid_review_payload')
                    if payload.get('manual_confirmation') is not True:
                        return self.reply({'error':'manual_confirmation_required'},403)
                    try:outcome=adapter.final_review(payload)
                    except KeyError:return self.reply({'error':'finding_not_found'},404)
                    except adapter.StaleReviewError as exc:return self.reply({'error':str(exc),'reload_required':True},409)
                elif path=='/api/reports':
                    try:outcome=adapter.queue_report(payload)
                    except KeyError:return self.reply({'error':'finding_not_found'},404)
                else:
                    if not isinstance(payload,dict) or set(payload)!={'action','keys'}:raise ValueError('invalid_payload')
                    outcome=adapter.overlay_write(payload['action'],payload['keys'])
            except (ValueError,KeyError,TypeError,RecursionError) as exc:
                return self.reply({'error':str(exc)[:160]},400)
            except (OSError,sqlite3.Error):
                error={'/api/review':'local_review_unavailable','/api/reports':'local_report_unavailable'}.get(path,'local_overlay_unavailable')
                return self.reply({'error':error},503)
            if path in ('/api/review','/api/reports'):self.server.report_worker.wake()
            return self.reply(outcome)
    httpd=DashboardServer(('127.0.0.1',port),Handler)
    httpd.report_worker=LocalReportWorker(adapter.V4,adapter.V4.parent/'output-v4')
    httpd.report_worker.start()
    return httpd


def main(argv=None):
    p=argparse.ArgumentParser();p.add_argument('--port',type=int,default=5210);p.add_argument('--no-browser',action='store_true')
    args=p.parse_args(argv)
    if not 1024<=args.port<=65535:p.error('Port must be between 1024 and 65535')
    adapter.init_overlay()
    try:server=create_server(args.port)
    except OSError as e:
        print(f'Dashboard start failed: {e}',file=sys.stderr);return 1
    print(f'Unified Pentest Console: http://127.0.0.1:{args.port}/',flush=True)
    if not args.no_browser:webbrowser.open(f'http://127.0.0.1:{args.port}/')
    try:server.serve_forever()
    except KeyboardInterrupt:pass
    finally:server.server_close()
    return 0

if __name__=='__main__':raise SystemExit(main())
