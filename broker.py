"""Credential-holding outer HTTP broker; only fixed Responses inference calls."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ipaddress
import json
import threading
import urllib.error
import urllib.parse
import urllib.request

ALLOWED_TOOLS = {'exec_command', 'write_stdin', 'apply_patch', 'update_plan',
                 'view_image', 'shell', 'shell_command', 'read_file', 'list_dir',
                 'grep_files', 'request_user_input', 'request_user_input_async', 'exec', 'wait',
                 'sleep', 'followup_task', 'interrupt_agent', 'list_agents',
                 'send_message', 'spawn_agent', 'wait_agent'}

PRIVATE_HTTP_NETWORKS = tuple(ipaddress.ip_network(network) for network in (
    '10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '127.0.0.0/8',
    'fc00::/7', '::1/128'))


def valid_api_root(api_root):
    parsed = urllib.parse.urlsplit(api_root)
    if (not parsed.hostname or parsed.username or parsed.password
            or parsed.query or parsed.fragment):
        return False
    if parsed.scheme == 'https':
        return True
    if parsed.scheme != 'http':
        return False
    try:
        address = ipaddress.ip_address(parsed.hostname)
    except ValueError:
        return False
    return any(address in network for network in PRIVATE_HTTP_NETWORKS)


def tool_names(tools):
    result = []
    for tool in tools:
        kind = tool.get('type')
        if kind == 'namespace':
            if tool.get('name') not in ('functions', 'clock', 'collaboration'):
                raise ValueError('unexpected tool namespace')
            result += tool_names(tool.get('tools', []))
        elif kind in ('function', 'custom'):
            name = tool.get('name') or tool.get('function', {}).get('name')
            if name not in ALLOWED_TOOLS:
                raise ValueError('forbidden or unexpected tool: '+str(name))
            result.append(name)
        else:
            raise ValueError('forbidden tool type: '+str(kind))
    return result


def check_request(body, *, model, reasoning_effort):
    if body.get('model') != model or body.get('reasoning', {}).get('effort') != reasoning_effort:
        raise ValueError('model/reasoning differs from experiment')
    if body.get('previous_response_id'):
        raise ValueError('cross-session response references are forbidden')
    if body.get('store') is not False:
        raise ValueError('remote response storage must be disabled')
    names = tool_names(body.get('tools', []))
    for item in body.get('input', []):
        if item.get('type') == 'additional_tools':
            names += tool_names(item.get('tools', []))
    return names


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise ValueError('upstream redirect forbidden')


class Broker:
    def __init__(self, key, api_root, audit_path, *, model, reasoning_effort, fixture=None):
        if not fixture and not valid_api_root(api_root):
            raise ValueError('real API root must use HTTPS, or HTTP with a private/loopback IP, '
                             'without embedded credentials, query, or fragment')
        self.key = key
        self.url = api_root.rstrip('/')+'/responses'
        self.audit_path = audit_path
        self.fixture = fixture
        self.violations = 0
        self.requests = 0
        self.lock = threading.Lock()
        broker = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = 'HTTP/1.1'
            def log_message(self, *_):
                pass
            def fail(self, status):
                self.send_response(status)
                self.send_header('Content-Length', '0')
                self.send_header('Connection', 'close')
                self.end_headers()
                self.close_connection = True
            def do_GET(self):
                self.fail(403)
            def do_POST(self):
                if self.path != '/v1/responses':
                    self.fail(403)
                    return
                if self.headers.get('Content-Encoding') not in (None, 'identity'):
                    self.fail(415)
                    return
                try:
                    size = int(self.headers.get('Content-Length', '0'))
                    if not 0 < size <= 64_000_000:
                        raise ValueError('invalid request size')
                    raw = self.rfile.read(size)
                    body = json.loads(raw)
                    names = check_request(body, model=model, reasoning_effort=reasoning_effort)
                except Exception as exc:
                    with broker.lock:
                        broker.violations += 1
                        with open(broker.audit_path, 'a') as out:
                            out.write(json.dumps({'kind': 'rejected_request', 'reason': str(exc)[:300]})+'\n')
                    self.fail(403)
                    return
                with broker.lock:
                    broker.requests += 1
                    index = broker.requests
                    with open(broker.audit_path, 'a') as out:
                        out.write(json.dumps({'kind': 'inference_request', 'index': index,
                                              'tool_names': names, 'body': body})+'\n')
                headers_sent = False
                try:
                    if broker.fixture:
                        content_type, payload = broker.fixture(index, body)
                        self.send_response(200)
                        self.send_header('Content-Type', content_type)
                        self.send_header('Content-Length', str(len(payload)))
                        self.end_headers()
                        headers_sent = True
                        self.wfile.write(payload)
                        self.wfile.flush()
                        return
                    # A fresh connection with no environment proxy or redirection.
                    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
                    req = urllib.request.Request(broker.url, data=raw,
                        headers={'Authorization': 'Bearer '+broker.key,
                                 'Content-Type': 'application/json', 'Accept': 'text/event-stream'}, method='POST')
                    with opener.open(req, timeout=1200) as upstream:
                        self.send_response(upstream.status)
                        self.send_header('Content-Type', upstream.headers.get('Content-Type', 'text/event-stream'))
                        self.send_header('Connection', 'close')
                        self.end_headers()
                        headers_sent = True
                        # read1 streams small SSE events rather than waiting for 64 KiB.
                        while chunk := upstream.read1(65536):
                            self.wfile.write(chunk)
                            self.wfile.flush()
                        self.close_connection = True
                except urllib.error.HTTPError as exc:
                    with broker.lock:
                        with open(broker.audit_path, 'a') as out:
                            out.write(json.dumps({'kind': 'upstream_http_error',
                                                  'index': index, 'status_code': exc.code})+'\n')
                    if not headers_sent:
                        self.fail(exc.code)
                    self.close_connection = True
                except Exception as exc:
                    # Never log Authorization, API URL, or server errors containing secrets.
                    self.close_connection = True
                    with broker.lock:
                        with open(broker.audit_path, 'a') as out:
                            out.write(json.dumps({'kind': 'upstream_error', 'index': index,
                                                  'error_type': type(exc).__name__})+'\n')
                    if not headers_sent:
                        self.fail(502)

        self.server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
        self.server.daemon_threads = True
        self.port = self.server.server_port
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *_):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)
