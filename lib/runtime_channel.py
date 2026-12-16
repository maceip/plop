"""Canonical C2/1 frame contract and transport-authenticated session handshake."""
from __future__ import annotations
import base64
import hashlib
import hmac
import json
import secrets
import socket
import ssl
import struct

PROTOCOL='sapper-c2/1'
DECLARED_FRAME_BYTES=64*1024
DECLARED_STREAMS=16
MAX_FRAME_BYTES=1024*1024
TYPES=frozenset({'HELLO','RESUME','HELLO_ACK','REQUEST_WORK','NO_WORK','OPEN','OPEN_ACK',
                 'DATA','QUERY','RESULT','CANCEL','ACK_CANCEL','PAUSE','PAUSE_ACK', 'DISCOVER',
                 'CLOSE','CLOSE_ACK','ERROR','RELAY','LIST_JOBS','JOB_RECORDS'})
_HANDSHAKES={'HELLO','RESUME'}

class C2Error(RuntimeError): pass
class AuthenticationError(C2Error): pass
class FrameError(C2Error): pass

def new_id(prefix): return f'{prefix}_{secrets.token_hex(16)}'
def new_session_secret(): return base64.urlsafe_b64encode(secrets.token_bytes(48)).decode()
def request_digest(request):
    if not isinstance(request,dict): raise FrameError('operation request must be explicit JSON')
    return hashlib.sha256(json.dumps(request,sort_keys=True,ensure_ascii=False,separators=(',',':')).encode()).hexdigest()

def _secret(value):
    try: result=base64.urlsafe_b64decode(value.encode())
    except Exception as exc: raise AuthenticationError('installation credential encoding invalid') from exc
    if len(result)<32: raise AuthenticationError('installation credential too short')
    return result

def channel_binding(connection_binding,generation):
    if len(connection_binding)!=64 or type(generation) is not int or generation<1:
        raise AuthenticationError('connection binding or generation invalid')
    return hashlib.sha256(b'sapper-channel-binding-v1\0'+bytes.fromhex(connection_binding)+struct.pack('!Q',generation)).digest()

def signature(kind,installation,credential,binding):
    if not isinstance(kind,str) or not kind or not isinstance(installation,str): raise FrameError('missing binding labels')
    return hmac.new(_secret(credential),b'sapper-frame-v1\0'+kind.encode()+b'\0'+installation.encode()+b'\0'+binding,hashlib.sha256).hexdigest()

def hello(installation,generation,credential,binding,*,resume=False,config_revision=0):
    if not installation.startswith('inst_'): raise AuthenticationError('installation id invalid')
    if type(config_revision) is not int or config_revision < 0:
        raise AuthenticationError('config revision invalid')
    frame={'protocol':PROTOCOL,'type':'RESUME' if resume else 'HELLO','installation_id':installation,
           'generation':generation,'capacities':{'frame_bytes':DECLARED_FRAME_BYTES,'streams':DECLARED_STREAMS},
           'config_revision':config_revision}
    frame['authentication']=signature(frame['type'],installation,credential,channel_binding(binding,generation))
    return frame

def validate_hello(frame,installation,generation,credential,binding,*,expected_request=None):
    if frame.get('type') not in _HANDSHAKES: raise AuthenticationError('must send HELLO or RESUME before work')
    if frame.get('installation_id')!=installation or frame.get('generation')!=generation:
        raise AuthenticationError('installation or generation mismatch')
    if frame.get('capacities')!={'frame_bytes':DECLARED_FRAME_BYTES,'streams':DECLARED_STREAMS}:
        raise AuthenticationError('incompatible C2 stream/frame bound')
    expected=signature(frame['type'],installation,credential,channel_binding(binding,generation))
    if not isinstance(frame.get('authentication'),str) or not hmac.compare_digest(frame['authentication'],expected):
        raise AuthenticationError('outpost credential or binding rejected')

def bind_session(installation_id, generation, credential, connection_binding_value):
    return {'installation_id': installation_id, 'credential': credential,
            'binding_bytes': channel_binding(connection_binding_value, generation)}


def sign_authenticated(message_type, installation_id, secret, binding_bytes):
    return signature(message_type,installation_id,secret,binding_bytes)


def verify_message(message, session):
    if message.get('type') not in ('EXEC','TRANSFER','QUERY','CANCEL','CLOSE','PAUSE','REQUEST_WORK','NO_WORK'):
        raise AuthenticationError('operation message unknown')
    validate_signed(message,session)
    if message.get('request') is not None and request_digest(message['request']) != message.get('request_digest'):
        raise FrameError('request digest does not match intended operation')
    if message.get('request_digest') is not None and request_digest(message.get('request',{})) != message['request_digest']:
        raise FrameError('content/request binding mismatch')
    if message.get('operation_id') is not None and (not isinstance(message['operation_id'],str) or not message['operation_id'].startswith('op_')):
        raise FrameError('stable original operation ID required')


def sign_message(message,session):
    return signed_message(message,session)


def handshake_bind(binding,generation):
    return channel_binding(binding,generation)


def signed_message(message,session):
    # Routing metadata is visible so a shared TLS head-end can select the
    # installation's generation before authenticating the frame.  The HMAC
    # still covers message type, installation identity and the per-connection
    # binding; TLS separately authenticates the installation certificate.
    result={**message,'protocol':PROTOCOL,
            'installation_id':session['installation_id'],
            'generation':session['generation']}
    result['authentication']=signature(message['type'],session['installation_id'],session['credential'],session['binding_bytes'])
    return result

def validate_signed(message,session):
    expected=signature(message.get('type',''),session['installation_id'],session['credential'],session['binding_bytes'])
    if not isinstance(message.get('authentication'),str) or not hmac.compare_digest(message['authentication'],expected):
        raise AuthenticationError('C2 message was not authenticated against established binding')

def _validate(value,depth=0):
    if depth>12: raise FrameError('payload nesting exceeds bound')
    if isinstance(value,dict):
        if len(value)>64: raise FrameError('too many payload fields')
        for k,v in value.items():
            if not isinstance(k,str) or not k or len(k)>128: raise FrameError('invalid JSON field')
            _validate(v,depth+1)
    elif isinstance(value,list):
        if len(value)>128: raise FrameError('payload list exceeds bound')
        for item in value: _validate(item,depth+1)
    elif isinstance(value,str):
        if len(value.encode())>MAX_FRAME_BYTES: raise FrameError('payload text too long')
    elif value is not None and not isinstance(value,(bool,int,float)): raise FrameError('json primitive required')

def encode_json(message):
    if not isinstance(message,dict): raise FrameError('JSON object required')
    _validate(message)
    body=json.dumps(message,sort_keys=True,ensure_ascii=False,separators=(',',':'),allow_nan=False).encode()
    if len(body)>MAX_FRAME_BYTES: raise FrameError('message exceeds byte bound')
    return body

def decode_json(raw):
    if not isinstance(raw,bytes) or len(raw)>MAX_FRAME_BYTES: raise FrameError('invalid bounded frame bytes')
    try: message=json.loads(raw)
    except (UnicodeDecodeError,ValueError) as exc: raise FrameError('invalid JSON frame') from exc
    if not isinstance(message,dict) or message.get('protocol')!=PROTOCOL or message.get('type') not in TYPES: raise FrameError('unrecognized C2 frame')
    _validate(message)
    return message

def encode_frame(message):
    body=encode_json(message); return struct.pack('!I',len(body))+body

def read_exact(stream,size):
    buf=bytearray()
    while len(buf)<size:
        block=stream.recv(size-len(buf))
        if not block: raise EOFError('transport closed mid-frame')
        buf.extend(block)
    return bytes(buf)

def read_frame(stream):
    size=struct.unpack('!I',read_exact(stream,4))[0]
    if not 16<=size<=MAX_FRAME_BYTES: raise FrameError('invalid frame length')
    return decode_json(read_exact(stream,size))

def error_message(error):
    if isinstance(error,(AuthenticationError,FrameError)): text=str(error)
    else: text='authorized exchange failed'
    return {'protocol':PROTOCOL,'type':'ERROR','error':text[:1024]}

class CredentialError(C2Error): pass


def connection_binding(sock):
    key = getattr(sock, 'get_channel_binding', lambda _: None)('tls-unique')
    if not key:
        raise AuthenticationError('transport-bound secret material required')
    return hashlib.sha256(b'sapper-c2-transport-binding-v1\0'+key).hexdigest()


def open_tls(host,port,ca_file,cert_file,key_file,server_hostname=None):
    context=ssl.create_default_context(ssl.Purpose.SERVER_AUTH,cafile=str(ca_file))
    context.minimum_version=ssl.TLSVersion.TLSv1_3
    context.load_cert_chain(str(cert_file),str(key_file))
    raw=socket.create_connection((host,port),timeout=20)
    try: stream=context.wrap_socket(raw,server_hostname=server_hostname or host)
    except Exception:
        raw.close(); raise
    stream.settimeout(90)
    return stream

def listen_tls(host,port,ca_file,cert_file,key_file):
    context=ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    context.minimum_version=ssl.TLSVersion.TLSv1_3
    context.load_cert_chain(str(cert_file),str(key_file))
    context.load_verify_locations(str(ca_file)); context.verify_mode=ssl.CERT_REQUIRED
    sock=socket.socket(socket.AF_INET6 if ':' in host else socket.AF_INET,socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); sock.bind((host,port)); sock.listen(32)
    return sock,context
