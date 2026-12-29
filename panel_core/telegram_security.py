"""Shared Telegram transport and private-actor authorization policy."""
import contextvars
import json
import re
from urllib.parse import urlsplit
from panel_core.bot_isolation import bound_session

ACTOR_HEADER = 'X-WG-Telegram-Actor'
actor = contextvars.ContextVar('wg_telegram_actor', default=None)
TOKEN = re.compile(r'[0-9]{5,20}:[A-Za-z0-9_-]{20,100}\Z')
ID = re.compile(r'[1-9][0-9]{0,18}\Z')
FILE_ID = re.compile(r'[A-Za-z0-9_-]{1,512}\Z')
BOT_SCOPE = 'telegram.actor'
SCHEDULE_SCOPE = 'telegram.schedule'


BACKGROUND = frozenset({'healthz','tg_admins_get','tg_heartbeat','tg_adminlog',
                        'api_timezone','backup_schedule_get'})
BOT_SCOPES = ('status.read','network.read','network.control','peers.read',
              'peers.write','peers.export','subscriptions.read','subscriptions.write',
              'subscriptions.export','telegram.runtime','audit.write','backup.read',
              'backup.schedule','backup.export','firewall.read','telegram.actor')


def valid_id(value):
    return isinstance(value, (str,int)) and not isinstance(value,bool) and bool(ID.fullmatch(str(value)))


def actor_allowed(path, value):
    if not valid_id(value): return False
    try:
        with open(path, encoding='utf-8') as stream:
            rows = json.load(stream)
        return isinstance(rows,list) and any(isinstance(row,dict) and str(row.get('id') or row.get('tg_id') or '')==str(value) for row in rows)
    except (OSError,ValueError,TypeError):
        return False


def actor_required(endpoint, method, args, grants=()):
    if endpoint in BACKGROUND: return False
    return not (SCHEDULE_SCOPE in grants and endpoint=='backup_full' and method=='GET' and args.get('auto')=='1')


def panel_session(origin, key='', *, attach_actor=True, allow_cookies=False):
    """One-origin credentials; never forward secrets or follow redirects."""
    session = bound_session(origin)
    if key: session.headers['Authorization'] = 'Bearer '+key
    original = session.request
    def request(method, url, **kwargs):
        headers = dict(kwargs.pop('headers', {}) or {})
        if attach_actor and actor.get(): headers[ACTOR_HEADER] = actor.get()
        if not allow_cookies: session.cookies.clear()
        response = original(method,url,headers=headers,**kwargs)
        if not allow_cookies: session.cookies.clear()
        return response
    session.request = request
    return session


def telegram_session():
    return bound_session('https://api.telegram.org')


def telegram_url(token, method):
    if not isinstance(token,str) or not TOKEN.fullmatch(token) or not re.fullmatch(r'[A-Za-z][A-Za-z0-9]{0,63}',method):
        raise ValueError('Invalid Telegram bot credentials or method.')
    return 'https://api.telegram.org/bot'+token+'/'+method


def photo_reference(photo, maximum=5*1024*1024):
    if not isinstance(photo,dict): raise ValueError('Invalid receipt photo.')
    fid, unique, size = photo.get('file_id'), photo.get('file_unique_id'), photo.get('file_size')
    if not isinstance(fid,str) or not FILE_ID.fullmatch(fid) or not isinstance(unique,str) or not re.fullmatch(r'[A-Za-z0-9_-]{1,256}',unique):
        raise ValueError('Invalid receipt photo.')
    if size is not None and (type(size) is not int or not 0<size<=maximum):
        raise ValueError('Receipt photo exceeds size limit or has an invalid size.')
    return fid,unique


def bounded_body(response, maximum):
    length = response.headers.get('Content-Length')
    if length and (not length.isdigit() or int(length)>maximum):
        raise ValueError('File exceeds the delivery size limit. Download it from the panel instead.')
    result = bytearray()
    for chunk in response.iter_content(65536):
        if len(result)+len(chunk)>maximum:
            raise ValueError('File exceeds the delivery size limit. Download it from the panel instead.')
        result.extend(chunk)
    return bytes(result)


def receipt_mime(data):
    if len(data)>6 and data.startswith(b'\xff\xd8\xff') and data.endswith(b'\xff\xd9'):
        return 'image/jpeg'
    if len(data)>=24 and data.startswith(b'\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR') and data.endswith(b'IEND\xaeB`\x82'):
        return 'image/png'
    raise ValueError('Unsupported receipt image.')
