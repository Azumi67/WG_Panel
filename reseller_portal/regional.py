
from datetime import datetime,timezone
from flask import g, has_request_context
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError, available_timezones
from functools import lru_cache

@lru_cache(maxsize=1)
def zone_choices():
    return tuple(sorted(z for z in available_timezones() if not z.startswith(('posix/','right/')) and z not in ('localtime','posixrules')))

def panel_zone():
    from . import HOST
    try:
        name=HOST['_panel_timezone_name']()
        ZoneInfo(name)
        return name
    except (KeyError,TypeError,ValueError,ZoneInfoNotFoundError):
        return 'UTC'

def override(aid):
    from . import service as s
    return s.setting('reseller_timezone:'+str(int(aid)), '') or ''

def validate_override(value):
    value=(value or '').strip()
    if not value:return ''
    if len(value)>100 or value.startswith(('posix/','right/')) or value in ('localtime','posixrules'):
        raise ValueError('Choose a valid IANA regional time zone.')
    try:ZoneInfo(value)
    except (TypeError,ValueError,ZoneInfoNotFoundError):raise ValueError('Choose a valid IANA regional time zone.') from None
    return value

def zone_name(aid=None):
    if aid is None and has_request_context():
        account=getattr(g,'reseller',None)
        aid=account.id if account is not None else None
    if aid is not None:
        try:
            name=validate_override(override(aid))
            if name:return name
        except ValueError:pass
    return panel_zone()

def display(value, aid=None):
    if not value:return '—'
    try:
        parsed=datetime.fromisoformat(value.replace('Z','+00:00')) if isinstance(value,str) else value
        if parsed.tzinfo is None:parsed=parsed.replace(tzinfo=timezone.utc)
        name=zone_name(aid)
        return parsed.astimezone(ZoneInfo(name)).strftime('%Y-%m-%d %H:%M')+' '+name
    except (TypeError,ValueError,AttributeError):return 'Unavailable'


def parse(value):
    if not value:return None
    try:
        result=datetime.fromisoformat(value.replace('Z','+00:00')) if isinstance(value,str) else value
        return result.replace(tzinfo=timezone.utc) if result.tzinfo is None else result
    except (TypeError,ValueError,AttributeError):return None

def human(value, reference=None):
    parsed=parse(value)
    if not parsed:return '—'
    zone=ZoneInfo(zone_name());local=parsed.astimezone(zone)
    today=(reference or datetime.now(timezone.utc)).astimezone(zone).date()
    delta=(local.date()-today).days
    label={0:'Today',-1:'Yesterday',1:'Tomorrow'}.get(delta)
    return (label or local.strftime('%d %b %Y').lstrip('0'))+', '+local.strftime('%H:%M')

def time_html(value):
    from markupsafe import Markup,escape
    parsed=parse(value)
    if not parsed:return '—'
    iso=parsed.astimezone(timezone.utc).isoformat()
    return Markup('<time data-rp-time datetime="{}" title="{}">{}</time>').format(escape(iso),escape(display(value)),escape(human(value)))
