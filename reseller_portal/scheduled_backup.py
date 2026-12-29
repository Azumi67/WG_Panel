"""Opt-in encrypted recovery delivery, scoped to a linked private Telegram chat.
A durable per-day claim prevents replay after a crash or ambiguous delivery.
No plaintext or archive is persisted on the host by this scheduler.
"""
from datetime import datetime, timezone
from zoneinfo import ZoneInfo
import re
from flask import current_app
from models import db
from .models import Account, ManagementBot, Setting
from . import service as s
from .database import settings_transaction

PREFIX='reseller_backup_schedule:'

def key(aid):
    return PREFIX+str(int(aid))

def config(aid):
    value=s.setting(key(aid),{}) or {}
    return value if isinstance(value,dict) else {}

def authorized(account, bot):
    from .management_bot import allowed,reserved_ids
    from . import HOST
    from .telegram_policy import effective
    return bool(allowed(account,bot) and account.expires_at>s.now() and 'backup' in effective(account) and 'backup' in account.spec.get('permissions',[]) and bot.bot_id and bot.bot_id not in reserved_ids(HOST))

def save(aid, version, enabled, at, frequency):
    if not re.fullmatch(r'(?:[01][0-9]|2[0-3]):[0-5][0-9]',at) or frequency not in ('daily','weekly'):
        raise ValueError('Choose a valid backup time and frequency.')
    with settings_transaction(label='backup:schedule'):
        account=db.session.get(Account,aid,with_for_update=True,populate_existing=True)
        bot=db.session.get(ManagementBot,aid)
        if not account or account.session_version!=version or account.state!='active' or account.expires_at<=s.now() or not account.spec.get('panel_access') or 'backup' not in account.spec.get('permissions',[]):
            raise PermissionError('Backup permission changed.')
        if enabled and not authorized(account,bot):
            raise ValueError('Connect your approved Telegram bot and enable its backup permission first.')
        previous=config(aid)
        
        value={**previous,'enabled':bool(enabled),'at':at,'frequency':frequency}
        s.put(key(aid),value)
        s.audit('reseller:'+str(aid),'backup_schedule_saved','Enabled' if enabled else 'Disabled')


def slot(value, local):
    if not value.get('enabled') or local.strftime('%H:%M') < value.get('at','03:00'):
        return None
    if value.get('frequency')=='weekly':
        if local.weekday()!=0:return None
        return local.date().isoformat()
    return local.date().isoformat()


def claim(aid, local):
    from .workspace_replies import binding
    with settings_transaction(label='backup:schedule-claim'):
        account=db.session.get(Account,aid,with_for_update=True,populate_existing=True)
        bot=db.session.get(ManagementBot,aid)
        value=config(aid)
        from .regional import zone_name, parse
        zone=zone_name(aid)
        local=local.astimezone(ZoneInfo(zone))
        due=slot(value,local)
        previous=parse(value.get('last_attempt'))
        if previous and value.get('last_zone',zone)!=zone and previous.astimezone(ZoneInfo(zone)).date()==local.date():return None
        if not due or value.get('last_slot')==due or not authorized(account,bot):return None
        s.put(key(aid),{**value,'last_slot':due,'last_zone':zone,'state':'claimed','last_attempt':s.now().isoformat()+'Z'})
        return due,binding(account,bot)


def finish(aid,due,state):
    with settings_transaction(label='backup:schedule-result'):
        
        if not db.session.get(Account,aid,with_for_update=True):return
        value=config(aid)
        if value.get('last_slot')!=due:return
        s.put(key(aid),{**value,'state':state,'last_result':s.now().isoformat()+'Z'})
        s.audit('reseller:'+str(aid),'backup_delivery',state)


def deliver(aid, due, expected):
    from .workspace_replies import binding
    from .backup_service import snapshot, record
    from .own_backup import recovery_document
    from .worker import telegram
    def permitted(account):
        bot=db.session.get(ManagementBot,aid)
        return config(aid).get('enabled') and authorized(account,bot) and binding(account,bot)==expected
    state='not delivered'
    try:
        filename,binary=snapshot(aid,permitted,recovery_document)
        record(aid,'Scheduled',filename,len(binary))
        db.session.rollback()
        account=db.session.get(Account,aid); bot=db.session.get(ManagementBot,aid)
        if not account or not permitted(account):
            state='permission changed'
        else:
            token=s.decrypt(bot.token_enc); recipient=str(account.telegram_id)
            db.session.rollback()
            
            state='delivery unconfirmed'
            result=telegram(token,'sendDocument',{'chat_id':recipient,'caption':'Encrypted WGPanel customer recovery archive. Keep this file private.','protect_content':'true'},files={'document':(filename,binary,'application/zip')})
            if isinstance(result,dict) and result.get('message_id') and (result.get('chat') or {}).get('type')=='private' and str((result.get('chat') or {}).get('id'))==recipient:
                state='delivered'
    except Exception as exc:
        current_app.logger.warning('Scheduled reseller backup account=%s state=%s error=%s',aid,state,type(exc).__name__)
    finally:
        db.session.rollback();finish(aid,due,state)


def run(app,stop):
    from .regional import zone_name
    from .worker_supervision import pulse
    while not stop.is_set():
        with app.app_context():
            try:
                local=datetime.now(timezone.utc)
                keys=[k for (k,) in db.session.query(Setting.key).filter(Setting.key.startswith(PREFIX,autoescape=True)).all()]
                db.session.rollback()
                for k in keys:
                    if stop.is_set():break
                    pulse()
                    try:
                        aid=int(k[len(PREFIX):]); claimed=claim(aid,local)
                        if claimed:deliver(aid,*claimed)
                    except Exception as exc:
                        db.session.rollback();app.logger.warning('Scheduled backup check failed: %s',type(exc).__name__)
                    finally:db.session.remove()
            except Exception:
                db.session.rollback();app.logger.exception('Scheduled backup scan failed')
            finally:db.session.remove()
        pulse();stop.wait(30)
