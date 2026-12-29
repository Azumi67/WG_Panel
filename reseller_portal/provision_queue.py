import hashlib
import json
import re
import secrets
from datetime import timedelta
from threading import Thread
from types import SimpleNamespace

from flask import abort, g, request, render_template, redirect, url_for, current_app
from sqlalchemy import func, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.dialects.postgresql import insert
from models import db
from .models import Account, ManagementBot, ProvisionJob as Job
from . import service as s, management as m
from .queue_scheduler import claim_statement, try_account_admission, MAX_WAIT_SECONDS, MAX_PENDING_PER_ACCOUNT, PENDING_STATES
from .operation_recovery import failure_disposition, matches_running_attempt
from .worker_compat import RELEASE as WORKER_RELEASE, LOADED_FINGERPRINT as WORKER_FINGERPRINT, status as worker_compat_status

FINAL = ('completed', 'rejected', 'review', 'resolved')
GRANTS = {'create':'create','attach':'attach_existing','edit':'edit','enable':'control_access',
          'disable':'control_access','delete':'delete','reset_data':'reset_data',
          'reset_timer':'reset_timer','rotate':'rotate_link'}


class JobConflict(ValueError):
    pass


class Rejected(ValueError):
    pass


class ClaimUncertain(RuntimeError):
    def __init__(self,jid,attempt):self.jid=jid;self.attempt=attempt


def serialize(job):
    message=job.message
    if job.action=='protection' and job.state=='rejected' and message=='No customer change was confirmed. Check customer settings and permissions.':
        message='Protection rejected without a specific reason. Administrator: check worker compatibility and the operation log. Do not retry until host state is checked.'
    return dict(id=job.id, section=job.section, action=job.action, state=job.state,
                channel='api' if job.request_key.startswith('app:') else job.channel, created_at=job.created_at.isoformat()+'Z',
                message=message, result=job.result if job.state=='completed' else None,
                status_url='/r/operations/'+job.id, stage=getattr(job,'stage',None),
                started_at=job.started_at.isoformat()+'Z' if getattr(job,'started_at',None) else None,
                finished_at=job.finished_at.isoformat()+'Z' if getattr(job,'finished_at',None) else None)


def canonical(op):
    raw=json.dumps(op,sort_keys=True,separators=(',',':'),ensure_ascii=False,allow_nan=False)
    if len(raw.encode())>65536:raise ValueError('Operation settings are too large.')
    return raw


def replay_result(account, existing, op, signature, channel):
    if existing.fingerprint != signature or existing.channel != channel:
        raise JobConflict('This request identifier was already used for different settings.')
    # A replay must not bypass the original authorization envelope, even when
    # the operation is already complete. Its history remains available to the
    # authorized account through the existing Operations page.
    try:
        require(account, existing, op)
    except Rejected as exc:
        raise JobConflict('Operation authorization changed. Check Operations before submitting again.') from exc
    return serialize(existing)


def enqueue(account, op, key, *, bot=None, commit=False, validate=None):
    if db.engine.dialect.name!='postgresql':raise ValueError('PostgreSQL is required for provisioning.')
    if op.get('action')!='protection':
        op={k:v for k,v in op.items() if k!='definition_ref'}
    if op.get('action')=='protection':
        if bot is not None or op.get('section')!='adguard' or not isinstance(key,str) or not key.startswith('web:'):
            raise ValueError('Unsupported protection operation.')
        from .delegated_adguard import validate_batch
        validate_batch(account,op.get('batch'))
        if op.get('definition_ref') is not None:
            from .adguard_membership import check_reference
            check_reference(account,op['definition_ref'],op['batch']['preset'],op['batch']['categories'])
    elif op.get('section') not in ('peers','subscriptions') or op.get('action') not in GRANTS:
        raise ValueError('Unsupported operation.')
    if not isinstance(key,str) or not re.fullmatch(r'[A-Za-z0-9:_-]{1,96}',key):raise ValueError('Invalid request identifier.')
    if bot is None and 'options' in op:
        allowed_options={'qos_down','qos_up'}|set(m.FIELDS)|set(m.NETWORK)|{'note','time_limit_hours','time_limit_minutes','customer_unlimited','include_internal_network','sync_existing','address','start_index','phone_numbers','telegram_ids','awg_client_options','awg_target_options','rp_protection_preset','rp_protection_categories','rp_protection_definition','rp_protection_definition_revision'}
        op={**op,'options':{k:v for k,v in op['options'].items() if k in allowed_options}}
    if bot is None and op.get('action')=='create':
        if 'rp_protection_definition' in op.get('options',{}):
            if op['options']['rp_protection_definition'] and not key.startswith('web:'):
                raise ValueError('Saved protection templates are available only in the reseller workspace.')
            from .adguard_templates import expand_creation,resolve
            from .adguard_membership import reference
            ident=op['options']['rp_protection_definition']
            if ident:
                ref=reference(ident,resolve(account,ident))
                expected=op['options'].get('rp_protection_definition_revision')
                if expected and expected!=ref['revision']:
                    raise ValueError('Saved protection changed. Reopen the selector.')
                op={**op,'definition_ref':ref}
            options={k:v for k,v in op['options'].items() if k!='rp_protection_definition_revision'}
            op={**op,'options':expand_creation(account,options)}
        from .delegated_adguard import creation_protection
        requested=creation_protection(account,op.get('options',{}))
        if requested and not key.startswith('web:'):
            raise ValueError('Protection selection is available only in the reseller workspace.')
    raw=canonical(op)
    signature=hashlib.sha256(raw.encode()).hexdigest()
    channel='bot' if bot is not None else 'web'
    now=s.now()
    aid=account.id
    expected_revision=(account.session_version,account.generation)
    if not try_account_admission(db.session, aid):
        # Do not wait on the account queue while holding another transaction's
        # locks. A bot update must remain unconsumed so its existing worker
        # retry path can process the same update_id again.
        if bot is not None:
            from .database import SettingsWriterBusy
            raise SettingsWriterBusy('Provisioning admission is busy for this account.')
        raise JobConflict('Another request is being queued. Check Operations or retry with the same request identifier.')
    account=db.session.get(Account,aid,populate_existing=True)
    if not account or (account.session_version,account.generation)!=expected_revision:
        raise JobConflict('Account or plan changed. Refresh before submitting the operation.')
    jid=secrets.token_hex(16)
    values=dict(id=jid,account_id=aid,request_key=key,fingerprint=signature,channel=channel,
        section=op['section'],action=op['action'],payload_enc=s.encrypt(raw),session_version=account.session_version,
        generation=account.generation,bot_revision=bot.revision if bot is not None else None,
        recipient=account.telegram_id if bot is not None else None,state='queued',created_at=now,
        available_at=now,attempts=0,notify_attempts=0)
    existing=Job.query.filter_by(account_id=aid,request_key=key).one_or_none()
    if existing is not None:
        result=replay_result(account,existing,op,signature,channel)
        if commit:db.session.commit()
        return result
    
    
    runtime=worker_compat_status(current_app.instance_path)
    if not runtime['ready']:
        raise JobConflict(runtime['reason'])
    if bot is not None or op['action'] not in ('disable','delete'):s.require_active(account)
    if bot is None:
        require(account,SimpleNamespace(**values),op)
    if validate is not None:validate()
    pending, reviews = db.session.execute(select(func.count(Job.id), func.count(Job.id).filter(Job.state=='review'))
        .where(Job.account_id==aid,Job.state.in_(PENDING_STATES))).one()
    if reviews:
        raise JobConflict('An earlier operation needs administrator reconciliation. New changes are paused for this account.')
    if pending>=MAX_PENDING_PER_ACCOUNT:
        raise JobConflict('Too many requests are waiting. Check Operations before submitting another.')
    values['message']='Queued. Earlier requests for this account will be processed first.'
    inserted=db.session.execute(insert(Job).values(**values).on_conflict_do_nothing(index_elements=[Job.account_id,Job.request_key]).returning(Job.id)).scalar_one_or_none()
    if inserted is None:
        existing=Job.query.filter_by(account_id=aid,request_key=key).one_or_none()
        if existing is None:
            raise JobConflict('The request could not be queued. Recover using the original request identifier.')
        result=replay_result(account,existing,op,signature,channel)
        if commit:db.session.commit()
        return result
    job=db.session.get(Job,jid)
    result=serialize(job)
    if commit:db.session.commit()
    return result


def submit_web(account,op,*,validate=None):
    key=request.headers.get('Idempotency-Key') or request.form.get('rp_request_id') or secrets.token_hex(16)
    try:
        data=enqueue(account,op,'web:'+key,commit=True,validate=validate)
    except JobConflict as exc:
        db.session.rollback()
        return {'error':str(exc),'operations_url':'/r/operations'},409
    return {'ok':True,'operation':data},202


def claim():
    now=s.now()
    job=db.session.execute(select(Job).from_statement(claim_statement(Job.__table__,now))).scalar_one_or_none()
    if not job:
        db.session.rollback()
        return None
    if (now-job.created_at).total_seconds()>=MAX_WAIT_SECONDS:
        job.state='rejected';job.finished_at=now;job.payload_enc=None;job.stage='not_applied'
        job.message='Request expired while waiting; no change was attempted. Submit a new request.'
        job.notify_after=now if job.channel=='bot' else None
        db.session.commit()
        return None
    jid=job.id
    job.state='running';job.started_at=now;job.attempts+=1;job.stage='preflight';job.message='Checking permissions and resources.'
    attempt=job.attempts
    try:db.session.commit()
    except IntegrityError as exc:
        db.session.rollback()
        if getattr(getattr(exc.orig,'diag',None),'constraint_name',None)=='uq_rp_job_running_account':
            return None
        raise
    except Exception as exc:
        db.session.rollback()
        raise ClaimUncertain(jid,attempt) from exc
    return jid,attempt


def finish(jid,state,message,result=None,expected_attempt=None):
    job=db.session.get(Job,jid,with_for_update=True)
    if not job or job.state!='running' or (expected_attempt is not None and job.attempts!=expected_attempt):return
    job.state=state;job.message=message;job.result=result;job.finished_at=s.now()
    job.stage={'completed':'finalized','rejected':'not_applied','review':'uncertain'}.get(state,job.stage)
    if state!='review':job.payload_enc=None
    job.notify_after=s.now() if job.channel=='bot' else None


def require(account,job,op,host=None):
    from panel_core.authorization_checks import job_envelope_matches
    if not job_envelope_matches(job,op,canonical):
        raise Rejected('Operation identity or integrity changed. Submit a new request.')
    if not account or account.id!=job.account_id or account.session_version!=job.session_version or account.generation!=job.generation:
        raise Rejected('Account or plan changed. Submit a new request.')
    if not account.spec.get('panel_access') or account.state!='active' or account.expires_at<=s.now():raise Rejected('Account access changed.')
    if (job.channel=='bot' or op['action'] not in ('delete','disable')) and not s.active(account):raise Rejected('Account allowance changed.')
    perms=set(account.spec['permissions']);required={op['section'],GRANTS.get(op['action'])}
    if op['action']=='protection':
        if job.channel!='web' or not job.request_key.startswith('web:') or op['section']!='adguard':raise Rejected('Invalid protection operation.')
        required={'manage_content_protection'}
        if op['batch'].get('preset')=='custom':required.add('manage_custom_content_protection')
    if op['action']=='attach':required.update(('create','peers'))
    if op.get('count',1)>1 or op.get('bulk') or op.get('ids'):required.add('bulk')
    if op['action']=='create' and job.channel=='web' and any(i not in account.spec.get('interfaces',[]) for i in op.get('interfaces',[])):
        raise Rejected('Interface permission changed.')
    if not required<=perms:raise Rejected('Operation permission changed.')
    if job.request_key.startswith('app:'):
        from .bot_apps import app_grants, key_name
        from panel_core.application_limits import limits_key, permits
        origin=op.get('application_client_ip')
        if not permits(s.fresh_setting(limits_key('workspace',account.id)),origin):
            raise Rejected('Application credential expired or policy invalid.')
        kid=op.get('application_key_id')
        if kid:
            from .application_credentials import credential, matches, owns_request
            row=credential(s,'workspace',account.id,kid)
            valid=owns_request(job.request_key,kid) and matches(row,op.get('application_key_digest'),origin) and required<=app_grants(account,row)
        else:
            from .application_credentials import owns_request
            from panel_core.auth_security import match_secret
            valid=owns_request(job.request_key) and required<=app_grants(account) and match_secret(op.get('application_key_digest'),s.fresh_setting(key_name('workspace',account.id)))
        if not valid:raise Rejected('Application authorization changed. Submit a new request.')
    if job.channel=='bot':
        from .management_bot import allowed,reserved_ids
        from .telegram_policy import effective
        bot=db.session.get(ManagementBot,account.id)
        if not allowed(account,bot) or bot.revision!=job.bot_revision or account.telegram_id!=job.recipient or not required<=effective(account,fresh=True):
            raise Rejected('Telegram authorization changed.')
        if op['action']=='create' and any(k in op.get('options',{}) for k in ('rp_protection_preset','rp_protection_categories')) and 'manage_content_protection' not in effective(account):
            raise Rejected('Telegram AdGuard authorization changed.')
        if host is not None and bot.bot_id in reserved_ids(host):raise Rejected('Telegram bot identity changed.')
        return bot


def execute_web(a,op,host,usage,record,on_external_start,on_external_rollback):
    section,action=op['section'],op['action']
    if action=='protection':
        from .delegated_adguard import execute_batch
        fresh=db.session.get(Account,a.id,populate_existing=True,with_for_update=True)
        if not fresh or not s.active(fresh) or not fresh.spec.get('panel_access'):raise Rejected('Account access changed.')
        return execute_batch(fresh,op['batch'],on_external_start,op.get('definition_ref'),op.get('review_members',False))
    if action=='create':
        return s.provision(a,op['interfaces'],op['options']['name'],section=='subscriptions',host,
                           options=op['options'],count=op.get('count',1),usage_sample=usage,on_created=record,on_external_start=on_external_start,on_external_rollback=on_external_rollback)
    if action=='attach':
        sid=m.attach_existing(a,op['peer_ids'],op['options'],host)
        return dict(section='subscriptions',ids=[sid])
    if action=='enable' and op.get('recovery_resume') is True:
        m.change(a,section,op['id'],'enable',{},host,recovery_resume=True,on_external_start=on_external_start)
        return dict(section=section,ids=[op['id']])
    ids=op.get('ids') or [op['id']]
    if op.get('ids') and len(ids)==1:
        from .limits import batch
        batch(a,len(ids))
    return m.execute_customer_actions(a,section,action,ids,op.get('options',{}),host)


def rejection_message(exc):
    if isinstance(exc,Rejected):return str(exc)[:240]
    address_code=getattr(exc,'error_code',None) or getattr(exc,'code',None)
    address_messages={
        'address_conflict':'The selected IP address is already in use. Choose Automatic allocation or another available address.',
        'address_pool_exhausted':'No free client address is available on this interface. Select another interface or contact the administrator.',
        'invalid_address':'The selected address is not valid for this interface. Choose Automatic allocation or a valid address.',
        'node_no_available_ip':'The remote interface has no available client address. Choose another interface or contact the administrator.',
    }
    if address_code in address_messages:return address_messages[address_code]
    if isinstance(exc,ValueError):
        detail=str(exc).lower()
        for words,message in (
            (('usage monitor is offline',),'Usage monitor is offline. Ask the administrator to check the monitor service.'),
            (('peer limit','subscription limit','customer limit'),'The plan customer limit has been reached.'),
            (('allows at most',),'The requested batch exceeds the plan operation limit. Reduce the batch size.'),
            (('suspended, expired, or out of traffic',),'The account is suspended, expired, or out of traffic.'),
            (('usage monitor','node usage','usage is unavailable','customer traffic changed'),'Current usage could not be verified. Retry after the monitor updates.'),
            (('creation requests',),'Creation rate limit reached. Wait one minute.'),
            (('plan settings changed',),'The plan settings changed. Review the customer settings again.'),
            (('interface','address'),'Review the selected interface and client address.'),
        ):
            if any(word in detail for word in words):return message
    return 'No customer change was confirmed. Check customer settings and permissions.'


def process(jid,host,expected_attempt):
    started=False
    ever_started=False
    rollback_confirmed=False
    attempt=expected_attempt
    try:
        job=db.session.get(Job,jid,populate_existing=True)
        if not matches_running_attempt(job,attempt):
            db.session.rollback();return
        if job.stage!='preflight':
            raise Rejected('Operation already has an execution marker; reconciliation is required.')
        aid=job.account_id;channel=job.channel
        op=json.loads(s.decrypt(job.payload_enc))
        require(db.session.get(Account,aid),job,op,host)
        if (s.now()-job.created_at).total_seconds()>=MAX_WAIT_SECONDS:raise Rejected('Request expired while waiting. Submit it again.')
        db.session.rollback()
        from .bot_customers import METADATA_FIELDS
        metadata_only=channel=='bot' and op['action']=='edit' and op.get('field') in METADATA_FIELDS
        if op['action']=='create':
            lock=s.provisioning(aid,host,[op['iface']] if channel=='bot' else op['interfaces'],split_usage=True)
        elif metadata_only:
            lock=s.account_settings(aid)
        elif op['action']=='disable':
            lock=s.targeted_disable(aid,op['section'],op.get('ids') or [op['id']])
        else:
            lock=s.locked(aid,wait_seconds=1,additional_interfaces=[])
        with lock as usage:
            job=db.session.get(Job,jid,populate_existing=True);a=db.session.get(Account,aid,populate_existing=True,with_for_update=op['action']=='protection')
            if not matches_running_attempt(job,attempt) or job.stage!='preflight':
                raise Rejected('Operation attempt changed; execution paused.')
            b=require(a,job,op,host)
            if (s.now()-job.created_at).total_seconds()>=MAX_WAIT_SECONDS:raise Rejected('Request expired while waiting. Submit it again.')
            if op['action']=='create':
                if channel=='bot':
                    from .bot_customers import checked_operation
                    checked_operation(a,op,host)
                else:
                    if any(i not in a.spec['interfaces'] for i in op['interfaces']):raise Rejected('Interface permission changed.')
                    m.validate_options(a,op['options'])
            elif channel=='web':
                if op['action']=='protection':
                    from .delegated_adguard import validate_batch
                    try:
                        validate_batch(a,op['batch'])
                    except ValueError as exc:
                        
                        raise Rejected(str(exc)[:220]) from None
                elif op['action']=='attach':
                    for rid in op['peer_ids']:m.target(a,'peers',rid)
                    m.validate_options(a,op['options'])
                else:
                    for rid in op.get('ids') or [op['id']]:m.target(a,op['section'],rid)
                    if op['action']=='edit':m.validate_options(a,op['options'])
            else:
                m.target(a,op['section'],op['id'])
                if op['action']=='edit':
                    from .bot_customers import edit_values
                    _,values,_=edit_values(a,op,host)
                    m.validate_options(a,values)
            if op.get('recovery_resume') is True:
                if channel!='web' or op['action']!='enable' or not job.request_key.startswith('web:recovery:') or op.get('ids'):
                    raise Rejected('Invalid recovery activation request.')
                try:m.check_recovery_resume(a,op['section'],op['id'])
                except ValueError as exc:raise Rejected(str(exc)) from None
            def external_started():
                nonlocal started,ever_started,rollback_confirmed
                from .operation_recovery import mark_applying
                rollback_confirmed=False
                mark_applying(db.engine,Job.__table__,jid,attempt)
                started=ever_started=True
            if op['action'] not in ('create','protection') and op.get('recovery_resume') is not True:external_started()
            def external_rolled_back():
                nonlocal started,rollback_confirmed
                started=False
                rollback_confirmed=True
            protection_request={}
            if op['action']=='create':
                from .delegated_adguard import resolve_creation_protection, preflight_creation
                protection_interfaces=[op['iface']] if channel=='bot' else op['interfaces']
                protection_options=op.get('options',{}) if channel=='bot' or (channel=='web' and job.request_key.startswith('web:')) else {}
                if op.get('definition_ref') is not None:
                    from .adguard_membership import check_reference
                    check_reference(a,op['definition_ref'],protection_options.get('rp_protection_preset'),(protection_options.get('rp_protection_categories') or '').split(',') if protection_options.get('rp_protection_categories') else [])
                protection_request=resolve_creation_protection(a,protection_options,protection_interfaces)
                if protection_request:preflight_creation(a,protection_request,op.get('count',1))
            protection_label=', '.join(sorted({x[0] for x in protection_request.values()}))
            def record(current,result):
                current_job=db.session.get(Job,jid)
                if not current_job or current_job.state!='running' or current_job.attempts!=attempt:
                    raise RuntimeError('Operation attempt changed before finalization.')
                require(current,current_job,op,host)
                if protection_request:
                    result={**result,'protection':{'state':'pending','preset':protection_label, 'message':'Customer created. Protection assignment is not yet confirmed.'}}
                finish(jid,'completed','Customer created; protection not yet confirmed.' if protection_request else 'Operation completed.',result,expected_attempt=attempt)
            if channel=='bot':
                from .management_bot import execute
                result=execute(a,b,op,host,usage_sample=usage,on_created=record,on_external_start=external_started,on_external_rollback=external_rolled_back)
            else:result=execute_web(a,op,host,usage,record,external_started,external_rolled_back)
            finish(jid,'completed','Operation completed.',result,expected_attempt=attempt)
            if protection_request:
                
                
                
                db.session.commit()
                persisted=db.session.get(Job,jid,populate_existing=True)
                if (persisted and persisted.state=='completed' and persisted.attempts==attempt
                        and (persisted.result or {}).get('ids')==result.get('ids')
                        and (persisted.result or {}).get('protection',{}).get('state')=='pending'):
                    try:
                        fresh=db.session.get(Account,aid,populate_existing=True,with_for_update=True)
                        require(fresh,persisted,op,host)
                        from .delegated_adguard import resolve_creation_protection,apply_created_protection
                        selection=resolve_creation_protection(fresh,protection_options,protection_interfaces)
                        if selection!=protection_request:raise ValueError('Protection permission changed.')
                        if op.get('definition_ref') is not None:
                            from .adguard_membership import check_reference
                            check_reference(fresh,op['definition_ref'],protection_options.get('rp_protection_preset'),(protection_options.get('rp_protection_categories') or '').split(',') if protection_options.get('rp_protection_categories') else [])
                        outcome=apply_created_protection(fresh,result,selection,op.get('definition_ref'))
                        info={'state':'confirmed' if outcome.get('ok') else 'review','preset':protection_label, 'message':'Protection assignment confirmed by server.' if outcome.get('ok') else 'Protection was not confirmed on every server. Check AdGuard before retrying.'}
                    except Exception:
                        db.session.rollback()
                        info={'state':'review','preset':protection_label,'message':'Customer created; protection could not be confirmed. Check AdGuard before retrying.'}
                    persisted=db.session.get(Job,jid,with_for_update=True,populate_existing=True)
                    if persisted and persisted.state=='completed' and persisted.attempts==attempt:
                        persisted.result={**persisted.result,'protection':info}
                        persisted.message=info['message']
                    db.session.commit()
        current_app.logger.info('Provision operation account=%s id=%s state=completed',aid,jid)
    except Exception as exc:
        db.session.rollback()
        job=db.session.get(Job,jid,with_for_update=True,populate_existing=True)
        if not matches_running_attempt(job,attempt):
            db.session.rollback();return
        disposition=failure_disposition(job.stage, started=started, ever_started=ever_started,
            rollback_confirmed=rollback_confirmed, lock_busy=isinstance(exc,s.WorkspaceLockTimeout),
            attempts=job.attempts, age_seconds=(s.now()-job.created_at).total_seconds())
        if disposition=='requeue':
            job.state='queued';job.started_at=None;job.stage=None
            job.message='Waiting for the selected interface, account or a fresh usage sample.'
            job.available_at=s.now()+timedelta(seconds=min(10,job.attempts))
        elif disposition=='reject':
            message=rejection_message(exc)
            if job.action=='protection' and message=='No customer change was confirmed. Check customer settings and permissions.':
                message='Protection request rejected before host changes. Ask the administrator to check the operation log.'
            finish(jid,'rejected',message,expected_attempt=attempt)
        else:
            finish(jid,'review','Completion could not be verified. Ask the administrator to reconcile before submitting again.',expected_attempt=attempt)
        log=current_app.logger.warning if job.state=='review' else current_app.logger.info
        
        
        if job.action=='protection':
            import traceback
            frame=traceback.extract_tb(exc.__traceback__)[-1:]
            location=f'{frame[0].filename.rsplit(chr(47),1)[-1]}:{frame[0].name}:{frame[0].lineno}' if frame else 'unknown'
            current_app.logger.warning('AdGuard worker %s account=%s id=%s state=%s error=%s at=%s',WORKER_RELEASE,job.account_id,jid,job.state,type(exc).__name__,location)
        else:
            log('Provision operation account=%s id=%s state=%s error=%s',job.account_id,jid,job.state,type(exc).__name__)
        db.session.commit()


def recover(jid=None,attempt=None):
    from .operation_recovery import recover_interrupted
    recover_interrupted(db.session,Job.__table__,s.now(),jid=jid,attempt=attempt)
    db.session.commit()


def recovery_scope(*, shared, wait_seconds=1):
    from contextlib import nullcontext
    from .network_locks import _key, postgres_advisory_operation
    if db.engine.dialect.name != 'postgresql':
        return nullcontext()
    return postgres_advisory_operation(db.engine, [(_key('provision-recovery-v1'), shared)], wait_seconds=wait_seconds)


def run_lane(app,host,stop):
    from .worker_supervision import pulse
    from .network_locks import NetworkLockTimeout
    import time
    uncertain=None
    next_recovery = time.monotonic() + 30
    while not stop.is_set():
        jid=None
        with app.app_context():
            try:
                
                
                
                if time.monotonic() >= next_recovery:
                    next_recovery = time.monotonic() + 30
                    try:
                        with recovery_scope(shared=False, wait_seconds=0):
                            recover()
                    except NetworkLockTimeout:
                        pass
                with recovery_scope(shared=True):
                    if uncertain:
                        recover(uncertain[0],uncertain[1]);uncertain=None
                    claimed=claim()
                    if claimed:
                        jid,attempt=claimed
                        uncertain=claimed
                        process(jid,host,attempt)
                        uncertain=None
                pulse()
            except NetworkLockTimeout:
                pulse()
            except ClaimUncertain as exc:
                uncertain=(exc.jid,exc.attempt)
                app.logger.warning('Provision queue claim needs verification id=%s',exc.jid)
            except Exception as exc:
                app.logger.warning('Provision queue deferred: %s',type(exc).__name__)
            finally:db.session.remove()
        stop.wait(.5 if jid else 1.5)


def bot_result_payload(job, fa):
    from .management_bot import created_reply, reply
    from .bot_customers import button
    if job.state=='completed' and job.action=='create' and job.result:
        payload=created_reply(job.result,fa)
        if job.result.get('protection'):
            status=job.result['protection'].get('state')
            payload['text']+='\n'+(('محافظت تأیید شد.' if status=='confirmed' else 'محافظت هنوز تأیید نشده است؛ وضعیت را در پنل بررسی کنید.') if fa else ('Protection confirmed.' if status=='confirmed' else 'Protection is not confirmed. Check AdGuard in your workspace.'))
    else:
        labels={'queued':('Queued. Waiting for processing.','در صف پردازش.'),
                'running':('Processing your request.','در حال پردازش درخواست.'),
                'completed':('Operation completed.','عملیات انجام شد.'),
                'rejected':('Operation was not completed. Review the settings.','عملیات انجام نشد. تنظیمات را بررسی کنید.'),
                'review':('Administrator review required. Do not repeat the request.','نیاز به بررسی مدیر. درخواست را تکرار نکنید.'),
                'resolved':('Administrator review closed.','بررسی مدیر پایان یافت.')}
        message=labels.get(job.state,('Unknown status.','وضعیت نامشخص.'))[int(fa)]
        if job.state in ('queued','running','rejected') and job.message:
            message+=('\nجزئیات: ' if fa else '\nDetails: ')+job.message[:240]
        label=('کاربران' if job.section=='peers' else 'اشتراک‌ها') if fa else 'View customers'
        rows=[[button(label,job.section+' 0')]]
        if job.state in ('queued','running','review'):
            rows.insert(0,[button('بررسی وضعیت' if fa else 'Check status','operation '+job.id)])
        payload=reply(message,rows)
    payload['text']+='\n'+('کد پیگیری: ' if fa else 'Reference: ')+job.id
    return payload


def bot_status(account, bot, jid):
    from .management_bot import allowed, reply
    from .telegram_policy import effective
    fa=bot.language=='fa'
    job=Job.query.filter_by(id=jid,account_id=account.id,channel='bot').one_or_none() if re.fullmatch(r'[0-9a-f]{32}',jid) else None
    if (not job or not allowed(account,bot) or job.recipient!=account.telegram_id
            or job.bot_revision!=bot.revision or job.session_version!=account.session_version
            or job.generation!=account.generation or not {job.section,GRANTS.get(job.action)}<=effective(account)):
        return reply('درخواست یافت نشد یا دسترسی تغییر کرده است.' if fa else 'Operation not found or access changed.')
    return bot_result_payload(job,fa)


def notify_one(shard=None, confirmed=None):
    from .management_bot import allowed, reserved_ids
    from .telegram_policy import effective
    from .worker import telegram, TelegramTransportError
    if confirmed:
        jid, delivered_at = next(iter(confirmed.items()))
        job = db.session.get(Job, jid, with_for_update=True)
        if job and job.notified_at is None:
            job.notified_at = delivered_at
            job.notify_after = None
        db.session.commit()
        confirmed.pop(jid, None)
        return True
    query=Job.query.filter(Job.channel=='bot',Job.state.in_(FINAL),Job.notified_at.is_(None),
                         Job.notify_after<=s.now(),Job.notify_attempts<6)
    if shard is not None:
        query=query.filter(Job.account_id % 2 == shard)
    job=query.order_by(Job.notify_after,Job.id).first()
    if not job:return False
    jid=job.id;aid=job.account_id;a=db.session.get(Account,aid);b=db.session.get(ManagementBot,aid)
    if (not allowed(a,b) or b.revision!=job.bot_revision or a.telegram_id!=job.recipient
        or a.session_version!=job.session_version or a.generation!=job.generation
        or not {job.section,GRANTS[job.action]}<=effective(a)):
        job.notify_after=None;db.session.commit()
        current_app.logger.warning('Provision result suppressed account=%s id=%s reason=authorization_changed',aid,jid)
        return True
    if b.bot_id in reserved_ids(current_app.extensions['rp_queue_host']):
        job.notify_after=None;db.session.commit()
        current_app.logger.warning('Provision result suppressed account=%s id=%s reason=bot_identity_conflict',aid,jid)
        return True
    recipient=job.recipient;token=s.decrypt(b.token_enc)
    payload=bot_result_payload(job,b.language=='fa')
    job.notify_after=s.now()+timedelta(seconds=120)
    db.session.commit()
    try:telegram(token,'sendMessage',{'chat_id':recipient,**payload})
    except Exception as exc:
        job=db.session.get(Job,jid)
        if not job:return True
        job.notify_attempts+=1
        retryable=not isinstance(exc,TelegramTransportError) or exc.retryable
        retryable=retryable and job.notify_attempts<6
        delay=max(getattr(exc,'retry_after',0),min(300,10*2**job.notify_attempts))
        job.notify_after=s.now()+timedelta(seconds=delay) if retryable else None
        current_app.logger.warning('Provision result delivery %s account=%s id=%s attempt=%s error=%s code=%s',
            'retry' if retryable else 'stopped',aid,jid,job.notify_attempts,type(exc).__name__,getattr(exc,'code',None))
    else:
        delivered_at=s.now()
        if confirmed is not None:
            confirmed[jid]=delivered_at
        job=db.session.get(Job,jid)
        if job:
            job.notified_at=delivered_at;job.notify_after=None
        db.session.commit()
        if confirmed is not None:
            confirmed.pop(jid,None)
        current_app.logger.info('Provision result delivered account=%s id=%s',aid,jid)
        return True
    db.session.commit()
    return True


def run_notifications(app,stop,shard=0):
    confirmed={}
    from .worker_supervision import pulse
    from .worker import workspace_telegram_clients
    with workspace_telegram_clients() as connect:
        connect()
        while not stop.is_set():
            processed=False
            with app.app_context():
                try:
                    from .network_locks import delivery_lock_keys, postgres_advisory_operation
                    from contextlib import nullcontext
                    scope = (postgres_advisory_operation(db.engine, delivery_lock_keys(shard), wait_seconds=0)
                             if db.engine.dialect.name == 'postgresql' else nullcontext())
                    with scope:
                        processed=notify_one(shard,confirmed)
                    pulse()
                except Exception as exc:
                    if type(exc).__name__ == 'NetworkLockTimeout':
                        pulse()
                    else:
                        app.logger.warning('Provision result delivery deferred: %s',type(exc).__name__)
                finally:db.session.remove()
            stop.wait(.1 if processed else 1)


def prepare(app,host,stop):
    app.extensions['rp_queue_host']=host
    app.logger.warning('AdGuard provisioning worker %s loaded from %s fingerprint=%s', WORKER_RELEASE, __file__, WORKER_FINGERPRINT[:12])
    while not stop.is_set():
        with app.app_context():
            try:
                with recovery_scope(shared=False):
                    recover()
                return True
            except Exception as exc:
                app.logger.warning('Provision queue startup deferred: %s',type(exc).__name__)
            finally:db.session.remove()
        stop.wait(5)
    return False


def register(bp,member,admin):
    @bp.get('/r/api/operations/request/<key>')
    @member()
    def operation_by_request(key):
        if not re.fullmatch(r'[A-Za-z0-9:_-]{1,92}',key):abort(404)
        job=Job.query.filter_by(account_id=g.reseller.id,request_key='web:'+key,channel='web').first_or_404()
        response=current_app.json.response(serialize(job))
        response.headers['Cache-Control']='private, no-store'
        return response

    @bp.get('/r/api/operations/<jid>')
    @member()
    def operation_status(jid):
        job=Job.query.filter_by(id=jid,account_id=g.reseller.id).first_or_404()
        response=current_app.json.response(serialize(job))
        response.headers['Cache-Control']='private, no-store'
        return response

    @bp.get('/r/operations')
    @bp.get('/r/operations/<jid>')
    @member()
    def operations(jid=None):
        query=Job.query.filter_by(account_id=g.reseller.id)
        if jid:query=query.filter_by(id=jid)
        from .operation_history import history_page
        history=None
        if jid:
            rows=query.all()
            if not rows:abort(404)
        else:
            rows,history=history_page(query,Job,request.args)
        return render_template('reseller/operations.html',rows=rows,administrator=False,account=g.reseller,reseller_mode=True,section='operations',HAS_NODES=False,HAS_SETTINGS=False,detail_id=jid,history=history)

    @bp.get('/resellers/operations')
    @admin
    def admin_operations():
        from .operation_history import history_page
        rows,history=history_page(Job.query,Job,request.args,administrator=True)
        details={}
        for job in rows:
            if job.state!='review' or not job.payload_enc:continue
            try:
                op=json.loads(s.decrypt(job.payload_enc))
                if op.get('action')=='protection':
                    details[job.id]=dict(interfaces=[],targets=[str(t['kind'])+':'+str(t['id']) for t in op['batch'].get('targets',[])],name='AdGuard '+(op['batch'].get('preset') or ('resume workspace' if op['batch'].get('enabled') else 'pause workspace')))
                    continue
                details[job.id]=dict(interfaces=op.get('interfaces') or ([op['iface']] if op.get('iface') else []),targets=op.get('ids') or op.get('peer_ids') or ([op['id']] if op.get('id') else []),name=str((op.get('options') or {}).get('name',''))[:48])
            except Exception:details[job.id]={}
        return render_template('reseller/operations.html',rows=rows,administrator=True,details=details,detail_id=None,history=history)

    @bp.post('/resellers/operations/<jid>/resolve')
    @admin
    def resolve_operation(jid):
        if request.form.get('confirm')!='REVIEWED':raise ValueError('Confirm the interface and database were reconciled.')
        job=db.session.get(Job,jid,with_for_update=True)
        if not job or job.state!='review':abort(404)
        job.state='resolved';job.stage='resolved';job.payload_enc=None;job.message='Administrator closed the reconciliation review.'
        from flask_login import current_user
        s.audit(current_user.username,'provision_review_closed',jid)
        db.session.commit()
        return redirect(url_for('reseller.admin_operations'))
