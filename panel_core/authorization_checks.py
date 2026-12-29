"""Shared defensive checks for queued operations and Telegram identities."""
import hashlib
import hmac
import ipaddress
import re


def canonical_client_ip(value):
    try:
        if not isinstance(value,str) or '%' in value: raise ValueError()
        return str(ipaddress.ip_address(value))
    except ValueError:
        raise ValueError('Application request origin could not be verified.') from None


def private_actor(chat_type, chat_id, sender_id, expected=None):
    if chat_type != 'private': return False
    actor = str(sender_id or '')
    return bool(re.fullmatch(r'[1-9][0-9]{0,18}',actor) and str(chat_id)==actor
                and (expected is None or str(expected)==actor))


def subscription_membership_valid(owned, linked, existing):
    return bool(owned and linked and all(type(i) is int and i>0 for i in owned+linked+existing)
                and len(owned)==len(set(owned)) and len(linked)==len(set(linked))
                and set(owned)==set(linked)==set(existing))


def job_envelope_matches(job, op, canonical):
    try:
        if not isinstance(op,dict) or op.get('section')!=job.section or op.get('action')!=job.action:
            return False
        if job.channel not in ('web','bot') or not isinstance(job.request_key,str): return False
        if job.channel=='bot':
            if not job.request_key.startswith('tg:'): return False
        elif not job.request_key.startswith(('web:','app:')): return False
        fingerprint=hashlib.sha256(canonical(op).encode()).hexdigest()
        return isinstance(job.fingerprint,str) and hmac.compare_digest(job.fingerprint,fingerprint)
    except (ValueError,TypeError,AttributeError):
        return False
