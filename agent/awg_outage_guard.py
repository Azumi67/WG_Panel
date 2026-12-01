import json
import os
import re
import time
from pathlib import Path

from agent import awg_interfaces as awg
from panel_core.awg_backup import private_bytes, key_valid

LEASE_SECONDS = 120
MAX_BYTES = 2**63 - 1


def selected():
    return {awg.name_of(v.strip()) for v in os.getenv('WG_NODE_AWG_OUTAGE_GUARD_INTERFACES','').split(',') if v.strip()}


def peer_mode():
    return os.getenv('WG_NODE_AWG_OUTAGE_PEER_MODE', '').lower() in ('1', 'true', 'yes')


def epoch(record):
    value = awg.command('systemctl','show',awg.unit(record['name']),'--property=InvocationID','--value')
    if not re.fullmatch(r'[0-9a-f]{32}', value) or value == '0'*32:
        raise RuntimeError('AWG runtime invocation unavailable.')
    return value


def boot_id():
    return Path('/proc/sys/kernel/random/boot_id').read_text().strip()


def path(record):
    return awg.directory()/awg.name_of(record['name'])/'.outage-grant.json'


def read(record):
    try:
        value = json.loads(private_bytes(path(record)))
    except FileNotFoundError:
        return None
    if not isinstance(value,dict) or value.get('state') not in ('granted','tripped'):
        raise ValueError('Invalid AWG outage guard state.')
    return value


def save(record,value):
    awg.atomic_replace(path(record),json.dumps(value,sort_keys=True,allow_nan=False)+'\n',0o600)


def validate_rows(rows):
    if not isinstance(rows,list) or len(rows)>4096:
        raise ValueError('Invalid AWG outage grant inventory.')
    result={}
    for row in rows:
        if not isinstance(row,dict) or set(row)!={'public_key','raw_total','remaining_bytes','expires_at'}:
            raise ValueError('Invalid AWG outage grant row.')
        key=row['public_key']; raw=row['raw_total']; remaining=row['remaining_bytes']; expiry=row['expires_at']
        if not key_valid(key) or key in result or type(raw) is not int or not 0<=raw<=MAX_BYTES:
            raise ValueError('Invalid AWG outage grant identity or baseline.')
        if remaining is not None and (type(remaining) is not int or not 0<=remaining<=MAX_BYTES-raw):
            raise ValueError('Invalid AWG outage grant byte budget.')
        if expiry is not None and (type(expiry) is not int or not 0<expiry<=253402300799):
            raise ValueError('Invalid AWG outage grant expiry.')
        result[key]=row
    return result


def violation(grant, samples, invocation, boot, monotonic_now, wall_now):
    if not grant or grant.get('state')!='granted':
        return 'grant_missing_or_latched'
    if grant.get('epoch')!=invocation or grant.get('boot')!=boot:
        return 'runtime_changed'
    issued=grant.get('issued_monotonic')
    if type(issued) not in (int,float) or not 0<=issued<=monotonic_now or monotonic_now-issued>=LEASE_SECONDS:
        return 'controller_grant_expired'
    policies=validate_rows(grant.get('peers'))
    last=grant.get('last_observed',{})
    if not isinstance(last,dict) or any(k not in policies or type(v) is not int or not 0<=v<=MAX_BYTES for k,v in last.items()):
        return 'checkpoint_invalid'
    if set(policies)!=set(samples):
        return 'peer_inventory_changed'
    for key,row in policies.items():
        total=samples[key]
        if type(total) is not int or not max(row['raw_total'],last.get(key,0))<=total<=MAX_BYTES:
            return 'counter_reset_or_invalid'
    for key,row in policies.items():
        total=samples[key]
        if row['expires_at'] is not None and wall_now>=row['expires_at']:
            return 'peer_time_limit'
        remaining=row['remaining_bytes']
        if remaining is not None and total-row['raw_total']>=remaining:
            return 'peer_byte_limit'
    return None


def samples(record):
    from agent import awg_customers as c
    _,_,peers,active=c.snapshot(record)
    before=epoch(record)
    result=c.counter_rows(record,peers,active,include_epoch=False)
    if result.get('runtime_available') is not True or epoch(record)!=before:
        raise RuntimeError('AWG runtime changed during outage guard sample.')
    return before,{row['public_key']:row['rx_bytes']+row['tx_bytes'] for row in result['peers']}


def grant(record,data):
    if record['name'] not in selected():
        raise ValueError('AWG outage guard is not enabled for this interface.')
    rows=validate_rows(data.get('peers'))
    old=read(record)
    invocation, current=samples(record)
    if old:
        if old['state']=='tripped' or old.get('epoch')!=invocation or old.get('boot')!=boot_id():
            raise RuntimeError('AWG outage guard requires local accounting review before renewal.')
        old_rows=validate_rows(old.get('peers'))
        last=old.get('last_observed',{})
        if not isinstance(last,dict) or any(k not in old_rows or type(v) is not int or not 0<=v<=MAX_BYTES for k,v in last.items()):
            raise RuntimeError('AWG outage guard checkpoint requires local accounting review.')
        if any(current[k]<max(old_rows[k]['raw_total'],last.get(k,0)) for k in current.keys() & old_rows.keys()):
            raise RuntimeError('AWG outage guard counter reset requires local accounting review.')
        issued=old.get('issued_monotonic')
        if type(issued) not in (int,float) or not 0<=issued<=time.monotonic() or time.monotonic()-issued>=LEASE_SECONDS:
            raise RuntimeError('AWG outage guard grant expired; local review required.')
    if data.get('epoch')!=invocation or set(rows)!=set(current):
        raise RuntimeError('AWG outage grant inventory or invocation changed.')
    shared = data.get('shared_budget', False)
    if type(shared) is not bool:
        raise ValueError('Invalid AWG shared budget flag.')
    bound = data.get('reservation_bound', False)
    if type(bound) is not bool or (bound and not shared):
        raise ValueError('Invalid reservation-bound grant.')
    if old and (old.get('reservation_bound', False) or bound):
        if not bound or not old.get('reservation_bound') or set(rows) != set(old_rows):
            raise RuntimeError('Reservation membership or mode changed; local review required.')
        for key, row in rows.items():
            prior = old_rows[key]
            old_limit, new_limit = prior['remaining_bytes'], row['remaining_bytes']
            if row['raw_total'] < prior['raw_total']:
                raise RuntimeError('Reservation baseline regressed.')
            if old_limit is not None and (new_limit is None or row['raw_total'] + new_limit > prior['raw_total'] + old_limit):
                raise RuntimeError('Reservation ceiling cannot increase without review.')
            if prior['expires_at'] is not None and (row['expires_at'] is None or row['expires_at'] > prior['expires_at']):
                raise RuntimeError('Reservation expiry cannot increase without review.')
    suspended = (old or {}).get('suspended', {})
    if suspended and (shared or (old or {}).get('shared_budget')):
        raise RuntimeError('Shared quota suspension requires accounting review before renewal.')
    if not isinstance(suspended, dict) or set(suspended) & set(current):
        raise RuntimeError('AWG suspended peer inventory requires local review.')
    value={'state':'granted','epoch':invocation,'boot':boot_id(),'issued_monotonic':time.monotonic(),'peers':list(rows.values()),'last_observed':current,'last_observed_at':int(time.time()),'suspended':suspended,'peer_mode':peer_mode(),'shared_budget':shared,'reservation_bound':bound}
    reason=violation(value,current,invocation,value['boot'],time.monotonic(),time.time())
    if reason:
        raise RuntimeError('AWG outage grant already exhausted or invalid.')
    save(record,value)
    return {'ok':True,'iface':record['name'],'lease_seconds':LEASE_SECONDS}


def suspend_exhausted(record, stored, current, wall_now):
    from agent import awg_customers as c, awg_receipts
    import uuid
    policies = validate_rows(stored['peers'])
    exhausted = {}
    for key, row in policies.items():
        if row['expires_at'] is not None and wall_now >= row['expires_at']:
            exhausted[key] = 'peer_time_limit'
        elif row['remaining_bytes'] is not None and current[key] - row['raw_total'] >= row['remaining_bytes']:
            exhausted[key] = 'peer_byte_limit'
    if not exhausted:
        raise RuntimeError('No exhausted peer identified.')
    suspended = dict(stored.get('suspended', {}))
    save(record, dict(stored, state='tripped', reason='peer_suspension_in_progress'))
    for key, reason in exhausted.items():
        request = dict(action='disable', public_key=key)
        previous = awg_receipts.read(record)
        if previous and previous['state'] == 'pending':
            raise RuntimeError('Previous AWG operation outcome uncertain.')
        awg_receipts.write(record, dict(id=uuid.uuid4().hex, digest=awg_receipts.fingerprint(request), state='pending'))
        response = c.apply(record, request)
        receipt = awg_receipts.read(record)
        _, _, persistent, enabled = c.snapshot(record)
        if key not in persistent or key in enabled:
            raise RuntimeError('AWG suspension persistence unconfirmed.')
        if response.get('enabled') is not False or response.get('public_key') != key:
            raise RuntimeError('AWG peer suspension unconfirmed.')
        c.verify_live(record, enabled)
        ips, fields = persistent[key]
        candidate = dict(receipt, result=response, state_digest=awg_receipts.fingerprint({'ips':sorted(ips),'fields':fields,'enabled':False}))
        final = response.get('before_transfer')
        total = current[key]
        if final is not None:
            from panel_core.node_counters import transfer_bytes
            if final.get('runtime_epoch') != stored['epoch']:
                raise RuntimeError('AWG generation changed during suspension.')
            total = sum(transfer_bytes(final))
            if not current[key] <= total <= MAX_BYTES:
                raise RuntimeError('AWG peer suspension counter is inconsistent.')
        suspended[key] = dict(reason=reason, raw_total=total, policy=policies[key], observed_at=int(wall_now))
        save(record, dict(stored, state='tripped', reason='peer_suspension_in_progress', suspended=suspended))
        awg_receipts.write(record, candidate)
        awg_receipts.write(record, dict(candidate, state='confirmed'))
    _, _, _, active = c.snapshot(record)
    remaining = set(policies) - set(exhausted)
    if set(active) != remaining:
        raise RuntimeError('AWG peer inventory changed during suspension.')
    c.verify_live(record, active)
    updated = dict(stored, peers=[policies[k] for k in sorted(remaining)],
                   last_observed={k:current[k] for k in remaining}, suspended=suspended)
    save(record, updated)
    return len(exhausted)


def check(record):
    from agent import awg_customers as c
    stored=None
    try:
        stored=read(record)
        if c.runtime_state(record) == 'inactive':
            if stored and stored['state'] == 'granted':
                save(record, dict(stored, state='tripped', reason='runtime_stopped'))
                return 'runtime_stopped'
            return None
        if c.pending(record['name']).exists() or c.pending(record['name']).is_symlink():
            reason='interrupted_peer_operation'
        else:
            invocation,current=samples(record)
            reason=violation(stored,current,invocation,boot_id(),time.monotonic(),time.time())
            if stored and reason in (None,'peer_byte_limit','peer_time_limit','controller_grant_expired'):
                previous=stored.get('last_observed',{})
                policies=validate_rows(stored['peers'])
                if (stored.get('epoch')==invocation and stored.get('boot')==boot_id()
                        and set(current)==set(policies)
                        and all(type(v) is int and max(policies[k]['raw_total'],previous.get(k,0))<=v<=MAX_BYTES for k,v in current.items())):
                    stored=dict(stored,last_observed=current,last_observed_at=int(time.time()))
            if reason in ('peer_byte_limit','peer_time_limit') and stored and stored.get('peer_mode') is True and peer_mode():
                save(record, stored)
                count = suspend_exhausted(record, stored, current, time.time())
                print('AWG outage guard suspended '+str(count)+' peer(s) on '+record['name'], flush=True)
                return None
            if not reason:
                save(record,stored)
    except Exception:
        reason='sample_unavailable'
        try:
            latest = read(record)
            if latest and latest.get('state') == 'tripped':
                stored = latest
        except Exception:
            pass
    if reason:
        try: save(record,dict(stored or {},state='tripped',reason=reason))
        finally: awg.command('systemctl','stop',awg.unit(record['name']),timeout=50)
    return reason


def main():
    from agent import awg_customers as c
    from agent.node_agent import _node_ops_locked
    import argparse
    parser=argparse.ArgumentParser(description='Check or clear a staged AWG emergency guard latch')
    parser.add_argument('action',nargs='?',choices=('check','clear'),default='check')
    parser.add_argument('--interface')
    parser.add_argument('--confirm-reviewed',action='store_true')
    args=parser.parse_args()
    if args.action=='clear':
        if os.geteuid()!=0 or not args.confirm_reviewed or not args.interface:
            parser.error('Clear requires root, --interface and --confirm-reviewed.')
        name=awg.name_of(args.interface)
        with c.guard(name,_node_ops_locked) as record:
            if c.runtime_state(record)!='inactive':
                raise RuntimeError('Stop the interface before clearing the guard.')
            path(record).unlink(missing_ok=True)
            awg.sync_directory(path(record).parent)
        print('Guard cleared. No interface was started.')
        return 0
    failed=False
    for name in sorted(selected()):
        try:
            with c.guard(name,_node_ops_locked,allow_pending=True) as record:
                reason=check(record)
                if reason: print('AWG outage guard stopped '+name+': '+reason,flush=True)
        except Exception:
            print('AWG outage guard check unavailable for '+name+'; retry on next timer.',flush=True)
            failed=True
    return int(failed)


if __name__=='__main__':
    raise SystemExit(main())
