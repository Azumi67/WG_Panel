"""Host-local, immutable encrypted DNS library revisions. Fetching never deploys."""
import hashlib
import ipaddress
import json
import re
import time
from pathlib import Path

MAX_BYTES = 2 * 1024 * 1024
MAX_FEED = 20000
MAX_CUSTOM = 500
DIGEST = re.compile(r'[a-f0-9]{64}')
HOST_FEEDS = ('https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/wildcard/doh-onlydomains.txt', 'https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/doh-onlydomains.txt')
IP_FEEDS = ('https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/ips/doh.txt', 'https://raw.githubusercontent.com/hagezi/dns-blocklists/main/ips/doh.txt')


EXTRA_HOSTS = ('dns.adguard-dns.com','family.adguard-dns.com','unfiltered.adguard-dns.com',
    'dns.nextdns.io','dns.controld.com','freedns.controld.com','family-filter-dns.cleanbrowsing.org',
    'adult-filter-dns.cleanbrowsing.org','security-filter-dns.cleanbrowsing.org',
    'dns.mullvad.net','doh.opendns.com','doh.familyshield.opendns.com','dns.sb',
    'dns.alidns.com','doh.pub','doh.360.cn','dns.yandex.net','dns.quad9.net',
    'dns10.quad9.net','dns11.quad9.net','dns12.quad9.net')
EXTRA_IPS = ('94.140.14.14','94.140.15.15','94.140.14.15','94.140.15.16',
    '94.140.14.140','94.140.14.141','2a10:50c0::ad1:ff','2a10:50c0::ad2:ff',
    '2a10:50c0::bad1:ff','2a10:50c0::bad2:ff','2a10:50c0::1:ff','2a10:50c0::2:ff',
    '76.76.2.11','76.76.10.11','76.76.2.22','76.76.10.22','2606:1a40::11',
    '2606:1a40:1::11','2606:1a40::22','2606:1a40:1::22',
    '185.228.168.168','185.228.169.168','185.228.168.10','185.228.169.11',
    '185.228.168.9','185.228.169.9')


def ip(value):
    if not isinstance(value,str) or '%' in value or '/' in value: raise ValueError('Use a single public IP address, not a network or scoped address')
    a=ipaddress.ip_address(value)
    if not a.is_global or a.is_multicast or a.is_reserved or a.is_loopback or a.is_link_local or getattr(a,'ipv4_mapped',None):
        raise ValueError('Only public unicast endpoint IPs are accepted')
    return str(a)


def host(base,value):
    if not isinstance(value,str): raise ValueError('Invalid resolver hostname')
    return base.domain(value)


def entries(base,text,limit=MAX_CUSTOM,kind='mixed'):
    if not isinstance(text,str) or len(text.encode('utf-8'))>MAX_BYTES: raise ValueError('Invalid or oversized endpoint list')
    hosts=set(); ips=set()
    for line in text.splitlines():
        line=line.strip()
        if not line or line.startswith('#'): continue
        if kind=='ip': ips.add(ip(line))
        elif kind=='host': hosts.add(host(base,line))
        else:
            try: ipaddress.ip_address(line)
            except ValueError: hosts.add(host(base,line))
            else: ips.add(ip(line))
        if len(hosts)+len(ips)>limit: raise ValueError('Endpoint list exceeds limit')
    return sorted(hosts),sorted(ips)


def builtin(base):
    return {'hosts':sorted(set(base.DOH_HOSTS)|set(EXTRA_HOSTS)),
            'ips':sorted({ip(x) for x in EXTRA_IPS+tuple(x for xs in base.DOH_ENDPOINTS.values() for x in xs)})}


def legacy(base):
    return {'hosts':list(base.DOH_HOSTS),'ips':[x for xs in base.DOH_ENDPOINTS.values() for x in xs]}


def defaults():
    return {'extended':False,'extended_ips':False,'auto_refresh':False,'custom':'','exceptions':'','feed_hosts':[],'feed_ips':[],'fetched_at':0,'digest':None}


def load(base,categories):
    p=base.ROOT/'doh-library.json'
    return json.loads(categories.secure_file(p).read_text()) if p.exists() else defaults()


def effective(base,row):
    built=builtin(base); custom_h,custom_i=entries(base,row['custom']); except_h,except_i=entries(base,row['exceptions'])
    hosts=set(built['hosts'])|set(custom_h)|(set(row['feed_hosts']) if row['extended'] else set())
    ips=set(built['ips'])|set(custom_i)|(set(row['feed_ips']) if row['extended_ips'] else set())
    def suffixes(d):
        labels=d.split('.');return ('.'.join(labels[i:]) for i in range(len(labels)))
    allow=set(except_h)
    hosts={h for h in hosts if not any(a in allow for a in suffixes(h))}
    if any(any(p in hosts for p in suffixes(a)) for a in allow):
        raise ValueError('Hostname exception is inside a blocked parent; except the parent hostname instead')
    ips-=set(except_i)
    if len(hosts)+len(ips)>MAX_FEED*2+MAX_CUSTOM+100: raise ValueError('Combined endpoint library too large')
    return {'hosts':sorted(hosts),'ips':sorted(ips)}


def encoded(value):
    return json.dumps(value,sort_keys=True,separators=(',',':'))


def snapshot(base,categories,digest):
    if not isinstance(digest,str) or not DIGEST.fullmatch(digest): raise ValueError('Invalid endpoint revision')
    raw=categories.secure_file(base.ROOT/('doh-'+digest+'.json')).read_bytes()
    if hashlib.sha256(raw).hexdigest()!=digest: raise ValueError('Endpoint revision integrity check failed')
    value=json.loads(raw)
    if set(value)!={'hosts','ips'} or any(not isinstance(value[k],list) for k in value): raise ValueError('Invalid endpoint snapshot')
    return value


def policy(base,categories,p):
    return snapshot(base,categories,p['doh_revision']) if p.get('doh_revision') else legacy(base)


def persist(base,categories,row):
    value=effective(base,row); raw=encoded(value); digest=hashlib.sha256(raw.encode()).hexdigest()
    path=base.ROOT/('doh-'+digest+'.json')
    if len(raw.encode())>MAX_BYTES: raise ValueError('Endpoint snapshot too large')
    if not path.exists(): base.atomic(path,raw)
    else: snapshot(base,categories,digest)
    row=dict(row,digest=digest)
    base.atomic(base.ROOT/'doh-library.json',encoded(row))
    return row


def configure(base,categories,data):
    row=load(base,categories)
    for k in ('extended','extended_ips','auto_refresh'):
        if type(data.get(k)) is not bool: raise ValueError('Invalid endpoint library option')
        row[k]=data[k]
    if row['extended_ips'] and not row['extended']: raise ValueError('Enable the extended hostname feed first')
    if row['auto_refresh'] and not row['extended']: raise ValueError('Enable the extended feed first')
    for k in ('custom','exceptions'):
        h,i=entries(base,data.get(k));row[k]='\n'.join(h+i)
    return persist(base,categories,row)


def fetch(sources,urls):
    try: return sources.download(urls[0],MAX_BYTES)
    except (ValueError,OSError): return sources.download(urls[1],MAX_BYTES)


def refresh(base,categories,sources,read_state,*,scheduled=False):
    
    with base.locked():
        before=load(base,categories)
        if scheduled and not before['auto_refresh']: return False
        if not before['extended']: raise ValueError('Save settings with the extended feed enabled first')
        if read_state().get('pending'): raise ValueError('Resolve the staged deployment before refreshing endpoints')
    hosts,_=entries(base,fetch(sources,HOST_FEEDS).decode('utf-8-sig'),MAX_FEED,'host')
    if len(hosts)<100 or len(hosts)<len(before['feed_hosts'])//2: raise ValueError('Unexpectedly small hostname feed; previous revision retained')
    ips=before['feed_ips']
    if before['extended_ips']:
        _,ips=entries(base,fetch(sources,IP_FEEDS).decode('utf-8-sig'),MAX_FEED,'ip')
        if len(ips)<10 or len(ips)<len(before['feed_ips'])//2: raise ValueError('Unexpectedly small IP feed; previous revision retained')
    with base.locked():
        if read_state().get('pending') or load(base,categories)!=before: raise ValueError('Endpoint settings changed during download; retry')
        persist(base,categories,dict(before,feed_hosts=hosts,feed_ips=ips,fetched_at=int(time.time())))
    return True


def summary(base,categories,state):
    row=load(base,categories); value=effective(base,row); built=builtin(base)
    return {**{k:row[k] for k in ('extended','extended_ips','auto_refresh','custom','exceptions','fetched_at','digest')},
            'builtin_hosts':len(built['hosts']),'builtin_ips':len(built['ips']),
            'feed_hosts':len(row['feed_hosts']),'feed_ips':len(row['feed_ips']),
            'hosts':len(value['hosts']),'ipv4':sum(ipaddress.ip_address(a).version==4 for a in value['ips']),
            'ipv6':sum(ipaddress.ip_address(a).version==6 for a in value['ips']),
            'default_revision':state.get('doh_default_revision'),
            'running_revisions':sorted({p.get('doh_revision') or 'legacy' for p in state.get('active',[]) if p.get('restrict_doh')})}
