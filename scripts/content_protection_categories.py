"""Administrator-imported, immutable domain list revisions.
No network downloads, arbitrary URLs or user-selected paths in the HTTP API.
"""
import hashlib
import json
import os
import re
import stat
from pathlib import Path

CATEGORIES = {'adult':'Adult content','malware':'Malware','phishing':'Phishing',
              'gambling':'Gambling','social':'Social networks','ads':'Ads and trackers'}

_H = 'https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/wildcard/'
RECOMMENDED = {
    'adult': ('HaGeZi NSFW', _H+'nsfw-onlydomains.txt'),
    'malware': ('URLhaus', 'https://malware-filter.gitlab.io/malware-filter/urlhaus-filter-domains-online.txt'),
    'phishing': ('Malware Filter', 'https://malware-filter.gitlab.io/malware-filter/phishing-filter-domains.txt'),
    'gambling': ('HaGeZi Gambling Mini', _H+'gambling.mini-onlydomains.txt'),
    'social': ('HaGeZi Social Networks', _H+'social-onlydomains.txt'),
    'ads': ('HaGeZi Multi Light', _H+'light-onlydomains.txt'),
}
RECOMMENDED_MIRRORS = {key: "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/" + url.rsplit("/",1)[-1]
                       for key, (_,url) in RECOMMENDED.items() if url.startswith(_H)}
MAX_DOMAINS = 600_000
MAX_PROFILE_DOMAINS = 1_200_000
MAX_PROFILE_BYTES = 48 * 1024 * 1024
MAX_BYTES = 16 * 1024 * 1024
CUSTOM_ID = re.compile(r'user-[a-z0-9]+(?:-[a-z0-9]+)*')
MAX_CUSTOM_LISTS = 12


def valid_id(key):
    return isinstance(key,str) and (key in CATEGORIES or (len(key)<=45 and CUSTOM_ID.fullmatch(key) is not None))


def custom_label(key):
    return CATEGORIES.get(key, key[5:].replace('-', ' ').title())


DIGEST = re.compile(r'[a-f0-9]{64}')


def secure_file(p):
    s=p.lstat()
    if not stat.S_ISREG(s.st_mode) or s.st_uid != 0 or s.st_mode & 0o022 or s.st_size > MAX_BYTES:
        raise ValueError('Unsafe category list file')
    return p


def directory(base, create=False):
    p=base.ROOT/'categories'
    if create: p.mkdir(mode=0o700,exist_ok=True)
    if p.exists() or p.is_symlink():
        s=p.lstat()
        if not stat.S_ISDIR(s.st_mode) or s.st_uid!=0 or s.st_mode&0o077: raise ValueError('Unsafe category directory')
    return p


def path_for(base, category, digest):
    if not valid_id(category) or not isinstance(digest,str) or not DIGEST.fullmatch(digest):
        raise ValueError('Invalid category revision')
    return secure_file(directory(base)/(category+'-'+digest+'.txt'))


def catalog(base):
    root=directory(base)
    result=[]
    keys=list(CATEGORIES)
    if root.is_dir():
        keys.extend(sorted(p.stem for p in root.glob('user-*.json') if valid_id(p.stem)))
    for key in keys:
        label=custom_label(key)
        item={'id':key,'label':label,'available':False}
        if key in RECOMMENDED: item['recommended_source']=RECOMMENDED[key][0]
        p=root/(key+'.json')
        if p.exists():
            try:
                m=json.loads(secure_file(p).read_text()); f=path_for(base,key,m['digest'])
                item.update(available=True,digest=m['digest'],count=m['count'],updated_at=m['updated_at'])
            except (OSError,ValueError,KeyError,TypeError): pass
        result.append(item)
    return result


def import_list(base, category, source, mode="replace"):
    """Called by the root CLI or bounded authenticated import; source is a domain-only text file."""
    import time
    if not valid_id(category): raise ValueError('Unknown category or invalid custom list name')
    if mode not in ('replace','append'): raise ValueError('Invalid import mode')
    root=directory(base,True)
    existing={x['id']:x for x in catalog(base)}
    if category not in existing and sum(k.startswith('user-') for k in existing)>=MAX_CUSTOM_LISTS:
        raise ValueError('Maximum of 12 named custom lists per host')
    with open(source,'rb') as f: raw=f.read(MAX_BYTES+1)
    if len(raw)>MAX_BYTES: raise ValueError('Category list exceeds 16 MiB')
    domains=set()
    for line in raw.decode('utf-8-sig').splitlines():
        line=line.strip()
        if not line or line.startswith(('#','!')): continue
        
        try: d=base.domain(line)
        except (ValueError,UnicodeError) as exc: raise ValueError('Invalid domain-only list entry: '+line[:100]) from exc
        domains.add(d)
        if len(domains)>MAX_DOMAINS: raise ValueError('Category exceeds 600,000 domains; use a smaller curated list')
    if not domains: raise ValueError('Empty category list')
    if mode=='append' and (root/(category+'.json')).exists() and not existing.get(category,{}).get('available'):
        raise ValueError('Existing list unavailable; review before replacing it')
    if mode=='append' and existing.get(category,{}).get('available'):
        digest=existing[category]['digest']
        old=path_for(base,category,digest).read_bytes()
        if hashlib.sha256(old).hexdigest()!=digest: raise ValueError('Existing category snapshot is corrupt')
        domains.update(base.domain(x) for x in old.decode('ascii').splitlines())
    if len(domains)>MAX_DOMAINS: raise ValueError('Category exceeds 600,000 domains')
    text='\n'.join(sorted(domains))+'\n'
    if len(text.encode())>MAX_BYTES: raise ValueError('Merged list exceeds 16 MiB')
    digest=hashlib.sha256(text.encode()).hexdigest()
    out=root/(category+'-'+digest+'.txt')
    if not out.exists(): base.atomic(out,text)
    else:
        if hashlib.sha256(secure_file(out).read_bytes()).hexdigest()!=digest: raise ValueError('Existing category snapshot is corrupt')
    base.atomic(root/(category+'.json'),json.dumps({'digest':digest,'count':len(domains),'updated_at':int(time.time())}))
    return {'category':category,'digest':digest,'count':len(domains)}


def normalize(base,row):
    categories=row.get('categories',[])
    if not isinstance(categories,list) or len(categories)>len(CATEGORIES)+MAX_CUSTOM_LISTS or any(not valid_id(c) for c in categories) or len(set(categories))!=len(categories):
        raise ValueError('Invalid category selections')
    revisions=row.get('category_revisions',{})
    if not isinstance(revisions,dict) or set(revisions)-set(categories): raise ValueError('Invalid category revisions')
    current={x['id']:x for x in catalog(base)} if categories else {}
    result={}
    for c in sorted(categories):
        digest=revisions.get(c) or current.get(c,{}).get('digest')
        if not digest: raise ValueError('Install a domain list for '+custom_label(c)+' on this host')
        path_for(base,c,digest)
        result[c]=digest
    strict=row.get('restrict_dot',False)
    if type(strict) is not bool: raise ValueError('Invalid encrypted DNS setting')
    doh=row.get('restrict_doh',False)
    if type(doh) is not bool: raise ValueError('Invalid DoH restriction setting')
    return {'categories':sorted(categories),'category_revisions':result,'restrict_dot':strict, **({'restrict_doh':True} if doh else {})}


def domains(base, profile):
    result=set(profile['blocked'])
    total_bytes=0
    for category,digest in profile.get('category_revisions',{}).items():
        raw=path_for(base,category,digest).read_bytes()
        total_bytes += len(raw)
        if total_bytes > MAX_PROFILE_BYTES: raise ValueError('Combined list data exceeds 48 MiB; choose smaller lists')
        if hashlib.sha256(raw).hexdigest()!=digest: raise ValueError('Category revision integrity check failed')
        
        result.update(base.domain(x) for x in raw.decode('ascii').splitlines())
        if len(result)>MAX_PROFILE_DOMAINS: raise ValueError('Combined profile exceeds 1,200,000 unique domains; choose smaller lists')
    allow=set(profile['allowed'])
    def suffixes(d):
        parts=d.split('.')
        return ('.'.join(parts[i:]) for i in range(len(parts)))
    if allow:
        result={d for d in result if not any(a in allow for a in suffixes(d))}
    
    if any(any(s in result for s in suffixes(a)) for a in allow):
        raise ValueError('An allowed subdomain overlaps a blocked parent; remove the parent rule or use a broader exception')
    return sorted(result)


def aggregate(base):
    if not base.nft_table(): return None
    result=base.run(['nft','-j','list','table','inet',base.TABLE])
    totals={'redirect_packets':0,'encrypted_dns_drop_packets':0,'guard_drop_packets':0}
    for item in json.loads(result.stdout).get('nftables',[]):
        row=item.get('rule',{}); chain=row.get('chain'); expr=row.get('expr',[])
        if chain=='dns_redirect': key='redirect_packets'
        elif chain=='encrypted_dns_guard': key='encrypted_dns_drop_packets'
        elif chain=='doh_guard': key='doh_drop_packets'
        elif chain=='resolver_guard': key='guard_drop_packets'
        else: continue
        for x in expr:
            if 'counter' in x: totals[key]=totals.get(key,0)+int(x['counter'].get('packets',0))
    return totals


