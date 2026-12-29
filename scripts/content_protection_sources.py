"""Root-approved HTTPS domain sources; update candidate revisions only."""
import contextlib
import fcntl
import json
import os
from pathlib import Path
import tempfile
import urllib.request
import urllib.error
from urllib.parse import urlsplit


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs):
        raise ValueError('Redirected filter URL; approve its canonical HTTPS URL instead')


def validate_url(url):
    if not isinstance(url,str) or not 1<=len(url)<=2048 or any(ord(c)<=32 for c in url): raise ValueError('Invalid source URL')
    u=urlsplit(url)
    if u.scheme!='https' or not u.hostname or u.username or u.password or u.port not in (443,None) or u.fragment:
        raise ValueError('Use an explicit HTTPS source without credentials, alternate port or fragment')
    return url


def load(base,categories):
    path=base.ROOT/'category-sources.json'
    if not path.exists(): return {}
    raw=json.loads(categories.secure_file(path).read_text())
    if not isinstance(raw,dict) or set(raw)-set(categories.CATEGORIES): raise ValueError('Invalid category source registry')
    return {key:validate_url(value) for key,value in raw.items()}


def configure(base,categories,category,url):
    if category not in categories.CATEGORIES: raise ValueError('Unknown category')
    rows=load(base,categories)
    if url=='off': rows.pop(category,None)
    else: rows[category]=validate_url(url)
    base.atomic(base.ROOT/'category-sources.json',json.dumps(rows,indent=2))
    return {'category':category,'enabled':category in rows}


def download(url,max_bytes):
    
    opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect())
    try:
        with opener.open(urllib.request.Request(validate_url(url),headers={'User-Agent':'WGPanel-Content-Protection','Accept':'text/plain'}),timeout=30) as response:
            if response.geturl()!=url or response.status!=200: raise ValueError('Unexpected filter source response')
            raw=response.read(max_bytes+1)
    except urllib.error.HTTPError as exc:
        raise ValueError(f'Filter source returned HTTP {exc.code}. Try again or upload the domain list manually.') from exc
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise ValueError(f'Cannot reach filter source ({str(exc)[:180]}). Check outbound HTTPS/DNS or upload the list manually.') from exc
    if not raw or len(raw)>max_bytes: raise ValueError('Empty or oversized filter list')
    return raw


def refresh(base,categories):
    
    results={}
    with open(base.ROOT/'category-refresh.lock','a') as f:
        fcntl.flock(f,fcntl.LOCK_EX|fcntl.LOCK_NB)
        with base.locked(): rows=load(base,categories)
        for category,url in rows.items():
            tmp=None
            try:
                raw=download(url,categories.MAX_BYTES)
                with tempfile.NamedTemporaryFile(dir=base.ROOT,delete=False) as file:
                    file.write(raw);tmp=Path(file.name)
                with base.locked():
                    if load(base,categories).get(category)!=url: raise ValueError('Source approval changed while fetching')
                    
                    results[category]=categories.import_list(base,category,tmp)
            except Exception as exc:
                results[category]={'error':str(exc)[:300]}
            finally:
                if tmp is not None: tmp.unlink(missing_ok=True)
    return results
