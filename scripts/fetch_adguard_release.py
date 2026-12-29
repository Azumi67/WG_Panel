#!/usr/bin/env python3
"""Fetch the pinned official release and verify the published GitHub asset digest.
Run as an ordinary user, before running the optional root installer.
"""
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import sys
import tempfile
import urllib.request

VERSION='v1.0.1'
API='https://api.github.com/repos/AdguardTeam/AdGuardHome/releases/tags/'+VERSION
ARCH={'x86_64':'amd64','aarch64':'arm64','armv7l':'armv7','i686':'386','i386':'386'}
LIMIT=128*1024*1024


def fetch(destination):
    arch=ARCH.get(platform.machine().lower())
    if platform.system()!='Linux' or not arch: raise ValueError('Use a supported Linux release asset and its official digest manually')
    name='AdGuardHome_linux_'+arch+'.tar.gz'
    headers={'User-Agent':'WGPanel-Content-Protection','Accept':'application/vnd.github+json'}
    with urllib.request.urlopen(urllib.request.Request(API,headers=headers),timeout=30) as response:
        data=json.loads(response.read(2*1024*1024+1))
    if data.get('tag_name')!=VERSION or data.get('draft') or data.get('prerelease'): raise ValueError('Unexpected upstream release metadata')
    asset=next((a for a in data['assets'] if a.get('name')==name),None)
    digest=(asset or {}).get('digest','')
    url='https://github.com/AdguardTeam/AdGuardHome/releases/download/'+VERSION+'/'+name
    
    if not asset or str(asset.get('browser_download_url','')).lower()!=url.lower() or not re.fullmatch(r'sha256:[0-9a-f]{64}',digest): raise ValueError('Official SHA-256 release asset digest unavailable; download manually')
    size=asset.get('size')
    if type(size) is not int or not 1<=size<=LIMIT: raise ValueError('Unexpected asset size')
    destination.mkdir(parents=True,exist_ok=True)
    target=destination/name
    checksum=destination/(name+'.sha256')
    h=hashlib.sha256();total=0;tmp=None
    try:
        with tempfile.NamedTemporaryFile(dir=destination,delete=False) as f:
            tmp=Path(f.name)
            with urllib.request.urlopen(urllib.request.Request(url,headers={'User-Agent':'WGPanel-Content-Protection'}),timeout=30) as response:
                if not response.geturl().startswith('https://'): raise ValueError('Insecure asset transport')
                while chunk:=response.read(65536):
                    total+=len(chunk)
                    if total>size: raise ValueError('Asset exceeded advertised size')
                    h.update(chunk);f.write(chunk)
        if total!=size or h.hexdigest()!=digest[7:]: raise ValueError('Official asset size or SHA-256 mismatch')
        os.replace(tmp,target);tmp=None
        
        with tempfile.NamedTemporaryFile(mode='w',dir=destination,delete=False) as f:
            f.write(h.hexdigest()+'\n');tmp=Path(f.name)
        os.replace(tmp,checksum);tmp=None
        return target,checksum
    finally:
        if tmp is not None: tmp.unlink(missing_ok=True)


if __name__=='__main__':
    try:
        if len(sys.argv)!=2: raise ValueError('Usage: fetch_adguard_release.py <download-directory>')
        target,digest=fetch(Path(sys.argv[1]).expanduser().resolve())
        print('Verified archive:',target)
        print('SHA-256 file:',digest)
    except Exception as e:
        print(str(e),file=sys.stderr);sys.exit(1)
