#!/usr/bin/env python3
"""Install locally obtained, authorized PNG brand assets; no network access.
Usage: python scripts/install_payment_logos.py /path/to/approved-logos
Input files must be named using the supported keys documented below.
"""
from pathlib import Path
import argparse
import json
import os
import tempfile
from PIL import Image

KEYS = ('saderat','mellat','melli','tejarat','sepah','pasargad','saman','parsian','refah','ayandeh','shahr','keshavarzi','maskan','karafarin','mehr-iran','resalat','blubank','trx','usdt')

def install(source, destination):
    source = Path(source); destination=Path(destination)
    if not source.is_dir(): raise ValueError('Source logo directory does not exist.')
    destination.mkdir(parents=True, exist_ok=True)
    manifest={'custom':'custom.svg'} if (destination/'custom.svg').is_file() else {}
    for key in KEYS:
        path=source/(key+'.png')
        if not path.is_file():
            
            if (destination/(key+'.png')).is_file(): manifest[key]=key+'.png'
            elif (destination/(key+'.svg')).is_file(): manifest[key]=key+'.svg'
            continue
        if path.stat().st_size > 5*1024*1024: raise ValueError(f'{path.name}: image too large')
        with Image.open(path) as image:
            if image.format!='PNG' or image.width>4096 or image.height>4096 or getattr(image,'n_frames',1)!=1:
                raise ValueError(f'{path.name}: expected a static PNG at most 4096×4096')
            
            image=image.convert('RGBA');image.thumbnail((512,512),Image.Resampling.LANCZOS)
            with tempfile.NamedTemporaryFile(dir=destination,suffix='.png',delete=False) as tmp:
                image.save(tmp,format='PNG');name=tmp.name
            os.chmod(name,0o644);os.replace(name,destination/(key+'.png'))
        manifest[key]=key+'.png'
    with tempfile.NamedTemporaryFile(dir=destination,mode='w',encoding='utf-8',delete=False) as tmp:
        json.dump(manifest,tmp,sort_keys=True);name=tmp.name
    os.chmod(name,0o644);os.replace(name,destination/'manifest.json')
    return manifest

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('source',type=Path);args=parser.parse_args()
    target=Path(__file__).resolve().parents[1]/'reseller_portal/static/payment-icons'
    print('Installed:',', '.join(install(args.source,target)) or 'No logos found')
