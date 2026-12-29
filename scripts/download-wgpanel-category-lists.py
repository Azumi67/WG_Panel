#!/usr/bin/env python3
"""Download candidate domain-only lists for WG Panel; never installs or activates them."""
import argparse
import ipaddress
import re
import sys
import tempfile
from pathlib import Path
from urllib.request import Request, urlopen

H = 'https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/wildcard/'
SOURCES = {
    'adult': H + 'nsfw-onlydomains.txt',
    'malware': 'https://malware-filter.gitlab.io/malware-filter/urlhaus-filter-domains-online.txt',
    'phishing': 'https://malware-filter.gitlab.io/malware-filter/phishing-filter-domains.txt',
    'gambling': H + 'gambling.mini-onlydomains.txt',
    'social': H + 'social-onlydomains.txt',
    'ads': H + 'light-onlydomains.txt',
}
LIMIT = 16 * 1024 * 1024
RESERVED = ('wgpanel-probe.invalid', 'malware.testcategory.com', 'nudity.testcategory.com', 'example.com')
PATTERN = re.compile(r'(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?')

def normalize(raw):
    if len(raw) > LIMIT:
        raise ValueError('Feed exceeds 16 MiB')
    domains, skipped = set(), 0
    for n, line in enumerate(raw.decode('utf-8-sig').splitlines(), 1):
        d = line.strip()
        if not d or d.startswith(('#', '!')):
            continue
        d = d.rstrip('.').lower().encode('idna').decode('ascii')
        try:
            ipaddress.ip_address(d)
        except ValueError:
            pass
        else:
            skipped += 1
            continue
        if len(d) > 253 or not PATTERN.fullmatch(d):
            raise ValueError(f'Unsupported entry on line {n}; review source format')
        if any(d == x or x.endswith('.'+d) or d.endswith('.'+x) for x in RESERVED):
            skipped += 1
            continue
        domains.add(d)
        if len(domains) > 600_000:
            raise ValueError('Feed exceeds 600,000 domains; choose a smaller source')
    if not domains:
        raise ValueError('Empty domain list')
    return domains, skipped

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--output', type=Path, default=Path('wgpanel-lists'))
    p.add_argument('--category', choices=SOURCES, action='append')
    args = p.parse_args()
    args.output.mkdir(parents=True, exist_ok=True)
    failed = False
    all_domains = set()
    for key in args.category or SOURCES:
        try:
            url = SOURCES[key]
            with urlopen(Request(url, headers={'User-Agent':'WGPanel-list-helper/1.0'}), timeout=60) as response:
                if not response.geturl().startswith('https://'):
                    raise ValueError('Non-HTTPS response')
                domains, skipped = normalize(response.read(LIMIT+1))
            out = args.output / (key+'.txt')
            text = '# Source: '+url+'\n'+'\n'.join(sorted(domains))+'\n'
            if len(text.encode()) > LIMIT:
                raise ValueError('Output exceeds 16 MiB')
            with tempfile.NamedTemporaryFile(mode='w', encoding='utf-8', dir=args.output, delete=False) as tmp:
                tmp.write(text)
                path = Path(tmp.name)
            path.replace(out)
            all_domains.update(domains)
            print(f'{key}: {len(domains):,} domains; {skipped} IP/reserved entries excluded; {out}')
        except (OSError, ValueError, UnicodeError) as exc:
            failed = True
            print(f'{key}: FAILED: {exc} (existing file unchanged)', file=sys.stderr)
    if len(all_domains)>1_200_000:
        print('WARNING: downloaded categories combined exceed the 1,200,000-domain profile limit. Select fewer categories.')
    print('Candidates only. Review sources, licensing and contents before importing. No firewall or DNS changes made.')
    return int(failed)

if __name__ == '__main__':
    sys.exit(main())
