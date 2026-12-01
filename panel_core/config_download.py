import re


def config_filename(name, fallback='peer'):
    clean = re.sub(r'[^A-Za-z0-9_.-]+', '_', str(name or '')).strip('._')
    clean = re.sub(r'(?:\.conf|\.txt)+$', '', clean, flags=re.I).strip('._')
    return (clean[:120].rstrip('._') or fallback) + '.conf'


def attachment_headers(name, fallback='peer'):
    return {'Content-Type': 'application/octet-stream',
            'Content-Disposition': f'attachment; filename="{config_filename(name, fallback)}"',
            'X-Content-Type-Options': 'nosniff',
            'Cache-Control': 'private, no-store, no-cache, must-revalidate, max-age=0'}
