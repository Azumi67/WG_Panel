"""Shared input and display contract for bandwidth limits (Mbps)."""
import re

KEYS = ('qos_down', 'qos_up')
MAX_MBPS = 100000
PAIR_PROMPT = 'Enter download and upload in Mbps, separated by a space (e.g. 25 10). Use 0 for no limit at this level.'


def speed(value):
    raw = str(value if value not in (None, '') else '0').strip()
    if not re.fullmatch(r'[0-9]{1,6}', raw) or int(raw) > MAX_MBPS:
        raise ValueError('Enter whole Mbps from 0 to 100000.')
    return int(raw)


def parse_pair(raw):
    parts = str(raw).split()
    if len(parts) != 2:
        raise ValueError(PAIR_PROMPT)
    try:
        # Accept Persian and Arabic decimal digits in Telegram.
        return dict(zip(KEYS, (speed(str(int(p))) for p in parts
                                if p.isdecimal() and len(p) <= 6), strict=True))
    except (ValueError, TypeError):
        raise ValueError(PAIR_PROMPT) from None


def pair_label(down, up, *, fa=False):
    def label(value):
        if not value:
            return 'بدون محدودیت' if fa else 'Unlimited'
        return f'{value} Mbps'
    return ('دانلود: ' if fa else '↓ ') + label(down) + (' · آپلود: ' if fa else ' · ↑ ') + label(up)
