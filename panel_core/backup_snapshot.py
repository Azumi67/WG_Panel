"""Row-count evidence from the same PostgreSQL snapshot as a custom dump.
Counts are consistency checks, not proof of authenticity or row-level equality.
Legacy archives without this optional member retain their existing restore path.
"""
import json

MEMBER = 'meta/database-inventory.json'
TABLES = {
    'nodes': 'node', 'interfaces': 'interface_config', 'peers': 'peer',
    'subscriptions': 'subscription', 'subscription_peers': 'subscription_peer',
    'short_links': 'short_link', 'administrators': 'admin_account',
    'administrator_2fa': 'admin_twofa', 'resellers': 'rp_account',
    'reseller_plans': 'rp_plan', 'reseller_ownership_rows': 'rp_ownership',
    'reseller_2fa_records': 'rp_account_security',
    'manual_payment_verifications': 'rp_payment_verification',
    'reseller_management_bots': 'rp_management_bot',
    'wallets': 'rp_wallet', 'wallet_entries': 'rp_wallet_entry',
    'wallet_holds': 'rp_wallet_hold', 'wallet_renewals': 'rp_wallet_renewal',
    'commerce_requests': 'rp_commerce_request', 'commerce_receipts': 'rp_commerce_receipt',
    'finance_expenses': 'rp_finance_expense', 'provisioning_jobs': 'rp_provision_job',
}


def collect_counts(connection):
    from sqlalchemy import text
    # Table identifiers come only from the fixed mapping above.
    return {label: int(connection.execute(text('SELECT count(*) FROM public.' + table)).scalar_one())
            for label, table in TABLES.items()}


def add_inventory(archive, counts):
    validate_counts(counts)
    archive.writestr(MEMBER, json.dumps({'version': 1, 'counts': counts}, separators=(',', ':')))


def validate_counts(counts):
    if (not isinstance(counts, dict) or set(counts) != set(TABLES)
            or any(type(value) is not int or value < 0 for value in counts.values())):
        raise ValueError('Invalid backup database inventory.')
    return counts


def read_inventory(archive, integrity):
    if MEMBER not in archive.namelist():
        return None
    if integrity != 'sha256-checked':
        raise ValueError('Database inventory requires an integrity manifest.')
    from panel_core.backup_integrity import strict_json
    with archive.open(MEMBER) as stream:
        data = strict_json(stream)
    if not isinstance(data, dict) or type(data.get('version')) is not int or data['version'] != 1:
        raise ValueError('Unsupported backup database inventory version.')
    return validate_counts(data.get('counts'))


def verify_counts(connection, expected):
    if expected is None:
        return
    validate_counts(expected)
    actual = collect_counts(connection)
    mismatch = sorted(label for label in expected if actual[label] != expected[label])
    if mismatch:
        raise RuntimeError('Staging database inventory mismatch: ' + ', '.join(mismatch) + '. Original database is unchanged.')
