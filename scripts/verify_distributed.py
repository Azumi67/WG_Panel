import argparse
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET


ROOT = Path(__file__).resolve().parents[1]
POSTGRES_CASES = (
    'tests/test_awg_generation_accounting.py::test_transactional_accounting_postgres',
    'tests/test_awg_shared_reservations.py::test_postgres_reservation_lock_and_rollback',
    'tests/test_reservation_recovery.py::test_persistent_reservation_transaction_postgres',
    'tests/test_node_outage_integration.py::test_two_node_outage_postgres',
)


def main():
    parser = argparse.ArgumentParser(description='Verify distributed accounting against a disposable PostgreSQL database.')
    parser.add_argument('--confirm-disposable-database', action='store_true', help='Confirm WG_TEST_POSTGRES_URL points to a disposable test database; the tests create and drop tables.')
    args = parser.parse_args()
    if not args.confirm_disposable_database or not os.environ.get('WG_TEST_POSTGRES_URL'):
        parser.error('Set WG_TEST_POSTGRES_URL and confirm a disposable test database. Never use a customer database.')
    from sqlalchemy.engine import make_url
    try:
        url = make_url(os.environ['WG_TEST_POSTGRES_URL'])
        if url.get_backend_name() != 'postgresql' or not url.database:
            raise ValueError
    except Exception:
        parser.error('WG_TEST_POSTGRES_URL must be a valid PostgreSQL test database URL.')
    with tempfile.TemporaryDirectory(prefix='wgpanel-verification-') as directory:
        report = Path(directory) / 'results.xml'
        code = subprocess.call([sys.executable, '-m', 'pytest', '-q', '-rs', '--junitxml='+str(report), *POSTGRES_CASES], cwd=ROOT)
        if code:
            return code
        try:
            cases = ET.parse(report).findall('.//testcase')
            expected = {item.split('::')[-1] for item in POSTGRES_CASES}
            passed = {case.get('name') for case in cases if not any(case.find(tag) is not None for tag in ('skipped','error','failure'))}
        except (OSError, ET.ParseError):
            print('PostgreSQL verification report unavailable.', file=sys.stderr)
            return 2
        if not expected <= passed:
            print('Required PostgreSQL tests did not all execute successfully.', file=sys.stderr)
            return 2
    print('All required PostgreSQL accounting and reservation tests passed; node runtimes are simulated.')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
