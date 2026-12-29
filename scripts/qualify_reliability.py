#!/usr/bin/env python3
"""Release qualification of a disposable, secret-free source checkout.

Does not deploy, migrate a live DB, contact production bots, install packages,
or certify production readiness. Run on a disposable VM, not the live panel.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SECURITY_SUITES = ('security_permissions_check.py', 'security_root_services_check.py', 'security_web_security_check.py', 'security_api_authorization_check.py', 'security_telegram_security_check.py', 'security_network_security_check.py', 'security_credential_security_check.py', 'security_backup_security_check.py', 'security_major_upgrade_check.py', 'security_release_security_check.py', 'security_automatic_upgrade_check.py', 'security_legacy_upgrade_check.py', 'security_legacy_services_check.py', 'security_credential_broker_check.py', 'security_content_service_compat_check.py', 'security_upgrade_reliability_check.py')
PYTEST = (
    'http_security_reliability_check', 'inventory_paging_check',
    'inventory_sync_check', 'panel_performance_check', 'provision_reliability_check',
    'qos_reliability_check', 'runtime_sample_cache_check', 'telegram_reliability_check',
    'postgres_integration_check',
)
UNIT = (
    'backup_inventory_check', 'backup_reliability_check', 'inbox_scope_check',
    'nova_commerce_center_check', 'nova_commerce_check', 'nova_commerce_studio_check',
    'nova_accessibility_source_check', 'node_counter_contract_check', 'nova_simple_payments_check', 'nova_unified_commerce_check',
    'nova_wallet_reversal_check', 'nova_wallet_smart_core_check',
    'qos_bot_contract_check', 'shield_speed_check', 'team_shared_login_check',
    'update_reliability_check', 'workspace_finance_report_check', 'release_reliability_check', 'adguard_multilist_reliability_check', 'nova_hotfix_endpoint_links_check', 'adguard_journal_and_peer_links_check',
)
DIRECT = ('public_portal_revision_check', 'traffic_policy_lifecycle')
BROWSERS = (
    'departure_continuity_browser_check', 'inbox_departure_browser_check',
    'nova_activity_room_browser_check', 'nova_activity_wallet_browser_check',
    'nova_commerce_center_browser_check', 'nova_commerce_integrated_browser_check',
    'nova_commerce_polish_browser_check', 'nova_commerce_studio_browser_check',
    'nova_accessibility_browser_check', 'nova_interaction_browser_check', 'adguard_and_sidebar_browser_check', 'payment_workflow_browser_check', 'nova_dock_backup_browser_check',
    'nova_light_contrast_browser_check', 'nova_peer_inventory_browser_check',
    'nova_settings_room_browser_check', 'nova_simple_payments_browser_check',
    'nova_theme_audit_browser_check', 'nova_unified_browser_check',
    'panel_performance_browser_check', 'qos_directory_browser_check',
    'reseller_billing_stability_browser_check', 'reseller_inbox_toggle_browser_check',
    'studio_rework_browser_check', 'team_finance_provider_browser_check',
    'workspace_expense_browser_check', 'workspace_tools_browser_check',
    'public_nova_layout_check', 'nova_portal_final_check', 'nova_room_interaction_check',
    'workspace_auth_scene_check', 'workspace_position_weather_check',
)
SOURCE = ('python', 'vendor', 'templates', 'css', 'syntax', 'yaml', 'generated')
# These cannot be satisfied by source or synthetic fixture results.
LIVE_GATES = {
    'inventory': 'Full SQL-backed browser inventory integration, exact summaries/filters/selection, live PostgreSQL plans and concurrency/resource benchmarks',
    'reseller_provisioning': 'Concurrent reseller provisioning, quota/wallet isolation and failure injection on PostgreSQL',
    'qos_enforcement': 'Live WG/AWG/tc/nft enforcement, capacity, bulk operations and remote QoS reconciliation',
    'telegram': 'Three real independent Telegram test bots, rate limits, delivery, rotation and recovery',
    'http_protection': 'Real trusted proxy IPv4/IPv6, nft rule removal/reconciliation, abuse, authentication and cardinality',
    'diagnostics': 'Authenticated real multiworker diagnostics, process and node/service probes',
    'backup_recovery': 'Actual PostgreSQL restore/snapshot/cutover, credentials and links; crash/disk tests',
    'signed_upgrade': 'Clean Ubuntu/Debian and legacy/controller/node upgrades, recovery boundaries, publisher signature and unique release version',
    'accessibility': 'Real authenticated cross-browser/device/RTL/accessibility and visual contrast audit',
    'release_review': 'Current dependency/OS/vendor advisory review, production-like load and security regression, release approval',
}


def classify(kind, code, output):
    counts = {}
    if kind == 'unit':
        total = re.search(r'Ran (\d+) tests?', output)
        if total:
            counts['executed'] = int(total[1])
            for key, label in [('skipped', 'skipped'), ('failed', 'failures'), ('errors', 'errors'),
                               ('expected_failures', 'expected failures'), ('unexpected_successes', 'unexpected successes')]:
                # Only read unittest summary counts, not arbitrary progress lines.
                m = re.search(r'(?m)^(?:OK|FAILED) \([^\n]*?\b' + label + r'=(\d+)', output)
                counts[key] = int(m[1]) if m else 0
            counts['passed'] = max(0, counts['executed'] - sum(counts[k] for k in ('skipped','failed','errors','expected_failures','unexpected_successes')))
    elif kind == 'pytest':
        matches = re.findall(r'(?m)^.*?((?:\d+ (?:passed|failed|skipped|errors?|xfailed|xpassed|deselected|warnings?)(?:, )?)+) in [\d.]+s', output)
        if matches:
            for n, label in re.findall(r'(\d+) (passed|failed|skipped|errors?|xfailed|xpassed|deselected|warnings?)', matches[-1]):
                counts['errors' if label in ('error','errors') else label] = int(n)
    elif kind == 'node':
        for name in ('tests', 'pass', 'fail', 'skipped', 'todo', 'cancelled'):
            value = re.search(r'(?m)^# '+name+r' (\d+)$', output)
            if value:
                counts[{'tests':'executed','pass':'passed','fail':'failed'}.get(name,name)] = int(value[1])
    if code != 0:
        if counts.get('failed') or counts.get('unexpected_successes'):
            state = 'FAIL'
        elif 'ModuleNotFoundError:' in output or 'No module named pytest' in output or 'PermissionError:' in output or 'Read-only file system' in output or 'Executable doesn\'t exist' in output or 'not found' in output and 'chromium' in output.lower():
            state = 'BLOCKED'
        else:
            state = 'FAIL'
    elif kind in ('unit', 'pytest', 'node') and not counts.get('passed', 0):
        state = 'BLOCKED' if counts.get('skipped') else 'FAIL'
    elif any(counts.get(k, 0) for k in ('failed','errors','unexpected_successes','cancelled')):
        state = 'FAIL'
    elif any(counts.get(k, 0) for k in ('skipped','xfailed','xpassed','expected_failures','todo','deselected')):
        state = 'PARTIAL'
    elif kind in ('direct', 'browser') and not re.search(r'(?im)^(PASS\b|(?:Accessibility browser|Passed|Responsive rendered) combinations?:|Responsive rendered fixtures:)', output):
        state = 'FAIL'  # a script that silently exits is not evidence
    else:
        state = 'PASS'
    return state, counts


def run_suite(name, kind, cmd, timeout=300):
    start = time.monotonic()
    try:
        env=dict(os.environ)
        env['PYTHONPATH']=str(ROOT)+os.pathsep+env.get('PYTHONPATH','')
        for variable in ('PGHOSTADDR','PGHOST','PGPORT','PGDATABASE','PGUSER','PGSERVICE','PGSERVICEFILE','PGOPTIONS','PGPASSWORD'):
            env.pop(variable,None)
        process = subprocess.run(cmd, cwd=ROOT, env=env, text=True, errors='replace', capture_output=True, timeout=timeout)
        output = process.stdout + '\n' + process.stderr
        state, counts = classify(kind, process.returncode, output)
        for variable in ('WG_TEST_DISPOSABLE_POSTGRES_URL','WG_C2_DISPOSABLE_POSTGRES_URL'):
            if env.get(variable):
                output=output.replace(env[variable],'<disposable-db-url>')
                try:
                    password=validate_fixture_url(env[variable]).password
                    if password:
                        output=output.replace(password,'<redacted>')
                except Exception:
                    pass
        result = dict(name=name, kind=kind, status=state, counts=counts, exit_code=process.returncode)
        # Offline, synthetic fixture output only. No local paths/env variables in report.
        result['evidence'] = output.strip().replace(str(ROOT), '<source>')[-(24000 if name=='dependency-inventory' else 6000):]
    except (OSError, subprocess.TimeoutExpired) as exc:
        result = dict(name=name, kind=kind, status='BLOCKED', counts={}, exit_code=None, evidence=type(exc).__name__)
    result['seconds'] = round(time.monotonic()-start, 3)
    print(f"{result['status']:8} {name} {result['counts']}", flush=True)
    return result


def blocked(name, kind, reason):
    print(f'BLOCKED  {name}: {reason}', flush=True)
    return dict(name=name, kind=kind, status='BLOCKED', counts={}, exit_code=None, evidence=reason)


def browser_probe():
    if not importlib.util.find_spec('playwright'):
        return 'Python Playwright not installed'
    code = "import os; from playwright.sync_api import sync_playwright; p=sync_playwright().start(); b=p.chromium.launch(executable_path=os.getenv('CHROMIUM_PATH','/usr/bin/chromium'),headless=True,args=['--no-sandbox']); b.close(); p.stop()"
    try:
        result = subprocess.run([sys.executable,'-B','-c',code], capture_output=True, text=True, timeout=30)
        if result.returncode:
            return 'Chromium launch probe failed: ' + (result.stderr.strip().splitlines()[-1] if result.stderr.strip() else 'no diagnostics')
    except (OSError, subprocess.TimeoutExpired) as exc:
        return type(exc).__name__
    return None


def validate_fixture_url(raw):
    from sqlalchemy.engine import make_url
    url=make_url(raw)
    host=url.query.get('host')
    if (url.drivername!='postgresql+psycopg' or not url.username or not re.fullmatch(r'wgpanel_d2_[a-z0-9_]+',url.database or '')
            or url.host not in (None,'localhost','127.0.0.1','::1')
            or (host is not None and (url.host or not isinstance(host,str) or not host.startswith('/')))
            or (not url.host and not host) or set(url.query)-{'host','port'}):
        raise ValueError('Not a dedicated local fixture database')
    return url


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--disposable-checkout', action='store_true', required=True)
    parser.add_argument('--browser', action='store_true', help='Run synthetic browser regression suites')
    parser.add_argument('--browser-jobs', type=int, choices=range(1,5), default=1)
    parser.add_argument('--postgres', action='store_true', help='Explicitly enable tests on the dedicated local fixture DB')
    parser.add_argument('--current-schema', action='store_true', help='Opt in to current-schema fixture snapshot/dump tests')
    parser.add_argument('--report', required=True, type=Path, help='JSON report destination outside the source tree')
    args = parser.parse_args()
    if any((ROOT / relative).exists() or (ROOT / relative).is_symlink() for relative in ('.env','instance','backups','agent/.env','agent/instance','reseller_portal/.env')):
        parser.error('Refusing to qualify a checkout containing runtime state or credentials.')
    for enabled, variable in ((args.postgres,'WG_TEST_DISPOSABLE_POSTGRES_URL'),
                              (args.current_schema,'WG_C2_DISPOSABLE_POSTGRES_URL')):
        if enabled:
            try:
                validate_fixture_url(os.environ[variable])
            except Exception:
                parser.error('Provide an explicit local wgpanel_d2_* fixture URL in '+variable+'.')
        else:
            os.environ.pop(variable,None)
    report = args.report.resolve()
    if ROOT == report or ROOT in report.parents:
        parser.error('Report destination must be outside source checkout.')
    python = [sys.executable,'-B']
    tests = []
    for component in SOURCE:
        tests.append(run_suite('source:'+component,'source',python+['scripts/validate_release.py','--component',component]))
    tests.append(run_suite('source:js-names','source',['node','scripts/validate_js_names.cjs']))
    stages = [ROOT/'tests'/name for name in SECURITY_SUITES]
    for path in stages:
        tests.append(run_suite(path.stem,'unit',python+[str(path)]))
    for module in UNIT:
        tests.append(run_suite(module,'unit',python+['tests/'+module+'.py']))
    for module in DIRECT:
        tests.append(run_suite(module,'direct',python+['tests/'+module+'.py']))
    for module in PYTEST:
        tests.append(run_suite(module,'pytest',python+['-m','pytest','-q','--tb=short','-p','no:cacheprovider','tests/'+module+'.py']) if importlib.util.find_spec('pytest') else blocked(module,'pytest','pytest unavailable'))
    tests.append(run_suite('browser-js-contracts','node',['node','--test','--test-reporter=tap',*[str(p) for p in sorted((ROOT/'tests').glob('*.cjs'))]]))
    reason = browser_probe() if args.browser else 'Browser suites not requested'
    def browser_suite(module):
        return blocked(module,'browser',reason) if reason else run_suite(module,'browser',python+['tests/'+module+'.py'],600)
    with ThreadPoolExecutor(max_workers=args.browser_jobs) as pool:
        tests.extend(pool.map(browser_suite,BROWSERS))
    status_counts = {status:sum(r['status']==status for r in tests) for status in ('PASS','PARTIAL','FAIL','BLOCKED')}
    result = {
        'schema':1, 'source_version':(ROOT/'VERSION').read_text().strip(),
        'status':'offline-complete' if all(r['status']=='PASS' for r in tests) else 'offline-incomplete',
        'production_qualified':False, 'suite_status_counts':status_counts, 'suites':tests,
        'live_gates':{stage:{'status':'NOT VERIFIED','requirement':requirement} for stage,requirement in LIVE_GATES.items()},
        'dependency_inventory':run_suite('dependency-inventory','source',python+['scripts/dependency_inventory.py']),
        'environment':{'python':sys.version.split()[0], 'euid':os.geteuid(), 'postgres_client_available':bool(shutil.which('psql')), 'node_available':bool(shutil.which('node'))},
    }
    # Exclusive creation avoids replacing an earlier qualification record.
    with report.open('x',encoding='utf-8') as stream:
        json.dump(result,stream,indent=2)
        stream.write('\n')
    print(json.dumps(status_counts), flush=True)
    return 0 if result['status']=='offline-complete' else 1


if __name__ == '__main__':
    sys.exit(main())
