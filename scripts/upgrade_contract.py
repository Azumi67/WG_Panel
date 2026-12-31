"""Release-owned migration admission. The complete contract is signed by the
archive digest; it declares eligible candidates, never overrides preflight."""
import ast
import json
from pathlib import Path
import re

CONTRACT = Path('scripts/upgrade-compatibility.json')
MAX_BYTES = 16384
REQUIRED = ('VERSION', 'scripts/automatic_upgrade.py', 'scripts/major_upgrade.py',
            'scripts/upgrade_schema.py', 'scripts/upgrade_contract.py')


def _unique_pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise RuntimeError('Duplicate upgrade compatibility field.')
        result[key] = value
    return result


def _positive_number(value):
    return type(value) is int and 1 <= value <= 999999999


def _version(value):
    if not isinstance(value, str) or not re.fullmatch(r'(?:0|[1-9]\d{0,8})(?:\.(?:0|[1-9]\d{0,8})){2}', value):
        raise RuntimeError('Invalid target release version.')
    return tuple(map(int, value.split('.')))


def load_contract(root, *, expected_protocol=None):
    root = Path(root)
    if any(not (root/name).is_file() or (root/name).is_symlink() for name in REQUIRED):
        raise RuntimeError('Release lacks the complete coordinated upgrade entry point.')
    path = root/CONTRACT
    if path.is_symlink() or not path.is_file() or path.stat().st_size > MAX_BYTES:
        raise RuntimeError('Release lacks a regular, bounded upgrade compatibility contract.')
    try:
        contract = json.loads(path.read_text(encoding='utf-8'), object_pairs_hook=_unique_pairs)
    except (OSError,ValueError) as exc:
        raise RuntimeError('Invalid upgrade compatibility contract.') from exc
    if not isinstance(contract,dict) or set(contract) != {'schema','target_major','migration_protocol','panel'}:
        raise RuntimeError('Unsupported upgrade compatibility contract.')
    if type(contract['schema']) is not int or contract['schema']!=1:
        raise RuntimeError('Unsupported upgrade compatibility schema.')
    target=_version((root/'VERSION').read_text().strip().lstrip('vV'))
    if not _positive_number(contract['target_major']) or contract['target_major']!=target[0]:
        raise RuntimeError('Upgrade contract must explicitly cover the target release major; qualify migration before release.')
    protocol=contract['migration_protocol']
    try:
        tree=ast.parse((root/'scripts/major_upgrade.py').read_text(encoding='utf-8'))
        declarations=[n.value for n in tree.body if isinstance(n,ast.Assign)
                      and any(isinstance(t,ast.Name) and t.id=='PROTOCOL' for t in n.targets)]
        declared_protocol=ast.literal_eval(declarations[0]) if len(declarations)==1 else None
    except (OSError,SyntaxError,ValueError):
        declared_protocol=None
    if (not _positive_number(protocol) or not _positive_number(declared_protocol) or protocol!=declared_protocol
            or (expected_protocol is not None and protocol!=expected_protocol)):
        raise RuntimeError('Upgrade contract does not match the target migration protocol.')
    panel=contract['panel']
    if not isinstance(panel,dict) or set(panel)!={'source_majors','database'} or panel['database']!='postgresql':
        raise RuntimeError('Unsupported panel database migration contract.')
    majors=panel['source_majors']
    if not isinstance(majors,list) or not majors or any(not _positive_number(m) or m>target[0] for m in majors):
        raise RuntimeError('Invalid eligible source major versions.')
    if majors!=sorted(set(majors)) or target[0] not in majors:
        raise RuntimeError('Source majors must be sorted, unique and include the target major.')
    return contract


def require_panel_upgrade(root, installed, target, source, *, expected_protocol):
    contract=load_contract(root, expected_protocol=expected_protocol)
    declared=_version((Path(root)/'VERSION').read_text().strip().lstrip('vV'))
    if target!=declared or target<installed or installed[0] not in contract['panel']['source_majors']:
        raise RuntimeError('Target release does not declare this installed version eligible for a direct PostgreSQL upgrade. Review migration requirements; no downgrade is allowed.')
    if source=='reviewed-local' and target<=installed:
        raise RuntimeError('Local candidate must be newer than the intact installed code. Restore the pre-overlay source or VPS snapshot first.')
