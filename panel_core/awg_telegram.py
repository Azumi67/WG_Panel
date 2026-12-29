from panel_core.awg_runtime import is_customer_awg, validate_client_options


def protocol_name(item):
    if isinstance(item, dict):
        return 'AmneziaWG' if item.get('protocol') == 'amneziawg' else 'WireGuard'
    return 'AmneziaWG' if is_customer_awg(item) else 'WireGuard'


def config_protocol(config):
    section = ''
    for line in str(config or '').splitlines():
        line = line.strip()
        if line.startswith('['):
            section = line.lower()
        if section == '[interface]' and line.partition('=')[0].strip().lower() in ('jc','jmin','jmax','s1','h1') and '=' in line:
            return 'AmneziaWG'
    return 'WireGuard'


def junk_options(text, defaults):
    if str(text).strip().lower() in ('inherit', '-', ''):
        return {}
    parts = str(text).split()
    if len(parts) != 3:
        raise ValueError('Enter Jc Jmin Jmax as three integers, or inherit.')
    return validate_client_options(dict(zip(('Jc','Jmin','Jmax'), parts)), defaults)


def plan_protocols(spec):
    from models import InterfaceConfig
    ids = spec.get('interfaces') or []
    if not ids:
        return []
    rows = InterfaceConfig.query.filter(InterfaceConfig.id.in_(ids)).all()
    return sorted({protocol_name(row) for row in rows})


def wizard_fields(state, base, local_catalog, node_catalog):
    if state.get('scope', 'local') == 'node':
        if not state.get('node_id') or not state.get('iface_name'):
            return list(base)
        rows = node_catalog(int(state['node_id']))
        item = next((row for row in rows if row.get('name') == state['iface_name']), None)
    else:
        if not state.get('iface_id'):
            return list(base)
        rows = local_catalog()
        item = next((row for row in rows if str(row.get('id')) == str(state['iface_id'])), None)
    if item is None:
        raise ValueError('Selected interface unavailable.')
    if item.get('protocol') != 'amneziawg':
        return list(base)
    defaults = item.get('awg_parameters')
    if not defaults:
        raise ValueError('AWG settings unavailable.')
    state['awg_defaults'] = defaults
    values = ' '.join(str(defaults.get(k, '?')) for k in ('Jc', 'Jmin', 'Jmax'))
    return [field for field in base if field[0] != 'awg_client_options'] + [('awg_client_options', f'AmneziaWG: enter Jc Jmin Jmax (interface defaults: {values}), or inherit. S1–S4 and H1–H4 must match the server.', 'inherit')]
