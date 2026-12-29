"""Display metadata only. Runtime public keys remain the enforcement authority."""


def customer_catalog(rows, runtime, interface):
    eligible = {p['public_key'] for p in runtime if p.get('interface') == interface}
    entries = {}
    for key, name, address, sub_id, sub_name in rows:
        key = (key or '').strip()
        if not key:
            continue
        entry = entries.setdefault(key, {'public_key': key, 'name': name or '',
                                         'address': address or '', 'subscriptions': []})
        if sub_id is not None and sub_name and not any(s['id'] == sub_id for s in entry['subscriptions']):
            entry['subscriptions'].append({'id': sub_id, 'name': sub_name})
    return {'peer_labels': {k: v['name'] for k, v in entries.items() if k in eligible},
            'peer_metadata': {k: {'name': v['name'], 'subscriptions': v['subscriptions']}
                              for k, v in entries.items() if k in eligible},
            'unavailable_peers': [v for k, v in entries.items() if k not in eligible],
            'saved_peer_count': len(entries)}
