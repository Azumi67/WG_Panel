"""Non-secret archive inventory metadata; does not parse or restore database dumps."""

def credential_inventory(names, manifest=None):
    names = set(names)
    manifest = manifest if isinstance(manifest, dict) else {}
    declared = manifest.get('contains')
    declared = declared if isinstance(declared, dict) else {}
    counts = manifest.get('counts')
    counts = counts if isinstance(counts, dict) else {}
    postgres = 'db/wgpanel-postgresql.dump' in names
    legacy_links = 'instance/short_links.json' in names
    count = counts.get('short_links')
    if type(count) is not int or count < 0 or not postgres or declared.get('database') is not True:
        count = None
    return dict(short_links=legacy_links or postgres, short_links_storage='database' if postgres else 'legacy_file' if legacy_links else 'not_detected',
                short_links_reported_count=count, password_hashes_expected=postgres,
                database_contents_verified=False, backup_password_included=False)
