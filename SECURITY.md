# Security and deployment review

Report suspected vulnerabilities privately through the repository's private vulnerability reporting feature if available, or through a private maintainer contact. Do not publish VPN keys, customer data, working exploit details, or production backup files in a public issue. Include the version/commit, affected component, sanitized reproduction and expected behavior. No release is certified secure merely because unit tests pass.

## Controls reviewed

| Area | Source observations and changes | Release condition |
| --- | --- | --- |
| Administrator authorization | Session revision, expiry, TOTP/recovery checks, constant-time key matching and role checks exist. Reject malformed Authorization headers instead of falling back to an alternate API key for non-session requests. | Exercise actual session and bearer routes, including revoked keys and CSRF. |
| Node authorization | All 36 explicit node methods use the node key guard. Add private no-store, nosniff, referrer and frame headers for every node response, including backup downloads and errors. | Verify TLS, restricted node ingress, proxy logging and key rotation on staging. |
| Workspace isolation | Member permissions, active account, ownership checks and app credential scopes exist; queued mutations recheck authorization. | Negative end-to-end tests across different reseller accounts and nodes. |
| Update staging | Existing coordinated extractor validates entry types, traversal, duplicate paths and size. Reject nonempty or symlinked extraction directories; avoid including a downloaded non-ZIP response preview in installer errors. | Signed-release verification implemented; establish trust out of band and verify live publication/deployment. |
| VPN configuration and backups | Config exports use attachment headers; archives contain private keys and settings. Existing integrity manifest detects corruption but is not a signature. | Restrict access, retain offline encrypted copies, perform isolated restore. Administrator exports support optional authenticated encryption; Telegram delivery requires encryption. |
| Distributed accounting | Reservations and checkpoint validation are conservative and opt-in. Pending receipts block unsafe replay. | Live multi-node disconnect/restart, PostgreSQL and recovery tests; do not enable staging guard broadly. |
| Dependencies | Panel and node lockfiles pin packages with hashes; PostgreSQL driver remains a version range. Vendored assets and Go/runtime source have separate supply chains. | Successful clean installation and online advisory scans; review OS packages, vendored code and upstream runtime sources separately. |

This review is a source review and targeted regression exercise, not a penetration test or exhaustive exploit assessment. No live service was accessed.

## Deployment safeguards

- Set a strong unique `FLASK_SECRET_KEY`, administrator password, API and node keys; preserve the correct encryption keys for existing data. Enable administrator TOTP. Revoke exposed keys and rotate affected peer credentials. Never commit `.env`, private keys or customer archives.
- Use TLS, set `SECURE_COOKIES=1`, configure `WG_TRUSTED_HOSTS` and only trust actual reverse proxy addresses in `WG_TRUSTED_PROXY_NETWORKS`. Ensure that proxies replace forwarded headers rather than accept arbitrary client-supplied values. Keep PostgreSQL, node agents and maintenance services on trusted interfaces. Do not log full token-bearing URLs at the reverse proxy or web server.
- Limit node HTTP access at the network layer. Plain HTTP compatibility still exists in the source; it is not appropriate for secrets over an untrusted network. Node keys grant sensitive configuration and maintenance operations.
- Restrict administrator backup access. Use encrypted storage and transfer; keep encryption keys separately. Verify archive provenance in addition to integrity. Restore to staging first. Never send unencrypted full backups to a chat or public file service.
- Do not give customers arbitrary root hook execution. Keep generated firewall rules, managed interface files and service ownership checks. Existing runtime and service permissions must be tested on a disposable Linux host.
- Stop older controller/agent workers before upgrading distributed coordination features. Use supported coordinated update procedures; do not indiscriminately delete installation directories containing persistent state.

## Dependency review

The existing Python lockfiles and runtime pins are preserved. No package is declared vulnerability-free. `requirements.txt` contains 44 pinned distributions and `agent/requirements.txt` contains 26; `requirements-postgres.txt` uses `psycopg[binary]>=3.2,<4` and requires separate resolution and scanning. The vendored Chart.js banner identifies 4.4.4, and Font Awesome identifies 7.1.0; the bundled QR library and fonts also need a provenance/license review. Runtime commits and Go hashes are defined in `agent/protocols.py`; source-level pins are not proof that upstream builds are trustworthy or that vulnerabilities are absent.

Run the new CI workflow or the following commands in an isolated trusted environment with package index and advisory service access:

```sh
python -m pip install pip-audit
python -m pip_audit --strict --no-deps --require-hashes -r requirements.txt
python -m pip_audit --strict --no-deps --require-hashes -r agent/requirements.txt
python -m pip_audit --strict -r requirements-postgres.txt
```

Review every advisory and skipped package. Install the actual controller/node dependency sets in clean environments, run `pip check`, and audit the installed environments (including the resolved PostgreSQL driver). `pip-audit` checks known Python package advisories, not OS or vendored JavaScript vulnerabilities. Review apt packages, base images, native crypto libraries, Go dependencies, vendored JS and fonts separately. The current build environment cannot resolve Flask from its configured package index; the audit commands have not been executed successfully here. See https://github.com/pypa/pip-audit for usage and limitations.

## Authenticated code updates

The Update Center and coordinated update helper authenticate an Ed25519-signed release manifest and verify the exact ZIP length and SHA-256 digest before extraction or service changes. Missing/invalid keys, unsigned assets, conflicting sequences, lower versions and older sequences are refused. The local ZIP option requires the same signature and manifest. The trust key is installed by the host administrator at `/etc/wgpanel/update-public-key.pem`, outside the installation and backup tree; it must be a root-owned regular PEM file, with no group/other write permission, in a root-owned non-writable directory chain. OpenSSL 3 with Ed25519 support is required on controller and nodes. Never distribute the private signing key. An attacker controlling root or the signing key is outside this trust model. No automatic trust-on-first-use, key rotation, manifest expiry or transparency log is provided; a malicious mirror can withhold newer releases, and a freshly bootstrapped host cannot detect all older releases of the same installed version. Preserve `instance/signed_release_floor.json` across migrations. Do not copy trust keys from unauthenticated release downloads. The online rollback path refuses snapshots predating the verifier; root-only offline disaster recovery remains a separate explicit trust boundary.

Panel update start/status/targets and proxied node update routes require an administrator session; writes require CSRF. A panel bearer key alone no longer grants these operations. The controller refuses unsigned/legacy nodes and requires HTTPS with normal certificate validation (numeric loopback HTTP is allowed) for remote updates. Other legacy node HTTP operations remain unchanged and must be protected by the administrator. The node's own maintenance API remains authenticated by the node key. The included controller and node shell bootstraps now verify the same signed release manifest and exact archive before source installation. The shell bootstrap itself must be acquired and verified independently. An explicitly provided, independently obtained SHA-256 for a local reviewed ZIP is an alternative trust path, not a maintainer signature. Independent runtime downloads and manual root deployments remain separate trust boundaries.

The vendor integrity inventory records hashes of checked-in frontend assets. It detects accidental drift but does not authenticate upstream origins. CI now exports pip-audit results and runs npm audit for the declared Chart.js and Font Awesome package versions. The QR library and font provenance, Go/OS/runtime and GitHub Actions supply chain require separate review. No online audit result is claimed until the jobs execute successfully.

### Administrator backup encryption

On an HTTPS administrator session, open Backup → Enable backup encryption. Enter a unique backup password, its confirmation and your current administrator password. The panel securely creates the password file if its service account has permission. It never replaces an existing password; if the directory is read-only or the existing file is invalid, use the reviewed server-side procedure below. Save the original password separately. No restart is required. Existing archives are not changed.

Configure `/etc/wgpanel/backup-password` outside the source, instance and backup directories. The panel service must be able to read it; the file must be a regular file owned by root or the service account, mode 0600. Use a unique high-entropy password of at least 16 bytes, preferably a randomly generated 32-byte secret. Store a separate recovery copy in a password manager or offline vault. Never place the password in an archive, Telegram message, URL or command argument.

For a root-run installation, create the password once on a trusted host (do not overwrite an existing password):

```bash
sudo install -d -m 0755 /etc/wgpanel
sudo sh -c 'umask 077; set -C; openssl rand -hex 32 > /etc/wgpanel/backup-password'
```

For a non-root service, adjust the file owner to the service account. Docker installations must mount this file read-only at the same path and ensure it is readable by the panel's effective user. Set `WG_BACKUP_ENCRYPTION_REQUIRED=1` in the panel service environment to refuse exports when the password file is missing. Without that setting, a missing password retains legacy plaintext local export behavior. An invalid configured password blocks exports. Telegram delivery requires encryption regardless of this setting; scheduled local backups can still be retained when delivery fails. Existing saved plaintext archives are not retroactively encrypted.

All new administrator full, database and settings exports, including scheduled full backups, are encrypted when the password is configured. The outer ZIP contains one stored encrypted member and no plaintext inventory. AES-256-GCM authenticates the header and all inner ZIP bytes; scrypt derives a fresh key from a random 128-bit salt (N=65536, r=8, p=1) and each export has a random 96-bit nonce. The encrypted ZIP is a WGPanel format, not a conventional ZIP password dialog. The original password is required for recovery. Legacy ZIPs remain inspectable and restorable under the existing trust and checksum rules. Encryption does not authenticate a legacy archive's publisher or replace independent recovery verification.

The Backup page uses the configured password automatically for inspection and restore. For migration or recovery with an older password, use the offline command from a reviewed release directory on an isolated trusted host:

```bash
venv/bin/python -m scripts.backup_crypto decrypt encrypted.zip recovered.zip
venv/bin/python -m scripts.backup_crypto encrypt legacy.zip encrypted.zip
```

Passwords are entered via a hidden terminal prompt. The command refuses to overwrite an existing destination. The recovered ZIP is plaintext and mode 0600: restrict access and remove it after recovery. Keep old passwords until all associated archives have expired or been re-encrypted. There is no password reset or recovery if the original password is lost. For offline node reconstruction, use the encrypted node-only recovery export described in AWG.md and review the inventory. Do not copy the full decrypted database to remote nodes. Plaintext may temporarily exist in private restore staging, including the managed PostgreSQL recovery job; encrypted disks, restricted access and cleanup after interrupted restores remain necessary. The panel still constructs exports in memory. This protection does not encrypt the live database, existing node-agent backup responses, or independently stored reseller archives.
