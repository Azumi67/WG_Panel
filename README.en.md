<h1 align="center" dir="ltr"><img src="https://github.com/Azumi67/PrivateIP-Tunnel/assets/119934376/a064577c-9302-4f43-b3bf-3d4f84245a6f" alt="Flower" width="40" align="absmiddle">&nbsp; WG Panel — v4.0.0</h1>

<p align="center" dir="ltr"><a href="README.md">فارسی</a> · <a href="README.en.md">English</a> · <a href="https://github.com/Azumi67/WG_Panel/releases">Releases</a> · <a href="https://github.com/Azumi67/WG_Panel/issues">Issues</a> · <a href="LICENSE">License</a></p>

<p align="center"><a href="https://github.com/Azumi67/WG_Panel/releases"><img src="https://img.shields.io/badge/Release-4.0.0-blue?logo=github" alt="Release 4.0.0"></a> <img src="https://img.shields.io/badge/WireGuard-AmneziaWG-88171A?logo=wireguard" alt="WireGuard and AmneziaWG"> <img src="https://img.shields.io/badge/Database-PostgreSQL-336791?logo=postgresql&amp;logoColor=white" alt="PostgreSQL"></p>

A web-based controller for WireGuard and AmneziaWG, peers, subscriptions, nodes, resellers and Telegram bots, backed by PostgreSQL.

**<img src="docs/readme-icons/notice.svg" width="20" height="20" align="absmiddle" alt="">&nbsp; Before updating:** Create a backup and VPS snapshot, and test the new release on a disposable server first.

### <img src="docs/readme-icons/release.svg" width="24" height="24" align="absmiddle" alt=""> What's new in 4.0.0

- AmneziaWG 2.0 and 3.1, with optional AWG installation in the controller and node setup menus.
- Redesigned interface creation with a WireGuard / AmneziaWG selector in both layouts.
- Improved node management, runtime diagnostics and authenticated installation and updates.
- Encrypted backups (AES-256-GCM) and restore history.
- Improvements to peers, customer and subscription portals, Telegram bots and mobile layouts.

[View the complete release notes](https://github.com/Azumi67/WG_Panel/releases).

## Getting started

<details>
<summary><strong><img src="docs/readme-icons/install.svg" width="24" height="24" align="absmiddle" alt="">&nbsp; Install the panel &amp; node</strong></summary>

<hr>

No repository clone is required for a fresh Ubuntu/Debian systemd installation. The bootstrap downloads the release assets, verifies the signature and SHA-256 digest, installs the source and opens Setup. Install the prerequisites and obtain the trusted release public key first.

```bash
sudo apt-get update
sudo apt-get install -y curl python3 openssl ca-certificates
```

Obtain `update-public-key.pem` from [Releases](https://github.com/Azumi67/WG_Panel/releases) once the maintainer publishes it. Compare its fingerprint with the maintainer’s fingerprint obtained through an independent trusted channel:

```bash
openssl pkey -pubin -in update-public-key.pem -outform DER | sha256sum
```

After confirming the fingerprint, install the trusted public key:

```bash
sudo install -d -o root -g root -m 0755 /etc/wgpanel
sudo install -o root -g root -m 0644 update-public-key.pem /etc/wgpanel/update-public-key.pem
```

**Note:** Online installation requires the published `v4.0.0` tag and all three release assets: `wgpanel-release.zip`, `wgpanel-release.json` and `wgpanel-release.sig`.

#### Controller installation

For a new installation without a dedicated database, prepare PostgreSQL:

```bash
sudo apt-get install -y postgresql postgresql-client
sudo systemctl enable --now postgresql
sudo -u postgres createuser --pwprompt wgpanel
sudo -u postgres createdb --owner=wgpanel wgpanel
```

Set `DATABASE_URL` during setup, replacing `ENCODED_PASSWORD` with your URL-encoded database password:

```ini
DATABASE_URL=postgresql+psycopg://wgpanel:ENCODED_PASSWORD@127.0.0.1:5432/wgpanel
```

Download the controller bootstrap directly, without cloning the repository:

```bash
curl --fail --location --proto '=https' \
  https://raw.githubusercontent.com/Azumi67/WG_Panel/refs/tags/v4.0.0/wg.sh \
  -o wg.sh
```

Independently verify the downloaded script against reviewed release source before running it as root. Then launch the installer:

```bash
sudo bash ./wg.sh --target v4.0.0
```

Alternatively, keep `wgpanel-release.zip`, `wgpanel-release.json` and `wgpanel-release.sig` together and run:

```bash
sudo bash ./wg.sh --archive ./wgpanel-release.zip
```

Select **2) Install & setup → 1) Full installation**. Complete the dependency, project directory, environment, WireGuard, panel, runtime and service prompts. Admin Bot and AmneziaWG are optional.

When prompted **Optional: Install and verify AmneziaWG runtime now?**, answer Yes if desired and select AWG 2.0 or 3.1. Check the installation and verification result in AmneziaWG / Diagnostics.

Reopen the CLI:

```bash
sudo wgpanel
```

Install AWG separately at **2) Install & setup → 8) AmneziaWG runtime**. If setup is interrupted, resume in the CLI; do not overwrite the existing directory with the bootstrap.

#### Node installation

Prepare the prerequisites and trusted public key on the node server as above. Download the node bootstrap directly:

```bash
curl --fail --location --proto '=https' \
  https://raw.githubusercontent.com/Azumi67/WG_Panel/refs/tags/v4.0.0/agent/node.sh \
  -o node.sh
```

After independently verifying the script, run:

```bash
sudo bash ./node.sh --target v4.0.0
```

Or install using the local release assets:

```bash
sudo bash ./node.sh --archive ./wgpanel-release.zip
```

In **2) Install & setup**, select option 1 for reviewed source and dependencies, then option 2 for WireGuard, environment, TLS and service. Accept the optional AWG prompt at the end or install it later using option 3 in the same setup menu.

```bash
sudo wgnode
```

Add the Node Base URL and API Key under **Nodes**, then test its connection. A separate PostgreSQL database is not required on the Node.

<hr>

</details>

<details>
<summary><strong><img src="docs/readme-icons/update.svg" width="24" height="24" align="absmiddle" alt="">&nbsp; Update &amp; migration</strong></summary>

<hr>

Use **Update Center** to update the controller. Update compatible Nodes individually or choose **Update all available** on the same page. The updater handles verification, downloading, deployment and service restart; check service health and Node connectivity when it finishes.

**Note:** This applies to installations that already support signed releases and have the trusted public key configured. The first transition from the older unsigned updater requires reviewed offline deployment.

<details>
<summary><strong>Older installations &amp; SQLite migration</strong></summary>

<hr>

Back up and take a snapshot first. Prepare the public key and signed release assets as above, and stage the verified source in a directory that does not exist:

```bash
sudo bash ./wg.sh --archive ./wgpanel-release.zip \
  --source-only --destination /root/wgpanel-4.0.0-source
```

If still using SQLite on a standard Ubuntu/Debian systemd installation, adjust the installed project path below. Run the final migration command only after both checks pass, and confirm with `MIGRATE`:

```bash
cd /root/wgpanel-4.0.0-source
sudo bash migrate.sh --upgrade --project /usr/local/bin/WG_Panel --check
sudo bash migrate.sh --upgrade --project /usr/local/bin/WG_Panel --inspect
sudo bash migrate.sh --upgrade --project /usr/local/bin/WG_Panel
```

If already using PostgreSQL, do not migrate again. For the first offline transition, stop the panel and active workers, overlay reviewed application source while preserving `.env`, `instance/`, `venv/`, database data, keys and VPN configuration. Do not use a destructive sync or remove the release floor. Check dependencies and database compatibility, then start the panel and previously active workers after initialization succeeds. Review custom or Docker deployments separately.

<hr>

</details>

<hr>

</details>

## Panel features

Expand any section to view its features.

<details>
<summary><strong><img src="docs/readme-icons/dashboard.svg" width="24" height="24" align="absmiddle" alt="">&nbsp; Dashboard &amp; appearance</strong></summary>

<hr>

- CPU, RAM, disk, network, interface, peer and node status, and customer usage.
- Modern and Legacy layouts, dark/light/auto themes and responsive mobile/desktop design.
- Service status, operation progress, logs, settings and Update Center.

<hr>

</details>

<details>
<summary><strong><img src="docs/readme-icons/peers.svg" width="24" height="24" align="absmiddle" alt="">&nbsp; Peer &amp; interface management</strong></summary>

<hr>

- Single/bulk creation, editing, deletion, enable/disable, usage and timer reset on local and remote servers.
- Traffic and time limits, first-use timer, unlimited access and connection/usage indicators.
- Configs, QR codes, private links, search, filters, contact details and reusable profiles.
- Compact New Interface form with WireGuard or AmneziaWG after runtime verification; local and compatible remote interface management.
- DNS, MTU, keepalive, allowed IPs, endpoints, fixed client endpoints, internal networks and supported forwarding/NAT configuration.

<hr>

</details>

<details>
<summary><strong><img src="docs/readme-icons/awg.svg" width="24" height="24" align="absmiddle" alt="">&nbsp; AmneziaWG</strong></summary>

<hr>

- Managed AWG 2.0 and 3.1 runtimes, installation, verification and diagnostics through the panel and CLI.
- Create interfaces from Peers after successful verification; new AWG interfaces start in a stopped state.
- Protocol-aware configs, QR codes and compatible client links; mixed WG/AWG subscriptions where supported.
- Remote AWG customer management and outage guard remain experimental.

<h4>Install and create an interface</h4>

1. Open **AmneziaWG** in the panel and select **Local** or a connected Node in the server selector. Use a supported Linux server with the standard systemd installation.
2. Open **Runtime**, choose **AWG 2.0** or **AWG 3.1**, confirm the operation and click **Install & verify**. Wait for the maintenance job to finish and the runtime to be verified. Only one AWG generation can be installed per server; existing WireGuard interfaces are unaffected.
3. Go to **Peers → New interface**, select **AmneziaWG**, and enter a unique interface name, an unused private subnet and an available UDP port. The interface is created stopped; start it when ready. You can also manage interfaces from the AmneziaWG page.
4. Allow the chosen UDP port through the server and provider firewalls. Create a test peer, download its `.conf` or scan its QR code using an AmneziaWG-compatible client that supports the selected generation. Check both the handshake and actual traffic before creating more peers.

<h4>If something goes wrong</h4>

- **Install or Verify fails:** open **AmneziaWG → Diagnostics** and use the displayed journal command over SSH. Check the reported error (package downloads, build dependencies or kernel compatibility), resolve it and run **Verify** again. An installed but unverified runtime is not ready to use.
- **AWG is unavailable in New interface:** check the selected server, verified runtime status and, for a Node, its supported customer-management capability.
- **Client does not connect:** check interface status, UDP firewall rules, public endpoint, client generation and interface **Log / Diagnostics**. If a handshake succeeds but traffic fails, check forwarding, routing, NAT and DNS. Use separate peer keys for different clients.
- **Changing or removing the runtime:** stop AWG interfaces and disable their boot activation first. Back up the configuration; do not switch generations with existing interfaces. Reinstall the original compatible generation and verify it before restarting, or use runtime rollback if available.

**Remote AWG:** runtime preparation is available on compatible nodes, but remote customer management is opt-in and experimental. On a disposable test node set `WG_NODE_AWG_PILOT=1` in the agent service environment; on all controller processes set `WG_PANEL_REMOTE_AWG_NODES=7` (replace `7` with the actual node ID). Restart the affected services and verify the node capability before testing customer creation. Do not enable this on production customer nodes until provisioning, accounting and expiry have been verified.

<hr>

</details>

<details>
<summary><strong><img src="docs/readme-icons/subscriptions.svg" width="24" height="24" align="absmiddle" alt="">&nbsp; Subscriptions &amp; multi-location</strong></summary>

<hr>

- Combine configs across local and remote interfaces, using existing or new peers.
- Shared quota and expiry, profiles, per-location config management, individual/bulk downloads and QR codes.
- Private subscription page with status, remaining traffic/time and support links.

<hr>

</details>

<details>
<summary><strong><img src="docs/readme-icons/portal.svg" width="24" height="24" align="absmiddle" alt="">&nbsp; Template Studio &amp; customer portals</strong></summary>

<hr>

- Design peer and subscription pages with live mobile/desktop previews.
- Customize layouts, colors, logos, typography, backgrounds, animation, section order and visibility of statistics/configs.
- Permission-scoped customer and reseller templates; Telegram, WhatsApp, phone, email, website and Instagram support links.

<hr>

</details>

<details>
<summary><strong><img src="docs/readme-icons/nodes.svg" width="24" height="24" align="absmiddle" alt="">&nbsp; Node management</strong></summary>

<hr>

- Multiple nodes with independent API keys, connection testing, online/offline/disabled status, search and filtering.
- Manage peers, interfaces, subscriptions and reseller resources on compatible nodes.
- Direct runtime, diagnostics and history access; authenticated installation and coordinated signed updates.

<hr>

</details>

<details>
<summary><strong><img src="docs/readme-icons/reseller.svg" width="24" height="24" align="absmiddle" alt="">&nbsp; Resellers &amp; plans</strong></summary>

<hr>

- Direct account creation or approved purchases; pricing, currency, duration, shared traffic, peer/subscription capacity and assigned interfaces.
- Granular workspace and Telegram permissions, endpoints, internal networks, request budgets and batch size.
- Account renewal/suspension, reseller customer inventory and ownership-based filtering; administrators retain interface access.

<hr>

</details>

<details>
<summary><strong><img src="docs/readme-icons/workspace.svg" width="24" height="24" align="absmiddle" alt="">&nbsp; Reseller workspace</strong></summary>

<hr>

- Dedicated login link, dashboard, resource tracking and peer/subscription pages consistent with the main panel.
- Customer management, single/bulk creation, configs, QR codes, profiles and portals according to account permissions.
- Customer ownership isolation, scoped activity/logs, 2FA, recovery codes, application keys and encrypted backups.

<hr>

</details>

<details>
<summary><strong><img src="docs/readme-icons/telegram.svg" width="24" height="24" align="absmiddle" alt="">&nbsp; Telegram bots &amp; plan shop</strong></summary>

<hr>

- Admin bot for local/remote customer management, configs, QR codes, profiles and notifications; multiple administrators.
- Reseller bot with a separate token per reseller, permission-scoped customer management and queued operation tracking.
- Plan shop bot for browsing plans, orders/renewals, receipt submission, manual payment approval and account delivery.
- Connection, notification, delivery and retry controls; Persian and English in the reseller and plan shop bots.

<hr>

</details>

<details>
<summary><strong><img src="docs/readme-icons/api.svg" width="24" height="24" align="absmiddle" alt="">&nbsp; Developer API</strong></summary>

<hr>

- In-panel API docs, OpenAPI and cURL, Python, Node.js and PHP examples.
- Independent application keys with scopes, expiry, IP/CIDR allowlists, request limits, rotation and revocation.
- Backend reseller ownership and permission enforcement; integration with custom bots and applications.

<hr>

</details>

<details>
<summary><strong><img src="docs/readme-icons/database.svg" width="24" height="24" align="absmiddle" alt="">&nbsp; PostgreSQL &amp; background workers</strong></summary>

<hr>

- PostgreSQL as the primary database; separate web, admin bot, reseller bot, plan shop, provisioning and usage-monitoring services.
- Durable queue, operation history, result tracking and review of uncertain requests to prevent unintended replay.
- SQLite migration tools, startup upgrade, PostgreSQL Manager and service diagnostics.

<hr>

</details>

<details>
<summary><strong><img src="docs/readme-icons/backup.svg" width="24" height="24" align="absmiddle" alt="">&nbsp; Backup, restore &amp; logs</strong></summary>

<hr>

- Manual and scheduled backups of the database, settings and supported configs; download and configured Telegram delivery.
- AES-256-GCM administrator backup encryption, scoped reseller backups, archive inspection and restore history.
- Settings recovery and supported offline PostgreSQL restore; remote node recovery requires separate review.
- Panel, Telegram, interface, reseller and operation logs with search, filters, auto-refresh and supported export formats.

<hr>

</details>

<details>
<summary><strong><img src="docs/readme-icons/security.svg" width="24" height="24" align="absmiddle" alt="">&nbsp; Security &amp; traffic control</strong></summary>

<hr>

- nftables traffic policies by domain, IP/CIDR and country, policy checks and blocked-traffic counters.
- HTTP security monitoring, temporary blocking, trusted CIDRs and security notifications.
- TOTP 2FA, recovery codes, HTTPS, HSTS, trusted proxies/hosts, CSRF and permission controls.

<hr>

</details>

<details>
<summary><strong><img src="docs/readme-icons/settings.svg" width="24" height="24" align="absmiddle" alt="">&nbsp; Settings, Update Center &amp; CLI</strong></summary>

<hr>

- Port, worker, thread, timeout, endpoint and regional settings, plus service restarts.
- Signed controller/node updates, archive authenticity checks, progress tracking, code snapshots and supported recovery.
- Independent CLI tools for installation, runtime and service management, PostgreSQL and node health checks.

<hr>

</details>

## Pictures

<details>
<summary><strong><img src="docs/readme-icons/modern.svg" width="24" height="24" align="absmiddle" alt="">&nbsp; Modern — 4.0.0</strong></summary>

<hr>

<p align="center"><strong>Dashboard</strong></p>
<p align="center"><img src="docs/screenshots/modern-dashboard.png" alt="Dashboard" width="900"></p>

<p align="center"><strong>Peers</strong></p>
<p align="center"><img src="docs/screenshots/modern-peers.png" alt="Peers" width="900"></p>

<p align="center"><strong>New interface — WireGuard</strong></p>
<p align="center"><img src="docs/screenshots/modern-peers-create-interface.png" alt="WireGuard interface creation" width="900"></p>

<p align="center"><strong>New interface — AmneziaWG</strong></p>
<p align="center"><img src="docs/screenshots/modern-peers-create-awg-interface.png" alt="AmneziaWG interface creation" width="900"></p>

<p align="center"><strong>Subscriptions</strong></p>
<p align="center"><img src="docs/screenshots/modern-subscriptions.png" alt="Subscriptions" width="900"></p>

<hr>

</details>

<details>
<summary><strong><img src="docs/readme-icons/legacy.svg" width="24" height="24" align="absmiddle" alt="">&nbsp; Legacy — 4.0.0</strong></summary>

<hr>

<p align="center"><strong>Dashboard</strong></p>
<p align="center"><img src="docs/screenshots/legacy-dashboard.png" alt="Dashboard" width="900"></p>

<p align="center"><strong>Peers</strong></p>
<p align="center"><img src="docs/screenshots/legacy-peers.png" alt="Peers" width="900"></p>

<p align="center"><strong>New interface — WireGuard</strong></p>
<p align="center"><img src="docs/screenshots/legacy-peers-create-interface.png" alt="WireGuard interface creation" width="900"></p>

<p align="center"><strong>New interface — AmneziaWG</strong></p>
<p align="center"><img src="docs/screenshots/legacy-peers-create-awg-interface.png" alt="AmneziaWG interface creation" width="900"></p>

<p align="center"><strong>Subscriptions</strong></p>
<p align="center"><img src="docs/screenshots/legacy-subscriptions.png" alt="Subscriptions" width="900"></p>

<hr>

</details>

<details>
<summary><strong><img src="docs/readme-icons/nodes.svg" width="24" height="24" align="absmiddle" alt="">&nbsp; Infrastructure, AWG & management</strong></summary>

<hr>

<p align="center"><strong>Infrastructure / Nodes</strong></p>
<p align="center"><img src="docs/screenshots/nodes.png" alt="Infrastructure / Nodes" width="900"></p>

<p align="center"><strong>AmneziaWG</strong></p>
<p align="center"><img src="docs/screenshots/amneziawg.png" alt="AmneziaWG" width="900"></p>

<p align="center"><strong>Reseller plans</strong></p>
<p align="center"><img src="docs/screenshots/reseller-plans.png" alt="Reseller plans" width="900"></p>

<p align="center"><strong>Panel Center</strong></p>
<p align="center"><img src="docs/screenshots/operations.png" alt="Panel Center" width="900"></p>

<p align="center"><strong>Backup &amp; restore</strong></p>
<p align="center"><img src="docs/screenshots/backup.png" alt="Backup &amp; restore" width="900"></p>

<p align="center"><strong>Telegram settings</strong></p>
<p align="center"><img src="docs/screenshots/telegram-settings.png" alt="Telegram settings" width="900"></p>

<hr>

</details>

<details>
<summary><strong><img src="docs/readme-icons/bot.svg" width="24" height="24" align="absmiddle" alt="">&nbsp; Admin Telegram Bot</strong></summary>

<hr>

<p align="center"><strong>English</strong></p>
<p align="center"><img src="docs/screenshots/admin-bot-en.png" alt="English" width="390"></p>

<p align="center"><strong>فارسی</strong></p>
<p align="center"><img src="docs/screenshots/admin-bot-fa.png" alt="فارسی" width="390"></p>

<hr>

</details>

<details>
<summary><strong><img src="docs/readme-icons/gallery.svg" width="24" height="24" align="absmiddle" alt="">&nbsp; Modern — original screenshots</strong></summary>

<hr>

<p align="center"><strong>Modern Dashboard</strong></p>
<p align="center"><img src="https://github.com/user-attachments/assets/e3c6f410-48e1-4287-a3da-269ccc0de78a" alt="Modern Dashboard" width="900"></p>

<p align="center"><strong>Modern Peers</strong></p>
<p align="center"><img src="https://github.com/user-attachments/assets/357cff7e-d64b-4db0-98ad-8f1ce9410e6a" alt="Modern Peers" width="900"></p>

<p align="center"><strong>Modern Subscriptions</strong></p>
<p align="center"><img src="https://github.com/user-attachments/assets/edb4936c-4e13-4795-907a-98680d551695" alt="Modern Subscriptions" width="900"></p>

<hr>

</details>

<details>
<summary><strong><img src="docs/readme-icons/gallery.svg" width="24" height="24" align="absmiddle" alt="">&nbsp; Legacy — original screenshots</strong></summary>

<hr>

<p align="center"><strong>Legacy Dashboard</strong></p>
<p align="center"><img src="https://github.com/user-attachments/assets/db92ea88-3b63-4bab-a2f6-5705200799d4" alt="Legacy Dashboard" width="900"></p>

<p align="center"><strong>Legacy Peers</strong></p>
<p align="center"><img src="https://github.com/user-attachments/assets/903ace8d-88a6-4e88-be49-4c30d7a82f98" alt="Legacy Peers" width="900"></p>

<p align="center"><strong>Legacy Subscriptions</strong></p>
<p align="center"><img src="https://github.com/user-attachments/assets/e0a23cda-d94a-4c66-a47a-a20f043b8f0f" alt="Legacy Subscriptions" width="900"></p>

<hr>

</details>

<details>
<summary><strong><img src="docs/readme-icons/settings.svg" width="24" height="24" align="absmiddle" alt="">&nbsp; Logs, Backup &amp; Template</strong></summary>

<hr>

<p align="center"><strong>Logs</strong></p>
<p align="center"><img src="https://github.com/user-attachments/assets/afc5b0dc-068f-4b9c-b287-d90b7e838881" alt="Logs" width="900"></p>

<p align="center"><strong>Quick &amp; Telegram Backups</strong></p>
<p align="center"><img src="https://github.com/user-attachments/assets/611cf337-4703-4c2c-987d-e6104b45f51f" alt="Quick &amp; Telegram Backups" width="900"></p>

<p align="center"><strong>Template Settings</strong></p>
<p align="center"><img src="https://github.com/user-attachments/assets/b2bfc186-ba26-4c5f-b78d-a9889e168060" alt="Template Settings" width="900"></p>

<hr>

</details>

<details>
<summary><strong><img src="docs/readme-icons/bot.svg" width="24" height="24" align="absmiddle" alt="">&nbsp; Telegram &amp; Admin Bot settings</strong></summary>

<hr>

<p align="center"><strong>Settings — Telegram</strong></p>
<p align="center"><img src="https://github.com/user-attachments/assets/bc528b71-9225-49f2-aa48-1ec14c56d8db" alt="Settings — Telegram" width="900"></p>

<p align="center"><strong>Settings — Telegram Bot</strong></p>
<p align="center"><img src="https://github.com/user-attachments/assets/a87617da-18e0-4065-b2ed-d38d4322958b" alt="Settings — Telegram Bot" width="900"></p>

<hr>

</details>
