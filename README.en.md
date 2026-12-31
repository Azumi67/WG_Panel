<h1 align="center" dir="ltr"> WG Panel — v5.0.0</h1>

<p align="center" dir="ltr"><a href="README.md">فارسی</a> · <a href="README.en.md">English</a> · <a href="https://github.com/Azumi67/WG_Panel/releases">Releases</a> · <a href="https://github.com/Azumi67/WG_Panel/issues">Issues</a> · <a href="LICENSE">License</a></p>

<p align="center"><a href="https://github.com/Azumi67/WG_Panel/releases"><img src="https://img.shields.io/badge/Version-5.0.0-blue?logo=github" alt="Version 5.0.0"></a> <img src="https://img.shields.io/badge/WireGuard-AmneziaWG-88171A?logo=wireguard" alt="WireGuard and AmneziaWG"> <img src="https://img.shields.io/badge/Database-PostgreSQL-336791?logo=postgresql&amp;logoColor=white" alt="PostgreSQL"></p>

A web-based controller for WireGuard and AmneziaWG, peers, subscriptions, nodes, resellers and Telegram bots, backed by PostgreSQL.

**<img src="docs/readme-icons/notice.svg" width="20" height="20" align="absmiddle" alt="">&nbsp; Before updating:** Create a backup and VPS snapshot, and test the new release on a disposable server first.


### Features in 5.0.0

- Nova day/night workspace, compact sidebar, original SVG controls, readable API examples, compact QoS directories and mobile/RTL layouts. The sidebar heart opens GitHub so you can star the project with your own account.
- PostgreSQL inventory pagination, durable operations, reseller provisioning, QoS policy and three independent Telegram bot reliability improvements.
- AdGuard compact status, controller operation journal, automatic server checks and individual administrator policy pause/resume with retained targets. Independent policies can be paused without removing unrelated reseller overrides; ownership and recovery safeguards remain enforced.
- Endpoint saving and automatic public-link repair for standalone provisioned peers (issues #32 and #33).
- Encrypted backups, PostgreSQL recovery tools, verified signed updates, snapshots and rollback checks.
- AmneziaWG 2.0 and 3.1, with optional AWG installation in the controller and node setup menus.
- Redesigned interface creation with a WireGuard / AmneziaWG selector across the three layouts.
- Improved node management, runtime diagnostics and authenticated installation and updates.
- Encrypted backups (AES-256-GCM) and restore history.
- Public peer and subscription Nova headers with continuous room floors, compact mobile identities, scrollable design previews and a visible Nova room switch. High-contrast Nova dark-mode notifications.
- Compact subscription configuration and access views, centered QR dialogs, repaired public links and responsive public-page previews.
- Separate administrator, reseller and Plan Shop Telegram runtime controls: Restart, Stop and Resume; token rotation reloads the poller, and Plan Shop disconnect/reconnect updates in place.
- Team accounts with administrator-selected permissions and optional private Telegram bot access by verified numeric user ID; Finance reports and Shield security controls.
- Compact Nova toasts, consistent workspace headers, and Modern/Legacy notification and Update Center improvements.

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

**Note:** Online installation requires the published `v5.0.0` tag and all three release assets: `wgpanel-release.zip`, `wgpanel-release.json` and `wgpanel-release.sig`.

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
  https://raw.githubusercontent.com/Azumi67/WG_Panel/refs/tags/v5.0.0/wg.sh \
  -o wg.sh
```

Independently verify the downloaded script against reviewed release source before running it as root. Then launch the installer:

```bash
sudo bash ./wg.sh --target v5.0.0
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
  https://raw.githubusercontent.com/Azumi67/WG_Panel/refs/tags/v5.0.0/agent/node.sh \
  -o node.sh
```

After independently verifying the script, run:

```bash
sudo bash ./node.sh --target v5.0.0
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

Back up the panel database, encryption/recovery keys and VPN configuration, verify the backup, and take an independent VPS snapshot before upgrading. Keep the existing installation intact.

### Upgrade to the latest signed release

**Update Center:** The signed v4.0.1 compatibility bridge is designated GitHub Latest for original v4.0.0 clients; it automatically schedules the signed v5 migration after the original updater confirms successful installation and releases its deployment lock. On eligible native root-managed PostgreSQL installations, approve the bridge update, allow the maintenance window and wait for both stages. If continuation cannot be scheduled, open Update Center again and select v5.0.0. Do not retry while an operation is running. Installations that have already observed a newer signed release floor must use the direct upgrade script instead. From v5 onward, Update Center and the updated CLI discover the highest stable published tag in the GitHub releases catalog (v5 or later), verify its signed assets, and dispatch major upgrades through the target release’s own migration coordinator. The bridge remains GitHub Latest for late v4 users; new installers and updaters ignore that label and use the stable catalog.

**Command line (native Ubuntu/Debian, PostgreSQL):** Download the reviewed v5 upgrade bootstrap, confirm the existing trusted release key, and upgrade to the latest signed stable release (the same bootstrap can be reused for future releases):

```bash
curl --fail --location --proto '=https' \
  https://raw.githubusercontent.com/Azumi67/WG_Panel/refs/tags/v5.0.0/upgrade.sh \
  -o upgrade.sh
# Independently verify the script against the reviewed release source.
sudo bash ./upgrade.sh
```

For offline release upgrades, download the explicit release assets `wgpanel-release.zip`, `wgpanel-release.json` and `wgpanel-release.sig` into one directory. The automatically generated GitHub source ZIP is not a deployment archive:

```bash
sudo bash ./upgrade.sh --archive ./wgpanel-release.zip
```

If several installation paths exist, add `--destination` with the exact installed directory. The coordinator checks the database, dependencies, maintenance state and services; it stages recovery material before changing the existing installation. Do not copy the candidate source onto a live installation or change VERSION manually. Check the update status, peer/subscription data, VPN connectivity, workers and bots afterward. Update compatible Nodes separately, only after the panel is healthy, using the new agent/node.sh --upgrade script for old nodes. The panel bridge does not automatically migrate remote nodes.

<details>
<summary><strong>Older installations, SQLite and custom deployments</strong></summary>

<hr>

The native coordinator admits v3/v4/v5-to-v5 PostgreSQL candidates subject to strict preflight, schema and recovery checks. v1/v2, missing version markers, SQLite, modified legacy installations, nonstandard services and Docker require separate review and qualification; do not assume this route supports every old installation. Never delete the signed release floor, reset the database or manually overlay code to bypass a refusal. Retain the original installation and seek support with the private migration status (redact secrets).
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
- Nova, Modern and Legacy layouts, dark/light/auto themes and responsive mobile/desktop design.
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
<summary><strong><img src="docs/readme-icons/security.svg" width="24" height="24" align="absmiddle" alt="">&nbsp; AdGuard — DNS protection &amp; filtering</strong></summary>

<hr>

AdGuard provides DNS filtering for VPN connections on the local server and compatible nodes.

- Create and manage policies with the interfaces and targets you choose.
- **Security DNS:** Block malicious domains through upstream DNS filtering.
- **Family DNS:** Restrict unsuitable content without installing local blocklists.
- **Blocklists:** Use installed lists for local DNS filtering. You can select Ads and Adult together in one policy.
- Pause, resume or remove individual policies without changing unrelated policies or reseller permissions.
- View operation progress, results and diagnostics.

#### Setup and usage

- Select the relevant server and use **AdGuard → Review setup** to install or update its host controller during a maintenance window. Updating the panel alone does not update the installed controller, resolver or service units.
- Use lightweight blocklists on servers with limited RAM. Before applying a policy, the controller checks available memory, compiles and deduplicates rules, validates the configuration and tests DNS. Memory estimates are approximate. If insufficient memory prevents the new policy from being applied, the existing policy remains active.
- Saving a profile and applying it to its targets are separate steps. Pause temporarily disables a policy and retains its settings and targets; Resume reactivates it. Remove deletes the assignment and saved policy only after the controller confirms removal. On failure or conflicting changes, the saved policy is retained. Update older controllers before using the new actions.
- Test allowed and blocked DNS answers over UDP and TCP on a staging server before using a policy in production. Check unrelated tunnels, reload during apply, rollback and reboot persistence. If an operation's result is uncertain, follow the existing operation journal entry rather than submitting another request.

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
- Stop polling without deleting a saved token; resume or restart using the saved token. The Plan Shop controls are disabled when no token is saved. Delivery enablement and bot runtime are distinct.
- Team members may use the administrator bot in private chats only after the administrator enables access and assigns the member's numeric Telegram user ID; supported actions follow current team grants. A numeric ID alone is not a login credential.

<hr>

</details>

<details>
<summary><strong><img src="docs/readme-icons/api.svg" width="24" height="24" align="absmiddle" alt="">&nbsp; Developer API</strong></summary>

<hr>

- In-panel API docs, OpenAPI and cURL, Python, Node.js and PHP examples.
- Independent application keys with scopes, expiry, IP/CIDR allowlists, request limits, rotation and revocation.
- Backend reseller ownership and permission enforcement; integration with custom bots and applications.
- Download [native routes](static/openapi/native.json), [node routes](static/openapi/node.json), [application OpenAPI](static/openapi/bot-apps.json) and [route inventory](static/openapi/route-inventory.json). Native routes are a reference, not a fully typed stable API. Use the application contract for scoped customer/shop integrations.
- See [API usage and limits](#api-usage-and-limits) for reviewed examples and authorization boundaries.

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
- Team accounts with explicit web and supported Telegram grants, Shield sign-in security and device/session history; Finance shows recorded sales, expenses and estimated earnings.
- QoS limits for supported local WireGuard and AmneziaWG interfaces, customers and reseller ceilings.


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
<summary><strong>Nova — the new workspace</strong></summary>

<hr>

Nova is the default layout, with light, dark and automatic appearance. The screenshots below use synthetic data rendered from the panel templates.

<p align="center"><strong>AdGuard — light mode</strong></p>
<p align="center"><a href="docs/screenshots/nova-adguard-light.png"><img src="docs/screenshots/nova-adguard-light.png" alt="AdGuard — light mode"></a></p>

<p align="center"><strong>AdGuard — dark mode</strong></p>
<p align="center"><a href="docs/screenshots/nova-adguard-dark.png"><img src="docs/screenshots/nova-adguard-dark.png" alt="AdGuard — dark mode"></a></p>

<p align="center"><strong>AdGuard maintenance</strong></p>
<p align="center"><a href="docs/screenshots/nova-adguard-maintenance.png"><img src="docs/screenshots/nova-adguard-maintenance.png" alt="AdGuard maintenance"></a></p>

<p align="center"><strong>Individual policy pause and controller result</strong></p>
<p align="center"><a href="docs/screenshots/nova-adguard-paused.png"><img src="docs/screenshots/nova-adguard-paused.png" alt="Individual policy pause and controller result"></a></p>

<p align="center"><strong>Panel Center diagnostics</strong></p>
<p align="center"><a href="docs/screenshots/panel-center-dark.png"><img src="docs/screenshots/panel-center-dark.png" alt="Panel Center diagnostics"></a></p>

<p align="center"><strong>API documentation</strong></p>
<p align="center"><a href="docs/screenshots/nova-api-light.png"><img src="docs/screenshots/nova-api-light.png" alt="API documentation"></a></p>

<p align="center"><strong>Reseller workspace — AdGuard</strong></p>
<p align="center"><a href="docs/screenshots/nova-reseller-dark.png"><img src="docs/screenshots/nova-reseller-dark.png" alt="Reseller workspace — AdGuard"></a></p>

<p align="center"><strong>Reseller workspace — mobile</strong></p>
<p align="center"><a href="docs/screenshots/nova-reseller-mobile.png"><img src="docs/screenshots/nova-reseller-mobile.png" alt="Reseller workspace — mobile"></a></p>

<p align="center"><strong>Nova sidebar — light mode</strong></p>
<p align="center"><a href="docs/screenshots/nova-sidebar-light.png"><img src="docs/screenshots/nova-sidebar-light.png" alt="Nova sidebar — light mode"></a></p>

<p align="center"><strong>Nova collapsed sidebar</strong></p>
<p align="center"><a href="docs/screenshots/nova-sidebar-collapsed.png"><img src="docs/screenshots/nova-sidebar-collapsed.png" alt="Nova collapsed sidebar"></a></p>

<hr>

</details>


<details>
<summary><strong><img src="docs/readme-icons/modern.svg" width="24" height="24" align="absmiddle" alt="">&nbsp; Modern — earlier screenshots</strong></summary>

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
<summary><strong><img src="docs/readme-icons/legacy.svg" width="24" height="24" align="absmiddle" alt="">&nbsp; Legacy — earlier screenshots</strong></summary>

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

## API usage and limits
Use HTTPS. The in-panel API documentation is available from the panel's API documentation screen. Machine-readable specifications are in `static/openapi/`:

- `native.json`: native/workspace route inventory, including reviewed QoS fields.
- `node.json`: node transport; not a customer API.
- `bot-apps.json`: named application API for admin reviews, customer workspaces and shop orders.
- `route-inventory.json`: source-derived native and node declarations.

Native API authorization depends on the route and controller scope. Use a named controller's bearer credential for automation. For customer speed writes, the required scope is peers.write or subscriptions.write; administrator browser sessions use CSRF. A legacy controller key, team session or reseller session cannot write native QoS fields. Reseller application credentials use the separate application API and account ownership. Never put a Telegram token in a panel API authorization header. Native inventory is not a complete typed contract; reviewed QoS fields are additive to existing payloads.

### QoS
Discover capability via GET /api/get-interfaces (qos_enabled and interfaces[].qos_available). Reseller applications can use GET /api/bot-apps/workspace/status (qos_enabled, qos_permitted), GET /api/bot-apps/workspace/interfaces and GET /api/bot-apps/workspace/customers/{kind}/{rid} (qos_available).

Supply both integer Mbps rates, or omit both to leave the existing behavior unchanged. Zero means no customer cap at that policy level, not unrestricted traffic if a shared interface or reseller ceiling applies. Range: 0–100000. Local WireGuard and AmneziaWG only. A subscription cap is shared by its local locations. Mixed/remote customer speed writes are rejected. The reseller account must have the QoS permission in addition to the relevant create/edit application grant. Workspace status needs the usage grant, interface discovery needs peers or subscriptions, and customer details require the corresponding customer grant. Requested positive rates cannot exceed a configured reseller ceiling.

Native create/bulk: POST /api/peers, POST /api/peers/bulk. Subscription create: POST /api/subscriptions. Include the two fields alongside the usual creation payload. Existing customer speed-only update example:

```sh
curl -X PUT 'https://panel.example.com/api/peer/123' \
  -H "Authorization: Bearer $PANEL_CONTROLLER_KEY" \
  -H 'Content-Type: application/json' \
  --data '{"qos_down":25,"qos_up":10}'
```

For subscriptions use PUT /api/subscriptions/123 with the same pair. Use actual IDs. A successful response means policy intent is saved; check Settings → QoS for application status.

Reseller application create (use a unique idempotency key and keep it for uncertain submissions):

```sh
curl -X POST 'https://panel.example.com/api/bot-apps/workspace/customers/peers' \
  -H "Authorization: Bearer $WORKSPACE_APP_KEY" \
  -H 'Idempotency-Key: create-example-001' \
  -H 'Content-Type: application/json' \
  --data '{"interfaces":[1],"count":1,"options":{"name":"example","data_limit_value":10,"data_limit_unit":"Gi","time_limit_days":30,"qos_down":25,"qos_up":10}}'
```

Reseller edits use POST /api/bot-apps/workspace/customers/{kind}/{rid}/actions with action=edit and the existing complete edit options, optionally including the pair. Poll the returned operation URL; HTTP 202 is acceptance, not completed provisioning or enforcement. Shop applications do not sell or set customer QoS as part of a plan purchase. Do not retry an uncertain order blindly.

### Team authenticator
The HTTPS browser-only /team/security page lets each signed-in team member enroll a private authenticator after confirming their current password. Confirmation validates a fresh code, invalidates the member's old sessions, and requires a fresh login. An administrator may reset the factor in Shield; the member then enrolls again. This is not a public API.


### Notification read state (browser-session API)

Administrator: `POST /resellers/api/security-alerts` with `{ "ids": ["audit:123"], "unread": true }` restores unread state. Omit `unread` or set it to `false` to acknowledge. `POST /resellers/api/purchase-alerts` accepts `ids` (pending orders) and/or `commerce_ids` (pending commerce requests), plus the same `unread` boolean. `POST /resellers/api/health-alert-reads` accepts existing signature mappings; `null` restores unread for that health source.

Reseller: `POST /r/api/notifications` accepts `{ "ids": [123], "unread": true }` or an acknowledgement with `unread: false`. The existing `{ "through": 123 }` acknowledgement remains supported. All IDs are scoped to the active viewer/account. Use the existing browser session and CSRF header; no general API-key access is added.

### Inventory pagination (opt-in)

`GET /api/peers` and `GET /api/subscriptions` accept `page` (1–1000000),
`page_size` (1–100, default 25), and optional `q` (up to 128 characters).
Reseller browser-session equivalents: `/r/shared/api/peers`,
`/r/shared/api/subscriptions`, and `/r/shared/api/nodes/{node_id}/peers`.
At least one pagination parameter must be supplied to opt in; existing requests
without either parameter retain their full-list response. Existing interface filters
and permissions remain in effect. Native `/api/nodes/{node_id}/peers` transport is not
changed. This is not a new controller credential scope.

The existing `peers` or `subscriptions` array is returned with an additional object:

```json
{"pagination":{"page":1,"page_size":25,"total":86,"total_pages":4,"has_next":true}}
```

`total` counts the matching, visible database inventory before serialization, not
all customers in the installation. Empty inventory has zero total pages; an
out-of-range page returns an empty array. The sort is stable by ID for paged peers,
creation time then ID descending for native subscriptions, and ID for reseller
subscriptions. Search is case-insensitive literal substring matching on persisted
name/contact fields, peer address, or subscription note; it does not search live
connection state, linked configuration addresses or derived geographic labels.
Invalid pagination returns HTTP 400. Refresh after HTTP 409 ownership-change errors.
Offset pagination is not a snapshot across requests; concurrent inserts/deletes
can shift pages.

### Panel Center performance snapshot

`GET /api/operations/performance` requires an authenticated administrator session (not an API key or reseller session). Returns a no-store JSON snapshot of the local panel, including bounded worker-local API timing, aggregate PostgreSQL and provisioning counts, worker heartbeat observations, configured interface and node counts, and QoS/HTTP protection status. Unavailable probes report `unknown` rather than zero. The endpoint does not execute repairs, expose individual customer or database connection details, or verify packet-level enforcement. API latency samples are process-local, not cluster-wide; PostgreSQL lock waits reflect what the configured database role can observe.

### Administrator AdGuard policy lifecycle

The panel uses its existing authenticated content-protection operation queue for individual policy pause, resume and removal of a paused assignment. The new actions are capability-gated on the host controller and revision-checked. They are not Workspace API or reseller privileges. See the setup and usage guidance in the AdGuard feature section above.

### Public links and DNS operations

- Peer links: GET or POST `/api/peer/{pid}/shortlink` returns the existing URL and token, restoring only a missing or blank link. Optional POST fields `expected_public_key` and `expected_iface_id` jointly identify a unique peer when an inventory ID changed; decimal selectors are IDs. The public-key variant requires an unambiguous URL-encoded key. Do not retry a 404 with another peer ID; refresh inventory. The subscription equivalent is GET or POST `/api/subscriptions/{sid}/shortlink`, returning `url`, `config_url` and `token`. Treat all link tokens/URLs as private credentials. Reseller application subscriptions use their owned-resource link endpoint; the management bot uses the same missing-link recovery without rotating existing tokens.
- Administrator AdGuard: GET `/api/content-protection/operations?node=local` observes the queue. Supply the original operation `id` to recover tracking. POST requires a current administrator session, CSRF, and the internal `id`, `host`, `action`, `payload` contract. HTTP 202 is acceptance, never proof of DNS enforcement. The panel's removal operation deletes the saved definition only after the controller confirms removal. No new public external API or reseller scope is granted.
- The API Docs Full Index is read from the shipped source-derived native/node route inventory and application contract. Example groups remain reviewed selections. Native route inventory includes the prefixed AdGuard blueprint and policy definition routes; application API remains a separate versioned contract.

### Telegram runtime and delegated team access

The administrator browser can POST `/api/telegram/runtime` with JSON
`{"action":"restart"}`, `{"action":"stop"}` or `{"action":"resume"}`.
An authenticated administrator session and CSRF are required; this is not a
general controller API operation. The response acknowledges saved intent, not
Telegram connectivity. GET `/api/telegram/status` reports current runtime health.
Saving/clearing a token changes the polling generation. The native admin bot
supervisor reloads the poller without restarting the web panel.

Team Telegram access is opt-in in Team accounts. The internal GET
`/api/telegram/team/access` accepts only a named controller credential with
`telegram.actor` and `telegram.runtime` and the trusted bot's private-chat actor
header. A supplied numeric ID by itself is **not** a login credential. This
endpoint is for the built-in administrator bot, not browser or external app
login. Supported team operations use both the existing endpoint scope and the
team account's current exact endpoint grant (including an explicit Nodes grant).
Enabling Telegram does not add grants: the Team editor's Allowed access
selection also governs supported bot commands; there is no separate per-channel
permission matrix. Team bot customer access excludes reseller-owned
resources; subscription-owned peers must be managed through their subscription.
The delegated bot supports dashboard/nodes, peer/subscription lists,
enable/disable, data/timer reset, confirmed delete, and private public-link
retrieval when the corresponding grant is enabled. Creating/editing advanced
customer configuration remains in the existing web workspace. Subscription
deletion through the team bot detaches configurations rather than deleting them.

[License](LICENSE) · [فارسی](README.md)
