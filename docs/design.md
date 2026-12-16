# Koha TunnelPlus design

A Koha plugin that runs a WireGuard VPN in front of the staff interface, managed entirely from
Koha. Staff enroll a phone or laptop with a QR code, administrators revoke or expire devices, each
library sees only its own devices, and the dashboard shows service health and recent connections.
Ubuntu and WireGuard do the networking; the plugin decides what should exist and asks a small root
helper to make it so.

Status: steps 1 to 4 done (design, plugin, helper, devices, logs and notices, staff access through
the tunnel, lockdown, firewall). Still to come: Cloudflare DNS, and testing on more Koha releases.

## Goals

- **Staff interface behind the VPN, OPAC public.** VPN clients reach the staff interface on the
  server's tunnel address. The OPAC is not touched.
- **Seamless for staff.** Everything after a one-time server install happens in Koha.
- **Multi-tenant safe.** Many Koha instances on one server each get their own interface, port,
  subnet, keys and sudo rule, and none can touch another's.
- **Tell a person when a person is needed.** When the router, firewall or DNS needs a change,
  the administrator gets an email with the exact change, through Koha's SMTP settings.

## The pieces

```
 Staff browser ──► Koha staff interface ──► TunnelPlus plugin (runs as <instance>-koha)
                                                  │  JSON on stdin/stdout
                                                  ▼
                       sudo -n /usr/local/sbin/tunnelplus-helper <command>   (root)
                                                  │
                         /etc/wireguard/tp-<instance>.conf, wg-quick@tp-<instance>, wg syncconf
```

| Piece | Where | Runs as | Job |
|---|---|---|---|
| Plugin (`plugin/`) | Koha `.kpz` | instance user | UI, database, validation, QR codes, emails, nightly jobs |
| Helper (`helper/tunnelplus-helper`) | `/usr/local/sbin` | root via sudo | the only thing that touches WireGuard and the system |
| `helper/install.sh` | inside the .kpz, run once per instance | root | installs `wireguard-tools`, the helper, the sudo rule, registers the instance |

### One command on the server

The installer and helper ship **inside the .kpz** (`TunnelPlus/server/`). When the plugin is
uploaded, Koha unpacks them on the server. The settings page then shows a single copy-paste
command with the real path (`sudo sh /var/lib/koha/<instance>/plugins/.../server/install.sh
--instance <instance>`). Nothing is downloaded or copied. Running it again is safe: it updates
the helper and keeps everything else.

### Updating the plugin

Uploading a newer `.kpz` calls `upgrade()`, never `uninstall()`. Settings, devices, logs, the
record of Koha settings changed, and the running VPN are all kept. `upgrade()` only creates
tables a new version adds. The root helper is never updated from the plugin, because that would let
the Koha user hand new code to root. When the installed helper's version differs, the settings page
and the nightly check show the same one-line command, and the administrator is emailed once.

### Why a fixed helper rather than a generated script

The plugin never writes a script for root to run. If it did, anyone who could run code as the Koha
web user (one bad plugin, one Koha security bug) would have root. Instead the helper is a fixed,
root-owned program with a small set of commands, and it re-validates every value it receives. The
worst a compromised instance user can do is manage its own VPN.

## Multi-tenant model

Koha's Debian packages run each instance as `<instance>-koha`. The helper:

1. Takes the instance from `SUDO_USER` (set by sudo, not by the caller), never from the request.
2. Requires `/etc/koha/sites/<instance>` and `/etc/tunnelplus/instances/<instance>.json`
   (created only by `install.sh`, so an admin opts each instance in).
3. Names the interface `tp-<instance>`, shortened with a checksum when over Linux's 15 characters.
4. Refuses a UDP port or subnet that another instance has, or that is already in use on the host.
5. Takes a lock for every change, so two instances can't race for the same port or subnet.

The sudo rule is one line per instance: `library-koha ALL=(root) NOPASSWD: /usr/local/sbin/tunnelplus-helper`.

## Helper commands

All requests and answers are JSON. Answers are `{"ok": true, ...}` or
`{"ok": false, "error": "...", "error_code": "..."}`.

| Command | Request | Does |
|---|---|---|
| `version` | none | proves the sudo path works |
| `status` | none | interface up/down, port, subnet, server public key, each peer's endpoint, last handshake and bytes (`wg show dump`) |
| `preflight` | `endpoint_host`, `listen_port`, `full_tunnel` | checks WireGuard tools, kernel module, interface, UFW, DNS/NAT, IP forwarding, subnet overlap. Each problem carries an exact `admin_action` |
| `setup` | `listen_port`, `subnet`, `endpoint_host` | creates the server key (kept root-only, never sent to Koha), writes the config, enables `wg-quick@tp-<instance>`. Re-runnable |
| `apply` | `peers: [{public_key, ip, preshared_key?, label?}]` | replaces the interface's peers with exactly this list, live, with `wg syncconf` (connected devices aren't dropped) |
| `stop` | none | plugin disabled: VPN down and off boot, config and keys kept |
| `start` | none | plugin enabled again: VPN back up as it was |
| `teardown` | `confirm: "<instance>"` | removes the interface, config and keys, keeps the instance enabled |
| `uninstall` | `confirm: "<instance>"` | plugin deleted: removes everything for the instance, and for the last instance everything `install.sh` added (see below) |
| `connections` | `ack` (optional) | returns finished sessions recorded since the last fetch, plus sessions still open, and drops the events the plugin acknowledged |
| `collect` | none, root only | run every minute by the `tunnelplus-collect.timer` that `install.sh` adds; turns each instance's handshakes into sessions |
| `unlock` | none, administrator only | break glass: turns Koha's library IP check off for the instance (see Lockdown) |

### Connection sessions

WireGuard only reports each peer's latest handshake, so a root timer (`tunnelplus-collect`) reads
`wg show dump` for every instance once a minute. A session starts at the first handshake and ends
when no handshake has been seen for 180 seconds (clients re-handshake every two minutes while
traffic flows). Finished sessions are kept in `/var/lib/tunnelplus/<instance>/` for up to 14 days
until the plugin fetches them, on each dashboard view and nightly, and stores them in its
`connections` table with the client's address and bytes moved. The timer is removed with the
last instance.

`setup` also takes the staff access settings (`staff_host`, `staff_ports`, `staff_tls`,
`vpn_dns`, `upstream_dns`, `extra_networks`, `full_tunnel`) and writes the VPN DNS, firewall and
UFW rules described below.

## Data model (plugin tables)

- **devices**: library, owner (borrowernumber), name, public key, optional preshared key, VPN IP,
  status (active / revoked / expired), created by/on, expires on, revoked by/on/reason, last
  handshake, last endpoint, bytes, expiry warning sent. **The private key is never stored.**
- **pools**: the /24 of each participating library. Device addresses come from the owner's
  library's pool, which is what makes per-library login restriction possible.
- **connections**: sessions built from handshakes (device, library, endpoint, start, last seen,
  bytes). Purged after the retention period.
- **audit**: who did what: settings changes, server setup, enroll, revoke, expire, emails sent.

Settings live in the plugin's key/value store: participating libraries, endpoint host, port, subnet, split/full tunnel,
extra networks, client DNS, default expiry, warning days, device limits, log retention,
administrator email, SMTP server.

## Participating libraries (opt-in)

In a shared instance some branches may not want the VPN. Nothing happens to a library until an
administrator ticks it under **Participating libraries** on the settings page.

| | Participating library | Library not ticked |
|---|---|---|
| VPN address pool | its own /24 (`10.66.100.0/24`, `10.66.101.0/24`, ...) | none |
| Device enrollment | yes | no |
| Staff dashboard | devices, connections, logs | "Your library isn't using the VPN" |
| Staff-interface lockdown (step 4) | only if the administrator turns it on | never: logins work exactly as before |

- A library can only be unticked once its devices are revoked, so nobody is cut off by surprise.
- Pools use third octets 100 to 254 only (155 libraries in a /16). This is because Koha matches a
  library's IP field as an unescaped regex prefix: `10.66.1.` would also match `10.66.10.x`,
  while three-digit blocks never overlap. The tests check every pair.
- Koha instances that never run `install.sh` are not touched at all. Each instance opts in
  on the server first, then each library opts in inside Koha.

## Reaching the staff interface through the tunnel (step 4, built)

Staff keep using the normal staff link. Three per-instance pieces on the server make it go
through the tunnel; the helper creates them on **Save and set up server** and removes them with
the instance:

- **VPN DNS.** A small `dnsmasq` (from `dnsmasq-base`: the program only, no system DNS service)
  bound to the server's tunnel address, run as `tunnelplus-dns@<interface>.service`. It answers
  the staff interface's name with the tunnel address (`10.66.0.1`) and forwards everything else
  (to the server's own resolvers, or to the addresses in the DNS setting). New devices get it as
  their DNS server. Nothing about the staff name is ever forwarded, so its IPv6 lookup gets an
  empty answer instead of the public (e.g. Cloudflare) IPv6 address. It also answers
  `mask.icloud.com` and `mask-h2.icloud.com` with "no such name", Apple's documented signal that
  keeps iCloud Private Relay and Safari's "hide IP address" off while a device is on the VPN;
  otherwise Safari goes around the tunnel. `use-application-dns.net` gets the same answer, Firefox's
  canary that keeps its automatic DNS over HTTPS off. A secure DNS provider someone picked by hand
  in a browser can't be overridden by any network; if such a browser gets signed out, the login
  screen says which setting to switch off in that browser. It binds only the tunnel address, so it can't clash with systemd-resolved or
  another instance's VPN. It starts and stops with the VPN interface.
- **Firewall.** An nftables table per instance (`inet tunnelplus_tp_<instance>`), loaded by the
  interface's `PostUp` and removed by `PostDown`. VPN devices may reach only DNS, ping and the
  staff interface's web ports on the tunnel address. They can't reach each other, another
  instance's VPN, SSH, the database or anything else on the server. Extra networks and full
  tunnel are opened here (with masquerade) when set. Every rule matches only this instance's
  interface.
- **UFW.** If UFW is active, rules allowing those ports in on this interface only, with the
  comment "Koha TunnelPlus <instance>". The helper remembers what it added and removes only that.

The staff address comes from the TunnelPlus setting, or else Koha's `staffClientBaseURL`. The
server checks open the staff interface on the tunnel address the way a device would (with the
certificate checked for HTTPS) and ask the VPN's DNS for the staff name. **Behind a WAF that
handles HTTPS** (BunkerWeb at the hosting company, Cloudflare), devices skip the WAF, so the
server needs its own certificate for the staff name; the check says so and how to fix it.

**A browser that was open before the VPN came up** keeps the connections it already has. When
the staff name is behind Cloudflare, Safari and others reuse their Cloudflare connection and
stay outside the tunnel until they are quit and reopened. The login badge flashes a "VPN on?
Quit your browser completely and open it again" hint, worded for the browser and system (on Windows, Chrome and Edge are quit from their menu, since closing the window can leave them running), (static for people who turned motion off)
whenever Koha sees a Cloudflare address, TunnelPlus has just signed someone out, or Koha shows
its own "IP address has changed" or "doesn't match your library" error.

**Koha seeing Cloudflare's addresses.** Unless `koha_trusted_proxies` covers Cloudflare's ranges,
Koha takes the Cloudflare edge server as the visitor. With SessionRestrictionByIP on, Koha then
signs staff out ("IP address has changed") whenever a page comes through a different edge
server. The plugin remembers when it last saw a Cloudflare address, and the
`koha_cloudflare_ip` check gives the `koha_trusted_proxies` line to add. Koha takes the last
untrusted address in X-Forwarded-For, and Cloudflare appends the real one, so trusting
Cloudflare can't be used to fake a VPN address. Grey-clouding the staff name is the other way
out, at the cost of Cloudflare in front of the staff interface for unlocked libraries.

**Outdated device configurations.** Each device remembers a fingerprint of the settings its
configuration was made with (DNS, public address, port, extra networks, full tunnel, server key).
When the settings change, for example when the VPN's DNS is switched on, the dashboard counts
and marks devices with older configurations. **Reissue** gives a device new keys and an
up-to-date configuration (same name, owner, address and expiry), shows the one-time QR code and
file, and tells the owner by email. The old configuration stops working at once. Private keys
are never stored, so reissuing is the only way to update a device.

## Staff-interface lockdown (step 4, built, off by default, per library)

**No Apache changes.** TunnelPlus never edits Koha's generated Apache site files or shared
includes. Lockdown uses what Koha already has, and every change goes through the ledger
(`change_koha`), so disabling or deleting the plugin, or switching lockdown off, puts the old
values back (but never a value someone changed by hand since):

1. `StaffLoginRestrictLibraryByIP` on: Koha ties staff logins to each library's **IP** field.
   Libraries with an empty field are unrestricted.
2. Each locked library's IP field is set to its VPN block (`10.66.101.`).
3. `ForceLibrarySelection` on: staff pick their library at login, and Koha's `ip_limit` filter
   only lists libraries they may log in to from where they are.

Lockdown can only be switched on for a library when the server checks show devices can open the
staff interface over the VPN (and the VPN's DNS answers), the library has at least one enrolled
device, and the person switching it on wouldn't be locked out of their own session. The settings
page lists other libraries that already have an IP set, because Koha starts enforcing those too.

**Koha only checks the IP on its login form.** From Koha's source (`C4/Auth.pm`,
`circ/set-library.pl`, `create_basic_session`), three ways into a library skip that check:

- **Set library** (`circ/set-library.pl`), for staff with `loggedinlibrary` and superlibrarians:
  log in at an unlocked library, then switch to a locked one.
- **Single sign-on** through Koha's identity providers (OIDC/OAuth, e.g. Google): the session
  starts at the patron's home library with no IP check.
- **svc/authentication**, the login used by scripts.

**The session guard closes all three.** Koha runs the plugin's `intranet_js` hook while building
every staff page. If the session sits at a locked library and the visitor's address isn't in
that library's VPN block, the plugin deletes the session, sends the browser to the login page
("You were signed out: <library> only allows staff access through the VPN"), records it in the
activity log and emails the administrator (once a day per person and library). On pages with a
library switcher, locked libraries the visitor can't use are greyed out ("VPN only"). Koha only
runs hooks of enabled plugins, so this disappears with nothing left behind on disable or delete.
It doesn't cover the REST API (Basic auth or OAuth client credentials), which has no library IP
check in Koha at all; a server check reminds the administrator to limit the API at the WAF.

**Break glass.** If the VPN is ever down, a server administrator runs
`sudo /usr/local/sbin/tunnelplus-helper --instance <instance> unlock`. It turns
`StaffLoginRestrictLibraryByIP` off through `koha-mysql`, clears Koha's preference cache
(memcached, Plack) and records the time. The plugin notices on its next page or nightly run,
switches lockdown off for every library, puts the library IP fields back and emails the
administrator, so lockdown doesn't come back by itself.

**Koha settings on the TunnelPlus page.** The settings page has a Koha settings section, so
nobody has to look for these in Koha's system preferences: *End a session when its address
changes* (SessionRestrictionByIP), *Staff pick their library at login while lockdown is on*
(ForceLibrarySelection), and the read-only state of StaffLoginRestrictLibraryByIP, which follows
lockdown. Each says why it matters and when to turn it on, and is greyed out until the checks it
depends on pass (devices reach the staff interface through the VPN and the VPN DNS answers).
A library's *Locked* box is greyed out, with the reasons next to it, until that library is
ready. All changes go through the ledger, show in the Activity log, and are put back on disable
or delete.

**Koha settings that interact with TunnelPlus** (all reported by the server checks):

| Setting | Effect | What TunnelPlus does |
|---|---|---|
| `StaffLoginRestrictLibraryByIP` | the lock itself | set and restored by the plugin; warns if turned off by hand |
| Library IP fields | Koha enforces every non-empty one once the preference is on | lists libraries with IPs it didn't set |
| `ForceLibrarySelection` | required library list at login | set and restored by the plugin |
| `IndependentBranches` | hides the library list at login | lockdown still works (home library is checked) |
| `loggedinlibrary` permission | lets staff pick or switch library | names those staff; session guard signs them out of locked libraries off the VPN |
| `SessionRestrictionByIP` | ends a session when its address changes (on by default) | suggests keeping it on |
| `koha_trusted_proxies` | Koha takes the visitor's address from X-Forwarded-For | fails if it covers the VPN subnet; reminds that the WAF must set the header itself |
| `RESTBasicAuth`, `RESTOAuth2ClientCredentials` | API logins without any library IP check | reminder to limit the API at the WAF |
| SSO (identity providers, CAS, Shibboleth) | identity-provider sessions skip the IP check | covered by the session guard |
| `staffClientBaseURL` | default staff address | used unless TunnelPlus has its own |
| Koha's nightly cron (`plugins_nightly.pl`) | runs expiry, logs and checks | warns if it hasn't run for two days |
| `AutoLocation` | the pre-24.05 name of the IP preference | not used: TunnelPlus needs Koha 24.05 or later |

### A WAF or proxy in front of the server (BunkerWeb, Cloudflare, hosting firewalls)

Some servers sit behind an HTTP firewall run by the host, such as a BunkerWeb WAF. The settings
page has a **Firewall or proxy in front of this server** choice (none, BunkerWeb, Cloudflare,
other) and who runs it. With one set:

- The checks add a reminder, and the administrator email says exactly what to ask for. For
  BunkerWeb or similar: "Ask <host> to forward UDP port 51820 straight to this Koha server,
  bypassing the WAF, and make sure <vpn name> resolves to the public address where that port
  arrives." For Cloudflare: set the VPN name to DNS only.
- No HTTP rules are needed for the VPN. Staff on the VPN reach Koha inside the tunnel, so their
  requests don't pass the WAF, and Koha sees their VPN address. That is what the library IP check
  needs. If staff traffic went through the WAF, Koha would see the WAF's address instead.
- Staff who aren't on the VPN, and the OPAC, keep going through the WAF exactly as before.

### AWS EC2

The helper's checks detect EC2 through instance metadata (IMDSv2, no proxy, about a second's
timeout elsewhere) and replace the generic "behind a router" advice with EC2-specific checks:

- **Security group:** the admin email names the instance's security group(s) and the exact
  inbound rule: Custom UDP, the VPN port, source 0.0.0.0/0 (and ::/0), plus the network ACL if
  one is used.
- **Public vs private address:** EC2 never puts the public IP on the server itself. AWS
  translates it to the private address, so no port forwarding is needed. The VPN name must point at
  the **public** IP; the check fails if it points at the private one, and says so.
- **No public IP:** fails, with the steps to allocate and associate an Elastic IP.
- **Elastic IP:** a plain public IP changes on every stop/start and would break every device.
  Metadata can't tell an Elastic IP from a plain one, so this is a reminder (emailed once).

Checks that can't be verified from inside the server (security group rules, an upstream WAF
forwarding UDP, an Elastic IP) have the status **info**: they are reminders, not failures. They show
with a blue dot, don't count as problems on the dashboard, and appear in the admin email under
"Please confirm", after the "Needs doing" items. The UDP port reminders turn green by
themselves once any device has completed a handshake, which proves the port is open. The Cloudflare DNS updater (step 3) is the other way to cover it.

Per-tenant firewall rules (nftables, through the helper) cover the WireGuard side only: each
instance's UDP port and tunnel subnet. Apache's ports are shared by every instance, so they are
left alone.

## Permissions and library isolation

| Level | Who | Can |
|---|---|---|
| none | no plugin tool permission | nothing |
| manage | Koha permission *plugins > tool* | dashboard, devices and logs **for their own logged-in library only** |
| all | superlibrarian or *plugins > configure* | every library, settings, server setup |

Every device query is filtered by library in the plugin's data layer, not only in templates.

## Device enrollment (step 2, built)

1. Staff member picks a device name (and owner, if allowed). The plugin checks the per-user and
   per-library limits and allocates the next free IP from the library's pool.
2. The plugin generates the key pair with `wg genkey`/`wg pubkey` as the instance user (no root
   needed), plus a preshared key.
3. It saves the public key, calls `apply`, and shows the client config once as a QR code and a
   `.conf` download. Closing the page discards the private key; a lost device is revoked and
   re-enrolled.

Client config: `Address = <ip>/32`, `DNS` if set, peer `Endpoint = <host>:<port>`,
`AllowedIPs = <server ip>/32` plus extra networks (or `0.0.0.0/0` for full tunnel),
`PersistentKeepalive = 25`.

As built:

- The QR code is drawn with `GD::Barcode::QRcode`, which Koha already requires, and sent as a
  `data:` image. The `.conf` download is a `data:` link on the same page. Nothing with the private
  key is written to disk or the database, and the page sets `no-referrer`.
- Adding a device writes the row, then pushes the full peer list to the helper (`apply`). If the
  server refuses, the row is removed again, so nothing is left half-done.
- Revoking marks the device revoked (who, when, reason) and pushes the list at once. If the
  server can't be reached, the nightly job retries.
- Renew extends the expiry by the default number of days. The nightly job expires devices past
  their date and re-syncs the server.
- Device addresses come from the library's pool. Revoked and expired addresses are reused.
- Limits per staff member and per library are enforced when adding.
- The dashboard joins each device with the server's live status (connected if a handshake
  happened in the last 3 minutes, endpoint, last seen) and saves the last handshake to the
  device row.

## Disable and delete: back to how it was

Turning the plugin off in Koha must leave the server as if TunnelPlus had never been there.

| Koha action | Server | Plugin data |
|---|---|---|
| **Disable** | VPN interface down and off boot. Firewall rules removed, library IP fields and `StaffLoginRestrictLibraryByIP` put back as they were (step 4), so nobody is locked out. Config and keys kept. | kept |
| **Enable** again | VPN back up with every device, no re-enrolling. | kept |
| **Delete** | Interface, config, keys and the instance's sudo rule removed. For the last instance on the server: the helper itself, `/etc/tunnelplus`, `/etc/wireguard` if `install.sh` created it, and `wireguard-tools` if `install.sh` installed it (kept if anything else now uses WireGuard). | tables and settings dropped |

**Koha's own settings.** Everything the plugin changes in Koha goes through one recorder
(`change_koha`): the `StaffLoginRestrictLibraryByIP` and `ForceLibrarySelection` system
preferences, and each library's IP field. It keeps the value from before TunnelPlus first changed
it. On disable and delete, `restore_koha_changes` puts each one back, with these rules:

- A setting that already had that value before TunnelPlus (for example, `ForceLibrarySelection`
  was already on) is never recorded, so it's never turned off.
- If someone changed a setting by hand after TunnelPlus set it, it's left as they set it, and the
  email says so.
- Several changes keep the first original value.
- Re-enabling the plugin applies the lockdown settings again (step 4).

TunnelPlus never changes staff permissions. It only lists staff who have `loggedinlibrary`, so
nothing about permissions needs undoing.

The administrator gets an email listing what was restored.

How:

- The plugin overrides Koha's `disable`, `enable` and `uninstall` methods and calls the helper's
  `stop`, `start` and `uninstall`.
- `install.sh` records in `/etc/tunnelplus/state.json` exactly what it added, so removal undoes
  only that and never removes something that was already on the server.
- These actions never block Koha: if the helper can't be reached, the plugin is still
  disabled or deleted, and the administrator gets an email with the one command that finishes
  the job (`install.sh --instance NAME --remove`).
- Changes TunnelPlus can't see or make (a router port forward, a UFW rule, a DNS record the
  administrator added because of a notice) are listed in a "you can undo these now" email on
  delete.

## Login screen badge

Once the VPN server is set up and at least one library takes part, the staff login screen shows
a small Koha TunnelPlus badge under the login form. Visitors coming in over the VPN see a green
"Connected through the VPN" badge; everyone else sees "Staff access is protected by the library
VPN". The badge comes from the plugin's `intranet_js` hook. It's worked out on the server from the
visitor's address, without calling the helper, and only appears before login. Koha only runs
hooks of enabled plugins, so the badge disappears on disable or delete with nothing to clean up.

## Notices

- **Administrator** (address on the settings page): setup problems and changes needed outside
  Koha, such as port forwarding, UFW rules, DNS records, a missing kernel module, or the helper
  not installed. Sent after setup, on demand, and nightly, only when what's needed changes.
- **Device owners**: a warning when a device is within `expiry_warning_days` of expiring (sent
  once per expiry date), and a notice when it expires. Sent to the owner's Koha notice address.

All email goes through Koha's SMTP server configuration (`Koha::SMTP::Servers`).

## Nightly job

`cronjob_nightly` (run by Koha's standard `plugins_nightly.pl`), in order: fetch connection
sessions, warn owners of devices about to expire, expire devices (and remove them from the
server), purge connection and audit entries older than `log_retention_days`, then run the server
checks and email the administrator if what's needed has changed.

## Dashboard tabs

- **Devices**: every device in scope with live state, address, last handshake, expiry, renew and
  revoke, plus the most recent connections.
- **Access log**: connection sessions (device, owner, library, client address, start, end,
  length, data), filtered by days and, for administrators, by library.
- **Activity**: the audit trail of who added, revoked, renewed or expired which device and who
  changed settings, in plain sentences.

## Cloudflare (optional, step 3 and 4)

With a zone-scoped API token per instance: keep the VPN host name's A record pointed at the
server (so endpoint changes don't break devices), check that record is "DNS only" (Cloudflare's
proxy doesn't carry WireGuard's UDP), and optionally add a WAF rule that only lets the VPN
server's address reach the staff interface.

## Roadmap

1. **Design, skeleton and helper** (done).
2. **Devices and IPs** (done): enroll with QR, revoke, expire, per-library pools and limits.
3. **Dashboard, logs, notices** (done): connection sessions, access and audit logs, expiry
   emails, log retention. Cloudflare DNS moved to later.
4. **Isolation and packaging** (built): VPN DNS, per-tenant firewall rules, staff-interface
   lockdown with a session guard and a break-glass path, Koha settings checks, install guide.
   Still to do: testing on more Koha releases.

## Open questions

- IPv6 inside the tunnel: left out for now.
- Translations: English only for now; the OfflinePlus I18N approach can be added later.
