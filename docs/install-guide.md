# Koha TunnelPlus install guide

This takes about 15 minutes. You need someone who can log in to Koha as a superlibrarian and
someone with root (sudo) access to the Koha server. They can be the same person.

**Before you start**

- Koha 24.05 or later, installed from the Debian packages, on Ubuntu 22.04/24.04 or Debian 12.
- A kernel with WireGuard. Standard Ubuntu and Debian have it. Some containers and VPS plans
  don't.
- A host name for the VPN, such as `vpn.example.org`, pointing at the server's public
  address. It can be the same name as the staff interface.
- One UDP port per Koha instance (51820 by default) that can reach the server from the internet.
  The checks tell you what to open on a router, a WAF such as BunkerWeb, or an EC2 security group.
- The staff interface served over HTTPS by the server itself. If your WAF or hosting company
  handles HTTPS today, see step 6.

## 1. Upload the plugin

In Koha: **Administration > Plugins > Upload plugin**, and choose `koha-tunnelplus-<version>.kpz`.
Then open the plugin's **Configure** page.

## 2. Run the one server command

The settings page shows one command. Run it on the Koha server, once:

```sh
sudo sh /var/lib/koha/<instance>/plugins/Koha/Plugin/Pro/Koha/TunnelPlus/server/install.sh --instance <instance>
```

The installer came inside the plugin, so there's nothing to download or copy. It does this:

- installs `wireguard-tools`, `dnsmasq-base` and `nftables` if they're missing, and remembers
  which ones it installed;
- installs the helper at `/usr/local/sbin/tunnelplus-helper`, plus the connection recorder timer
  and the VPN DNS service;
- adds a sudo rule that lets only this Koha instance's user run the helper.

Reload the settings page. The Server helper card should say **Connected**.

## 3. Fill in the settings

- **Public address and UDP port** for devices to connect to.
- **VPN subnet.** Leave it at `10.66.0.0/16` unless that range is used on your network.
- **Firewall or proxy in front of this server.** Pick BunkerWeb, Cloudflare or another option if
  one applies, so the checks and emails explain what it needs.
- **Staff interface over the VPN.** Leave the address empty to use Koha's `staffClientBaseURL`.
  Keep "Devices use the VPN's DNS" ticked.
- **Participating libraries.** Tick the libraries that will use the VPN. Leave lockdown off for
  now.
- **Administrator email.** This is who gets told about router, firewall, DNS and certificate
  changes.

Press **Save and set up server**.

## 4. Do what the checks ask

The Server checks list shows a green, amber, red or blue dot for each check. Red and amber items
come with the exact change to make, and the administrator gets them by email. Blue items are
reminders that can't be checked from inside the server. They turn green once the first device
connects.

## 5. Enroll a device

Open the **TunnelPlus** dashboard (Tools > Plugins), add a device, and scan the QR code with the
WireGuard app (iPhone, Android), or download the file (Windows, macOS, Linux). Connect.

Within a minute the device shows a green dot under Recent connections. Then open the usual
staff link on that device. It now goes through the tunnel, and the login screen shows
**Connected through the VPN**.

## 6. If a WAF or your hosting company handles HTTPS

Devices on the VPN skip the WAF and talk to the server directly. So the server needs its own
certificate for the staff host name. The check "Devices on the VPN can open the staff interface"
stays red until it has one. A common way to add one:

```sh
sudo apt install certbot python3-certbot-apache
sudo certbot --apache -d staff.example.org
```

If your hosting company manages certificates, ask them to install one on the server too.

## 7. Lock a library's staff logins to the VPN (optional)

Lockdown is per library and off by default. On the settings page, tick **Locked** for a library
once:

- the checks show that devices can open the staff interface over the VPN;
- that library's staff have their devices enrolled.

Koha then only accepts that library's staff logins from its VPN addresses. Anyone who reaches
a locked library another way from outside the VPN is signed out, and you get an email. That
covers Set library and single sign-on. Read the warnings on the settings page about staff who
can pick their library, and remove the *loggedinlibrary* permission from those who don't need
it.

**If the VPN is ever down**, an administrator on the server runs:

```sh
sudo /usr/local/sbin/tunnelplus-helper --instance <instance> unlock
```

Staff can log in without the VPN straight away. Switch lockdown back on in the settings once the
VPN works.

## Updating

Upload the newer `.kpz` over the old one. Settings, devices, logs and the VPN are kept. If the
settings page shows the server command again, run it once. It keeps everything.

If the dashboard says some devices were set up with older settings (for example, devices
enrolled before 0.3.0 have no VPN DNS), press **Reissue** next to each one and import the new QR
code or file on that device. Its old setup stops working at once.

## Removing

- **Disable** the plugin: the VPN stops, and every Koha setting TunnelPlus changed goes back to
  how it was. Enable it again and everything comes back.
- **Delete** the plugin: the VPN, keys, DNS service, firewall rules, UFW rules and sudo rule are
  removed. For the last Koha instance using it, so are the helper and the packages the installer
  added. The administrator gets an email listing anything outside the server to undo, such as a
  router port forward or a DNS record.
