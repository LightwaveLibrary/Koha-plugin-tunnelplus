<p align="center"><img src="brand/tunnelplus-logo-light.svg" alt="Koha TunnelPlus" width="460"></p>

A WireGuard VPN for the Koha staff interface, managed from Koha. Keep the staff side off the
public internet while the OPAC stays open: enroll staff devices with a QR code, revoke or expire
them, keep each library to its own devices, and see who is connected.

> Version 0.4.1: server setup and checks, devices (QR enrollment, revoke, renew, expiry), the access and activity logs, expiry emails, the staff interface through the tunnel (VPN DNS and per-instance firewall), and optional per-library lockdown with a break-glass unlock.
> Start with the [install guide](docs/install-guide.md). The design is in [docs/design.md](docs/design.md).

## How it works

The plugin runs as your Koha instance's user and can't change networking itself. A small root
helper, installed once, does that on its behalf. The helper only manages the calling instance's
own VPN, so several Koha instances on one server stay separate.

## Install

1. In Koha, upload `koha-tunnelplus-<version>.kpz` under **Administration > Plugins** and open
   **Configure**.
2. The settings page shows one command to run on the Koha server as root, once. The installer
   came inside the plugin, so there's nothing to download or copy:

   ```sh
   sudo sh /var/lib/koha/<instance>/plugins/Koha/Plugin/Pro/Koha/TunnelPlus/server/install.sh --instance <instance>
   ```

   It installs WireGuard (plus dnsmasq-base and nftables if missing), the helper and a sudo rule
   for this Koha instance only. This step needs
   root because Koha can't install system software by itself.
3. Back in Koha, fill in the public address, port, subnet, participating libraries and
   administrator email, and press **Save and set up server**. TunnelPlus creates the VPN, checks
   the server, and emails the administrator anything that needs changing outside Koha (for
   example, a router port forward, a WAF rule or an EC2 security group).

4. Enroll a device on the TunnelPlus dashboard. Staff keep using the normal staff link: on the
   VPN it goes through the tunnel. When you're ready, lock a library's staff logins to the VPN
   on the settings page. If the VPN is ever down, `sudo tunnelplus-helper --instance <instance>
   unlock` on the server lets everyone in again.

## Updating

Upload the newer `.kpz` over the installed plugin. Settings, devices, logs and the VPN are all
kept: only deleting the plugin removes anything. If the new version includes a newer server
helper, the settings page shows the same one-line command to update it.

## Removing it

- **Disable** the plugin in Koha: the VPN stops and won't start at boot. Enable it again and
  every device works as before.
- **Delete** the plugin in Koha: the server goes back to how it was before `install.sh`. The VPN,
  keys and sudo rule are removed, and for the last Koha instance using it, so are the helper and
  anything `install.sh` installed. The administrator gets an email listing router, firewall or DNS
  changes they may want to undo.
- The same from the command line: `sudo sh .../server/install.sh --instance library --remove`, or
  after the plugin is gone: `echo '{"confirm": "library"}' | sudo /usr/local/sbin/tunnelplus-helper --instance library uninstall`.

## Requirements

- Ubuntu 22.04 or 24.04 (or Debian 12) with Koha 24.05 or later from the Debian packages
- A kernel with WireGuard (standard on Ubuntu; some containers and VPS plans don't allow it)
- One UDP port reachable from the internet per Koha instance. Behind a router, a WAF such as
  BunkerWeb, or on AWS EC2, the server checks tell the administrator exactly what to open.

## Development

```sh
cd plugin && prove -I. -It/lib t/                 # plugin tests
python3 -m unittest discover -s helper/tests      # helper tests (from the repo root)
cd plugin && ./build.sh                           # builds dist/koha-tunnelplus-<version>.kpz
```

## License

Koha TunnelPlus is free software: you can redistribute it and/or modify it under the terms of the
GNU General Public License as published by the Free Software Foundation, either version 3 of the
License, or (at your option) any later version. See [LICENSE](LICENSE).
