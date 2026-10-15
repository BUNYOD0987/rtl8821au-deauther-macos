# Security notes

This project installs a root launch daemon that parses radio frames from the open air. Treat it as experimental software.

## What runs with privileges

- `rtlctl daemon` runs as root under launchd (`com.rtl8821au.wifid`). It opens the USB adapter, runs the 802.11 station
  and the WPA2 handshake in userspace, creates a `utun` interface, and adds the joined network's subnet route.
- It is written in Swift, but it handles untrusted input (beacons, probe responses, EAPOL, management and data frames,
  DHCP, ARP, ICMP, TKIP and CCMP payloads) and uses unsafe pointers at the USB and tunnel boundaries. A parsing bug could
  be reachable by anyone within radio range of the adapter.
- The menu bar app runs as the logged-in user and has no privileges of its own.

## Where secrets are

- Wi-Fi passphrases are never stored. The menu bar app derives the 32 byte pairwise master key (PBKDF2-HMAC-SHA1, 4096
  rounds, as WPA2 specifies) in its own process and sends only that key to the service.
- The key is equivalent to the passphrase for joining that one network. The service keeps it in
  `/Library/Application Support/rtl8821au/networks.json`, mode 0600, owner root, written atomically.
- `rtlctl savekey` (a development command) stores a derived key under `~/.config/rtl8821au/` with mode 0600.
- The service log (`/var/log/rtl8821au.log`) contains network names, access point addresses and IP addresses, but never
  keys; a redactor removes key material from anything it logs.

## The control socket

`/var/run/rtl8821au.sock` is mode 0660, owner root, group `admin`. Anyone in the `admin` group can make the service join or
forget networks, scan, pause it, and turn on verbose logging. The `saved` command returns network names and channels only,
never keys. There is no other authentication.

## Things this project does not do

- It does not verify regional regulatory limits (allowed channels, transmit power).
- It does not implement WPA3, protected management frames, or TKIP countermeasures. It does not transmit TKIP.
- It has not been audited or fuzzed beyond the unit tests in `tools/tests/`.

## Reporting a vulnerability

Please do not open a public issue for a security problem. Use GitHub's private vulnerability reporting for this repository
(Security tab, "Report a vulnerability"), or contact the maintainer privately. Include the macOS version, the adapter, and
steps or a capture that reproduces it.
