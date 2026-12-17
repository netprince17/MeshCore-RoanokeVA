# MeshCore for RoanokeMesh Repeaters

This is a build of [MeshCore](https://github.com/meshcore-dev/MeshCore) for the [RoanokeMesh](https://roanokemesh.org) area. This firmware comes pre-configured with LORA settings and regions for our area, as well as some basic filtering and stats designed to keep the mesh optimized for messaging.

## What's different from stock MeshCore

- **Pre-configured for our area:** the US/Canada LoRa preset (910.525 MHz, BW 62.5, SF 7, CR 5), and our regions: `us`, `us-south`, `us-east`, `us-southeast`, `us-va` and `us-va-sw`. The regions are added at boot-up whenever none are already installed.  The local region is not installed by default, it can be added manually if necessary. `region clear` removes every region except `*` (and clears the home and default regions); it isn't saved until `region save`, and if the list is left empty the default regions are added again at the next boot.
- **Packet firewall:** a very basic firewall similar to iptables, with defaults configured to optimize communications for messaging, and reduce overhead packets. Manage it with `fw`, `routepol`, `hoppol` and `chanpol`. See [docs/firewall_rules.md](firewall_rules.md).
- **Stats history:** airtime, noise floor, packets/bytes counters, firewall drops, send queue, busy-channel waits and more, every 5 minutes for the last 24 hours. Use `stats`. See [docs/stats_history.md](stats_history.md).
- **Reports and alerts:** the repeater answers `report` and `report <name>` requests on the `#repeaters` channel *(disabled by default)*, and posts alerts there for a low battery (warn, low and critical levels), high airtime, a rising noise floor and a primary missing relays (repeater backup mode) (on by default), scoped to a region. Configure it with `set` / `get` `reports.*` and `alerts.*`. See [docs/reports.md](reports.md).
- **Repeater backup mode:** Backup mode is a repeater mode used to enhance the reception of another repeater, or take over if that repeater stops working. See [docs/backup_repeater.md](backup_repeater.md). *(disabled by default)*
- **Emergency comms:** `emcom <1-8> <hours>` switches on firewall rules and channel policy entries marked `em:N` for up to 72 hours, with alerts on #repeaters when it starts and ends. See [docs/emergency_comms.md](emergency_comms.md).
- **CPU burn-in:** `burn <seconds> [<pct>]` keeps the CPU busy for up to 60 minutes, without transmitting, to measure how much more current it draws from the battery. See [docs/burn_in.md](burn_in.md).
- **Serial console:** backspace works properly with terminal apps such as putty. `help` lists the commands this build adds that work remotely too, and `config show` prints the whole setup as commands to paste into another repeater.

## Getting started with the RoanokeMesh build

1. Download the repeater firmware for your board from this repository's [Releases](https://github.com/netprince17/MeshCore-RoanokeVA/releases).  Make sure you pick the one for your exact hardware.  
   - *The version with 'merged' in the filename will erase your current settings, and the version without 'merged' in the filename will keep your current settings.*
2. Open the [MeshCore flasher](https://flasher.meshcore.io) page.
3. If you need to erase your board, locate your board model in the flasher, and use the erase option from there.  
   - *The erase option does not work from the custom firmware page.*
4. Use the **Custom Firmware** page, and select the file you downloaded.
5. Flash the firmware.
6. On the same page, use the **Repeater Setup** button to:
   - Set the name of the repeater
   - Set the position on the map (doesn't have to be exact)
   - Set the admin password
   - Tap save at the bottom of the screen
   - Send a few adverts so you can sign in from your companion

NOTE: The default settings only apply on new installs or doing a factory rest.  The default regions will apply on boot anytime there are no regions configured.

## Upstream

Everything else is stock MeshCore: see [README.md](../README.md) and the [MeshCore repository](https://github.com/meshcore-dev/MeshCore). MIT licence, as upstream: [license.txt](../license.txt).

More about the network: [roanokemesh.org](https://roanokemesh.org).
