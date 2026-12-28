# RoanokeMesh MeshCore fork

A fork of MeshCore (currently based on upstream 1.19.0, merged regularly) for the RoanokeMesh network. Nearly all of
our work is in the repeater firmware, `examples/simple_repeater/`.

## Repos and branches
- `upstream`: meshcore-dev/MeshCore. `origin`: git.oneitguy.com/bpfountz/meshcore-bgp (work branches).
  `github`: netprince17/MeshCore-RoanokeVA (public releases).
- `roanokeva-build1` is the release branch on `github`, squashed into "RoanokeMesh build" commits.
  Feature work happens on branches on `origin` (adv-filtering-1, backup_repeater1, ...).

## Build
- Verify changes with `pio run -e Heltec_v3_repeater` (ESP32-S3; if `pio` isn't on PATH,
  `py -3.14 -m platformio run -e Heltec_v3_repeater`). The nRF52 builds are blocked on this PC.
  Ignore the `liblto_plugin-0.dll` warnings.
- STM32 isn't supported: our repeater code needs more RAM than STM32WL (64 KB) has, and has no STM32 guards.
  build.sh (`get_repeater_envs()`) and pr-build-check.yml leave the STM32 repeater envs out.

## Repeater additions
- FirewallTable.h: rules for flood-routed packets. It runs last in MyMesh::allowPacketForward(), and
  then the backup-mode check runs. Lookup tables: RoutePolicy.h (`routepol`), HopPolicy.h (`hoppol`),
  ChannelPolicy.h (`chanpol`), SenderTracking / PacketTracking / ChannelTracking (`tl:sendtrk` / `pkttrk` /
  `chantrk`). TableCli.h and TableFile.h are the shared CLI and file helpers, TableLookup.h the lookup result
  (match / no match / not handled, for `!tl:`); ChannelKey.h has the channel
  secret, hash and MAC helpers shared by fw `ch:` and `chanpol`. HopDistance.h has the hop distance settings
  `fw.d1`-`fw.d3` (`dN` / `dN+` in `hp` and hoppol limits), saved in the firewall rules file.
- StatsHistory.h: 5-minute slots for 24 hours, RAM only (`stats`).
- Reports.h: `report` replies and alerts on the #repeaters channel (`reports.*`, `alerts.*`).
- PrimaryRepeater.h: backup mode (`primary`).
- EmergencyComms.h: emergency level 0-8 for up to 72 hours, RAM only (`emcom`). Rules and chanpol entries with
  `em:N` take part from level N up, `!em:N` below it; start / change / end alerts go out through Reports. `emcom.cr` (saved, 0 = off by default)
  raises the radio's coding rate during an emergency, without a reboot (MyMesh::updateEmcomCodingRate()).
- BurnIn.h: CPU burn-in for battery tests, no transmitting (`burn`).
- DirectRetry.h: checks the next hop relays our direct-routed packets, optional resends (`direct`).
- NeighborTracking.h: packets heard per last hop (first hash byte), SNR / RSSI average, RAM only, and
  optional round-robin pings (a 1-hop TRACE) for the neighbor's SNR of us (`nbr`), and `ping <hash>` for one neighbor now.
- Each module saves its own file and falls back to built-in defaults (eg. FIREWALL_DEFAULT_RULES).
- Output too long for one reply is serial console only: `<table> show` / `counts`, `fw senders`,
  `stats csv`, `reports show`, `config show`, `nbr show`. MyMesh checks with isSerialConsole() and the module prints
  with a `print...(Print&)` function; remotely it replies an error naming the paged command (`show<p>`).
- `help` lists our commands that work over LoRa, and `help <cmd>` gives one command's syntax only (no settings,
  no serial-only commands, no descriptions: those are in the docs). Pages are written `show<p>`; a second line
  lists the commands that clear collected data (`fw senders|log|cpu clear`). Each module has a `*_HELP` line next
  to its CLI code (static_assert in MyMesh.cpp: at most 159 characters). Update it when a command changes.
- Docs: docs/firewall_rules.md, stats_history.md, reports.md, backup_repeater.md, burn_in.md, direct_retry.md,
  neighbor_tracking.md, emergency_comms.md.

## Changes to stock MeshCore (keep these minimal)
- Dispatcher: the logTxDeferred / logTxForced / logTxBudgetHold / logRxPoolEmpty hooks, and isRecvDuplicate (a
  flood-routed copy already seen is dropped on arrival, not after its rx delay). loop() checks for received packets
  before the delayed inbound queue (Rx restarts right after a send), and a pool-empty receive sets ERR_EVENT_FULL.
- Mesh: a TRACE stops gaining SNRs at 63 (64 would read as 2-byte hashes, 0 hops).
- CommonCLI: the `firewall_enabled` pref (`fw_en`) and `set/get fw.enabled`.
- MyMesh: wiring, the new commands, `region clear` (stock has only `region remove`), DEFAULT_REGION_DEF
  regions at boot, changed default settings.
- main.cpp: serial backspace. platformio.ini: US preset. variants/station_g3_esp32: the 16 MB partition table. build.sh: `|| return 0`, no STM32 repeaters.
  pr-build-check.yml: no STM32 repeaters.
- New code goes in our own headers. Touch upstream files only to hook it up.

## Conventions
- Comments are plain sentences describing behaviour, in the style of the existing headers.
- Say the firewall acts on "packets" or "flood-routed packets", not "floods".
