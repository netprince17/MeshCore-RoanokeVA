# Why use the RoanokeMesh repeater build

As a mesh grows, repeaters spend more and more airtime on distant traffic nobody needs locally, and messages start to go
missing. The RoanokeMesh build is an updated MeshCore repeater firmware made to help with that: it filters the
unnecessary traffic, tries again when a direct message doesn't make it to the next repeater, and warns you when
something needs attention, like a low battery. You don't need to be an expert to run it. In the Roanoke area, just flash
your repeater and give it a name, position and password. Operators outside of Roanoke should also set their local
regions and add their local channels, and the defaults take care of the rest.

**[Download the latest release](https://github.com/netprince17/MeshCore-RoanokeVA/releases/latest)**

## Works out of the box

Flash it, configure as usual with the **Repeater Setup** (name, position, admin password), and the repeater defaults to:

- **Putting messages first.** Adverts, logins and stats requests carry no messages, and most are only useful close to
  their sender. The repeater limits how many of them it relays, which leaves more airtime for messages.
- **Putting the local mesh first.** Distant nodes greatly outnumber local nodes, and their traffic can crowd out local
  messages. Nearby traffic (0-4 hops) gets the most generous limits, mid-range traffic (5-7 hops) tighter limits, and
  distant traffic (8 or more hops) the tightest limits.
- **Retrying direct messages.** If the repeater doesn't hear the next repeater relay a direct packet, it sends the
  packet again, up to 2 more times.
- **Keeping stats and sending alerts.** It records the last 24 hours, and posts an alert on the `#repeaters` channel for
  a low battery, high airtime or a spike in the noise floor.
- **Keeping track of its neighbors.** It counts the packets it hears from each nearby repeater, and how strong they are.
- **Using the area's settings.** The US/Canada radio settings and the RoanokeMesh regions are already in place.

If the repeater already ran stock MeshCore, and you flash without erasing it, it keeps the settings it had saved, such
as its radio settings and regions.

## Fits into any MeshCore mesh

The RoanokeMesh build uses the same packets and protocol as stock MeshCore. It works alongside stock repeaters,
companions and room servers, with the same apps and the same [flasher](https://flasher.meshcore.io). Only the repeater
firmware changes, and only on the repeaters you flash. Upstream MeshCore changes are merged in regularly.

## What the defaults do for you

### Less wasted airtime thanks to a basic firewall

A flood-routed packet spreads throughout the mesh, with each repeater relaying it. Channel messages, adverts and
first-time logins travel this way, and every relay uses precious airtime from everyone in range. A stock repeater relays
nearly every packet this way until it reaches its maximum hops, but this build checks each packet against a set of
firewall rules before relaying it. By default it:

- Limits how often it relays each sender's adverts: nearby senders get more, and distant senders get fewer.
- Limits repeated logins, requests, responses, direct messages and paths from the same sender.
- Drops packets that have traveled further than is useful for their type: more than 7 hops for logins, requests,
  responses, direct messages, ACKs and paths. These distances are configurable.
- Drops `#wardriving` messages from 3 or more hops away.
- Drops `#emcom-local` messages that are sent without a region.
- Limits the rate of distant channel messages, to prevent a denial of service to local channel messages, and of channel
  data from more than 4 hops away.
- Caps the total of each packet type from more than 4 hops away (7 for channel messages), so a flood of packets can't
  fill the airtime.

Nearby senders have generous limits that normal use shouldn't reach. Channel messages from 7 hops
or less aren't rate limited, apart from `#wardriving`. See the [firewall
guide](https://github.com/netprince17/MeshCore-RoanokeVA/blob/roanokeva-build1/docs/firewall_rules.md) for the rules and
how they work.

*On by default.* `set fw.enabled 0` turns the firewall off.

### Direct packets that get through

Once two nodes know a path to each other, direct messages, logins and requests are direct-routed, and only the repeaters
in the path relay them. A stock repeater sends each packet once. If the next repeater misses it, the packet is lost, and
the client application has to notice there was no answer and start over.

This build listens for the next repeater to relay the packet, and resends it if the next repeater doesn't relay it. When
the packet's next stop is its destination, it listens for the reply instead. It only resends to repeaters and
destinations it has heard respond in the last 24 hours, so it doesn't waste airtime on ones that are offline. See the
[direct retry guide](https://github.com/netprince17/MeshCore-RoanokeVA/blob/roanokeva-build1/docs/direct_retry.md).

*Enabled by default with `direct.mode` set to 2.* Alternate modes are:

- `set direct.mode 1` only counts the packets that get through.
- `set direct.mode 0` turns it off.

### Stats and alerts

- `stats` shows the last 24 hours in 5-minute steps: airtime, noise floor, battery, packet counts, firewall drops and
  more. The history starts over when the repeater reboots. See the [stats
  guide](https://github.com/netprince17/MeshCore-RoanokeVA/blob/roanokeva-build1/docs/stats_history.md).
- Alerts are posted on the `#repeaters` channel when the battery is low, airtime is high, the noise floor rises, or a
  backup repeater finds its primary missing too many packets. Anyone on the channel within a few hops can see them, with
  no login needed.
- `report`, sent on the `#repeaters` channel, asks repeaters to reply with their status. See the [reports and alerts
  guide](https://github.com/netprince17/MeshCore-RoanokeVA/blob/roanokeva-build1/docs/reports.md).

*Stats and alerts are on by default. `set reports.enabled 1` turns on the report replies.*

### Neighbors

`nbr` shows the repeaters heard directly by this repeater, with packet counts and the average signal (SNR and RSSI) of
each. `ping <hash>` tests the link to one neighbor in both directions. Scheduled pings can do the same for every
neighbor over time, to show how well each one hears this repeater. See the [neighbor tracking
guide](https://github.com/netprince17/MeshCore-RoanokeVA/blob/roanokeva-build1/docs/neighbor_tracking.md).

*Counting is on by default. `set nbr.ping.interval <minutes>` turns on the scheduled pings.*

### Emergencies

Extra firewall rules are installed and standing by in case of an emergency. They do nothing day to day, but when the
mesh is needed most, an admin can temporarily activate them with the `emcom` command to help clear the way for important
messages:

```
emcom <level> <hours>
```

The level sets how strict the repeater gets. For example, level 1 cuts back on distant adverts and test channels, level
3 also limits channel messages to a list of approved channels, and level 5 only relays flood-routed packets from within
4 hops. The extra rules are disabled again when the time runs out, or as soon as an admin runs `emcom 0`. The repeater
posts an alert on `#repeaters` when an emergency starts, changes or ends, so everyone nearby knows. See the [emergency
comms guide](https://github.com/netprince17/MeshCore-RoanokeVA/blob/roanokeva-build1/docs/emergency_comms.md).

*Standing by until an admin runs `emcom`.*

### Backup mode

A backup repeater helps out another nearby repeater, called the primary. It waits to hear the primary relay each
flood-routed packet, and relays only the ones the primary misses. If the primary stops working, the backup takes over.
Nothing needs to change on the primary, so it can even be someone else's repeater. See the [backup repeater
guide](https://github.com/netprince17/MeshCore-RoanokeVA/blob/roanokeva-build1/docs/backup_repeater.md).

*Off by default.* The `primary` commands set it up.

### Smaller fixes

- The radio goes back to receiving right after each send, so it misses less.
- Repeated copies of a flood-routed packet are dropped as soon as they arrive, instead of waiting in the queue first.
- `region clear` removes all the regions in one command.
- Backspace works in serial terminal apps such as PuTTY.
- `config show` (serial console only) prints the settings for this build's features as commands, to paste into another
  repeater.
- `help` lists the commands this build adds that work remotely.

## Using it outside the Roanoke area

The firewall rules aren't specific to RoanokeMesh: they work by packet type, distance and rate, and the few channels
they name (such as `#wardriving` and `#test`) are common ones. There are three things to change, and a fourth outside
North America:

1. **Regions.** Replace ours with your own, for example:
   ```
   region clear
   region def us us-<state> <your-area>
   region save
   ```
   See `region def` in the [CLI command
   reference](https://github.com/netprince17/MeshCore-RoanokeVA/blob/roanokeva-build1/docs/cli_commands.md) for how to
   add more than one branch.
2. **Alerts and reports.** These are sent to the `us-va` region only. If necessary, change it to one of your regions:
   ```
   set reports.channel.region <your-region>
   ```
3. **Channels.** The repeater has a list of priority channels to keep during an emergency. From `emcom 3` up, messages
   on any other channel are dropped. It has no effect the rest of the time. Add your local channels:
   ```
   chanpol add ch:#<your-channel>
   chanpol save
   ```
   Defaults can stay on the list, or you can take them off with `chanpol remove ch:#<channel>` before saving. See the
   [channel policy section of the firewall
   guide](https://github.com/netprince17/MeshCore-RoanokeVA/blob/roanokeva-build1/docs/firewall_rules.md#channel-policy-table).
4. **Outside North America,** change the radio settings to the ones used in your area, then reboot:
   `set radio <freq>,<bw>,<sf>,<cr>`.

## Changing the defaults

**You shouldn't need to change any of the default settings,** apart from the area settings above if you're outside
Roanoke. They're chosen to work well on a typical mesh, and most operators can leave them alone. If your mesh does need
something different, the firewall can be tweaked as needed: every rule and limit can be adjusted, and so can the other
features. See the [firewall
guide](https://github.com/netprince17/MeshCore-RoanokeVA/blob/roanokeva-build1/docs/firewall_rules.md) for how the rules
work.

| To change | Use | Saved automatically? |
|---|---|---|
| firewall rules | `fw` | No, use `fw save` |
| hop limits | `hoppol` | No, use `hoppol save` |
| blocked routes | `routepol` | No, use `routepol save` |
| the channel list | `chanpol` | No, use `chanpol save` |
| direct retries | `set direct.*` | Yes |
| alerts and reports | `set alerts.*`, `set reports.*` | Yes |
| neighbor pings | `set nbr.*` | Yes |

Changes that aren't saved are lost when the repeater reboots. For the first four, `setdefault` (such as `fw setdefault`)
puts the defaults back, and needs a `save` too.

## Trade-offs

- **It drops some packets a stock repeater would relay:** repeated adverts, logins and requests past their limits,
  packets that have traveled too far for their type, and some messages on busy distant channels. Normal nearby use
  shouldn't reach the limits, and `set fw.enabled 0` turns the firewall off.
- **More RAM:** the tracking tables and stats need more memory than stock, so there are no builds for STM32 boards.
- **Repeaters only:** companions and room servers keep running stock firmware.
- **A smaller project:** the build is maintained for RoanokeMesh by a small group, on top of upstream MeshCore.

## Getting started

**[Download the latest release](https://github.com/netprince17/MeshCore-RoanokeVA/releases/latest)** for your board,
then follow the flashing steps in the [getting started
guide](https://github.com/netprince17/MeshCore-RoanokeVA/blob/roanokeva-build1/docs/roanoke_readme.md). Each feature has
its own page: see the links above.
