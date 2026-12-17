# Emergency comms

Emergency comms mode lets a repeater switch to a different set of firewall rules and channels with one command.
Rules and channels for an emergency are set up ahead of time and marked with an emergency tier, `em:N`. They stay
idle until an admin runs `emcom <level> <hours>`, and the repeater goes back to normal when the time runs out.

The level is 0 (no emergency) to 8. A higher level switches on more: `emcom 2 24` switches on everything marked
`em:1` or `em:2`, for 24 hours.

## Commands

| Command | |
|---|---|
| `emcom` | Show the level, the time left and how many `em:N` rules are on, eg. `emcom 2, 23h 59m left, em rules on: 2`. |
| `emcom <1-8> <hours>` | Start an emergency at that level for 1-72 hours, eg. `emcom 1 24`. `<minutes>m` is also taken, eg. `emcom 1 5m` (at most 72 hours), for testing. During an emergency it changes the level and starts the time again. |
| `emcom 0` | End the emergency now. |

A level without a time is refused with the syntax: `Err - use: emcom 0, or emcom <1-8> <1-72 hours>, or emcom <1-8> <1-4320>m`.

The reply adds ` (firewall off)` when `fw.enabled` is 0: the level is still set, but has no effect until the
firewall is on.

```
emcom 1 24
OK - emcom 1 for 24h, em rules on: 1
emcom
emcom 1, 23h 59m left, em rules on: 1
emcom 0
OK - emcom 0, emergency ended
```

The level lives in RAM only: a reboot starts at level 0, with no emergency. It is never saved, and `config show`
doesn't include it.

## Marking rules and channels

`em:N` works the same way on firewall rules and on channel policy entries:

| Setting | A firewall rule is checked | A channel is listed |
|---|---|---|
| none | always | always |
| `em:N` | at level N or higher | at level N or higher |
| `!em:N` | below level N | below level N |

`em:-` removes the setting. `en:0` still turns a rule off at every level.

Example setup:

```
chanpol 0  ch:public       !em:1    # dropped during any emergency
chanpol 1  ch:#emergency            # always listed
chanpol 2  ch:#va          !em:3    # listed up to level 2
chanpol 12 ch:#repeaters            # always listed
chanpol 15 ch:#emcomops    em:1     # listed only during an emergency

fw 10 nm:emchapol !tl:chanpol ac:drop em:1                       # the default: filters channels only during an emergency
fw 12 nm:chanlm1  hp:0-8 tl:chantrk lb:8  lr:15s ac:fwd  !em:1   # the normal rate limit, off during an emergency
fw 18 nm:emlm1    hp:0-8 tl:chantrk lb:20 lr:5s  ac:fwd  em:1    # a looser limit during an emergency
```

| Level | Rule 10 (channel filter) | Channels that get through |
|---|---|---|
| 0 | not checked | every channel |
| 1-2 | checked | `#emergency`, `#va`, `#repeaters`, `#emcomops` |
| 3+ | checked | `#emergency`, `#repeaters`, `#emcomops` |

## Default settings

The default firewall has two emergency rules:

- `fw 9 nm:emmaxhop hp:11-63 ac:drop em:2`: from level 2, drops every packet that has passed more than 10
  repeaters, whatever its type or channel.
- `fw 10 nm:emchapol !tl:chanpol ac:drop em:1`: from level 1, drops channel messages on channels that aren't listed
  at that level.

With these rules and the default channels, each level adds to the one below it:

| Level | Rules on | Channels that get through |
|---|---|---|
| 0 | none | every channel, listed or not |
| 1 | 10 | 20 of the 22 listed channels: all but `#test` and `#bot` (`!em:1`) |
| 2-8 | 9, 10 | 18: `#cavebot` and `#porchlight` drop out too (`!em:2`), and only within 10 repeaters |

**Level 0** (normal, and always after a reboot)
- No emergency rules are checked, and every channel gets through.
- The normal rules apply: route and hop policy, advert and request limits, the `#wardriving` limit, channel rate
  limits and the distant caps.

**Level 1**
- Rule 10 `emchapol` is checked: channel messages (text and data) on any channel not listed are dropped. That means
  private channels, hashtags that aren't in the table, and `#wardriving` at any distance, not just past 3 hops.
- `#test` and `#bot` stop being listed (`!em:1`), so they're dropped too.
- 20 channels get through: `public`, `#wx`, `#weather`, `#hamradio`, `#gmrs`, `#emergency`, `#news`, `#va`,
  `#roanokeva`, `#cavespringva`, `#covingtonva`, `#swva`, `#southwestva`, `#newrivervalley`, `#valleymesh`,
  `#lynchburg`, `#harrisburg`, `#repeaters`, `#cavebot` and `#porchlight`.
- Adverts, DMs, requests and everything else that isn't a channel message are unaffected.

**Level 2**
- `#cavebot` and `#porchlight` stop being listed (`!em:2`).
- 18 channels get through: `public`, `#wx`, `#weather`, `#hamradio`, `#gmrs`, `#emergency`, `#news`, `#va`,
  `#roanokeva`, `#cavespringva`, `#covingtonva`, `#swva`, `#southwestva`, `#newrivervalley`, `#valleymesh`,
  `#lynchburg`, `#harrisburg` and `#repeaters`.
- Rule 9 `emmaxhop` is checked: any flood-routed packet that has passed 11 or more repeaters is dropped, whatever
  its type: adverts, DMs, requests, and channel messages on the 18 channels too.

**Levels 3-8**
- The same as level 2. Nothing is marked `em:3` or higher by default, so these levels are free for rules or
  channels added later.

**At every level**
- The normal rules still run on what the emergency rules let through: the hop policy limits, the `chanlm1` /
  `chanlm2` rate limits and the `chandos1` / `senddos1` caps.
- Direct-routed packets, such as replies sent back along a known path, are never checked by the firewall, so no
  level affects them.
- With `fw.enabled 0` the level is still set but does nothing (the `emcom` reply adds ` (firewall off)`).

To filter channels at level 0 as well, take the `em` setting off rule 10: `fw 10 em:-`, then `fw save`. Channels
marked `!em:N` are still listed at level 0.

See [docs/firewall_rules.md](firewall_rules.md) for the rules and the channel policy table.

## Alerts

While alerts are on (`alerts.enabled`, see [docs/reports.md](reports.md)), the repeater posts on the reports channel
when an emergency starts, changes or ends:

| When | Alert |
|---|---|
| `emcom <level> <time>` with no emergency | `ALERT emcom 2 started, 24h` |
| `emcom <level> <time>` during one (a new level, or the same level for a new time) | `ALERT emcom 2 -> 3, 12h` |
| the time runs out | `ALERT emcom ended (expired)` |
| `emcom 0` | `ALERT emcom ended (by command)` |

These come from an admin's command, so they are sent at once: the 15 minutes of quiet after boot and
`alerts.cooldown` don't apply. A reboot during an emergency ends it without an alert.

## How it works

- A rule outside its levels is skipped as if it were disabled (`en:0`): one comparison per rule, no `fw cpu` time.
  Nothing about the rule changes, so `fw save` during an emergency saves the rules as they normally are.
- A channel outside its levels counts as not listed, for every rule with `tl:chanpol`.
- Each rule keeps its tier in 4 spare bits of its flags (rules stay 36 bytes). Each channel policy entry has one
  more byte (66 bytes).
- An emergency lasts at most 72 hours, so a forgotten one ends on its own.
- Switching on an emergency across the mesh means running `emcom` on each repeater.

## Files

| File | |
|---|---|
| `examples/simple_repeater/EmergencyComms.h` | the level, the `emcom` CLI, the `em:N` checks |
| `examples/simple_repeater/FirewallTable.h` | `em` on rules |
| `examples/simple_repeater/ChannelPolicy.h` | `em` on channels |
