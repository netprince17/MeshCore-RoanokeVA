# Emergency comms

Emergency comms mode lets a repeater switch to a different set of firewall rules with one command.
Rules and channels for an emergency are set up ahead of time and marked with an emergency tier, `em:N`. They stay
idle until an admin runs `emcom <level> <hours>`, and the repeater goes back to normal when the time runs out.

The default firewall already contains emcom firewall rules, so the operator can use the emcom command as necessary.

The levels are 0 (no emergency) to 8. A higher level switches on more rules, for example `emcom 2 24` switches on everything marked
`em:1` or `em:2`, for 24 hours.

## Commands

| Command | |
|---|---|
| `emcom` | Show the level, the time left and how many `em:N` rules are on, eg. `emcom 2, 23h 59m left, em rules on: 6`. |
| `emcom <1-8> <hours>` | Start an emergency at that level for 1-72 hours, eg. `emcom 1 24`. `<minutes>m` is also taken, eg. `emcom 1 5m` (at most 72 hours), for testing. During an emergency it changes the level and starts the time again. |
| `emcom 0` | End the emergency now. |
| `set emcom.cr <0\|7\|8>` / `get emcom.cr` | The coding rate during an emergency, `0` (the default) = left alone. See [Coding rate](#coding-rate). |

A level without a time is refused with the syntax: `Err - use: emcom 0, or emcom <1-8> <1-72 hours>, or emcom <1-8> <1-4320>m`.

The reply adds ` (firewall off)` when `fw.enabled` is 0: the level is still set, but has no effect until the
firewall is on.

```
emcom 1 24
OK - emcom 1 for 24h, em rules on: 5
emcom
emcom 1, 23h 59m left, em rules on: 5
emcom 0
OK - emcom 0, emergency ended
```

The level lives in RAM only: a reboot starts at level 0, with no emergency. It is never saved, and `config show`
doesn't include it (it does include `emcom.cr`, which is saved).

## Coding rate

`set emcom.cr 7` (or `8`) raises the radio's LoRa coding rate while an emergency is on, at any level. A higher coding
rate adds error correction to what the repeater sends, which helps on weak links and with short bursts of
interference. It's off (`0`) by default.

- It only ever raises the rate: a repeater already at `emcom.cr` or higher keeps its own.
- No reboot is needed. The rate changes about 2 seconds after the command, once the radio isn't sending or receiving
  a packet, and goes back when the emergency ends. The saved `set radio` settings don't change.
- Repeaters and companions at other coding rates still hear this one, and it hears them: each packet's header says
  which rate it uses. Only this repeater's own transmissions change, so turn it on along a whole route to cover it.
- It costs extra airtime: about 27% more airtime is used, but the extra error corrections may help cut through bad weather.
- While it's on, RX airtime reads a bit high (`stats`, `alerts.airtime`): it's estimated with our own coding rate.
- While `tempradio` is active it sets the coding rate, and `emcom.cr` applies once it ends.

The `emcom` reply shows the raised rate: `emcom 2, 23h 59m left, cr 7, em rules on: 6`.

## Marking rules and channels

`em:N` works the same way on firewall rules and on channel policy entries:

| Setting | A firewall rule is checked | A channel is listed |
|---|---|---|
| none | always | always |
| `em:N` | at level N or higher | at level N or higher |
| `!em:N` | below level N | below level N |

`em:-` removes the setting. `en:0` still turns a rule off at every level.

## Default settings

With these rules and the default channels, each level adds to the one below it:

**Level 0** (normal mode, always active after a reboot)
- No emergency rules are checked, and every channel gets through. 
- The normal rules apply: route and hop policy, advert and request limits, the `#wardriving` limit, channel rate
  limits and the distant caps.

**Level 1**
- Rule 0 `emadv` is checked: adverts that have passed 11 or more repeaters are dropped.
- Rule 1 is checked: channel messages and data on `#wardriving` are dropped at any distance.
- Rules 2-4 are checked: channel messages and data on `#test`, `#testing` and `#bot` that have passed 11 or more
  repeaters are dropped.
- The channel policy table isn't checked yet, so every other channel gets through, listed or not.
- DMs, requests, nearer adverts and everything else are unaffected.

**Level 2**
- Rule 5 `emhops3` is checked: any flood-routed packet that has passed 11 or more repeaters is dropped, whatever
  its type.
- The channel policy table still isn't checked: every channel but `#wardriving` gets through, from up to 10
  repeaters away.

**Level 3**
- Rule 6 `emchpol` is checked: channel messages (text and data) on any channel not listed are dropped.
- `#test`, `#testing` and `#bot` stop being listed (`!em:3`), so they're dropped at any distance too.
- 21 channels installed by default: `public`, `#wx`, `#weather`, `#hamradio`, `#gmrs`, `#info`, `#emergency`, `#news`,
  `#va`, `#roanokeva`, `#cavespringva`, `#covingtonva`, `#swva`, `#southwestva`, `#newrivervalley`, `#valleymesh`,
  `#lynchburg`, `#emcom-local`, `#cavebot`, `#repeaters` and `#porchlight`.

**Level 4**
- Rule 7 `emhops2` is checked: any flood-routed packet that has passed 8 or more repeaters is dropped,
  whatever its type.
- The same 21 channels get through, from up to 7 repeaters away.

**Level 5**
- Rule 8 `emhops1` is checked: any flood-routed packet that has passed 5 or more repeaters is dropped,
  whatever its type.
- The same 21 channels get through, from up to 4 repeaters away.

**Levels 6-8**
- The same as level 5. Nothing is marked `em:6` or higher by default, so these levels are free for rules or
  channels added later.

**At every level**
- The normal rules still run on what the emergency rules let through: the hop policy limits, the `chanlm1` /
  `chanlm2` rate limits and the total caps (`grtxdos1`, `advdos1` and the others).
- Direct-routed packets, such as replies sent back along a known path, are never checked by the firewall, so no
  level affects them.
- With `fw.enabled 0` the level is still set but does nothing (the `emcom` reply adds ` (firewall off)`).

To filter channels at every level, take the `em` setting off rule 6: `fw 6 em:-`, then `fw save`. Channels
marked `!em:N` are still listed below level N.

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

- A rule outside its emcom level is skipped as if it were disabled (`en:0`).
  Nothing about the rule changes, so `fw save` during an emergency saves the rules as they normally are.
- A channel outside its levels counts as not listed, for every rule with `tl:chanpol`.
- An emergency lasts at most 72 hours, and will end automatically if not renewed.

## Files

| File | |
|---|---|
| `examples/simple_repeater/EmergencyComms.h` | the level, the `emcom` CLI, `emcom.cr`, the `em:N` checks |
| `/emcom_v1` | the saved `emcom.cr` setting |
| `examples/simple_repeater/FirewallTable.h` | `em` on rules |
| `examples/simple_repeater/ChannelPolicy.h` | `em` on channels |
