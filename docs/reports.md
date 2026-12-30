# Repeater Reports and Alerts

The repeater can answer `report` requests and post alerts on a channel, by default the `#repeaters` hashtag channel. Everything it sends and answers is scoped to one region. Replies are off by default (`set reports.enabled 1` turns them on); alerts are on by default (`set alerts.enabled 0` turns them off). The channel, region and hop settings apply to both. It uses the [stats history](stats_history.md).

## Reports

Send one of these on the channel, scoped to the region:

| Message | Who replies | Delay | Cooldown |
|---|---|---|---|
| `report` | every repeater with reports on | random 1-8 s, plus 8 s per hop the request travelled | `reports.cooldown` |
| `report <name>` | only the repeater with that name (not case-sensitive) | 1-3 s | none |

The `report` delay depends on how far the request came, so closer repeaters answer first:

| Request heard | Reply after |
|---|---|
| direct | 1-8 s |
| 1 hop | 9-16 s |
| 2 hops | 17-24 s |
| 3 hops | 25-32 s |

While a `report` reply waits, the repeater listens to the channel. Any other message heard on it (a reply from another repeater, an alert, a chat message) less than 3 s before the reply is due pushes the reply 3 s later, so it doesn't land on that message or on its relays. The pushes can add up to `reports.hops.max` x 8 s in all (24 s by default); a push past that drops the reply, and the cooldown still runs. The reply is built when it's sent, so its readings are current. Turning reports off drops a waiting reply. `report <name>` isn't held or pushed.

Only requests sent in `reports.channel.region`, and relayed at most `reports.hops.max` times, are answered. The reply comes from the repeater (its name is the sender), eg.:

```
v1.18.0
3d4h, 4.05V, air 3%/1% (60m)
nf -112, fw 410 (24h), nb 5
tx 10230, rx 21503, err 37 (24h)
```

| Part | |
|---|---|
| `v1.18.0` | firmware version |
| `3d4h` | uptime, days and hours |
| `4.05V` | battery voltage (left out if the board can't measure it) |
| `air` | RX / TX airtime, average over the last 60 minutes |
| `nf` | noise floor (dBm), average over the last 60 minutes |
| `fw` | packets the firewall dropped, last 24 hours |
| `nb` | neighbour repeaters heard directly in the last 7 days |
| `tx` / `rx` / `err` | packets sent, decoded packets received, and packets heard but not readable, last 24 hours |

Just after boot, items without data yet (airtime and noise floor, until the first 5-minute slot) are left out.

## Alerts

While alerts are on (`alerts.enabled`), the repeater posts an alert when a reading is out of range at 2 completed stats slots (5 minutes each) in a row. Each alert repeats at most once per `alerts.cooldown`, and none are sent in the first 15 minutes after boot. Set an alert's value to 0 to turn it off.

| Alert | Out of range when | Message |
|---|---|---|
| battery warn | the slot's median battery reading (one every 30 s while the radio is listening) below `alerts.battery.warn` / 10 V | `ALERT battery warn 3.58V` |
| battery low | as warn, below `alerts.battery.low` / 10 V | `ALERT battery low 3.38V` |
| battery crit | as warn, below `alerts.battery.crit` / 10 V | `ALERT battery crit 3.28V`, repeats `ALERT battery crit 3.17V (-0.11V in 3h)` |
| airtime | RX airtime at or above `alerts.airtime` % | `ALERT rx airtime high 35% (5m)` |
| noise floor | at least `alerts.noisefloor` dB above the average of the earlier history (from 1 hour of history) | `ALERT noise floor up 12dB: -100dBm (24h avg -112dBm)` |
| primary missed | at least `alerts.primary.missed` relays sent because no primary relayed them, while [repeater backup mode](backup_repeater.md) is on | `ALERT primary missed 41 relays (5m), skipped 3` |

Battery warn and low also re-arm. Once one has been sent, it isn't sent again until the battery has been back above its limit for 2 slots in a row (and its cooldown is over), so one discharge sends each at most once. Battery crit doesn't wait to re-arm: while the battery stays below its limit it repeats, but only when the battery is still going down. A repeat needs its cooldown to be over and the battery to be at least 0.10 V below the last crit alert, so each repeat is a new low; a battery that holds steady or charges back up (eg. solar) stays quiet. If it stays below the limit without a new low, it repeats once a day as a reminder. A repeat shows the change since the last crit alert, eg. `(-0.11V in 3h)` or, for the reminder, `(+0.02V in 1d)`. Once the battery has been back above the limit for 2 slots, the next crit alert is a first one again, sent as soon as it's low. Each level has its own cooldown, so a battery getting worse isn't held back by the alert before it. When several levels are reached at once, only the worst is sent, and the levels below it count as sent. Set the limits in order, crit below low below warn. Changing a limit re-arms that level.

[Emergency comms](emergency_comms.md) also posts alerts while `alerts.enabled` is on: `ALERT emcom 2 started, 24h`, `ALERT emcom 2 -> 3, 12h` and `ALERT emcom ended (expired)` / `(by command)`. These come from an admin's `emcom` command (or its timer), so they are sent at once: they aren't held back in the first 15 minutes after boot, and `alerts.cooldown` doesn't apply.

## How replies and alerts are sent

They go out like a channel message from a companion: through the repeater's normal send queue, so the usual send checks apply (listen before transmit, the duty cycle), scoped to `reports.channel.region`.

To cap how far they're relayed, the path is pre-filled with dummy `000000` 3-byte hashes, leaving `reports.hops.max` slots: every repeater stops relaying a packet once its path is full. Repeaters running this firmware don't count the dummy hashes as hops (`hp:` rules and the hop policy see the real count). Stock repeaters count them, so one with a low `flood.max` (below about 21) won't relay reports.

## Settings

`set <setting> <value>` and `get <setting>`, saved straight away. `get reports` and `get alerts` list them all.

`reports show` (serial console only) lists every setting as a `set` command, to paste back, then `state:` and one line per reply / alert: `off`, `ready`, or `cooldown, <n>m left` (one was sent and it won't repeat until then). The report reply also shows `pending, <n>s left, pushed <n>s` while a reply waits, and `dropped (busy), cooldown, <n>m left` after one was dropped. A battery warn or low alert that was sent shows `sent, re-arms above <limit>V`, and a crit alert `sent at <V>, repeats below <V> or in <n>h` (the next new low, or the daily reminder), each with its cooldown if one is left. In the first 15 minutes after boot it says `alerts: start in <n>m` instead.

| Setting | Default | Values |
|---|---|---|
| `reports.enabled` | `0` | `0` / `1`: replies to `report` / `report <name>` |
| `reports.channel.key` | `89db441e2814dccf0dbd2e8cc5f501a3` (`#repeaters`) | the channel's secret, 32 hex digits |
| `reports.channel.region` | `us-va` | region name, required: the scope of everything sent and answered |
| `reports.hops.max` | `3` | 0-8: requests relayed at most this many times are answered, replies and alerts are relayed at most this many times |
| `reports.cooldown` | `60` | 15-1440 minutes between replies to `report` |
| `alerts.enabled` | `1` | `0` / `1`: the alerts |
| `alerts.battery.warn` | `36` | tenths of a volt (36 = 3.6 V), 10-50, `0` = off |
| `alerts.battery.low` | `34` | tenths of a volt (34 = 3.4 V), 10-50, `0` = off |
| `alerts.battery.crit` | `33` | tenths of a volt (33 = 3.3 V), 10-50, `0` = off |
| `alerts.noisefloor` | `10` | dB, 3-40, `0` = off |
| `alerts.airtime` | `32` | RX airtime %, 1-100, `0` = off |
| `alerts.primary.missed` | `24` | relays per 5 minutes, 1-255, `0` = off |
| `alerts.cooldown` | `60` | 15-1440 minutes between repeats of the same alert |

For a hashtag channel, the key is the first 16 bytes of `sha256("#name")`:
```
python3 -c 'import hashlib; print(hashlib.sha256(b"#repeaters").digest()[:16].hex())'
```

## Files

| File | |
|---|---|
| `examples/simple_repeater/Reports.h` | settings, request checks, the reply text, alerts, message and packet building |
| `examples/simple_repeater/MyMesh.cpp` | hooks it up: the channel, creating and queueing packets, the `set` / `get` commands |
| `examples/simple_repeater/FirewallTable.h` | `realHopCount()`: hop counts without the dummy hashes |
