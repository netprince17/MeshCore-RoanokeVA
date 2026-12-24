# Neighbor tracking

`nbr` counts the packets the repeater hears from each neighbor, and how well it hears them. This part sends
nothing: it only looks at packets it receives anyway. Optional pings (see [Pings](#pings), off by default) also
measure the other direction: how well each neighbor hears us.

When a repeater relays a flood-routed packet, it adds its own hash to the end of the path. So the last hash on a
flood-routed packet we receive is the neighbor that just sent it to us. Every such packet is credited to that
neighbor: a count, the SNR and RSSI average, and when it was last heard.

## Commands

| Command | |
|---|---|
| `nbr` | The summary: neighbors heard, their packets, and the packets not credited to a neighbor. |
| `nbr <hash>` | One neighbor. `<hash>` is 1-3 bytes of hex (`A7`, `A73C`); the first byte picks the entry. |
| `nbr show` | Every neighbor heard, most packets first. Serial console only. |
| `nbr show<p>` | Page `p` of that list, 3 neighbors per page, one per line, `...` if there are more. |
| `nbr sum<p>` | Page `p` of every neighbor heard, short: hash, packets, pings answered % (`-` if never pinged; left out of every line if no neighbor has been pinged). Most packets first, as many per page as fit (about 13 with 4-digit packet counts, more with no ping column), `...` if there are more. `nbr sum` is page 1. |
| `nbr ping` | The ping summary. |
| `nbr ping<p>` | Page `p` of the neighbors pinged, most pings answered first, 3 per page, `...` if there are more. |
| `nbr clear` | Forget every count, the ping counts too (so neighbors that had `nbr.ping.max` pings are pinged again). |
| `ping <hash>` | Ping one neighbor now (1-4 bytes of hex; a 3-byte hash is pinged as its first 2 bytes, unless it matches exactly one full key). The reply is the result, when it's in. |
| `set nbr.ping.interval <min>` | Minutes between pings, 1-255. 0: off (the default). |
| `set nbr.ping.max <n>` | Pings sent to each neighbor before it's done, 1-32. Default 8. See [Pings](#pings). |
| `get nbr` | The settings. |

The counts are RAM only, kept since boot or the last `nbr clear`. The setting is saved (`/nbr_v1`) and is part of
`config show`. `help nbr` and `help ping` list the commands.

Examples:

```
nbr
  nbr: 14 heard (2 shared), 18234 pkts in 3d4h; no path 2210, direct 5120

nbr A7
  A7: 5120 pkts, snr 6.2, rssi -87, heard 42s ago (seen as A73C)
  ping 8/8 ok, their snr 5.1, last 3m ago

nbr show1
  A7 5120 6.2 -87 42s
  3F 2210 -1.5 -112 3m
  B1* 402 - - 15m
  ...

nbr sum1
  A7 5120 98
  3F 2210 64
  B1* 402 0
  E0 117 100
  52= 12 -
  ...

nbr ping
  nbr ping: every 5m, max 8, 14 targets, cycle 1h10m; 98/104 ok

nbr ping1
  A7 8/8 (100%) 5.1 3m
  3F 5/8 (63%) -4.0 7m
  B1* 0/8 (0%) - -
  ...

ping 036c
  ping 036C9A41: reply in 1.4s; they hear us 5.2 dB, we hear them 6.0 dB -87 dBm

ping 3f
  ping 3F: no reply in 6s

nbr show
  nbr: 14 heard (2 shared), 18234 pkts in 3d4h; no path 2210, direct 5120
  nbr ping: every 5m, max 8, 14 targets, cycle 1h10m; 98/104 ok
  hash          pkts    snr   rssi   heard        ping their snr
  A7            5120    6.2    -87     42s         8/8       5.1
  3F            2210   -1.5   -112      3m         5/8      -4.0
  B1*            402      -      -     15m         0/8         -
  E0             117   10.4    -64      1h         7/7       9.9
  52=             12  -11.0   -121      6h           -         -
  * shared: 2 or more neighbors have this first byte
  = our first byte: another node shares our hash
```

| Field | |
|---|---|
| hash | The neighbor's first hash byte, which its counts are kept by. `*`: shared, `=`: our first byte (see below). `nbr <hash>` adds the longest hash seen, `(seen as A73C)`, unless the entry is shared. |
| pkts | Flood-routed packets heard with this neighbor as the last hop. |
| snr | Average, dB. `-` if shared (see [Hashes](#hashes)). |
| rssi | Average, whole dBm (as the radio reports it). `-` if shared. |
| heard | How long ago the last packet was heard. |
| ping | Pings answered / sent. |
| their snr | The SNR the neighbor heard our pings at: average, dB. `-` if shared. |
| (ping page) last | How long ago the last ping was answered. |

The list is sorted fresh on every request, so with packets coming in a neighbor can move between pages while you
read them.

## What's counted

- **Flood-routed packets with a path**: credited to the last hash on the path.
- **Flood-routed packets with no path yet** (`no path`): sent by a node in range that made the packet, often a
  companion. Only counted. A path of only dummy 3-byte `000000` hashes counts as no path too: a neighbor's
  [report](reports.md) starts with them to limit its hops, and no relay has added itself yet.
- **Direct-routed packets** (`direct`): each hop takes itself off the front of the path, so the sender isn't on it.
  Only counted.

Duplicates count: each is a separate send by that neighbor. Packets the firewall drops count too. The counts show
what each neighbor sends and how well we hear it, whatever the repeater does with the packets afterwards.

## Hashes

The table has one entry for each first hash byte (256 entries), so the packet's first hash byte is the index: no
search, and no entry is ever replaced. The sender of a packet picks the path hash size (1-3 bytes), so the same
neighbor can show up as `A7` on one packet and `A73C` on the next. The entry keeps the longest hash seen.

If a packet with a 2 or 3-byte hash doesn't match the hash kept, two or more neighbors have that first byte, and the
entry is marked shared (`*`): its counts are theirs combined. Packets with 1-byte hashes can't show this, so on a
mesh that mostly uses 1-byte hashes, neighbors with the same first byte are never told apart. (Two full keys with
that byte in the stock neighbor table, or two replies to one ping, also mark it shared; see [Pings](#pings).)

Entries are listed by their first byte (`A7`), since that's what the counts are kept by. `nbr <hash>` also shows the
longest hash seen, `(seen as A73C)`, to help tell which repeater it is. A shared entry leaves that out (`B1*`, and
no `seen as`), since its counts cover every node with that byte. Its SNR and RSSI averages mix those nodes' signals
and can match none of them, so the lists show `-` for them (and for their SNR), and `nbr <hash>` labels them:
`B1: 402 pkts, mixed snr -3.1, rssi -109, heard 15m ago (shared)`, and `their mixed snr` on the ping line. To see
one neighbor's own signal, ping its full key (`ping <hash>`). `nbr <hash>` finds it with any hash starting with
that byte (`nbr B17A` as well as `nbr B1C4`), and a ping without a full key goes to the first byte, so its ping
counts are combined too.

An entry with our own first byte (`=`) is another node that shares our hash: the repeater doesn't hear its own
sends.

## Reading the numbers

The counts measure how active a neighbor is, not packet loss: we don't know how many packets it sent that we
missed. Compare a neighbor's count with its own earlier counts, not with other neighbors'.

SNR and RSSI together tell most signal problems apart:

| SNR | RSSI | |
|---|---|---|
| low | low | A weak path: distance, terrain, antenna. |
| low | normal or high | Noise or interference at this site: the signal arrives but is buried. |
| high | high | Healthy. |
| lower on every neighbor | lower on every neighbor | This repeater's own antenna, cable or connector. |
| low on one neighbor only | | That neighbor or its path. |

- LoRa decodes below the noise floor, down to an SNR limit set by the spreading factor (SF7 -7.5 dB, SF8 -10, SF9
  -12.5, SF10 -15, SF11 -17.5, SF12 -20). The further the average SNR is above that limit, the more fading the link
  can take.
- SNR stops rising at about +10 to +13 dB on the SX1262, so strong neighbors all look about the same there; RSSI
  still tells them apart. On a weak link it's the reverse: RSSI stays near the noise floor.
- The averages cover everything since boot or the last clear, day and night alike. Use `nbr clear` to start a fresh
  window.

## Pings

With `nbr.ping.interval` set, the repeater sends one ping every that many minutes (+-20%, so repeaters that boot
together don't ping in step), round-robin over the neighbors. A ping is a TRACE routed through one neighbor: the
neighbor adds the SNR it heard us at and relays it, the route ends there, and we hear it come back. Every ping gives
the neighbor's SNR for us, the direction the passive counts can't see. With SNR both ways side by side, a one-sided
link stands out.

- **Who is pinged:** entries heard within the last 24 hours, in hash order. Each neighbor is pinged once per cycle:
  with 14 neighbors and 5 minutes, each one every 70 minutes. The airtime stays the same however many neighbors
  there are.
- **`nbr.ping.max` pings each (default 8):** once a neighbor has been sent that many pings (answered or not), it
  isn't pinged again until `nbr clear` or a reboot. Its ping counts stay as they are, so they show its link as it was then (`last` shows how
  long ago). The cycle gets shorter as neighbors finish, and the pings stop once every neighbor is done. An
  entry with several full keys shares its pings between them. `ping <hash>` isn't limited, and isn't counted.
  `nbr ping` shows the limit and how many targets are done: `max 8, 14 targets (5 done)` (the done count only
  when some are). Lowering `nbr.ping.max` makes neighbors already at or over it done straight away, their counts
  kept; raising it pings them again up to the new limit, with no `nbr clear` needed. 8 pings give the answered %
  to within about 15% on a typical link, and a fair average of their SNR; at 5 minutes with 14 neighbors they take
  about 9 hours. 32 pings narrow it to about 10%, taking about 1.5 days, and are the most allowed.
- **The route hash:** a 4-byte hash from the neighbor's full key, when the stock neighbor table has it (zero-hop
  adverts, or `discover.neighbors` run by hand); each full key for an entry gets its own turn. Without one, the
  entry's own hash: 2 bytes if seen, else 1. The repeater doesn't send `discover.neighbors` itself.
- **Counted as sent** when the ping goes out, not when it's queued: a busy send queue doesn't count as a failure.
  A ping that couldn't be made or sent isn't counted at all. Nor is one that waited more than a minute in the queue:
  it's taken out of the queue, so it never goes out late.
- **Answered** if the reply comes back by the deadline: the neighbor's longest random relay wait, the airtimes,
  and 5 seconds for its send queue (30 seconds at most). A late reply counts as a failure. There's no retry: a miss
  is only a failure in the counts.
- **Shared:** a second reply to the same ping (two neighbors with that hash), or 2 or more full keys for one entry,
  marks the entry shared. With 1-byte hashes, pings can find shared first bytes the passive counts can't.
- Pings are kept out of `direct`, so a lost ping isn't resent.
- A neighbor before v1.11 compares only the first byte of the route hash, so it still answers.
- Only a repeater with forwarding on answers: a companion, or a repeater with repeat off, never relays the TRACE.

### Pinging one neighbor

`ping <hash>` pings that neighbor now, whether or not `nbr.ping.interval` is on, and whether or not the neighbor
has been heard. The command gets no reply of its own, only the result when it's in (or an error straight away). One
at a time: another `ping <hash>` before the result is in gets `Err - ping: one is in progress`.

It runs alongside the scheduled pings: one of each can be in flight at once, neither waits for the other, and each
reply is matched to its ping by the TRACE's tag. It changes nothing stored: not the ping counts, their SNR, the
shared mark, or the round-robin's order and timing.

- If the hash is shorter than 4 bytes and exactly one full key in the stock neighbor table starts with it, the ping
  uses that key's 4 bytes, so only that neighbor answers (the reply shows the hash used). Otherwise it uses the hash
  as given, and every repeater in range with that hash could answer.
- The result comes at the first reply, or at the deadline: `reply in <s>s; they hear us <snr> dB, we hear them
  <snr> dB <rssi> dBm`, `no reply in <s>s`, or `not sent, ...`. The time is from the ping going out to the reply.
  The deadline is the same as for the scheduled pings (about 6 seconds on the US preset).
- From an admin, the result is sent as the CLI reply, direct if we know their path, else flood-routed. On the serial
  console it's printed when it comes. (From the Ethernet console it's printed on the serial console.)
- With a scheduled ping in flight at the same time, the two replies come from two neighbors at about the same time.
  If those neighbors can't hear each other, the replies can overlap at this repeater and one is lost: the scheduled
  ping then counts as a miss. This needs both pings at once, so it's rare.

## Memory and CPU

About 7 KB of RAM (256 entries of 28 bytes). Each packet received costs one table lookup and a few adds; the averages
are worked out only for output. A ping is one TRACE out and back every `nbr.ping.interval`
minutes: about 15 bytes each way, well under 0.1% of the airtime at 5 minutes.
