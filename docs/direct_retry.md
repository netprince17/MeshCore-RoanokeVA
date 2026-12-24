# Direct packet checks

A direct-routed packet carries its route: the hashes of the repeaters still to relay it. Each repeater sends it once
and forgets it. Stock MeshCore only finds out a packet was lost at the end: the sender gets no ACK, resends, and
after a few failures floods again.

`direct` lets the repeater check its own hop. After it sends a direct-routed packet, it listens for the next hop on
the path relaying the same packet. It counts whether it heard it, in all and for each next hop,
and in mode 2 it resends the packet if it didn't. On the last hop, where nothing relays, it listens for the
destination's reply instead, or sends packets that get no reply twice (see [The last hop](#the-last-hop)).

## Modes

| `direct.mode` | |
|---|---|
| `0` | Off. |
| `1` | Count only. Nothing extra is sent. |
| `2` | Count, and resend a packet the next hop wasn't heard relaying, up to `direct.retries` times (the default). |

## Commands and settings

| Command | |
|---|---|
| `direct` | The mode and the counts in all. |
| `direct show` | Every next hop (and last hop destination), most packets tracked first. Serial console only. |
| `direct show<p>` | Page `p` (1-16) of that table, 4 next hops per page. |
| `direct lasthop` | The last hop counts. |
| `direct clear` | Forget every count and the packets being watched. |
| `set direct.mode 0\|1\|2` | Default 2. |
| `set direct.retries 1-3` | Resends per packet in mode 2. Default 2. |
| `set direct.margin <ms>` | Added to every deadline, 0-10000. Default 400. |
| `set direct.confirmed.timeout <min>` | A next hop gets resends only if it relayed one of our packets within this many minutes, and a last hop destination only if it replied to one, 0-4320 (72 hours). 0: no check. Default 1440 (24 hours). See [Confirmed next hops](#confirmed-next-hops). |
| `get direct` | All the settings. |

The settings are saved (`/direct_v1`) and are part of `config show`. The counts are RAM only, cleared at reboot.
`help direct` lists the commands.

Example:

```
direct
direct.mode 2, untracked 4
tracked 812: ok 790, retried 12, late 2, lost 8
retries 36: sent 31, cancelled 1, unconfirmed 3, no buffer 1
direct show
next   tracked      ok retried    late    lost  ok%  avg_ms  max_ms retries  last
A3         210     202       4       0       4  98%     420    1650       6    2m
5C1F        88      68      12       2       6  93%     610    1840      25   14m
direct show1
A3 210/202/4/0/4 98% 420ms 2m r6
5C1F 88/68/12/2/6 93% 610ms 14m r25
```

| Count | |
|---|---|
| `untracked` | Not watched: all 8 slots were busy. |
| `tracked` | Packets watched. Each ends as one of `ok`, `retried`, `late` or `lost`, so these add up to `tracked` (less any still being watched). |
| `ok` | The next hop was heard relaying it by the deadline, without a resend. |
| `retried` | Heard only after a resend. Always 0 in mode 1. |
| `late` | Heard after the last deadline, but within 5 s of it. |
| `lost` | Never heard. |
| `retries` | Resends due (mode 2): a deadline passed with resends left. Each is one of the four below (less any still in the send queue). |
| `sent` | The resend went out (or, rarely, the radio failed to send it). |
| `cancelled` | Taken out of the send queue before it went out: the next hop was heard meanwhile, or it waited too long. |
| `unconfirmed` | Not made: the next hop isn't confirmed (see [Confirmed next hops](#confirmed-next-hops)). |
| `no buffer` | Not made: no free packet. |
| `avg_ms` / `max_ms` | Time from our send until the next hop was heard, for packets confirmed without a resend (on time or late). |
| `retries` (`direct show`), `r<n>` | Resends that went out to that next hop. |
| `ok%` | Confirmed (ok, retried and late) out of the packets finished (confirmed or lost). |
| `last` | How long ago a packet was last sent to that next hop. |

The pages are in the same order as `direct show`, most packets tracked first, so the order can change between pages.

## How it works

- **Which packets.** Direct-routed packets that still have a hop left on their path after us, ones we relay and
  ones the repeater sends itself (replies, ACKs). CONTROL and multipart ACKs aren't watched. Flood-routed packets
  never are. Packets on their last hop are handled differently (see [The last hop](#the-last-hop)).
- **The match.** Every hop's copy of a packet has the same packet hash; only the path gets shorter. The repeater
  hears the next hop's copy even though it isn't addressed to it, and a copy with fewer hops on its path than ours
  confirms it: the next hop's, or a later hop's if we missed the next hop. A copy with more hops is the previous hop
  sending to us again, and doesn't count.
- **ACKs.** Each hop sends an ACK on as new packets: an extra copy (a multipart ACK) and then the plain ACK, 300 ms
  apart (`multi_ack 1`). The multipart copy changes at each hop, so we watch the plain ACK we send. It's matched by
  the next hop's plain ACK or by the ACK inside its multipart copy, whichever we hear first. The next hop waits
  300 ms for each of our copies still to come before it forwards, so with `multi_ack 1` an ACK's deadline gets 300 ms
  more.
- **ACKs forwarded twice.** A repeater that hears both copies of an ACK forwards it twice (stock MeshCore remembers
  the multipart copy and the plain ACK separately). The second time, the next hop has already seen it and doesn't
  relay it, so a packet sent again after it was confirmed isn't watched (the last 8 confirmed are remembered).
- **Traces.** A trace carries its whole route in the payload, and each hop adds the SNR it heard to the path, so
  its packet hash changes at every hop. It's matched by its payload instead: a copy with more SNRs than ours
  confirms it. The next hop is the route entry after the SNRs so far, and at the end of the route nothing relays,
  so that last send isn't watched. A trace can pass a repeater twice (out and back); each pass is watched on its
  own.
- **The deadline.** The next hop waits a random time of up to 5 x the packet's airtime x its `d_txdelay`
  (`direct_tx_delay_factor`) before it relays. We don't know its setting, so ours is used. The deadline is that
  wait, plus the airtime, plus `direct.margin`, at most 30 s.
- **Resends (mode 2).** At the deadline a copy goes into the send queue at the priority stock MeshCore relays it
  with (the highest; a trace the lowest), after a random delay as for any direct relay. If the next hop is heard
  while the resend is still waiting in the queue, it is taken out again. The next hop drops a copy it already
  relayed (it remembers packet hashes), so a resend it didn't need costs airtime but doesn't send the message
  twice.
- **Trace resends.** A trace is resent at most once, whatever `direct.retries` is. Nothing else retries a trace,
  so one lost hop anywhere fails it; one resend per hop fixes most of those and still fits the app's trace
  timeout. A trace resend still waiting in the send queue after 5 s is taken out again: by then the app has given
  up on the trace (other resends wait up to 30 s). A trace that completes after a resend shows the SNR of the copy
  that got through: the trace no longer proves every hop worked the first time. `direct show` on the repeater
  shows the resends.
- **The next hop counts.** Up to 64 next hops, keyed by the next hop's hash as it is on the path (1-3 bytes).
  Repeaters that share a hash share an entry. Last hop destinations are in the same table (see
  [The last hop](#the-last-hop)). When all 64 are in use, a new next hop takes the entry that isn't confirmed and
  was sent to longest ago (see below).

## Confirmed next hops

A next hop is **confirmed** while it has been heard relaying one of our packets (ok, retried or late) within the last
`direct.confirmed.timeout` minutes (default 1440, 24 hours). Only a confirmed next hop gets resends; others are still watched
and counted, and `unconfirmed` counts the resends not made.

- **Why.** Without it, anyone could send direct-routed packets naming us and then a made-up next hop: nothing ever
  relays them, so each would be resent up to `direct.retries` times, 3 sends from us for each of theirs. A made-up
  next hop is never confirmed, so it gets no resends. A real next hop that has gone offline stops getting resends
  once the timeout passes.
- **New next hops.** A next hop we haven't heard relaying yet gets no resends until one of its packets gets through.
  After a reboot every next hop starts this way (the counts are RAM only), and so does one that was quiet for longer
  than the timeout.
- **The table.** When all 64 entries are in use, a new next hop takes an entry that isn't confirmed, the one sent
  to longest ago. Made-up next hops only replace each other, never a next hop relaying for us. If all 64 are
  confirmed, the new next hop gets no entry (it's in the counts in all only, and gets no resends) until one isn't.
  On a repeater relaying to more than 64 next hops within the timeout, lower the timeout.
- **0** turns the check off: every next hop gets resends, and a new one takes the entry sent to longest ago.
- **Last hop** packets work the same way, with the destination's reply in place of a relay (see
  [Confirmed destinations](#confirmed-destinations)). Copies aren't affected.

## The last hop

A packet on its last hop (no hop left on its path after us) goes to its destination, which doesn't relay it. So
instead of listening for a relay:

| Packet | What happens |
|---|---|
| `TXT_MSG`, `REQ`, `ANON_REQ` (login) | Watched for the destination's reply, with the same deadline, resends (`direct.retries`, only to a [confirmed destination](#confirmed-destinations)) and counts as other packets. Their deadline gets 1 s more: a repeater's CLI reply comes 600 ms after the command and a `RESPONSE` 300 ms after the request (or the login, once the destination has worked out the shared key), and either can be long. |
| `RESPONSE`, `PATH` | Nothing replies to them. In mode 2 they're sent once more at the deadline: a copy. |
| Our own `TXT_MSG` | A CLI reply, which isn't ACKed: copied like a `RESPONSE`. |
| `ACK` | With `multi_ack 0`, copied like a `RESPONSE`. With `multi_ack 1` it's left alone: that already sends it twice. |

- **The reply.** The destination's reply has the two address bytes swapped (its address as the sender, the
  sender's as the destination): a `RESPONSE`, a TXT reply, or a `PATH` if it floods its reply. A `TXT_MSG` to a
  companion is answered by an ACK, which has no addresses, and the destination may send it back on a route that
  doesn't start with us. So any ACK heard from 150 ms after our first send or our latest resend until the deadline
  (or 2 s, if that's later) counts, whatever its route (the destination sends it 200 ms after it gets the message,
  or 500 ms for its plain ACK with multi_ack). An ACK in the 5 s after the last deadline counts as `late`. It
  confirms the oldest `TXT_MSG` waiting. Each ACK confirms one, once (its multipart copy and the plain ACK don't
  count twice).
- **Loose matching fails safe.** Someone else's ACK heard in that time can be taken for the reply.
  Then the resend is skipped, which is what stock MeshCore does anyway. A reply we didn't hear costs a resend the
  destination drops.
- **Copies.** The destination keeps whichever copy arrives first and drops the other (it remembers packet hashes),
  so a copy costs airtime but never delivers twice. The copy goes out at the deadline, after a random delay as for
  any resend, away from whatever hit the first one.
- **Resends can't fix a lost reply.** If the destination got the packet but we didn't hear its reply, it drops our
  resends and doesn't reply again, so they're wasted.

### Confirmed destinations

A last hop packet is resent only if its destination is **confirmed**: a reply from it (ok, retried or late) was
heard within the last `direct.confirmed.timeout` minutes, as for next hops. Without it, anyone could send us
packets for a made-up destination, which never replies, and get 3 sends from us for each of theirs. A destination
we haven't heard reply yet (a new one, or after a reboot) gets no resends until it does; a companion that went
offline stops getting them once the timeout passes. `unconfirmed` counts the resends not made.

- **The 1-byte destination hash.** A destination is known only by the first byte of its public key, in the
  payload: the path names repeaters, not the destination, and it's empty by the time the packet reaches its last
  hop. Each repeater takes its own hash off the path before relaying, so for a packet sent `A1 -> B2 -> us ->
  destination`:

  | Sent by | Path |
  |---|---|
  | The sender | `A1 B2 us` |
  | A1 | `B2 us` |
  | B2 | `us` |
  | Us (the last hop) | empty |

  So last hop tracking always uses 1 byte, even on a network with 2- or 3-byte path hashes.
- **The table.** Destinations have entries in the next hop table, keyed by that byte, and show in `direct show`
  with their counts: `ok` / `retried` / `late` there are replies. With 1-byte paths a node has one entry, whether it
  relays for us or replies; nodes that share the byte share it, so any of them replying confirms all of them. With
  2- or 3-byte paths a node relaying for us and the same node as a destination have separate entries.
- **What it doesn't stop.** Packets made up for the hash of a destination that is replying through us still get
  resends: the destination can't read them and doesn't reply.

```
direct lasthop
direct.mode 2 (last hop), untracked 0, copies 54
tracked 120: ok 100, retried 8, late 2, lost 10
retries 20: sent 16, cancelled 2, unconfirmed 2, no buffer 0
```

| Count | |
|---|---|
| `untracked` | Not watched: all 8 slots were busy. |
| `copies` | Copies that went out (mode 2). |
| `tracked` | Last hop packets watched for a reply. `ok`, `retried`, `late` and `lost` add up to it, as for `direct`. |
| `ok` | The reply was heard by the deadline, without a resend. |
| `retried` | The reply was heard only after a resend. |
| `late` | The reply was heard after the last deadline, but within 5 s of it. |
| `lost` | No reply heard. |
| `retries` | Resends due (mode 2), and what became of them: `sent`, `cancelled`, `unconfirmed` (the destination isn't confirmed) or `no buffer`, as for `direct`. |

These counts aren't in the `direct` counts. Each destination's own counts are in `direct show`.

## Limits

- **Lost isn't always lost.** If the next hop relayed the packet but we can't hear it (a one-way link), it counts as
  lost. A next hop that drops the packet on purpose (its own rules, its duty cycle) counts as lost too.
- **The deadline is a guess.** A busy next hop (a full send queue, a busy channel) can relay later than its random
  wait. `late` and `max_ms` show this. If `late` is often more than 0, raise `direct.margin`: in mode 2 those
  packets are resent when they didn't need to be.
  Traces are relayed at the lowest priority, behind everything else, so they're late more often than other
  packets.
- **Resends take time.** With 2-3 retries the last resend can be several seconds after the first send. On a long path
  that can reach the sender's own ACK timeout, so the sender may resend as well.
- **RAM.** About 6 KB: 8 watched packets (each keeps a copy of the packet for a resend, about 2.7 KB) and the 64
  next hop counts (3 KB).
