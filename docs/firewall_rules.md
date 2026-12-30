# Repeater Firewall

This is a basic meshcore repeater firewall designed to prioritize messaging over unnecessary overhead packets, and keep distant traffic from overwhelming local traffic.  

Overhead packets are used for management functions but carry no messages: adverts, logins, anonymous requests, remote management, and stats requests. Most of them are only useful close to their sender, so forwarding them over long distances wastes airtime, and limiting them keeps the mesh running smoothly.

The firewall sorts packets into three distance tiers by hop count: **nearby** (0-4 hops), **mid-range** (5-7) and **distant** (8+). The closer the sender, the higher the priority of its overhead packets, so the local mesh is served first. Nearby senders get the most generous limits, mid-range senders tighter limits, and distant packets the tightest limits. Total caps on mid-range and distant packets stop far-away nodes flooding the local mesh. See [Firewall rules table](#firewall-rules-table) for the details.

The distant mesh is much larger than the local mesh. Each extra hop reaches more repeaters and nodes, so the nodes 9 or more hops away can far outnumber the local ones. Distant traffic can easily fill the available airtime and crowd out local messages.  This firewall is designed to help keep distant traffic from overwhelming local traffic.

## How the firewall works

The firewall is made up of tables. The primary table is the firewall rules table, which holds the rules used to check each packet. The other tables track or check certain aspects of a packet, such as its route, hop count or how often its sender has been heard. A rule can reference another table as part of its check, then the rule decides whether the packet is forwarded or dropped.  

- **Firewall rules** (`fw`): the main table, containing the firewall rules. Each rule can check one of the tables below.
- **Route policy** (`routepol`): blocks packets with the specified route, eg. to stop one source flooding the mesh.
- **Hop policy** (`hoppol`): limits how many hops each kind of packet can travel.
- **Channel policy** (`chanpol`): a list of channels, eg. to drop messages on certain channels.
- **Sender tracking** (`sendtrk`): limits how often each sender's packets are forwarded.
- **Channel tracking** (`chantrk`): limits channel messages per channel.
- **Packet tracking** (`pkttrk`): one shared limit on all the packets a rule matches, eg. a total cap on distant adverts.

The default rules are designed to work well on the RoanokeMesh network, but every table can be reconfigured if needed. `fw setdefault` restores the default rules, and `set fw.enabled 0` turns the firewall off for testing (`set fw.enabled 1` turns it back on).

### The default firewall

The default rules keep messages flowing while limiting overhead packets, with the tightest limits on distant traffic. Nearby nodes can advertise, log in and manage repeaters freely, distant nodes are held to a trickle, and total caps stop a mid-range or distant flood of packets from filling the airtime.

- **0** `emadv` *(emergency level 1 and up, `em:1`)*: during an emergency (`emcom 1` and up), drops adverts that have passed more than `d3` repeaters (10). See [Emergency rules](#emergency-rules).
- **1** `emch1` *(`em:1`)*: during an emergency, drops channel messages and data on `#wardriving`, at any distance.
- **2-4** `emch2`-`emch4` *(`em:1`)*: during an emergency, drops channel messages and data on `#test`, `#testing` and `#bot` from further than `d3` hops (10).
- **5** `emhops3` *(`em:2`)*: during `emcom 2` and up, drops every packet that has passed more than `d3` repeaters (10).
- **6** `emchpol` *(`em:3`)*: during `emcom 3` and up, drops channel messages on channels not in the channel policy table (an allow-list).
- **7** `emhops2` *(`em:4`)*: during `emcom 4` and up, drops every packet that has passed more than `d2` repeaters (7).
- **8** `emhops1` *(`em:5`)*: during `emcom 5` and up, drops every packet that has passed more than `d1` repeaters (4).
- **9** `routepol`: drops packets on routes listed in the route policy table (none by default).
- **10** `hoppol`: drops packets that have traveled further than their hop policy limit, eg. requests past 7 hops.
- **11** `advlm1`: limit nearby adverts, 15 adverts in a burst, then recover 1 per 30 minutes.
- **12** `advlm2`: limit mid-range adverts, 15 adverts in a burst, then recover 1 per hour.
- **13** `advlm3`: limit distant adverts, 1 advert in a burst, then recover 1 per 3 days.
- **14** `anrqlm1`: limit nearby anonymous requests, 50 requests in a burst, then recover 1 per 30 minutes.
- **15** `anrqlm2`: limit mid-range anonymous requests, 50 requests in a burst, then recover 1 per hour.
- **16** `reqlm1`: limit nearby requests, 50 requests in a burst, then recover 1 per 30 minutes.
- **17** `reqlm2`: limit mid-range requests, 50 requests in a burst, then recover 1 per hour.
- **18** `pathlm1`: limit nearby path returns, per replying node, 50 in a burst, then recover 1 per 30 minutes.
- **19** `pathlm2`: limit mid-range path returns, per replying node, 50 in a burst, then recover 1 per hour.
- **20** `txtlm1`: limit nearby DMs, 50 in a burst, then recover 1 per 30 minutes.
- **21** `txtlm2`: limit mid-range DMs, 50 in a burst, then recover 1 per hour.
- **22** `resplm1`: limit nearby responses, per replying node, 50 in a burst, then recover 1 per 30 minutes.
- **23** `resplm2`: limit mid-range responses, per replying node, 50 in a burst, then recover 1 per hour.
- **24** `wrdrvlm`: allow #wardriving channel messages and data within 3 hops.
- **25** `emcmloc`: drops channel messages and data on `#emcom-local` that are sent without a region.
- **26** `chanlm1`: count nearby and mid-range channel messages against their channel's allowance (8 in a burst, then 1 per 15 seconds). They are always forwarded, but leave less of the allowance for distant messages.
- **27** `chanlm2`: limit distant channel messages, 6 messages in a burst, then recover 1 per 15 seconds.
- **28** `chanlm3`: limit mid-range and distant channel data per channel, 3 in a burst, then recover 1 per 15 seconds.
- **29** `grtxdos1`: limit all distant channel messages together, 5 messages in a burst, then recover 1 per 3 seconds.
- **30** `grdtdos1`: limit all mid-range and distant channel data together, 5 in a burst, then recover 1 per 6 seconds.
- **31** `advdos1`: limit all mid-range and distant adverts together, 5 adverts in a burst, then recover 1 per 6 seconds.
- **32** `anrqdos1`: limit all mid-range anonymous requests together, 5 in a burst, then recover 1 per 6 seconds.
- **33** `reqdos1`: limit all mid-range requests together, 5 in a burst, then recover 1 per 6 seconds.
- **34** `pathdos1`: limit all mid-range path returns together, 5 in a burst, then recover 1 per 6 seconds.
- **35** `txtdos1`: limit all mid-range DMs together, 5 in a burst, then recover 1 per 6 seconds.
- **36** `respdos1`: limit all mid-range responses together, 5 in a burst, then recover 1 per 6 seconds.
- **37** `ackdos1`: limit all mid-range acks together, 5 in a burst, then recover 1 per 6 seconds. Acks carry no sender, so they have no per-sender limit.
- **36** `acptfld`: forwards everything else (unscoped flood-routed packets).
- **37** `acpttfld`: forwards everything else (scoped flood-routed packets).

Requests, anonymous requests, path returns, DMs, responses and acks don't reach the distant tier: the hop policy drops them past `d2` hops (7), so their total caps (32-37) cover mid-range only. Channel data has no hop limit, so it can travel any distance, limited per channel by `chanlm3` and in total by `grdtdos1`.

The total caps (29-37) come after the per-sender and per-channel limits, so they only count what those let through: one noisy sender or channel is cut back by its own limit first, and can't use up the shared cap for everyone else. The caps catch what the other limits can't, such as a sender changing keys or many senders at once.

Channel messages within `d2` hops (7), and channel data within `d1` hops (4), are never rate limited: only `wrdrvlm`, `emcmloc` and the emergency rules drop them. Channel messages and data have separate allowances (see [Channel tracking table](#channel-tracking-table)), so a channel's bots never use up its chat allowance.

Nearby means within `d1` hops (4 by default), mid-range within `d2` (7), and distant further than that; see [Hop distances](#hop-distances).

## Firewall rules table

Rules are checked from slot 0 to 63, skipping empty slots. A rule applies when every configured check matches the packet. The first `drop` or `fwd` rule that matches takes action on the packet, and no further rules are checked (a `count` rule that matches only counts it, and the next rules go on; see [Counting rules](#counting-rules)).  If no rules decide, the packet is dropped, so be sure to use a catch-all `fwd` as the last rule.

```
fw <slot> [-] <key>:<value> [<key>:<value> ...]
```

`<slot>` is 0-63 and each `<key>:<value>` sets one field (see the table below), or `!<key>:<value>` the field negated (see [Negated fields](#negated-fields)). On a slot that already holds a rule, only the given fields change; `-` clears the slot first, replacing the rule.

The rules can be added or updated from the command line, the default rules are added with commands like these:

```
fw 0  nm:emadv    pt:adv     hp:>d3                                ac:drop em:1
fw 1  nm:emch1                       ch:#wardriving                ac:drop em:1
fw 2  nm:emch2               hp:>d3  ch:#test                      ac:drop em:1
fw 3  nm:emch3               hp:>d3  ch:#testing                   ac:drop em:1
fw 4  nm:emch4               hp:>d3  ch:#bot                       ac:drop em:1
fw 5  nm:emhops3             hp:>d3                                ac:drop em:2
fw 6  nm:emchpol                     !tl:chanpol                   ac:drop em:3
fw 7  nm:emhops2             hp:>d2                                ac:drop em:4
fw 8  nm:emhops1             hp:>d1                                ac:drop em:5
fw 9  nm:routepol                    tl:routepol                   ac:drop
fw 10 nm:hoppol                      tl:hoppol                     ac:drop
fw 11 nm:advlm1   pt:adv     hp:0-d1 tl:sendtrk       lb:15 lr:30m ac:drop
fw 12 nm:advlm2   pt:adv     hp:d1+-d2 tl:sendtrk       lb:15 lr:1h  ac:drop
fw 13 nm:advlm3   pt:adv     hp:>d2  tl:sendtrk       lb:1  lr:3d  ac:drop
fw 14 nm:anrqlm1  pt:anonreq hp:0-d1 tl:sendtrk       lb:50 lr:30m ac:drop
fw 15 nm:anrqlm2  pt:anonreq hp:d1+-d2 tl:sendtrk       lb:50 lr:1h  ac:drop
fw 16 nm:reqlm1   pt:req     hp:0-d1 tl:sendtrk       lb:50 lr:30m ac:drop
fw 17 nm:reqlm2   pt:req     hp:d1+-d2 tl:sendtrk       lb:50 lr:1h  ac:drop
fw 18 nm:pathlm1  pt:path    hp:0-d1 tl:sendtrk       lb:50 lr:30m ac:drop
fw 19 nm:pathlm2  pt:path    hp:d1+-d2 tl:sendtrk       lb:50 lr:1h  ac:drop
fw 20 nm:txtlm1   pt:txt     hp:0-d1 tl:sendtrk       lb:50 lr:30m ac:drop
fw 21 nm:txtlm2   pt:txt     hp:d1+-d2 tl:sendtrk       lb:50 lr:1h  ac:drop
fw 22 nm:resplm1  pt:resp    hp:0-d1 tl:sendtrk       lb:50 lr:30m ac:drop
fw 23 nm:resplm2  pt:resp    hp:d1+-d2 tl:sendtrk       lb:50 lr:1h  ac:drop
fw 24 nm:wrdrvlm             hp:3-63 ch:#wardriving                ac:drop
fw 25 nm:emcmloc             rg:*    ch:#emcom-local               ac:drop
fw 26 nm:chanlm1  pt:grptxt  hp:0-d2 tl:chantrk       lb:8  lr:15s ac:fwd
fw 27 nm:chanlm2  pt:grptxt  hp:>d2  tl:chantrk       lb:6  lr:15s ac:drop
fw 28 nm:chanlm3  pt:grpdata hp:>d1  tl:chantrk       lb:3  lr:15s ac:drop
fw 29 nm:grtxdos1 pt:grptxt  hp:>d2  tl:pkttrk   ls:0 lb:5  lr:3s  ac:drop
fw 30 nm:grdtdos1 pt:grpdata hp:>d1  tl:pkttrk   ls:1 lb:5  lr:6s  ac:drop
fw 31 nm:advdos1  pt:adv     hp:>d1  tl:pkttrk   ls:2 lb:5  lr:6s  ac:drop
fw 32 nm:anrqdos1 pt:anonreq hp:>d1  tl:pkttrk   ls:3 lb:5  lr:6s  ac:drop
fw 33 nm:reqdos1  pt:req     hp:>d1  tl:pkttrk   ls:4 lb:5  lr:6s  ac:drop
fw 34 nm:pathdos1 pt:path    hp:>d1  tl:pkttrk   ls:5 lb:5  lr:6s  ac:drop
fw 35 nm:txtdos1  pt:txt     hp:>d1  tl:pkttrk   ls:6 lb:5  lr:6s  ac:drop
fw 36 nm:respdos1 pt:resp    hp:>d1  tl:pkttrk   ls:7 lb:5  lr:6s  ac:drop
fw 37 nm:ackdos1  pt:ack     hp:>d1  tl:pkttrk   ls:8 lb:5  lr:6s  ac:drop
fw 38 nm:acptfld                     rt:flood                      ac:fwd
fw 39 nm:acpttfld                    rt:tflood                     ac:fwd
```

| Key | Field | Value |
|---|---|---|
| `nm` | name | up to 8 characters |
| `pt` | payload type | `req resp txt ack adv grptxt grpdata anonreq path trace multi ctrl raw`, or 0-15 |
| `hp` | hop count (repeaters already passed, not counting dummy `000000` hashes at the start of a 3-byte-hash path) | `N` exactly, or a range `A-B`, eg. `hp:0-4`, `hp:9-63` (a path holds at most 63 hops: `64` is taken as 63). `<N` / `>N` are also accepted, and shown as a range. Any `N` can be a hop distance setting, `dN` or `dN+`, eg. `hp:d1+-d2`, `hp:>d2` (see [Hop distances](#hop-distances)) |
| `rb` | route path hash width | 1-3 bytes |
| `rt` | route type | `flood` (unscoped), `tflood` (scoped), `direct`, `tdirect` |
| `ch` | channel | channel messages (`grptxt`, `grpdata`) on that channel only: its hash in hex, eg. `5e`, or its name, `#name` or `public` (see [Channels by name](#channels-by-name)) |
| `rg` | region | region name (that exact region, no parents or children), or `*` for unscoped |
| `tl` | table lookup | check the table to see if the packet matches: `routepol`, `hoppol`, `chanpol`, `sendtrk`, `chantrk` or `pkttrk` |
| `lb` `lr` | limit burst and limit recover | used with the sendtrk, chantrk, and pkttrk tables. `lb` packets allowed in a burst, then 1 more every `lr` time-span, until the burst is fully recovered (minutes, or `30s` / `5m` / `4h` / `2d`). |
| `ls` | limit slot | used with the `tl:pkttrk` table (required). 0-15 |
| `ac` | action | `fwd`, `drop` or `count` (required for a new rule). `count` adds to the rule's match count and goes on to the next rule (see [Counting rules](#counting-rules)) |
| `en` | enabled | `1` (the default) or `0`: a disabled rule is kept in its slot but not checked, as if the slot were empty |
| `em` | emergency tier | 1-8: the rule is only checked during an emergency of that level or higher; `!em:N` only below level N (see [Emergency rules](#emergency-rules)) |

### Rules by name

A rule can be given by its name in place of its slot number, eg. `fw advlm1` instead of `fw 11`:

```
fw advlm1                  # the whole rule, the same as fw 11
fw advlm1 lb:20            # OK - rule 11
fw advlm1 lb lr            # lb:20 lr:30m
fw advlm1 - pt:adv hp:0-d1 tl:sendtrk lb:15 lr:30m ac:drop   # rewrites the rule, keeping the name advlm1
fw advlm1 -                # OK - rule 11 cleared
```

- Everything after the name works as after a number. Sets reply `OK - rule <n>`, so you can see which slot it was.
- `-` then fields keeps the rule's name, unless the fields give a new `nm:`. `-` alone clears the slot, name and all.
- Names are matched exactly (case too). `Err - no rule named advlm9 (help fw)` if no rule has the name, and
  `Err - advlm1 is in slots 11,25, use the number` if more than one has it: names don't have to be unique.
- A name that is a number (`12`), a command word (`save`, `clear`, `insert`), or a paged command and a number
  (`show2`, `log1`) is taken as that, so such a rule can only be reached by its number. Names that only start with
  a command word, eg. `logger`, work.
- `fw insert`, `fw collapse` and `fw log<p> <n>` still take slot numbers.

### Disabled rules

`en:0` disables a rule without removing it, and `en:1` enables it again:

```
fw 24 en:0                                        # wrdrvlm stops being checked
fw 40 - nm:test pt:adv hp:9-63 ac:drop en:0       # add a rule disabled, to enable later
fw 24 en                                          # shows en:0 or en:1
```

- A disabled rule is skipped as if its slot were empty: no matches, and no `fw cpu` time.
- It keeps its match count, its firewall log entries and its sender clocks (they recover as usual), so `en:1`
  carries on where it left off. `fw senders autofill` leaves disabled rules out.
- It's still checked in full when set, so it can be enabled at any time, and a `ch:#name` in it still takes one of
  the 8 channel names.
- `en:1` is the default, so only `en:0` is ever shown: `fw <n>`, `fw show`, the saved file, `config show`,
  `fw show<p>`, `fw counts` and `fw senders` add `en:0` to a disabled rule, and show enabled rules as before.
  `fw <n> en` asks for it directly, and replies `en:0` or `en:1`.

### Counting rules

`ac:count` makes a rule count the packets it matches without acting on them: its match count goes up, and the packet goes on to the next rule. Use it to see what a new rule would catch before letting it drop anything, then change it to `ac:drop` once the count looks right:

```
fw insert 38                                                           # a free slot before acptfld
fw 38 nm:advtest pt:adv hp:>d1 tl:pkttrk ls:9 lb:3 lr:10s ac:count     # how many more would a tighter cap drop?
fw counts                                                              # its matches: packets it would have dropped
fw 38 ac:drop                                                          # then make it drop them
```

- Matching works as for any rule. With a tracking table, a packet over its allowance matches and is counted; a packet within it uses up the allowance as usual, as `ac:drop` would.
- So a counting rule with a tracking table must have clocks of its own, or it changes what the other rules do: `sendtrk` gives every rule its own clocks, and `pkttrk` needs an `ls` slot no other rule uses. `chantrk` clocks are shared by every rule using them, so a counting `chantrk` rule uses up the same per-channel allowance as the real rules.
- Put it before the rule that would otherwise decide the packet (here, before `acptfld`), or it never sees it.
- A counted packet isn't logged in `fw log`, which lists drops only.
- The tables the rule checks count the match too (eg. `routepol`, `hoppol` and `chanpol` match counts).
- `fw counts` shows `count` as the rule's action, and `fw senders` marks the rule `count`.

### Emergency rules

`em:N` (1-8) makes a rule an emergency rule: it is only checked while the emergency level, set with `emcom`, is N or
higher. `!em:N` does the opposite: the rule is only checked while the level is below N, eg. normal rate limits that
an emergency should lift. See [docs/emergency_comms.md](emergency_comms.md) for the `emcom` command.

```
fw 40 nm:emlm1 hp:0-7 tl:chantrk lb:20 lr:5s ac:fwd em:1    # a looser limit during any emergency
fw 26 !em:1                                                 # chanlm1 only outside an emergency
fw 40 em:-                                                  # removes the em setting: always checked
```

- A rule outside its levels is skipped as if it were disabled: no matches, and no `fw cpu` time. Nothing about the
  rule changes, so `fw save` during an emergency saves the rules as they normally are.
- `en:0` still wins: a disabled rule stays off at every level.
- `fw <n>`, `fw show`, `fw show<p>`, `fw counts` and `fw senders` show `em:N` / `!em:N` after the rule.
- The channel policy table takes `em:N` too, for channels listed only during an emergency or only outside one (see
  [Channel policy table](#channel-policy-table)).

### Hop distances

Three settings, `fw.d1`, `fw.d2` and `fw.d3`, are distances in hops that rules and hop policy limits can use in place
of a number. Moving one moves every rule and limit that uses it, eg. `set fw.d2 6` makes "distant" start at 7 hops
for every advert, request and channel limit at once.

| Setting | Default | Used by default for |
|---|---|---|
| `fw.d1` | 4 | nearby / mid-range: `advlm1`-`2`, `anrqlm1`-`2`, `reqlm1`-`2`, `pathlm1`-`2`, `txtlm1`-`2`, `resplm1`-`2`, `chanlm3`, `grdtdos1`, `advdos1`, `anrqdos1`, `reqdos1`, `pathdos1`, `txtdos1`, `respdos1`, `ackdos1`, and the emergency hop limit from level 5 (`emhops1`, rule 8) |
| `fw.d2` | 7 | mid-range / distant: `advlm2`-`3`, `anrqlm2`, `reqlm2`, `pathlm2`, `txtlm2`, `resplm2`, `chanlm1`-`2`, `grtxdos1`, the emergency hop limit at level 4 (`emhops2`, rule 7), and the hop policy's 7-hop limits |
| `fw.d3` | 10 | the emergency hop limits for levels 1-3 (`emadv`, `emch2`-`4`, `emhops3`) |

`dN` is the setting's value and `dN+` one more. They go anywhere a number does in `hp`, on either side of a range, alone,
or after `<` / `>`. With the defaults:

| `hp` | Hops |
|---|---|
| `0-d1` | 0-4 |
| `d1+-d2` | 5-7 |
| `0-d2` | 0-7 |
| `>d2` | 8-63 |
| `>d2+` | 9-63 |
| `<d2` | 0-6 |
| `<d2+` | 0-7 |
| `d2` / `d2+` | 7 / 8 |
| `3-d2+` | 3-8 |

```
set fw.d2 6               # mid-range is now 5-6 hops, distant 7 and up
get fw.d2                 # > 6
fw 13 hp                  # hp:>d2 (7-63): the setting, then its hops now
```

- A change applies at once, and is saved with the rules: `fw save` (the reply says `not saved (fw save)`). `fw reload`
  goes back to the saved values, and `fw setdefault` also sets 4, 7 and 10 again.
- Any value from 0 to 63 is taken, in any order. A range that a setting has moved past its other end, eg. `d1+-d2` with
  `fw.d1` above `fw.d2`, covers no hops: the rule matches nothing until the setting changes back. The `set` reply names
  those rules, eg. `OK - not saved (fw save), rules 12,14,16 match no hops`.
- Rules keep the setting, not its value: `fw <n>`, `fw show`, `config show` and the saved file show `hp:>d2`, and `fw <n>
  hp` adds the hops now. `d2+-63` is shown as `>d2`, and `<d2+` as `0-d2`; ranges of numbers are shown as before.
- `fw show` and `config show` list the settings as `set fw.d1 4` lines after `set fw.enabled`. A saved rules file
  without them (from older firmware) loads with the defaults. Older firmware can't load rules that use them, and
  loads its default rules instead.
- Hop policy limits take `dN` and `dN+` too (see [Hop policy table](#hop-policy-table)).

### Negated fields

A `!` before `pt`, `hp`, `rb`, `rt`, `ch`, `rg`, `tl` or `em` negates that field: the rule applies to the packets the field doesn't match (for `em`, at the emergency levels it doesn't).

```
fw 40 nm:distant !hp:0-8 !pt:grptxt ac:drop   # past 8 hops, anything but channel messages
fw 41 nm:notva   !rg:us-va           ac:drop   # not in us-va: another region, or unscoped
fw 42 nm:chanalw !tl:chanpol         ac:drop   # channel messages not on a listed channel
```

- `!ch` still only applies to channel messages: `!ch:#wardriving` matches messages on any other channel, never
  adverts or DMs.
- `!tl` only applies to the packets its table handles, and matches the ones the table doesn't:

  | Field | Matches | Never matches (not handled) |
  |---|---|---|
  | `!tl:routepol` | packets on none of the routes | - |
  | `!tl:hoppol` | packets within every hop limit that applies to them | packets no hop limit applies to |
  | `!tl:chanpol` | channel messages on none of the listed channels (an allow-list) | anything but channel messages |
  | `!tl:sendtrk` | packets within their sender's allowance | packet types sendtrk doesn't track |
  | `!tl:chantrk` | channel messages within their channel's allowance | anything but channel messages |
  | `!tl:pkttrk` | packets within slot `ls`'s allowance | - |

- The tracking tables count a packet within its allowance whether or not the rule is negated, so
  `!tl:sendtrk ... ac:fwd` forwards senders within their allowance at once, and the ones over it go on to the next
  rule. In `fw senders` the count of a negated rule is marked `within`: the packets within their allowance.
- A negated `routepol`, `hoppol` or `chanpol` match has no entry that matched, so nothing is counted in the table
  and the firewall log shows no key. The tracking tables keep their key (the sender, channel hash or slot).
- `!pt` can't go with `tl:sendtrk`, which tracks only some packet types. `nm`, `ac`, `en`, `lb`, `lr` and `ls` aren't
  matches, so they take no `!`.
- Giving the field again without `!` ends the negation, eg. `fw 40 hp:0-8`; `hp:-` unsets it (`!hp:-` is refused).
  `fw 40 hp` shows `!hp:0-8` while it's negated.

### Channels by name

A channel hash is only 1 byte, so `ch:81` matches every channel whose hash is 81: about 1 in 256 of all channels.
`ch:#name` and `ch:public` match one channel:

```
fw 24 ch:#wardriving
fw 40 nm:pubdrop pt:grptxt hp:9-63 ch:public ac:drop
```

- A hashtag channel's secret is made from its name (the first 16 bytes of sha256 of `#name`, as the apps make it),
  and the Public channel's secret is well known. From the secret the repeater gets the channel hash, and it checks a
  message's MAC (2 bytes, made with the secret) as a companion does before decrypting. Only a message with the right
  hash and MAC matches: a different channel with the same hash slips through only 1 time in 65,536. Nothing is
  decrypted.
- The name is used exactly as typed, so the case matters: `#Wardriving` is a different channel from `#wardriving`.
  Up to 31 characters, as in the companion apps.
- Private channels can't be named in a rule: their names are only labels in each app. List them in the
  [channel policy table](#channel-policy-table) with their key instead.
- The rules can use up to 8 different names in all, and the default rules use 5. A name is free again once no rule uses
  it. A rule line can't be over 159 characters, so very long `ch` and `rg` names together can be refused.
- The MAC check costs about 0.3-0.5 ms on an nRF52 and runs only on messages with the channel's hash, once per
  message however many rules name that channel. `fw cpu` shows it.
- `ch:<hex>` still matches by the hash alone. `tl:chantrk` still counts channels by their hash.

## Route policy table

The route policy table holds up to 32 routes, used by firewall rules with `tl:routepol`. It can be used to block certain senders or paths. For example, someone flooding the network with requests could be blocked by adding the first few hops of their path. A packet matches when one of the routes appears in its path: 1-4 repeater hashes, back to back and in order.

```
routepol <slot> [-] <key>:<value> [<key>:<value> ...]
```

`<slot>` is 0-31 and each `<key>:<value>` sets one field (see the table below). As with `fw`, only the given fields change on a slot that already holds a route; `-` clears the slot first, replacing the route.

There are no default routes. Routes are added with commands like these:

```
routepol 0  nm:reqfld1  rh:9e,4c  ps:end
routepol 1  nm:town     rh:b7     ps:start
```

| Key | Field | Value |
|---|---|---|
| `nm` | name | for reference, up to 8 characters |
| `rh` | route hashes | the hashes that make up the route: 1-4, comma separated, each 2, 4 or 6 hex digits (all the same length), eg. `rh:9e,4c`. A hash matches a path hash it is the start of (`9e` matches `9e` and `9e12`) |
| `ps` | position | where the route must be in the path: `start`, `end`, or `any` (the default). Dummy `000000` hashes at the start of a 3-byte-hash path aren't counted, as for `hp`: `start` is the first real repeater |

## Channel policy table

The channel policy table holds up to 80 channels, used by firewall rules with `tl:chanpol`. A channel message (`grptxt`, `grpdata`) matches when it is on one of the listed channels, and the rule's action is taken, eg. to drop messages on channels that shouldn't travel far. Other packet types never match. With `!tl:chanpol` the rule applies to channel messages on none of the listed channels instead, which makes the table an allow-list (see [Negated fields](#negated-fields)).

```
chanpol <slot> [-] <key>:<value> [<key>:<value> ...]
```

`<slot>` is 0-79 and each `<key>:<value>` sets one field (see the table below). As with `routepol`, only the given fields change on a slot that already holds a channel; `-` clears the slot first, replacing the channel.

The default channels (`CHANNEL_POLICY_DEFAULT_CHANNELS` in `ChannelPolicy.h`) are added with commands like these:

```
chanpol 0  ch:public
chanpol 1  ch:#wx
chanpol 2  ch:#weather
chanpol 3  ch:#hamradio
chanpol 4  ch:#gmrs
chanpol 5  ch:#test            !em:3
chanpol 6  ch:#bot             !em:3
chanpol 7  ch:#testing         !em:3
chanpol 8  ch:#info
chanpol 9  ch:#emergency
chanpol 10 ch:#news
chanpol 11 ch:#va
chanpol 12 ch:#roanokeva
chanpol 13 ch:#cavespringva
chanpol 14 ch:#covingtonva
chanpol 15 ch:#swva
chanpol 16 ch:#southwestva
chanpol 17 ch:#newrivervalley
chanpol 18 ch:#valleymesh
chanpol 19 ch:#lynchburg
chanpol 20 ch:#emcom-local
chanpol 21 ch:#cavebot
chanpol 22 ch:#repeaters
chanpol 23 ch:#porchlight
```

| Slot | Channel | Hash | `em` | Listed |
|---|---|---|---|---|
| 0 | `public` | 11 | - | always |
| 1 | `#wx` | 90 | - | always |
| 2 | `#weather` | 03 | - | always |
| 3 | `#hamradio` | b3 | - | always |
| 4 | `#gmrs` | 8c | - | always |
| 5 | `#test` | d9 | `!em:3` | below emergency level 3 |
| 6 | `#bot` | ca | `!em:3` | below emergency level 3 |
| 7 | `#testing` | 59 | `!em:3` | below emergency level 3 |
| 8 | `#info` | 3b | - | always |
| 9 | `#emergency` | 68 | - | always |
| 10 | `#news` | 03 | - | always |
| 11 | `#va` | 2b | - | always |
| 12 | `#roanokeva` | 24 | - | always |
| 13 | `#cavespringva` | ec | - | always |
| 14 | `#covingtonva` | 57 | - | always |
| 15 | `#swva` | 89 | - | always |
| 16 | `#southwestva` | ec | - | always |
| 17 | `#newrivervalley` | d4 | - | always |
| 18 | `#valleymesh` | b4 | - | always |
| 19 | `#lynchburg` | 9c | - | always |
| 20 | `#emcom-local` | 3e | - | always |
| 21 | `#cavebot` | 71 | - | always |
| 22 | `#repeaters` | 5e | - | always |
| 23 | `#porchlight` | 87 | - | always |

The default rule that uses the table, `fw 6 nm:emchpol !tl:chanpol ac:drop em:3`, is only checked at emergency level 3 and up, so by default the table only filters channels then. See [docs/emergency_comms.md](emergency_comms.md) for what gets through at each level.

Other channels are added with `chanpol add`, which takes the lowest empty slot and replies with it, or into a slot
of your choice with `chanpol <n>`. `chanpol remove` empties a channel's slot without looking it up first:

```
chanpol add ch:#chatter                                          # OK - added in slot 24, not saved (chanpol save)
chanpol add ch:#emcomops em:3                                    # listed only from emergency level 3
chanpol remove ch:#chatter                                       # OK - removed from slot 24, not saved (chanpol save)
chanpol save
```

```
chanpol 24 ch:ops        ck:0123456789abcdef0123456789abcdef    # a private channel: a label and its key
fw insert 24                                                     # a rule using the table, before wrdrvlm:
fw 24 nm:chanfar hp:3-63 tl:chanpol ac:drop                       # drop listed channels from 3 hops
```

| Key | Field | Value |
|---|---|---|
| `ch` | channel | `#name` or `public`, or a private channel's label. Up to 31 characters |
| `ck` | channel key | a private channel's secret: 32 hex digits (16 bytes), as the apps make it. Only for private channels |
| `em` | emergency tier | 1-8: the channel is listed only during an emergency of that level or higher; `!em:N` only below level N. `em:-` removes it: always listed |

- `chanpol add` takes the same fields as `chanpol <n> - ...`, all checked the same way, and replies `Err - no free
  slot (80 in use)` when the table is full. `chanpol remove` finds a `#name` channel or `public` by its name, and a
  private channel by `ck`, or by its label alone (`ch:ops`) if no other private channel has that label. Neither is
  saved until `chanpol save`.
- A `#name` channel's secret is made from its name, and the Public channel's secret is well known (as for
  [channels by name](#channels-by-name)), so they take no `ck` (`Err - ck not used with #name or public`). The name is
  used exactly as typed, so the case matters. The hash in the table above is the channel hash `chanpol show<p>` shows.
- Any other `ch` is a private channel's label: the name each person gives it in their app is only local, so the
  label is just for reference, and `ck` is what identifies the channel (`Err - ck needed for a private channel`). A
  name typed without its `#` is a label, so it needs a key too.
- On a private slot, `ch:<label>` alone renames it and `ck:<key>` alone changes its key. `ch:#name` or `ch:public`
  makes it a named channel, and the key is dropped.
- A channel can only be in one slot (`Err - channel already in slot <n>`): two labels with the same key are the same
  channel.
- A message matches when its channel hash is the slot's and its MAC checks out with the slot's secret (see
  [channels by name](#channels-by-name)), so a different channel with the same hash slips through only 1 time in
  65,536. The MAC check runs only for slots with the message's channel hash (`#cavespringva` and `#southwestva`
  share hash `ec`, and `#weather` and `#news` share `03`, so their messages may take two MAC checks).
- A private channel's key is kept on the repeater as typed, and shown by `chanpol <n>`, `chanpol show` and
  `config show`: anyone with admin access can read it (and with it, the channel's messages). Only add a key the
  channel's owner has agreed to share. `chanpol show<p>` pages and the firewall log show only the label.
- A channel with `em:N` / `!em:N` counts as not listed at the other emergency levels, for every rule that uses the
  table. With the default rule 6 (`emchpol`), `!em:3` on a channel drops it from level 3, and `em:3` lets it through
  only from level 3. `chanpol show<p>`, `chanpol counts` and `chanpol <n>` show the setting.
- From emergency level 3, rule 6 drops channel messages on every channel not listed at that level: private channels
  and other hashtags. (`#wardriving` is already dropped from level 1 by rule 1, and `#test`, `#testing` and `#bot` from past `d3` hops by rules 2-4.) Its drops are
  counted on the rule (`fw show<p>`, `fw log`), not per channel: a negated rule has no channel that matched, so the
  counts in `chanpol show<p>` stay at 0. To filter channels at every level, use `fw 6 em:-`.

## Hop policy table

The hop policy table limits how far certain kinds of packets travel, used by firewall rules with `tl:hoppol`. It is a fixed list of 22 entries, each with a hop limit or none. For example, `txt:12` matches DMs that have already passed more than 12 repeaters.

```
hoppol <entry>:<limit> [<entry>:<limit> ...]
```

`<entry>` is one of the entries in the table below, and `<limit>` is 0-64 hops, a hop distance setting (`dN` or `dN+`, see [Hop distances](#hop-distances)), or `-` for no limit. Several entries can be set in one command; if any of them is invalid, none are changed.

The default limits are set with this command:

```
hoppol req:d2 anonreq:d2 resp:d2 path:d2 ack:d2 txt:d2 trace:14 multi:d2 ctrl:1 raw:d2
```

| Entry | Matches | Default |
|---|---|---|
| `req` | requests: remote management and stats, logged in | `d2` (7) |
| `resp` | responses to requests | `d2` (7) |
| `txt` | direct text messages (DMs) | `d2` (7) |
| `ack` | acknowledgements of DMs | `d2` (7) |
| `grptxt` | channel text messages | - |
| `grpdata` | channel data | - |
| `anonreq` | anonymous requests: logins and requests from unknown nodes | `d2` (7) |
| `path` | path returns, which set up a direct route | `d2` (7) |
| `trace` | trace packets (not relayed by flood: see below) | 14 |
| `multi` | multipart packets (not relayed by flood: see below) | `d2` (7) |
| `ctrl` | control packets, eg. neighbor discovery (not relayed by flood: see below) | 1 |
| `pt12` `pt13` `pt14` | payload types 12-14, not used by MeshCore yet | - |
| `raw` | raw custom packets (payload type 15, not relayed by flood: see below) | `d2` (7) |
| `direct` `tdirect` | direct-routed packets, unscoped / scoped. The firewall only checks flood-routed packets, so these don't match yet | - |
| `flood` | flood-routed packets, unscoped | - |
| `tflood` | flood-routed packets, scoped | - |
| `rb1` `rb2` `rb3` | packets whose path uses 1-, 2- or 3-byte repeater hashes | - |

A packet is checked against every entry that applies to it (its payload type, route type and path hash width), and matches if it has passed more repeaters than any of those limits. Eg. with `txt:12` and `rb1:8`, a DM with 1-byte hashes is stopped after 8 repeaters. DMs use `txt`, `path` (the reply's path back, carrying the ACK) and `ack`, so by default they reach `d2` hops (7).

The repeater only relays these payload types by flood: `req`, `resp`, `txt`, `ack`, `adv`, `grptxt`, `grpdata`, `anonreq` and `path`. MeshCore handles `trace` and `ctrl` only when direct-routed, and doesn't relay `multi`, `raw` or payload types 12-14 by flood, so the firewall never sees them flood-routed. Their limits only take effect if a later MeshCore version starts relaying them by flood.

A limit with a setting follows it: `hoppol req` replies `req:d2 (7)`, the setting and its hops now, and `hoppol counts` shows `d2(7)`. `hoppol`, `hoppol show` and the saved file keep `d2`.

`flood` and `tflood` overlap with upstream's `flood.max.unscoped` and `flood.max`, which are checked first: with both set, the lower limit wins. Adverts aren't in the list: their hop limit is upstream's `flood.max.advert`, and the sender tracking table limits them.

## Sender tracking table

The sender tracking table limits how often each sender's packets are forwarded, used by firewall rules with `tl:sendtrk`. For example, a node re-advertising every few minutes only gets through a few times, then once every few hours. Tracking is based on the [generic cell rate algorithm](https://en.wikipedia.org/wiki/Generic_cell_rate_algorithm), which needs only one small clock per sender.

```
fw <slot> [-] [<key>:<value> ...] tl:sendtrk lb:<burst> lr:<time> ac:drop
```

The tracking tables have no command of their own: a firewall rule sets the limit. Each sender can send `lb` packets in a row, then 1 more every `lr`. A packet over its sender's allowance matches, so the rule drops it; a packet within it is counted and goes on to the next rule.

The default rules use it with commands like these:

```
fw 11 nm:advlm1   pt:adv     hp:0-d1 tl:sendtrk       lb:15 lr:30m ac:drop
fw 12 nm:advlm2   pt:adv     hp:d1+-d2 tl:sendtrk       lb:15 lr:1h  ac:drop
fw 13 nm:advlm3   pt:adv     hp:>d2  tl:sendtrk       lb:1  lr:3d  ac:drop
fw 14 nm:anrqlm1  pt:anonreq hp:0-d1 tl:sendtrk       lb:50 lr:30m ac:drop
fw 15 nm:anrqlm2  pt:anonreq hp:d1+-d2 tl:sendtrk       lb:50 lr:1h  ac:drop
fw 16 nm:reqlm1   pt:req     hp:0-d1 tl:sendtrk       lb:50 lr:30m ac:drop
fw 17 nm:reqlm2   pt:req     hp:d1+-d2 tl:sendtrk       lb:50 lr:1h  ac:drop
fw 18 nm:pathlm1  pt:path    hp:0-d1 tl:sendtrk       lb:50 lr:30m ac:drop
fw 19 nm:pathlm2  pt:path    hp:d1+-d2 tl:sendtrk       lb:50 lr:1h  ac:drop
fw 20 nm:txtlm1   pt:txt     hp:0-d1 tl:sendtrk       lb:50 lr:30m ac:drop
fw 21 nm:txtlm2   pt:txt     hp:d1+-d2 tl:sendtrk       lb:50 lr:1h  ac:drop
fw 22 nm:resplm1  pt:resp    hp:0-d1 tl:sendtrk       lb:50 lr:30m ac:drop
fw 23 nm:resplm2  pt:resp    hp:d1+-d2 tl:sendtrk       lb:50 lr:1h  ac:drop
```

| Key | Field | Value |
|---|---|---|
| `lb` | limit burst | packets allowed in a row |
| `lr` | limit recover | time to recover 1 packet: minutes, or `30s` / `5m` / `4h` / `2d`. Rounded up to whole minutes |
| | window | `lb` x `lr` must be at most **32,767 minutes (about 22.75 days)**, eg. `lb:3 lr:7d` is fine, `lb:6 lr:7d` is too long. The error gives the longest `lr` for that `lb` |

The sender depends on the packet type:

| Packet type | Sender |
|---|---|
| `adv` | the public key (signed) |
| `anonreq` | the public key (can't be checked by a repeater) |
| `req`, `resp`, `txt`, `path` | the 1-byte source hash and the first repeater's hash in the path (1-3 bytes; 0 for a packet heard straight from the sender). Can't be checked by a repeater |

Other packet types don't match. Dummy `000000` hashes at the start of a path are skipped, so the first real repeater is used. Senders with the same source hash and first repeater share a clock, and a sender heard through different first repeaters gets a clock for each. A rule without `pt` shares each sender's clock between the packet types it sees.

Each rule has its own clock per sender, so rules for different hop ranges never use up each other's allowance. Up to 2048 clocks are kept: when they're all in use, a new one replaces the one closest to fully recovered, out of the whole table. A sender using new keys gets a new allowance each time, so use `tl:pkttrk` for a total cap (as `advdos1`).

The clocks are kept in one pool of records, with two indexes so a packet never searches the whole table:

- **Hash buckets** find a sender's clock. The sender is hashed to one of 256 buckets, each a chain of the records in it: about 8 when the table is full. The hash uses a random seed chosen at boot, so senders can't be made up to all land in one bucket.
- **A tournament tree** finds the clock to replace. Each node holds whichever of its two children has less time left (a free record counts as the least), so the top of the tree is always the record a new sender takes. When a clock changes, only the 11 nodes on its path to the top are updated.

Checking a sender takes a few microseconds whether it's already tracked or new, however full the table is.

When changing a firewall rule, the senders table may need to be updated as follows:

| Firewall change | Clocks |
|---|---|
| a field edit, eg. `fw 11 lb:30` | kept: senders keep their used allowance, checked against the new limit |
| replacing a rule (`fw 11 - ...`) or emptying a slot | that rule's clocks are forgotten (full allowance) |
| a field edit that removes `tl:sendtrk`, eg. `fw 11 tl:pkttrk ls:6` | that rule's clocks are forgotten |
| `fw insert` / `fw collapse` | moved with their rules |
| `fw clear` / `setdefault` / `reload`, or a reboot | all forgotten |
| `set fw.enabled 0` | kept, but not checked or counted while the firewall is off |

To start a rule's senders over after changing its `pt`, replace the rule instead of editing it.

Up to 32 of the 64 rules can use `tl:sendtrk`. Each `sendtrk` rule is given one of 32 numbers for its clocks when it's set (it isn't shown or saved), and gives it back when it's emptied or stops using `sendtrk`. A 33rd is refused with `too many tl:sendtrk rules, at most 32`.

### Viewing the sender tracking table

`fw senders` shows how many senders each `sendtrk` rule is tracking, and how many it has limited. It is serial console only; remotely, use the pages `fw senders1`, `fw senders2` ... (4 rules per page).

```
fw senders
senders: 41 tracked, 41/2048 records, 0 replaced since clear
# rule       tracked     maxed   dropped  window
11 advlm1         12         0         0  7h30m
12 advlm2          9         1         4  15h
13 advlm3         17        17       236  3d
14 anrqlm1         2         0         0  1d1h
15 anrqlm2         1         0         0  2d2h
16 reqlm1          0         0         0  1d1h
17 reqlm2          0         0         0  2d2h
18 pathlm1         0         0         0  1d1h
19 pathlm2         0         0         0  2d2h
20 txtlm1          0         0         0  1d1h
21 txtlm2          0         0         0  2d2h
22 resplm1         0         0         0  1d1h
23 resplm2         0         0         0  2d2h
```

| Column | |
|---|---|
| tracked | senders whose limit is still in effect (their allowance isn't fully back) |
| maxed | senders whose next packet would be dropped. With `lb:1` that's every tracked sender, as `advlm3` |
| dropped | packets the rule dropped (its match count). On an `ac:fwd` rule they're forwarded instead, marked `fwd`; on an `ac:count` rule they're only counted, marked `count` |
| window | `lb` x `lr`, how far ahead a sender's clock can get |

The first line counts the records in use out of 2048. Replaced records are senders whose limits were lost early because the table was full, counted since boot or the table was last cleared; a growing count means more senders are being tracked than the table can hold.

The pages show the same counts in a shorter form, `<slot> <name> <tracked>/<maxed> (<dropped>)`, with `(overwriting)` after the first line when the table is full:

```
fw senders1
senders: 41/2048
# rule tracked/maxed (dropped)
11 advlm1 12/0 (0)
12 advlm2 9/1 (4)
13 advlm3 17/17 (236)
14 anrqlm1 2/0 (0)
...
```

### Clearing and filling the sender tracking table

`fw senders clear` forgets every sender clock and starts the replaced count over; the rules, the firewall log and the CPU counts stay. `fw clear`, `fw setdefault` and `fw reload` clear the table too.

`fw senders autofill [<n>]` is for testing: it fills the free records (or n of them) with made-up senders, to see how the repeater behaves with a full table of active senders. It never replaces a real sender's record, so on a full table it adds none. The reply is eg. `OK - 2002 added, 2048/2048 records`.

- The made-up senders are spread evenly over the `sendtrk` rules. A rule with `pt:adv` or `pt:anonreq` gets random public key ids, one with `pt:req`, `resp`, `txt` or `path` gets a random source hash and a random first repeater hash of 1-3 bytes, and one without `pt` gets both (2 key ids for every hash id). Rules that can't track a sender (`lb:0`, or a window over about 22 days) get none.
- Each one has already used part of its allowance, a random amount from almost none to all of it (its clock is 1 minute to the rule's whole window, `lb` x `lr`, ahead of now). The ones that used all of it are maxed: their next packet would be dropped. With `lb:3`, about a third are maxed; with `lb:1`, all of them. They are mixed in with the real senders: when the table is full, a new sender replaces the one with the least time left, real or made up.
- A made-up hash id can match a real sender by chance (most likely with a 1-byte repeater hash). If that record is maxed, the real sender's packets are dropped until its clock recovers. `fw senders clear` removes them all; they aren't marked, so they can't be removed on their own.
- The made-up senders never send again, so each one counts down until it is fully recovered, the ones in rules with short windows first (with the default rules, within about 7.5 hours). After that the table is still full, but no longer all active. Run a test soon after the fill; to start over, `fw senders clear` then `fw senders autofill`.
- Both commands work remotely. `help fw` lists `fw senders clear`; `autofill` is only in these docs.

## Channel tracking table

The channel tracking table limits channel messages (`grptxt`, `grpdata`) per channel, used by firewall rules with `tl:chantrk`. For example, one busy or spammed channel can't fill the mesh, while the other channels carry on normally. Each of the 256 channel hashes has two clocks, in seconds: one for text messages (`grptxt`) and one for channel data (`grpdata`), so a channel's bots or telemetry never use up its chat allowance. Channels sharing a hash share an allowance.

```
fw <slot> [-] [<key>:<value> ...] tl:chantrk lb:<burst> lr:<time> ac:drop|fwd|count
```

Each channel can send `lb` messages in a row, then 1 more every `lr`. A message over the channel's allowance matches, so the rule acts on it; a message within it is counted and goes on to the next rule.

The default rules use it with commands like these:

```
fw 26 nm:chanlm1  pt:grptxt  hp:0-d2 tl:chantrk       lb:8  lr:15s ac:fwd
fw 27 nm:chanlm2  pt:grptxt  hp:>d2  tl:chantrk       lb:6  lr:15s ac:drop
fw 28 nm:chanlm3  pt:grpdata hp:>d1  tl:chantrk       lb:3  lr:15s ac:drop
```

`chanlm3` limits each channel's data on its own, against the data clocks. A rule without `pt` counts both, each against its own clock. `chanlm1` and `chanlm2` use `pt:grptxt`, so the chat limits don't apply to channel data.

`chanlm1` uses `ac:fwd`, so nearby messages are always forwarded, but they are counted and use up the channel's allowance first.

| Key | Field | Value |
|---|---|---|
| `lb` | limit burst | messages allowed in a row |
| `lr` | limit recover | time to recover 1 message: minutes, or `30s` / `5m` / `4h` / `2d` |

Rules share each channel's clocks, and a rule can never push it further ahead than its own window (`lb` x `lr`). This gives rules with a larger window priority. For example:

```
fw 40 nm:chanex1 hp:0-8  tl:chantrk lb:10 lr:30s ac:drop   # local:   window 300 s, then 2 a minute
fw 41 nm:chanex2 hp:9-63 tl:chantrk lb:6  lr:30s ac:drop   # distant: window 180 s, then 2 a minute
```

Distant messages can only push the clock about 180 s ahead, so local users keep the rest of their 300 s window (about 4 messages). If the windows were equal, distant messages could use up the whole allowance. Keep the lower-priority window clearly smaller, and give rules on the same clock non-overlapping matches (eg. `hp:0-8` and `hp:9-63`), so each message is counted once.

## Packet tracking table

The packet tracking table puts one shared limit on all the packets a rule matches, used by firewall rules with `tl:pkttrk`. For example, it can cap all distant channel messages together, which also catches spam spread over many channel hashes, or all distant adverts together, which also catches senders using new keys. There are 16 numbered slots, each a clock in seconds.

```
fw <slot> [-] [<key>:<value> ...] tl:pkttrk ls:<0-15> lb:<burst> lr:<time> ac:drop
```

The slot can send `lb` packets in a row, then 1 more every `lr`. A packet over the slot's allowance matches, so the rule drops it; a packet within it is counted and goes on to the next rule.

The default rules use it with commands like these:

```
fw 29 nm:grtxdos1 pt:grptxt  hp:>d2  tl:pkttrk   ls:0 lb:5  lr:3s  ac:drop
fw 30 nm:grdtdos1 pt:grpdata hp:>d1  tl:pkttrk   ls:1 lb:5  lr:6s  ac:drop
fw 31 nm:advdos1  pt:adv     hp:>d1  tl:pkttrk   ls:2 lb:5  lr:6s  ac:drop
fw 32 nm:anrqdos1 pt:anonreq hp:>d1  tl:pkttrk   ls:3 lb:5  lr:6s  ac:drop
fw 33 nm:reqdos1  pt:req     hp:>d1  tl:pkttrk   ls:4 lb:5  lr:6s  ac:drop
fw 34 nm:pathdos1 pt:path    hp:>d1  tl:pkttrk   ls:5 lb:5  lr:6s  ac:drop
fw 35 nm:txtdos1  pt:txt     hp:>d1  tl:pkttrk   ls:6 lb:5  lr:6s  ac:drop
fw 36 nm:respdos1 pt:resp    hp:>d1  tl:pkttrk   ls:7 lb:5  lr:6s  ac:drop
fw 37 nm:ackdos1  pt:ack     hp:>d1  tl:pkttrk   ls:8 lb:5  lr:6s  ac:drop
```

Their limits are far above normal traffic, so they only act during a flood of packets.

| Key | Field | Value |
|---|---|---|
| `ls` | limit slot | 0-15 (required) |
| `lb` | limit burst | packets allowed in a row |
| `lr` | limit recover | time to recover 1 packet: minutes, or `30s` / `5m` / `4h` / `2d` |

Rules using the same slot share its allowance, in the same way as rules sharing a channel's clock (see [Channel tracking table](#channel-tracking-table)).

## Firewall log

The firewall log keeps the 128 most recently dropped packets, newest first: which rule dropped each one, its payload type, hop count, and the key its rule's table used. It is in RAM only, and starts empty at boot.

```
fw log [<rule>|-]
fw log<p> [<rule>|-]
fw log csv [<rule>|-]
fw log clear
```

`fw log` shows the whole log (serial console only), `fw log<p>` a page of 5 entries (works remotely). Add a rule number to show only that rule's drops, or `-` for packets no rule matched. `fw log csv` prints the log as CSV (serial console only). `fw log clear` empties the log; the counts since boot stay.

```
fw log
drops: 1873 since boot, 128 logged
# age rule         type     route   hops  key
  12s 13 advlm3    adv      flood     11  pre a1b2c3d4
  40s 27 chanlm2   grptxt   tflood     9  ch 5e
   1m 29 grtxdos1  grptxt   flood     10  ls 0
   3m 10 hoppol    req      flood      9  hop req
   5m 17 reqlm2    req      tflood     6  src 3a via 9e
   7m  9 routepol  txt      flood      4  route 2 (reqfld1)
   9m  - (none)    ack      flood      2
  ...
```

| Key | Table | Meaning |
|---|---|---|
| `pre a1b2c3d4` | `sendtrk` | adverts and anon requests: the first 4 bytes of the sender's public key |
| `src 3a via 9e` | `sendtrk` | requests, responses, DMs and path returns: the source hash and the first repeater (no `via` when heard straight from the sender) |
| `ch 5e` | `chantrk` | the channel hash |
| `ls 0` | `pkttrk` | the packet tracking slot |
| `route 2 (reqfld1)` | `routepol` | the route policy slot that matched |
| `chan 3 (#wardriving)` | `chanpol` | the channel policy slot that matched |
| `hop req` | `hoppol` | the hop policy entry that matched |

A rule without a table has no key. `- (none)`: no rule matched, so the packet was dropped at the end of the list. `- (old)`: the rule was replaced or its slot emptied since. Entries move with their rules on `fw insert` / `fw collapse`, and `fw clear` / `setdefault` / `reload` empty the log.

Pages leave out the labels, the rule names and the route type to fit 5 entries in one reply, and a hop policy key that only repeats the packet type (`req`, `txt`, ...; `flood`, `tflood` and `rb1`-`rb3` are shown). Filtered pages leave out the slot too, and their first line is the rule's drops since boot (its match count; `matches` instead of `drops` for an `fwd` or `count` rule, which has no log entries):

```
fw log1
drops: 1873
12s 13 adv 11 a1b2c3d4
40s 27 grptxt 9 5e
1m 29 grptxt 10 0
3m 10 req 9
4m 10 txt 12 rb2
...
```

```
fw log1 13
rule 13 advlm3: 236 drops
12s adv 11 a1b2c3d4
2m adv 9 77c1e0a9
5m adv 14 0be4f512
9m adv 10 a1b2c3d4
14m adv 12 a1b2c3d4
...
```

On pages, `-` is a drop with no rule matched and `old` a rule since replaced. The log is shared by all rules, so a busy rule can push a quiet rule's drops out of it: the count since boot shows how many there were.

`fw log csv` prints the same drops as CSV for a spreadsheet (serial console only), newest first. `age_s` is how many seconds ago the packet was dropped, and `uptime_s` the repeater's uptime then (it stays the same between dumps, so two dumps can be merged). Keys are shown without their labels, as on the pages, and `table` says which table each key is from:

```
fw log csv
age_s,uptime_s,rule,name,type,route,hops,table,key
12,86388,13,advlm3,adv,flood,11,sendtrk,a1b2c3d4
40,86360,21,chanlm2,grptxt,tflood,9,chantrk,5e
545,85855,-,(none),ack,flood,2,,
```

## Firewall CPU time

`fw cpu` shows how much CPU time each rule takes (serial console only), `fw cpu<p>` a page of it (works remotely). Every packet that reaches a rule is timed, from the rule's first check to its decision. `fw cpu clear` resets the counts (works remotely too).

```
fw cpu
cpu: 80 ticks per us
# rule          count    avg_us    max_us   total_ms
 9 routepol     18234       0.6       4.1       10.9
10 hoppol       18230       1.1       5.3       20.0
11 advlm1        2210      74.3     146.2      164.2
13 advlm3        5120     289.7     312.4     1483.2
18 wrdrvlm       9204       0.2       1.4        1.8
 ...
```

| Column | |
|---|---|
| count | packets that reached the rule. Earlier rules decide some packets, so counts usually get smaller down the list |
| avg_us | the average time per packet, in microseconds |
| max_us | the slowest single packet |
| total_ms | all the time the rule has taken, in milliseconds |

The first line shows the clock ticks per microsecond: the CPU speed in MHz where the chip's cycle counter is used (ESP32), 16 on nRF52 (hardware timer TIMER4, running only while a rule is timed), or 1 where it is timed with `micros()`. nRF52 doesn't use its cycle counter because turning it on changes the core's `micros()` for everything else. Interrupts during a rule are counted in its time, so `max_us` can include some radio interrupt time.

The pages cover the same 6 slots as `fw show<p>` (`fw cpu2` is slots 6-11, with their names on `fw show2`), one line per rule: slot, count, avg_us (one decimal) and total_ms (milliseconds, with one decimal below 10 ms):

```
fw cpu2
# cnt avg_us tot_ms
6 0 0.0 0.0
7 0 0.0 0.0
8 0 0.0 0.0
9 18234 0.6 10
10 18230 1.1 20
11 2210 74.3 164
...
```

`...` on its own line means a later page has rules. A page with no rules replies with its slot range, eg. `no rules 6-11`. A full page fits counts of up to 6 digits; past that, the lines that don't fit are left out and the reply ends with `+N more` (`fw cpu` on the serial console shows them all, or `fw cpu clear` starts the counts over).

The counts are kept since boot or `fw cpu clear`, in RAM only. A rule's counts start over when it is replaced or its slot emptied, they move with it on `fw insert` / `fw collapse`, and `fw clear` / `setdefault` / `reload` reset them all. A build with `-D FIREWALL_CPU_ENABLED=0` leaves this out (1 KB of RAM).

## CLI Reference

Replies (except show pages) can be pasted back as commands. Show pages start with a first line (`firewall on` / `firewall off` for `fw`, `OK` for the others), and end with a `...` line when a later page has data. Changes are live but not saved until `save`.

| Command | |
|---|---|
| `fw` | slots in use, then ` (firewall off)` if it's off. A list too long for one reply ends with `,...` (`fw show<p>` lists every rule) |
| `fw show1` ... `show11` | 6 slots per page: `firewall on` / `off`, then one `slot name match_count` line per rule, with `en:0` after it if the rule is disabled, and its `em:N` / `!em:N` setting |
| `fw show` | every rule as `fw <n> - <config>` commands, after `set fw.enabled 0/1` and `set fw.d1` ... `fw.d3` (serial console only) |
| `set fw.d1` ... `fw.d3 <0-63>` / `get fw.d1` ... | the hop distance settings (see [Hop distances](#hop-distances)), saved by `fw save` |
| `fw counts` | every rule's match count, `slot name action matches`, with `en:0` and `em:N` / `!em:N` after it as on the pages (serial console only) |
| `fw <n>` | the rule, eg. `nm:hoppol tl:hoppol ac:drop`, or `-` if the slot is empty |
| `fw <n> <words>` | `key:value` sets, `key` shows, `show` the whole rule, `-` clears the slot first |
| `fw <name> [<words>]` | the same, for the rule with that name (see [Rules by name](#rules-by-name)) |
| `fw insert <n>` / `fw collapse <n>` | open slot n / remove empty slot n, moving the rules after it |
| `fw clear` / `setdefault` / `save` / `reload` | |
| `fw unsave` | removes the saved rules: the current ones stay, the defaults load at boot (or `fw setdefault`) |
| `fw senders1` / `senders2` ... | the sender tracking table (`tl:sendtrk`), 4 `sendtrk` rules per page: `senders: <tracked>/<size>` (size: 2048), then the title `# rule tracked/maxed (dropped)`, then `<slot> <name> <tracked>/<maxed> (<dropped>)` per rule, eg. `4 advlm3 7/7 (1234)`. tracked: senders whose limit is still in effect (allowance not fully back); maxed: senders whose next packet would be dropped (with `lb:1` that's every tracked sender); dropped: packets the rule dropped (its match count, as `fw show<p>`; `fwd` after it on an `ac:fwd` rule, which forwards them instead, and `count` on an `ac:count` rule, which only counts them). `(overwriting)`: all <size> are tracked, so a new one replaces the one closest to fully recovered, losing its limits early |
| `fw senders` | the whole sender tracking table (serial console only): `senders: <tracked> tracked, <in use>/<size> records, <n> replaced since clear` (replaced: records whose limits were lost early because the table was full, since boot or `fw senders clear`), then the title `# rule tracked maxed dropped window` and a line for every `sendtrk` rule (as the pages; window: `lb` x `lr`) |
| `fw senders clear` | forgets every sender clock and starts the replaced count over (see [Clearing and filling the sender tracking table](#clearing-and-filling-the-sender-tracking-table)) |
| `fw senders autofill [<n>]` | for testing: fills the free records (or n of them) with made-up active senders |
| `fw log1` / `log2` ... `[<n>\|-]` | the firewall log, 5 drops per page, newest first, of all rules, rule n, or no rule matched (see [Firewall log](#firewall-log)) |
| `fw log [<n>\|-]` | the whole firewall log (serial console only) |
| `fw log csv [<n>\|-]` | the firewall log as CSV (serial console only) |
| `fw log clear` | empties the firewall log |
| `fw cpu` | CPU time per rule: `count avg_us max_us total_ms` (serial console only, see [Firewall CPU time](#firewall-cpu-time)) |
| `fw cpu<p>` | page p of 6 slots (as `fw show<p>`): `# cnt avg_us tot_ms`, then `slot count avg_us total_ms` per rule |
| `fw cpu clear` | resets the CPU time counts |
| `routepol ...` | the same as `fw`, without insert / collapse (fields `nm`, `rh`, `ps`); `show1` ... `show6`: 6 slots per page, `slot name match_count` |
| `routepol counts` | every route's match count, `slot name matches` (serial console only) |
| `chanpol add <k:v ...>` / `chanpol remove ch:<name> [ck:<key>]` | adds a channel in the lowest empty slot / empties a channel's slot, replying with the slot |
| `chanpol ...` | the same as `routepol` (fields `ch`, `ck`, `em`); `show1` ... `show16`: 5 slots per page, `slot name hash match_count`, then `em:N` / `!em:N` if set (a page of very long names ends with `+N more`) |
| `chanpol counts` | every channel's match count, `slot name hash matches`, then `em:N` / `!em:N` if set (serial console only) |
| `emcom ...` | the emergency level, see [docs/emergency_comms.md](emergency_comms.md) |
| `hoppol` | limits that are set, eg. `txt:12 path:12` |
| `hoppol <words>` | `name:max` sets (`0-64`, `dN`, `dN+`, `-` none), `name` shows (with a setting's hops now), `show1` ... `show5`: 5 entries per page, `entry name seen/matched` |
| `hoppol show` | every entry's limit as `hoppol` commands (serial console only) |
| `hoppol counts` | all 22 entries, `entry limit seen matched` (serial console only) |
| `hoppol clear` / `setdefault` / `save` / `reload` / `unsave` | |
| `config show` | the whole firewall, route policy, hop policy, channel policy, backup mode and reports setup as one script of commands, each table cleared first and saved after, to paste into this or another repeater (serial console only). Regions and stock settings aren't included. While it's pasted, between `fw clear` and the rules, no flood-routed packets are forwarded |
| `help` / `help <cmd>` | the commands this build adds that work over LoRa (`fw`, `routepol`, `hoppol`, `chanpol`, `emcom`, `primary`, `stats`, `direct`, `nbr`, `ping`, `burn`), or one command's syntax, one reply each. `x<p>` is a page (`show1`); plain `x` is the whole list on the serial console. A second line lists the commands that clear collected data. Serial-only commands and settings are only in the docs |

Serial console only commands reply remotely with an error naming the paged command to use instead, eg. `Err - fw counts: serial console only, use fw show<p>`.

Saved files: `/fw_rules_v1`, `/route_pol_v1`, `/hop_pol_v1`, `/chan_pol_v1` (text, one entry per line). If a saved file can't be loaded (at boot or by `reload`), that table gets its defaults; `reload` with nothing saved changes nothing. A saved rule whose region is no longer in the region list is skipped (its slot left empty), and the rest load.

## Files

| File | |
|---|---|
| `examples/simple_repeater/FirewallTable.h` | rules, checks, `fw` CLI, defaults |
| `examples/simple_repeater/RoutePolicy.h` | route policy, `routepol` CLI |
| `examples/simple_repeater/HopPolicy.h` | hop policy, `hoppol` CLI |
| `examples/simple_repeater/HopDistance.h` | the hop distance settings `fw.d1`-`fw.d3`, `dN` / `dN+` parsing, shared by `hp` and `hoppol` |
| `examples/simple_repeater/ChannelPolicy.h` | channel policy, `chanpol` CLI, default channels |
| `examples/simple_repeater/ChannelKey.h` | channel secrets, hashes and the MAC check, shared by `ch:` and `chanpol` |
| `examples/simple_repeater/EmergencyComms.h` | the emergency level, `emcom` CLI, `em:N` checks shared by rules and `chanpol` |
| `examples/simple_repeater/SenderTracking.h` | per-sender allowances, one clock per rule: a record pool with hash buckets (to find a sender) and a tournament tree (the record with the least time left) |
| `examples/simple_repeater/FirewallLog.h` | the log of recently dropped packets (`fw log`) |
| `examples/simple_repeater/FirewallCpu.h` | CPU time per rule (`fw cpu`) |
| `examples/simple_repeater/ChannelTracking.h` | per-channel message allowances |
| `examples/simple_repeater/PacketTracking.h` | allowance clocks (`ls` slots, and the channels') |
| `examples/simple_repeater/TableCli.h` | CLI helpers shared by the tables |
| `examples/simple_repeater/TableFile.h` | file helpers |
| `examples/simple_repeater/MyMesh.cpp` | `allowPacketForward()` calls the firewall; `begin()` loads the tables; the serial console only commands (`show`, `counts`, `fw senders`, `config show`) and `help` |
| `src/helpers/CommonCLI.cpp` | `set` / `get fw.enabled` |
