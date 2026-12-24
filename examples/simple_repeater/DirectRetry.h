#pragma once

#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "TableFile.h"

// Watches the direct-routed packets this repeater sends, to see if the next hop on their path relays them: after a
// send, a copy is kept until the next hop is heard sending the same packet (same packet hash, fewer hops on its
// path: the next hop's copy, or a later hop's), or a deadline passes. The deadline is the next hop's longest random
// wait (5 x its airtime x our direct_tx_delay_factor, as we don't know its own), plus the airtime, plus
// direct.margin (and DIRECT_ACK_WAIT for ACKs with multi_ack on, as the next hop waits for our plain ACK first).
//   direct.mode 0   off
//   direct.mode 1   count only: confirmed, late (heard up to DIRECT_LATE_MILLIS after the deadline) or lost, in
//                   all and for each next hop
//   direct.mode 2   count, and resend a packet not confirmed by its deadline, up to direct.retries times (a TRACE
//                   once, at its own low priority). The default. A resend still in the send queue when the next
//                   hop is heard is taken out again (MyMesh::logRx()).
// The next hop check covers packets with a next hop that relays: not ones on their last hop (the destination doesn't
// relay; see below), CONTROL or the multipart ACKs we send (a multipart ACK changes at each hop; the plain ACK sent
// after it is watched). A TRACE has its route in the payload and adds an SNR to its path at each hop, so it's
// matched by its payload and how many SNRs it has (keyOf()). Each hop sends an ACK on as new packets, so a plain
// ACK is matched by the next hop's plain ACK, or by the ACK inside its multipart ACK. A packet sent again after it
// was confirmed isn't watched (a repeater that hears both our ACK copies forwards the ACK twice).
// On the last hop (no hop left on the path) nothing relays, so instead:
//   TXT_MSG, REQ, ANON_REQ   watched as above, but confirmed by the destination's reply: a packet with the two
//                            address bytes swapped (a RESPONSE, a TXT reply, a PATH), or for a TXT_MSG any ACK heard
//                            when the destination's would be (after a send, from DIRECT_ACK_MIN until the deadline, or
//                            DIRECT_ACK_MAX if later, and in the late window). Resent up to direct.retries times.
//   RESPONSE, PATH           nothing replies to them: in mode 2, sent once more at the deadline (a copy; the
//                            destination drops whichever copy it gets second). Our own TXT_MSG (a CLI reply, which
//                            isn't ACKed) too, and a plain ACK with multi_ack 0 (multi_ack 1 already sends it twice).
// A next hop gets resends only once it's confirmed: heard relaying one of our packets within the last
// direct.confirmed.timeout minutes (0: no check). A made-up next hop hash never is, so it can't be used to make us
// resend (amplification), and a next hop gone offline stops getting resends after the timeout. A last hop packet's
// destination is the same: resends only once a reply from it was heard within the timeout. It has an entry in the
// next hop table too, keyed by the 1-byte destination hash in the payload (the path is empty by then).
// The last hop counts in all are 'direct lasthop'; 'direct' has the next hop ones.
// The counts, in all and for each next hop, are RAM only. Settings: 'set' / 'get' direct.*, saved in DIRECT_FILE.
// MyMesh only hooks it up: logTx() / logTxFail() / logRx() and the resends from loop().
// Expects Mesh.h and the filesystem to be included first, as MyMesh.h does.

#define DIRECT_FILE          "/direct_v1"   // saved settings: one 'set' line each ("direct.mode 1")
#define DIRECT_SLOTS         8         // packets watched at once (each keeps a copy, for a resend)
#define DIRECT_NEXT_HOPS     64        // next hops and last hop destinations counted (findNextHop())
#define DIRECT_PAGE_ENTRIES  4         // next hops per 'direct show<p>' page (fits one reply)
#define DIRECT_PAGES         ((DIRECT_NEXT_HOPS + DIRECT_PAGE_ENTRIES - 1) / DIRECT_PAGE_ENTRIES)
#define DIRECT_MAX_RETRIES   3         // direct.retries at most
#define DIRECT_MAX_MARGIN    10000     // direct.margin at most (ms)
#define DIRECT_MAX_CONFIRMED 4320      // direct.confirmed.timeout at most (minutes, 72 hours)
#define DIRECT_LATE_MILLIS   5000      // after the deadline, the next hop heard within this still counts, as late
#define DIRECT_ACK_WAIT      300       // added for ACKs: the next hop waits 300 ms per ACK copy still to come
#define DIRECT_CONFIRMED     8         // packets recently confirmed, remembered so a second send isn't watched
#define DIRECT_QUEUE_WAIT    30000     // a resend not sent after this long in the send queue is given up on (ms)
#define DIRECT_TRACE_QUEUE_WAIT 5000   // a TRACE resend: the app gives up on a trace after about 1 s per hop
#define DIRECT_MAX_WAIT      30000     // a deadline is at most this long after the send (ms)
#define DIRECT_REPLY_MAX     159       // longest reply text
#define DIRECT_PROGRESS_END  64        // keyOf(): a packet's progress is this less the hops left on its path
#define DIRECT_ACK_REPLY     255       // addConfirmed() progress for an ACK that confirmed a last hop TXT_MSG
#define DIRECT_ACK_MIN       150       // a last hop TXT_MSG's ACK is heard this long after one of our sends, or more:
                                       // the destination waits 200 ms (TXT_ACK_DELAY), then the ACK's airtime
#define DIRECT_ACK_MAX       2000      // and until the deadline, or this long if later (a busy destination)
#define DIRECT_LAST_REPLY_WAIT 1000    // added for a last hop TXT_MSG, REQ or ANON_REQ: a CLI reply comes 600 ms
                                       // later, a RESPONSE 300 ms later (a login's after the shared key is worked
                                       // out), and either can be long

#define DIRECT_MODE_OFF      0
#define DIRECT_MODE_COUNT    1
#define DIRECT_MODE_RESEND   2

// 'help direct' (one reply), as FIREWALL_HELP
#define DIRECT_HELP  "direct|show<p>|lasthop\ndirect clear"

// the settings, saved in DIRECT_FILE
struct DirectSettings {
  uint8_t  mode;        // direct.mode: DIRECT_MODE_*
  uint8_t  retries;     // direct.retries: resends per packet in mode 2, 1-DIRECT_MAX_RETRIES
  uint16_t margin_ms;   // direct.margin: added to each deadline, 0-DIRECT_MAX_MARGIN
  uint16_t confirmed_min;   // direct.confirmed.timeout: a next hop is confirmed for this long after it relayed for
                            // us (minutes, 0-DIRECT_MAX_CONFIRMED, 0: always)
};

// the counts, in all and for each next hop (and for the last hop: confirmed by a reply). 'wait': from the first send
// until the next hop (or the reply) was heard, for packets confirmed without a resend (on time or late)
struct DirectCounts {
  uint32_t sent;        // packets watched
  uint32_t ok;          // confirmed by the deadline, first try
  uint32_t retry_ok;    // confirmed after a resend
  uint32_t late;        // confirmed after the last deadline
  uint32_t lost;        // never confirmed
  uint32_t wait_sum_ms;
  uint32_t wait_n;
  uint32_t wait_max_ms;
  uint32_t resent;      // resends that went out (per next hop; the totals are in DirectRetries)
};

// what became of the resends that came due ('direct' / 'direct lasthop': "retries <due>: sent ..."). due = sent +
// cancelled + unconfirmed + no_buffer, plus any waiting in the send queue.
struct DirectRetries {
  uint32_t due;
  uint32_t sent;          // went out
  uint32_t cancelled;     // taken out of the send queue before going out (confirmed meanwhile, or waited too long)
  uint32_t unconfirmed;   // not made: the next hop or destination isn't confirmed (isHopConfirmed())
  uint32_t no_buffer;     // not made: the packet pool was empty
};

class DirectRetry {
  enum : uint8_t { FREE, WAIT, QUEUED, LATE };
  enum : uint8_t { NEXT_HOP, LAST_HOP, COPY };   // Slot::kind: watch the next hop, watch for a reply, or send a copy

  struct Slot {
    uint8_t  key[MAX_HASH_SIZE];    // keyOf(): the same for every hop's copy
    uint8_t  pkt_hash[MAX_HASH_SIZE];   // our copy's packet hash, to find a resend in the send queue
    uint64_t sent_at;               // uptime of the last send
    uint64_t first_sent_at;         // uptime of the first send
    uint64_t deadline;              // WAIT: resend or give up at this uptime, QUEUED / LATE: give up
    uint32_t wait_ms;               // deadline after each send
    uint8_t  state;
    uint8_t  kind;
    uint8_t  reply_dest;            // LAST_HOP: the address bytes the destination's reply has (our src, our dest)
    uint8_t  reply_src;
    bool     wants_ack;             // LAST_HOP: a TXT_MSG, so an ACK coming back confirms it
    uint8_t  progress;              // keyOf(): how far along its path our copy was
    bool     is_trace;              // a TRACE: at most 1 resend
    bool     stale;                 // its resend waited too long in the send queue: to take out (takeStaleResend())
    uint8_t  retries;               // resends so far
    uint8_t  hop[3];                // NEXT_HOP: the next hop's hash (path[0]), LAST_HOP: the destination's (payload[0])
    uint8_t  hop_size;
    uint8_t  raw_len;
    uint8_t  raw[MAX_TRANS_UNIT];   // the packet as sent (Packet::writeTo()), for a resend
  };

  struct NextHop {
    uint8_t  hash[3];
    uint8_t  size;                  // 0: unused
    uint32_t last_sent_secs;        // uptime of the last packet watched
    uint32_t last_ok_secs;          // uptime it last relayed or replied to our packet (counts.ok + retry_ok + late > 0)
    DirectCounts counts;
  };

  DirectSettings _s;
  FILESYSTEM* _fs;
  Slot _slots[DIRECT_SLOTS];
  NextHop _next_hops[DIRECT_NEXT_HOPS];
  DirectCounts _total;
  uint32_t _untracked;              // not watched: every slot busy
  DirectRetries _retries;           // next hop resends
  DirectCounts _last;               // last hop packets watched for a reply (sent = tracked, ok, ...)
  uint32_t _last_untracked;
  DirectRetries _last_retries;      // last hop resends
  uint32_t _copies;                 // last hop copies that went out
  const uint8_t* _self;             // our public key (its first bytes are our hash), set by begin()
  int _busy;                        // slots not FREE
  int _last_resend;                 // the slot takeResend() last returned, or -1
  struct Confirmed {
    uint8_t key[MAX_HASH_SIZE];
    uint8_t progress;
  } _confirmed[DIRECT_CONFIRMED];   // packets recently confirmed (keyOf()), oldest overwritten
  int _confirmed_next;

public:
  DirectRetry(): _fs(nullptr), _self(nullptr) {
    setDefaults();
    clear();
  }

  // At boot: loads the saved settings, or keeps the defaults. 'self': our public key (self_id.pub_key).
  void begin(FILESYSTEM* fs, const uint8_t* self) {
    _fs = fs;
    _self = self;
    if (!fs->exists(DIRECT_FILE)) return;
    File file = tableFileOpenRead(fs, DIRECT_FILE);
    if (!file) return;
    char line[48];
    bool too_long;
    while (tableFileReadLine(file, line, sizeof(line) - 1, too_long)) {
      if (!too_long && line[0] != 0) set(line, false);   // a bad line keeps that setting's default
    }
    file.close();
  }

  // forgets the watched packets and every count
  void clear() {
    memset(_slots, 0, sizeof(_slots));   // FREE is 0
    memset(_next_hops, 0, sizeof(_next_hops));
    memset(&_total, 0, sizeof(_total));
    _untracked = 0;
    memset(&_retries, 0, sizeof(_retries));
    memset(&_last, 0, sizeof(_last));
    _last_untracked = _copies = 0;
    memset(&_last_retries, 0, sizeof(_last_retries));
    _busy = 0;
    _last_resend = -1;
    memset(_confirmed, 0, sizeof(_confirmed));
    _confirmed_next = 0;
  }

  // true while a resend may be due (mode 2), so MyMesh has work pending
  bool isWaiting() const {
    return _s.mode == DIRECT_MODE_RESEND && _busy > 0;
  }

  // From MyMesh::logTx(), each packet sent. Starts watching a direct-routed packet with a next hop that relays, or
  // a last hop packet (lastHopKind()); a resend of one already watched (the same hash) gets a new deadline, and a
  // last hop copy that went out is done. 'airtime_ms': the packet's, 'delay_factor': direct_tx_delay_factor,
  // 'extra_acks': multi_ack (getExtraAckTransmitCount()).
  void noteSent(const mesh::Packet* pkt, uint32_t airtime_ms, float delay_factor, uint8_t extra_acks, uint64_t now) {
    if (_s.mode == DIRECT_MODE_OFF) return;
    uint8_t hop[3], hop_size = 0, kind = NEXT_HOP;
    if (!nextHopOf(pkt, hop, hop_size) && !lastHopKind(pkt, extra_acks, kind)) return;
    if (kind == COPY && _s.mode != DIRECT_MODE_RESEND) return;   // copies are sent in mode 2 only
    uint8_t key[MAX_HASH_SIZE], progress;
    keyOf(pkt, key, progress);
    Slot* s = findSlot(key, progress);
    if (s != nullptr) {
      if (s->kind == COPY) {   // our copy went out
        if (s->state == QUEUED) _copies++;
        freeSlot(s);
        return;
      }
      if (s->state == QUEUED) countResendSent(*s, now);   // our resend (not a second send, eg. an ACK forwarded twice)
      s->state = WAIT;
      s->sent_at = now;
      s->deadline = now + s->wait_ms;
      return;
    }
    if (isConfirmed(key, progress)) return;   // sent again after it was confirmed (eg. an ACK forwarded twice)
    s = takeSlot(now);
    if (s == nullptr) {
      if (kind == NEXT_HOP) _untracked++;
      if (kind == LAST_HOP) _last_untracked++;
      return;
    }
    s->kind = kind;
    if (kind == LAST_HOP) {   // its reply comes back with the address bytes swapped
      s->reply_dest = pkt->payload[1];
      s->reply_src = pkt->payload[0];
      s->wants_ack = pkt->getPayloadType() == PAYLOAD_TYPE_TXT_MSG;
      hop[0] = pkt->payload[0];   // counted under the destination's hash (1 byte, whatever the path hash size)
      hop_size = 1;
    }
    memcpy(s->key, key, MAX_HASH_SIZE);
    pkt->calculatePacketHash(s->pkt_hash);
    s->state = WAIT;
    s->sent_at = s->first_sent_at = now;
    uint32_t wait = (uint32_t)(airtime_ms * 5 * delay_factor) + airtime_ms + _s.margin_ms;
    if (pkt->getPayloadType() == PAYLOAD_TYPE_ACK && extra_acks > 0) wait += DIRECT_ACK_WAIT;
    if (kind == LAST_HOP) wait += DIRECT_LAST_REPLY_WAIT;   // TXT_MSG, REQ and ANON_REQ: the reply comes later
    s->wait_ms = wait > DIRECT_MAX_WAIT ? DIRECT_MAX_WAIT : wait;
    s->deadline = now + s->wait_ms;
    s->progress = progress;
    s->is_trace = pkt->getPayloadType() == PAYLOAD_TYPE_TRACE;
    s->stale = false;
    s->retries = 0;
    s->hop_size = hop_size;
    memcpy(s->hop, hop, hop_size);
    s->raw_len = pkt->writeTo(s->raw);
    _busy++;
    if (kind == COPY) return;
    if (kind == LAST_HOP) _last.sent++;
    else _total.sent++;
    NextHop* h = findNextHop(s->hop, s->hop_size, true, now);
    if (h != nullptr) {
      h->counts.sent++;
      h->last_sent_secs = (uint32_t)(now / 1000);
    }
  }

  // From MyMesh::logTxFail(): a resend that couldn't be sent counts as an attempt (the next deadline is now).
  void noteSendFailed(const mesh::Packet* pkt, uint64_t now) {
    if (_busy == 0 || !pkt->isRouteDirect()) return;
    uint8_t key[MAX_HASH_SIZE], progress;
    if (!keyOf(pkt, key, progress)) return;
    Slot* s = findSlot(key, progress);
    if (s != nullptr && s->state == QUEUED) {
      if (s->kind != COPY) countResendSent(*s, now);   // the radio had it: counted as sent (rare)
      s->state = WAIT;
      s->deadline = now;
    }
  }

  // From MyMesh::logRx(), each packet heard. If it's further along the path than a watched packet we sent (the next
  // hop relayed it, or a later hop did), that packet is confirmed. A copy not as far along is the previous hop
  // again. A last hop packet is confirmed by the destination's reply (noteReply()). Returns true if a resend of a
  // confirmed packet is still in the send queue ('hash': that resend's packet hash, to take it out).
  bool noteHeard(const mesh::Packet* pkt, uint64_t now, uint8_t* hash) {
    if (_busy == 0) return false;
    uint8_t key[MAX_HASH_SIZE], progress;
    uint8_t type = pkt->getPayloadType();   // the key is only needed for direct-routed packets and ACKs
    bool has_key = (pkt->isRouteDirect() || type == PAYLOAD_TYPE_ACK || type == PAYLOAD_TYPE_MULTIPART)
                   && keyOf(pkt, key, progress);
    bool queued = false;
    noteReply(pkt, has_key ? key : nullptr, now, queued, hash);
    if (!has_key || !pkt->isRouteDirect()) return queued;
    for (int i = 0; i < DIRECT_SLOTS; i++) {   // a TRACE can pass us twice (out and back): each send is a slot
      Slot& s = _slots[i];
      if (s.state == FREE || s.kind != NEXT_HOP || progress <= s.progress || memcmp(s.key, key, MAX_HASH_SIZE) != 0) {
        continue;
      }
      if (s.state == QUEUED) {   // its resend is still in the send queue: MyMesh takes it out
        queued = true;
        memcpy(hash, s.pkt_hash, MAX_HASH_SIZE);
        _retries.cancelled++;
      }
      addConfirmed(s.key, s.progress);
      NextHop* h = findNextHop(s.hop, s.hop_size, false, now);
      if (h != nullptr) h->last_ok_secs = (uint32_t)(now / 1000);
      if (s.state == LATE) {
        count(h, &DirectCounts::late);
      } else if (s.retries == 0) {
        count(h, &DirectCounts::ok);
      } else {
        count(h, &DirectCounts::retry_ok);
      }
      if (s.retries == 0) addWait(h, (uint32_t)(now - s.first_sent_at));
      freeSlot(&s);
    }
    return queued;
  }

  // the send queue priority for a resend: as stock MeshCore relays it (TRACE 5, the lowest; others 0)
  static uint8_t resendPriority(const mesh::Packet* pkt) {
    return pkt->getPayloadType() == PAYLOAD_TYPE_TRACE ? 5 : 0;
  }

  // From MyMesh::loop(): handles the deadlines that have passed. Returns a packet to resend now (Packet::writeTo()
  // bytes, 'len' long, valid until the next call), or nullptr. Call again until nullptr.
  const uint8_t* takeResend(uint64_t now, uint8_t& len) {
    if (_busy == 0) return nullptr;
    for (int i = 0; i < DIRECT_SLOTS; i++) {
      Slot& s = _slots[i];
      if (s.state == FREE || now < s.deadline) continue;
      if (s.state == WAIT) {
        bool resend = _s.mode == DIRECT_MODE_RESEND && s.retries < retriesFor(s);
        if (resend && s.kind != COPY) retriesOf(s)->due++;
        if (resend && s.kind != COPY && !isHopConfirmed(findNextHop(s.hop, s.hop_size, false, now), now)) {
          retriesOf(s)->unconfirmed++;   // never heard relaying (or replying) for us, or not lately: no resend
          resend = false;
        }
        if (resend) {
          s.retries++;
          s.state = QUEUED;
          s.deadline = now + (s.is_trace ? DIRECT_TRACE_QUEUE_WAIT : DIRECT_QUEUE_WAIT);   // in case it's never sent
          _last_resend = i;
          len = s.raw_len;
          return s.raw;
        }
        if (s.kind == COPY) {   // no copy after all (the mode changed)
          freeSlot(&s);
          continue;
        }
        s.state = LATE;
        s.deadline = now + DIRECT_LATE_MILLIS;
      } else if (s.state == QUEUED) {   // never sent: MyMesh takes it out of the send queue (takeStaleResend())
        s.state = LATE;
        s.deadline = now + DIRECT_LATE_MILLIS;
        s.stale = true;
      } else {   // LATE, and the late window is over
        loseSlot(s, now);
      }
    }
    return nullptr;
  }

  // From MyMesh::loop(), after takeResend(): a resend that waited too long in the send queue (DIRECT_QUEUE_WAIT, a
  // TRACE DIRECT_TRACE_QUEUE_WAIT), to take out of it: its packet hash in 'hash'. Call again until false.
  bool takeStaleResend(uint8_t* hash) {
    for (int i = 0; i < DIRECT_SLOTS; i++) {
      Slot& s = _slots[i];
      if (s.state == FREE || !s.stale) continue;
      s.stale = false;
      if (s.kind != COPY) retriesOf(s)->cancelled++;
      memcpy(hash, s.pkt_hash, MAX_HASH_SIZE);
      return true;
    }
    return false;
  }

  // From MyMesh::loop(): the resend from takeResend() couldn't be made (the packet pool was empty). It counts as
  // an attempt: its next deadline is now.
  void noteResendSkipped(uint64_t now) {
    if (_last_resend < 0) return;
    Slot& s = _slots[_last_resend];
    _last_resend = -1;
    if (s.kind != COPY) retriesOf(s)->no_buffer++;
    if (s.state == QUEUED) {
      s.state = WAIT;
      s.deadline = now;
    }
  }

  // Every setting as a 'set' command that recreates it, one per line. For the serial console ('config show').
  void printSettings(Print& out) const {
    char line[48];
    for (const char* const* k = keys(); *k != nullptr; k++) {
      int n = sprintf(line, "set %s ", *k);
      formatValue(*k, &line[n]);
      out.print(line);
      out.print("\n");
    }
  }

  // CLI 'direct show', serial console only (too long for one reply): every next hop, most packets tracked first.
  // ok%: confirmed (ok, retried, late) of those finished (confirmed or lost). retries: resends that went out.
  void printAll(Print& out, uint64_t now) const {
    char line[96];
    out.print("next   tracked      ok retried    late    lost  ok%  avg_ms  max_ms retries  last\n");
    int order[DIRECT_NEXT_HOPS];
    int n = sortNextHops(order);
    for (int k = 0; k < n; k++) {
      const NextHop& h = _next_hops[order[k]];
      char hex[7], pct[6], avg[8], age[8];
      nextHopHex(h, hex);
      formatPercent(h.counts, pct);
      formatAvg(h.counts, avg);
      formatAge(h.last_sent_secs, now, age);
      sprintf(line, "%-6s %7lu %7lu %7lu %7lu %7lu %4s %7s %7lu %7lu %5s\n", hex, (unsigned long)h.counts.sent,
              (unsigned long)h.counts.ok, (unsigned long)h.counts.retry_ok, (unsigned long)h.counts.late,
              (unsigned long)h.counts.lost, pct, avg, (unsigned long)h.counts.wait_max_ms,
              (unsigned long)h.counts.resent, age);
      out.print(line);
    }
    if (n == 0) out.print("(none)\n");
  }

  // CLI 'direct ...' (after "direct"):
  //   direct              the mode and the counts in all
  //   direct show<p>      page p of DIRECT_PAGE_ENTRIES next hops, most packets tracked first: a
  //                       "<next> tracked/ok/retried/late/lost ok% avg_ms age r<retries>" lines
  //   direct lasthop      the last hop counts
  //   direct clear        forgets the watched packets and every count
  //   direct show         every next hop, serial console only: handled by MyMesh (printAll())
  void handleCommand(const char* command, char* reply, uint64_t now) {
    while (*command == ' ') command++;
    if (*command == 0) {
      formatSummary(reply);
    } else if (strcmp(command, "lasthop") == 0) {
      formatLast(reply);
    } else if (strcmp(command, "clear") == 0) {
      clear();
      strcpy(reply, "OK - direct counts cleared");
    } else if (showPage(command) > 0) {
      formatPage(showPage(command), reply, now);
    } else {
      sprintf(reply, "Err - use: direct [show<1-%d>|lasthop|clear]", DIRECT_PAGES);
    }
  }

  // CLI: 'set direct.* <value>' or 'get direct.*' ('get direct' lists them). Returns false if 'command' isn't one
  // of these (the shared CLI handles it).
  bool handleSetting(const char* command, char* reply) {
    if (memcmp(command, "set ", 4) == 0 && isOurs(&command[4])) {
      uint8_t old_mode = _s.mode;
      const char* err = set(&command[4], true);
      if (err != nullptr) {
        sprintf(reply, "Err - %s", err);
        return true;
      }
      if (_s.mode == DIRECT_MODE_OFF && old_mode != DIRECT_MODE_OFF) {   // stop watching (the counts stay)
        memset(_slots, 0, sizeof(_slots));
        _busy = 0;
      }
      strcpy(reply, save() ? "OK" : "Err - set, but saving failed");
      return true;
    }
    if (memcmp(command, "get ", 4) == 0) {
      const char* key = &command[4];
      while (*key == ' ') key++;
      if (strcmp(key, "direct") == 0) {
        sprintf(reply, "> mode=%d retries=%d margin=%d confirmed.timeout=%d", _s.mode, _s.retries, _s.margin_ms,
                _s.confirmed_min);
        return true;
      }
      if (!isOurs(key)) return false;
      int n = sprintf(reply, "> ");
      if (formatValue(key, &reply[n]) < 0) strcpy(reply, "Err - unknown setting");
      return true;
    }
    return false;
  }

private:
  // A packet's key and progress, the same for every hop's copy except the progress, which grows along the path:
  //   TRACE      key: hash of the type and payload (tag, auth code, flags, route), progress: path_len (the SNRs
  //              added so far). Its packet hash can't be used, it covers path_len too.
  //   MULTIPART  an ACK inside: as that plain ACK (Mesh::forwardMultipartDirect() unwraps it the same way)
  //   others     key: the packet hash, progress: DIRECT_PROGRESS_END less the hops left on its path
  // False for a multipart packet that isn't an ACK.
  static bool keyOf(const mesh::Packet* pkt, uint8_t* key, uint8_t& progress) {
    uint8_t type = pkt->getPayloadType();
    if (type == PAYLOAD_TYPE_TRACE) {
      mesh::Utils::sha256(key, MAX_HASH_SIZE, &type, 1, pkt->payload, pkt->payload_len);
      progress = pkt->path_len;
      return true;
    }
    progress = DIRECT_PROGRESS_END - pkt->getPathHashCount();
    if (type != PAYLOAD_TYPE_MULTIPART) {
      pkt->calculatePacketHash(key);
      return true;
    }
    if ((pkt->payload[0] & 0x0F) != PAYLOAD_TYPE_ACK || pkt->payload_len < 5) return false;
    mesh::Packet ack;
    ack.header = PAYLOAD_TYPE_ACK << PH_TYPE_SHIFT;
    ack.payload_len = pkt->payload_len - 1;
    memcpy(ack.payload, &pkt->payload[1], ack.payload_len);
    ack.calculatePacketHash(key);
    return true;
  }

  // a packet the next hop was heard relaying: a later send of it at the same point on its path isn't watched
  void addConfirmed(const uint8_t* key, uint8_t progress) {
    memcpy(_confirmed[_confirmed_next].key, key, MAX_HASH_SIZE);
    _confirmed[_confirmed_next].progress = progress;
    _confirmed_next = (_confirmed_next + 1) % DIRECT_CONFIRMED;
  }

  bool isConfirmed(const uint8_t* key, uint8_t progress) const {
    for (int i = 0; i < DIRECT_CONFIRMED; i++) {
      if (_confirmed[i].progress == progress && memcmp(_confirmed[i].key, key, MAX_HASH_SIZE) == 0) return true;
    }
    return false;
  }

  // A direct-routed packet with a next hop that relays it: its hash (up to 3 bytes) in 'hop', and its size. A
  // TRACE's next hop is the route entry after the SNRs added so far (none: the end of the route, which doesn't
  // relay); any other packet's is path[0] (none left: its destination).
  static bool nextHopOf(const mesh::Packet* pkt, uint8_t* hop, uint8_t& hop_size) {
    if (!pkt->isRouteDirect()) return false;
    uint8_t type = pkt->getPayloadType();
    if (type == PAYLOAD_TYPE_TRACE) {
      if (pkt->payload_len < 9 || pkt->path_len >= MAX_PATH_SIZE) return false;
      uint8_t path_sz = pkt->payload[8] & 0x03;   // the route's hash size, 1 << path_sz bytes
      uint16_t offset = (uint16_t)pkt->path_len << path_sz;
      uint16_t route_len = pkt->payload_len - 9;
      if (offset + (1 << path_sz) > route_len) return false;
      hop_size = (1 << path_sz) > 3 ? 3 : (1 << path_sz);
      memcpy(hop, &pkt->payload[9 + offset], hop_size);
      return true;
    }
    if (pkt->getPathHashCount() == 0 || type == PAYLOAD_TYPE_CONTROL || type == PAYLOAD_TYPE_MULTIPART) return false;
    hop_size = pkt->getPathHashSize();
    memcpy(hop, pkt->path, hop_size);
    return true;
  }

  // A direct-routed packet on its last hop (no hop left on its path; not a TRACE, which ends at a repeater): its
  // Slot::kind. TXT_MSG, REQ and ANON_REQ get a reply (LAST_HOP); RESPONSE and PATH, and our own TXT_MSG (a CLI
  // reply, which isn't ACKed), don't (COPY), and nor does a plain ACK, copied only with multi_ack 0 ('extra_acks';
  // multi_ack 1 already sends it twice). False for the others.
  bool lastHopKind(const mesh::Packet* pkt, uint8_t extra_acks, uint8_t& kind) const {
    if (!pkt->isRouteDirect() || pkt->getPathHashCount() != 0 || pkt->payload_len < 2) return false;
    uint8_t type = pkt->getPayloadType();
    if (type == PAYLOAD_TYPE_TXT_MSG) {
      kind = (_self != nullptr && pkt->payload[1] == _self[0]) ? COPY : LAST_HOP;   // payload[1]: the sender's hash
    } else if (type == PAYLOAD_TYPE_REQ || type == PAYLOAD_TYPE_ANON_REQ) {
      kind = LAST_HOP;
    } else if (type == PAYLOAD_TYPE_RESPONSE || type == PAYLOAD_TYPE_PATH) {
      kind = COPY;
    } else if (type == PAYLOAD_TYPE_ACK && extra_acks == 0) {
      kind = COPY;
    } else {
      return false;
    }
    return true;
  }

  // A last hop packet's reply: a TXT_MSG, REQ, RESPONSE or PATH with the address bytes swapped (not the packet
  // itself, if both bytes are the same), or for a TXT_MSG an ACK. An ACK has no addresses and the destination may
  // send it back on a route that doesn't start with us, so any ACK (any route, any path) heard after our first send
  // or our latest resend, from DIRECT_ACK_MIN until the deadline (or DIRECT_ACK_MAX if later; in the late window,
  // until it ends), counts. It confirms one TXT_MSG, the one sent first, once (its multipart copy and the plain
  // ACK). 'key': keyOf() the packet, or nullptr.
  void noteReply(const mesh::Packet* pkt, const uint8_t* key, uint64_t now, bool& queued, uint8_t* hash) {
    uint8_t type = pkt->getPayloadType();
    if (type == PAYLOAD_TYPE_TXT_MSG || type == PAYLOAD_TYPE_REQ || type == PAYLOAD_TYPE_RESPONSE
        || type == PAYLOAD_TYPE_PATH) {
      if (pkt->payload_len < 2) return;
      for (int i = 0; i < DIRECT_SLOTS; i++) {
        Slot& s = _slots[i];
        if (s.state == FREE || s.kind != LAST_HOP || s.reply_dest != pkt->payload[0] || s.reply_src != pkt->payload[1]
            || (key != nullptr && memcmp(s.key, key, MAX_HASH_SIZE) == 0)) {
          continue;
        }
        confirmLast(s, now, queued, hash);
      }
      return;
    }
    if ((type != PAYLOAD_TYPE_ACK && type != PAYLOAD_TYPE_MULTIPART) || key == nullptr) return;
    if (isConfirmed(key, DIRECT_ACK_REPLY)) return;   // this ACK already confirmed one
    Slot* first = nullptr;
    for (int i = 0; i < DIRECT_SLOTS; i++) {
      Slot& s = _slots[i];
      if (s.state == FREE || s.kind != LAST_HOP || !s.wants_ack) continue;
      uint32_t max_ms = s.wait_ms > DIRECT_ACK_MAX ? s.wait_ms : DIRECT_ACK_MAX;
      if (s.state == LATE) max_ms += DIRECT_LATE_MILLIS;   // a late ACK counts as late, as a late relay does
      if (!isAckTime(now - s.first_sent_at, max_ms) && !isAckTime(now - s.sent_at, max_ms)) continue;
      if (first == nullptr || s.first_sent_at < first->first_sent_at) first = &s;
    }
    if (first == nullptr) return;
    addConfirmed(key, DIRECT_ACK_REPLY);
    confirmLast(*first, now, queued, hash);
  }

  // true if an ACK heard 'ms' after one of our sends could be the destination's: at least DIRECT_ACK_MIN, at most
  // 'max_ms' (the slot's deadline, or DIRECT_ACK_MAX if later, plus the late window once it's LATE)
  static bool isAckTime(uint64_t ms, uint32_t max_ms) {
    return ms >= DIRECT_ACK_MIN && ms <= max_ms;
  }

  // a last hop packet whose reply was heard
  void confirmLast(Slot& s, uint64_t now, bool& queued, uint8_t* hash) {
    if (s.state == QUEUED) {   // its resend is still in the send queue: MyMesh takes it out
      queued = true;
      memcpy(hash, s.pkt_hash, MAX_HASH_SIZE);
      _last_retries.cancelled++;
    }
    addConfirmed(s.key, s.progress);   // a resend still going out isn't watched again
    uint32_t DirectCounts::*field = s.state == LATE ? &DirectCounts::late
                                    : s.retries == 0 ? &DirectCounts::ok : &DirectCounts::retry_ok;
    _last.*field += 1;
    NextHop* h = findNextHop(s.hop, s.hop_size, false, now);   // the destination's entry: confirmed now
    if (h != nullptr) {
      h->counts.*field += 1;
      h->last_ok_secs = (uint32_t)(now / 1000);
    }
    if (s.retries == 0) {
      addWaitTo(_last, (uint32_t)(now - s.first_sent_at));
      if (h != nullptr) addWaitTo(h->counts, (uint32_t)(now - s.first_sent_at));
    }
    freeSlot(&s);
  }

  // the slot watching 'key' at 'progress' (our send of it), or nullptr
  Slot* findSlot(const uint8_t* key, uint8_t progress) {
    for (int i = 0; i < DIRECT_SLOTS; i++) {
      Slot& s = _slots[i];
      if (s.state != FREE && s.progress == progress && memcmp(s.key, key, MAX_HASH_SIZE) == 0) return &s;
    }
    return nullptr;
  }

  // the resend counts for a slot: next hop or last hop (not for a COPY)
  DirectRetries* retriesOf(const Slot& s) {
    return s.kind == NEXT_HOP ? &_retries : &_last_retries;
  }

  // a resend handed to the radio: in 'retries ... sent', and for its next hop or destination
  void countResendSent(const Slot& s, uint64_t now) {
    retriesOf(s)->sent++;
    if (s.kind == COPY) return;
    NextHop* h = findNextHop(s.hop, s.hop_size, false, now);
    if (h != nullptr) h->counts.resent++;
  }

  // the resends allowed for this slot: direct.retries, or at most 1 for a TRACE, and 1 for a copy
  uint8_t retriesFor(const Slot& s) const {
    if (s.kind == COPY) return 1;
    return s.is_trace && _s.retries > 1 ? 1 : _s.retries;
  }

  // a free slot, or else the LATE slot closest to giving up (counted as lost), or nullptr
  Slot* takeSlot(uint64_t now) {
    Slot* late = nullptr;
    for (int i = 0; i < DIRECT_SLOTS; i++) {
      Slot& s = _slots[i];
      if (s.state == FREE) return &s;
      if (s.state == LATE && (late == nullptr || s.deadline < late->deadline)) late = &s;
    }
    if (late != nullptr) loseSlot(*late, now);
    return late;
  }

  void freeSlot(Slot* s) {
    s->state = FREE;
    _busy--;
  }

  // a slot whose packet was never confirmed (a copy just ends)
  void loseSlot(Slot& s, uint64_t now) {
    if (s.kind == NEXT_HOP) count(findNextHop(s.hop, s.hop_size, false, now), &DirectCounts::lost);
    if (s.kind == LAST_HOP) {
      _last.lost++;
      NextHop* h = findNextHop(s.hop, s.hop_size, false, now);
      if (h != nullptr) h->counts.lost++;
    }
    freeSlot(&s);
  }

  // the next hop's (or last hop destination's) entry. 'add': takes an unused one, or else the one not confirmed
  // (isHopConfirmed()) sent to longest ago (its counts reset); if every entry is confirmed, none (the next hop isn't
  // counted on its own, and gets no resends). So made-up next hops only replace each other, never a next hop
  // relaying for us. With direct.confirmed.timeout 0, the one sent to longest ago.
  NextHop* findNextHop(const uint8_t* hash, uint8_t size, bool add, uint64_t now) {
    NextHop* oldest = nullptr;
    for (int i = 0; i < DIRECT_NEXT_HOPS; i++) {
      NextHop& h = _next_hops[i];
      if (h.size == size && memcmp(h.hash, hash, size) == 0) return &h;
      if (oldest != nullptr && oldest->size == 0) continue;   // an unused entry: taken first
      bool keep = _s.confirmed_min != 0 && isHopConfirmed(&h, now);   // with no timeout, any entry can be replaced
      if (h.size == 0 || (!keep && (oldest == nullptr || h.last_sent_secs < oldest->last_sent_secs))) oldest = &h;
    }
    if (!add || oldest == nullptr) return nullptr;
    memset(oldest, 0, sizeof(NextHop));
    memcpy(oldest->hash, hash, size);
    oldest->size = size;
    oldest->last_sent_secs = (uint32_t)(now / 1000);
    return oldest;
  }

  // true if next hop 'h' was heard relaying our packet (or, as a destination, replying) within
  // direct.confirmed.timeout (always, if that's 0)
  bool isHopConfirmed(const NextHop* h, uint64_t now) const {
    if (_s.confirmed_min == 0) return true;
    if (h == nullptr || h->size == 0 || h->counts.ok + h->counts.retry_ok + h->counts.late == 0) return false;
    uint32_t now_secs = (uint32_t)(now / 1000);
    return now_secs - h->last_ok_secs <= (uint32_t)_s.confirmed_min * 60;
  }

  void count(NextHop* h, uint32_t DirectCounts::*field) {
    _total.*field += 1;
    if (h != nullptr) h->counts.*field += 1;
  }

  static void addWaitTo(DirectCounts& c, uint32_t ms) {
    c.wait_sum_ms += ms;
    c.wait_n++;
    if (ms > c.wait_max_ms) c.wait_max_ms = ms;
  }
  void addWait(NextHop* h, uint32_t ms) {
    addWaitTo(_total, ms);
    if (h != nullptr) addWaitTo(h->counts, ms);
  }

  // the used next hop entries, most packets sent first. Returns how many.
  int sortNextHops(int* order) const {
    int n = 0;
    for (int i = 0; i < DIRECT_NEXT_HOPS; i++) {
      if (_next_hops[i].size == 0) continue;
      int k = n++;
      while (k > 0 && _next_hops[order[k - 1]].counts.sent < _next_hops[i].counts.sent) {
        order[k] = order[k - 1];
        k--;
      }
      order[k] = i;
    }
    return n;
  }

  static void nextHopHex(const NextHop& h, char* hex) {
    for (int i = 0; i < h.size; i++) sprintf(&hex[i * 2], "%02X", h.hash[i]);
    hex[h.size * 2] = 0;
  }

  // "97%", or "-" before any packet finished
  static void formatPercent(const DirectCounts& c, char* dest) {
    uint32_t confirmed = c.ok + c.retry_ok + c.late;
    uint32_t done = confirmed + c.lost;
    if (done == 0) {
      strcpy(dest, "-");
    } else {
      sprintf(dest, "%lu%%", (unsigned long)((uint64_t)confirmed * 100 / done));
    }
  }

  static void formatAvg(const DirectCounts& c, char* dest) {
    if (c.wait_n == 0) {
      strcpy(dest, "-");
    } else {
      sprintf(dest, "%lu", (unsigned long)(c.wait_sum_ms / c.wait_n));
    }
  }

  // how long ago: "<n>s", "<n>m", "<n>h" or "<n>d"
  static void formatAge(uint32_t secs, uint64_t now, char* dest) {
    uint32_t now_secs = (uint32_t)(now / 1000);
    uint32_t age = now_secs > secs ? now_secs - secs : 0;
    if (age < 120) sprintf(dest, "%lus", (unsigned long)age);
    else if (age < 2 * 3600) sprintf(dest, "%lum", (unsigned long)(age / 60));
    else if (age < 2 * 86400) sprintf(dest, "%luh", (unsigned long)(age / 3600));
    else sprintf(dest, "%lud", (unsigned long)(age / 86400));
  }

  // 'direct', three lines:
  //   "direct.mode 2, untracked 4"
  //   "tracked 812: ok 790, retried 12, late 2, lost 8"
  //   "retries 36: sent 31, cancelled 1, unconfirmed 3, no buffer 1"
  void formatSummary(char* reply) const {
    snprintf(reply, DIRECT_REPLY_MAX + 1, "direct.mode %d, untracked %lu\n", _s.mode, (unsigned long)_untracked);
    int n = strlen(reply);
    n += formatOutcomes(_total, &reply[n], DIRECT_REPLY_MAX + 1 - n);
    if (n < DIRECT_REPLY_MAX) {
      snprintf(&reply[n], DIRECT_REPLY_MAX + 1 - n,
               "\nretries %lu: sent %lu, cancelled %lu, unconfirmed %lu, no buffer %lu", (unsigned long)_retries.due,
               (unsigned long)_retries.sent, (unsigned long)_retries.cancelled, (unsigned long)_retries.unconfirmed,
               (unsigned long)_retries.no_buffer);
    }
  }

  // 'direct lasthop', three lines:
  //   "direct.mode 2 (last hop), untracked 0, copies 54"
  //   "tracked 120: ok 100, retried 8, late 2, lost 10"
  //   "retries 20: sent 16, cancelled 2, unconfirmed 2, no buffer 0"
  void formatLast(char* reply) const {
    snprintf(reply, DIRECT_REPLY_MAX + 1, "direct.mode %d (last hop), untracked %lu, copies %lu\n", _s.mode,
             (unsigned long)_last_untracked, (unsigned long)_copies);
    int n = strlen(reply);
    n += formatOutcomes(_last, &reply[n], DIRECT_REPLY_MAX + 1 - n);
    if (n < DIRECT_REPLY_MAX) {
      snprintf(&reply[n], DIRECT_REPLY_MAX + 1 - n,
               "\nretries %lu: sent %lu, cancelled %lu, unconfirmed %lu, no buffer %lu",
               (unsigned long)_last_retries.due, (unsigned long)_last_retries.sent,
               (unsigned long)_last_retries.cancelled, (unsigned long)_last_retries.unconfirmed,
               (unsigned long)_last_retries.no_buffer);
    }
  }

  // "tracked 812: ok 790, retried 12, late 2, lost 8" into 'dest' ('size' with the NUL). Returns the length written.
  static int formatOutcomes(const DirectCounts& c, char* dest, int size) {
    if (size <= 1) return 0;
    int n = snprintf(dest, size, "tracked %lu: ok %lu, retried %lu, late %lu, lost %lu", (unsigned long)c.sent,
                     (unsigned long)c.ok, (unsigned long)c.retry_ok, (unsigned long)c.late, (unsigned long)c.lost);
    return n < size ? n : size - 1;
  }

  // 'direct show<p>': a line per next hop on the page, then "..." if there are more pages
  void formatPage(int page, char* reply, uint64_t now) const {
    int order[DIRECT_NEXT_HOPS];
    int count = sortNextHops(order);
    int n = 0;
    reply[0] = 0;
    bool cut = false;   // a line didn't fit
    int first = (page - 1) * DIRECT_PAGE_ENTRIES;
    for (int k = first; k < first + DIRECT_PAGE_ENTRIES && k < count; k++) {
      const NextHop& h = _next_hops[order[k]];
      char hex[7], pct[6], avg[8], age[8], line[96];
      nextHopHex(h, hex);
      formatPercent(h.counts, pct);
      formatAvg(h.counts, avg);
      formatAge(h.last_sent_secs, now, age);
      int len = sprintf(line, "%s%s %lu/%lu/%lu/%lu/%lu %s %sms %s r%lu", n > 0 ? "\n" : "", hex,
                        (unsigned long)h.counts.sent,
                        (unsigned long)h.counts.ok, (unsigned long)h.counts.retry_ok, (unsigned long)h.counts.late,
                        (unsigned long)h.counts.lost, pct, avg, age, (unsigned long)h.counts.resent);
      if (n + len > DIRECT_REPLY_MAX - 4) {   // keep room for "\n..."
        cut = true;
        break;
      }
      strcpy(&reply[n], line);
      n += len;
    }
    if (first >= count) strcpy(reply, "(none)");
    else if (cut || first + DIRECT_PAGE_ENTRIES < count) strcpy(&reply[n], n > 0 ? "\n..." : "...");   // more not shown
  }

  // the page number of "show<p>", or 0
  static int showPage(const char* command) {
    if (memcmp(command, "show", 4) != 0) return 0;
    const char* p = &command[4];
    if (*p < '1' || *p > '9') return 0;
    int page = 0;
    while (*p >= '0' && *p <= '9' && page <= DIRECT_PAGES) page = page * 10 + (*p++ - '0');
    if (*p != 0 || page < 1 || page > DIRECT_PAGES) return 0;
    return page;
  }

  // the setting keys, in DIRECT_FILE order
  static const char* const* keys() {
    static const char* const k[] = { "direct.mode", "direct.retries", "direct.margin", "direct.confirmed.timeout",
                                     nullptr };
    return k;
  }

  // true if 'config' starts with "direct.", except the stock "direct.txdelay" (the shared CLI's)
  static bool isOurs(const char* config) {
    while (*config == ' ') config++;
    if (memcmp(config, "direct.txdelay", 14) == 0 && (config[14] == 0 || config[14] == ' ')) return false;
    return memcmp(config, "direct.", 7) == 0;
  }

  void setDefaults() {
    _s.mode = DIRECT_MODE_RESEND;
    _s.retries = 2;
    _s.margin_ms = 400;
    _s.confirmed_min = 1440;   // 24 hours
  }

  // Sets one setting from "<key> <value>". 'from_cli': trailing spaces are trimmed. Returns nullptr, or an error.
  const char* set(const char* config, bool from_cli) {
    while (*config == ' ') config++;
    const char* v = strchr(config, ' ');
    if (v == nullptr) return "use: set <setting> <value>";
    int key_len = v - config;
    while (*v == ' ') v++;
    char value[12];
    int v_len = strlen(v);
    if (from_cli) {
      while (v_len > 0 && v[v_len - 1] == ' ') v_len--;
    }
    if (v_len == 0 || v_len >= (int)sizeof(value)) return "bad value";
    memcpy(value, v, v_len);
    value[v_len] = 0;

    int n;
    const char* err;
    if (isKey(config, key_len, "direct.mode")) {
      if ((err = parseNumber(value, 0, 2, n)) == nullptr) _s.mode = n;
      return err;
    } else if (isKey(config, key_len, "direct.retries")) {
      if ((err = parseNumber(value, 1, DIRECT_MAX_RETRIES, n)) == nullptr) _s.retries = n;
      return err;
    } else if (isKey(config, key_len, "direct.margin")) {
      if ((err = parseNumber(value, 0, DIRECT_MAX_MARGIN, n)) == nullptr) _s.margin_ms = n;
      return err;
    } else if (isKey(config, key_len, "direct.confirmed.timeout")) {
      if ((err = parseNumber(value, 0, DIRECT_MAX_CONFIRMED, n)) == nullptr) _s.confirmed_min = n;
      return err;
    }
    return "unknown setting";
  }

  // Writes the value of setting 'key' at dest. Returns the length, or -1 if it's not a setting.
  int formatValue(const char* key, char* dest) const {
    if (strcmp(key, "direct.mode") == 0) return sprintf(dest, "%d", _s.mode);
    if (strcmp(key, "direct.retries") == 0) return sprintf(dest, "%d", _s.retries);
    if (strcmp(key, "direct.margin") == 0) return sprintf(dest, "%d", _s.margin_ms);
    if (strcmp(key, "direct.confirmed.timeout") == 0) return sprintf(dest, "%d", _s.confirmed_min);
    return -1;
  }

  // Saves every setting to DIRECT_FILE, as 'set' lines. False if it failed.
  bool save() {
    if (_fs == nullptr) return false;
    File file = tableFileOpenWrite(_fs, DIRECT_FILE);
    if (!file) return false;
    bool ok = true;
    char line[48];
    for (const char* const* k = keys(); *k != nullptr && ok; k++) {
      int n = sprintf(line, "%s ", *k);
      formatValue(*k, &line[n]);
      ok = tableFileWriteLine(file, line);
    }
    file.close();
    return ok;
  }

  static bool isKey(const char* s, int len, const char* key) {
    return (int)strlen(key) == len && memcmp(s, key, len) == 0;
  }

  // decimal value min-max into 'out'. Returns nullptr, or an error.
  static const char* parseNumber(const char* value, int min, int max, int& out) {
    if (*value < '0' || *value > '9') return "bad value";
    long n = 0;
    for (const char* p = value; *p; p++) {
      if (*p < '0' || *p > '9') return "bad value";
      n = n * 10 + (*p - '0');
      if (n > 100000) return "bad value";
    }
    if (n < min || n > max) return "value out of range";
    out = (int)n;
    return nullptr;
  }
};

