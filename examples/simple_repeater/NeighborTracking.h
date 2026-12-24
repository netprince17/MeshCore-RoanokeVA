#pragma once

#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "TableFile.h"

// Counts the packets heard from each neighbor, without sending anything. A flood-routed packet's last path hash is
// the repeater that just sent it to us (each relay adds its own hash to the end of the path), so every flood-routed
// packet received with a path is credited to that hash: a count, the SNR and RSSI average, and
// when it was last heard. Duplicates count (each is a separate send by that neighbor), and so do packets the firewall
// drops: MyMesh::logRx() calls noteRx() before either.
// The table has one entry per first hash byte (256), so the packet's first hash byte is the index: no search, and
// no entry is ever replaced. A packet's path hash is 1 to 3 bytes (the sender picks the size), and the entry keeps
// the longest hash seen. A packet with a longer hash that doesn't match the one kept marks the entry shared: two or
// more neighbors have that first byte, and their counts are combined. Packets with 1-byte hashes can't show that.
// Entries are shown by their first byte (the counts are kept by it); 'nbr <hash>' adds the longer hash seen. A
// shared entry is looked up and pinged by its first byte only, as its counts cover every node with it. Its SNR and
// RSSI averages mix those nodes', so the lists show "-" for them and 'nbr <hash>' labels them mixed.
// An entry whose first byte is ours is another node sharing our hash (we don't hear our own sends).
// Not credited to a neighbor, only counted: flood-routed packets with no path yet (sent by a node in range, often a
// companion) and direct-routed packets (each hop takes itself off the path, so the sender isn't on it). A path of
// only dummy 3-byte 000000 hashes (FirewallTable::realHopCount(), eg. a neighbor's report) counts as no path: no
// relay has added itself yet. The dummies are only at the start, so the last hash of any other path is real.
// The counts measure how much each neighbor sends and how well we hear it, not packet loss: we don't know how many
// packets it sent that we missed. They're RAM only, kept since boot or the last 'nbr clear'.
//
// Pings (nbr.ping.interval minutes apart, 0: off, the default): a TRACE routed through one neighbor, which adds the
// SNR it heard us at and relays it; the route then ends, so we get it back in MyMesh::onTraceRecv(). Round-robin
// over the entries heard within NBR_PING_HEARD_SECS, in hash order, until an entry has been sent nbr.ping.max pings
// (then it's done until 'nbr clear', a reboot, or a higher nbr.ping.max). An entry's full keys come from the stock
// neighbor table (zero-hop adverts, 'discover.neighbors'): each gets its own turn, with a 4-byte hash; with none, the
// entry's own hash (2 bytes if known, else 1). A ping counts as sent when it goes out (MyMesh::logTx()), and as
// answered if its reply comes back by the deadline; there's no retry. A second reply to the same ping (two neighbors
// with that hash) marks the entry shared, and so do 2 or more full keys for one entry. Our pings are kept out of
// DirectRetry (MyMesh::logTx()), so a lost one isn't resent. A ping that waits too long in the send queue is given
// up on, uncounted, and MyMesh takes it out of the queue (takeStalePing()).
// 'ping <hash>' pings one neighbor now, whether or not the round-robin is on, one at a time. It has its own slot,
// so a scheduled ping can be in flight at the same time (each reply is matched by its tag), and it changes nothing
// stored: not the counts, the shared mark, or the round-robin. The command gets no reply of its own (only errors):
// its result (takePingResult()) goes to whoever asked, at the first reply or the deadline.
// MyMesh only hooks it up: noteRx() from logRx(), the ping calls from loop() / logTx() / logTxFail() /
// onTraceRecv(), and the CLI. Expects Mesh.h and the filesystem to be included first, as MyMesh.h does. Uses
// FirewallTable::realHopCount(), so FirewallTable.h goes first too.

#define NBR_FILE             "/nbr_v1"   // saved settings: one 'set' line each ("nbr.ping.interval 5")
#define NBR_ENTRIES          256    // one per first hash byte
#define NBR_PAGE_ENTRIES     3      // neighbors per 'nbr show<p>' / 'nbr ping<p>' page (the longest 3 fit one reply)
#define NBR_PAGES            ((NBR_ENTRIES + NBR_PAGE_ENTRIES - 1) / NBR_PAGE_ENTRIES)
#define NBR_REPLY_MAX        159    // longest reply text
#define NBR_MAX_PING_MINUTES 255    // nbr.ping.interval at most: the setting is 8-bit
#define NBR_PING_HEARD_SECS  (24UL * 3600)   // an entry is pinged if heard within this long
#define NBR_PING_MAX         32     // nbr.ping.max at most (the ping counts are 8-bit, so 255 at the very most)
#define NBR_PING_MAX_DEFAULT 8      // nbr.ping.max: pings sent to an entry, then no more until 'nbr clear'
#define NBR_PING_KEYS        4      // full keys per entry pinged, at most
#define NBR_PING_QUEUE_WAIT  60000  // a ping not sent after this long in the send queue is given up on, uncounted (ms)
#define NBR_PING_MARGIN      5000   // added to the reply deadline (ms): the neighbor's send queue
#define NBR_PING_MAX_WAIT    30000  // the reply deadline is at most this long after the send (ms)
// 'help nbr' and 'help ping' (one reply each), as FIREWALL_HELP
#define NBR_HELP  "nbr [<hash>]|show<p>|sum<p>|ping<p>\nnbr clear"
#define PING_HELP "ping <hash>"

// MyMesh's lookup of the stock neighbor table: up to 'max' public keys starting with byte 'first', into 'keys'.
// Returns how many.
typedef int (*NeighborKeyLookup)(void* ctx, uint8_t first, const uint8_t* keys[], int max);

class NeighborTracking {
  enum : uint8_t {
    EXT_LEN_MASK = 0x03,   // Entry::flags: hash bytes kept after the first (0-2)
    SHARED       = 0x04    // Entry::flags: two or more neighbors have this first byte
  };
  enum : uint8_t { PING_IDLE, PING_QUEUED, PING_SENT, PING_REPLIED };
  enum : uint8_t { SCHEDULED, MANUAL };   // _pings[]
  enum : uint8_t { MANUAL_NONE, MANUAL_WAITING, MANUAL_ACTIVE, MANUAL_DONE };   // 'ping <hash>'

  // Fields largest first, so there's no padding inside. The ping counts are sized for NBR_PING_MAX pings.
  struct Entry {
    uint32_t count;           // packets heard with this neighbor as the last hop
    int32_t  snr_sum;         // sum of SNR x 4
    int32_t  rssi_sum;        // sum of RSSI (dBm)
    uint32_t last_secs;       // uptime (seconds) when last heard
    uint32_t ping_ok_secs;    // uptime (seconds) of the last answer
    int16_t  out_snr_sum;     // sum of the SNR x 4 it heard our pings at (at most +-128 a ping)
    uint8_t  ping_sent;       // pings sent to it, at most NBR_PING_MAX
    uint8_t  ping_ok;         // pings answered by the deadline
    uint8_t  hash_ext[2];     // the hash bytes after the first, longest seen
    uint8_t  flags;           // EXT_LEN_MASK | SHARED
  };
  static_assert(sizeof(Entry) == 28, "neighbor entry must stay 28 bytes (27 + 1 padding)");
  static_assert(NBR_PING_MAX <= 255 && NBR_PING_MAX * 128 <= 32767, "the ping counts and out_snr_sum must fit");

  Entry _entries[NBR_ENTRIES];
  uint32_t _no_path;          // flood-routed packets heard with no path yet
  uint32_t _direct;           // direct-routed packets heard
  uint32_t _since_secs;       // uptime (seconds) at boot or the last clear
  const uint8_t* _self;       // our public key: its first byte is our hash
  FILESYSTEM* _fs;
  NeighborKeyLookup _lookup;
  void* _lookup_ctx;

  uint8_t  _ping_minutes;     // nbr.ping.interval, 0: off
  uint8_t  _ping_max;         // nbr.ping.max: pings sent to an entry, then no more (1-NBR_PING_MAX)
  uint64_t _next_ping_at;     // uptime (ms) of the next ping, 0: not scheduled yet
  int      _cursor;           // the entry the round-robin is at
  int      _cursor_key;       // and which of its full keys is next

  struct Ping {               // a ping in flight
    uint8_t  state;           // PING_*
    uint8_t  idx;             // its entry
    uint8_t  hash[4];         // its route hash
    uint8_t  hash_len;
    uint32_t tag;
    uint64_t at;              // uptime (ms) it was queued, then sent
    uint64_t deadline;        // uptime (ms) a reply must come by
  };
  Ping _pings[2];             // SCHEDULED, MANUAL: one of each can be in flight at once
  uint32_t _rnd;              // xorshift state: ping tags and jitter (not security: a tag only matches the reply)

  uint8_t  _manual;           // MANUAL_*: the 'ping <hash>' request
  uint8_t  _manual_hash[4];   // its route hash
  uint8_t  _manual_len;
  char     _manual_result[NBR_REPLY_MAX + 1];   // when MANUAL_DONE

public:
  NeighborTracking() : _self(nullptr), _fs(nullptr), _lookup(nullptr), _lookup_ctx(nullptr), _ping_minutes(0),
                       _ping_max(NBR_PING_MAX_DEFAULT), _next_ping_at(0), _cursor(0), _cursor_key(0), _rnd(0x9E3779B9),
                       _manual(MANUAL_NONE), _manual_len(0) {
    memset(_pings, 0, sizeof(_pings));   // PING_IDLE
    clear(0);
  }

  // At boot: loads the saved settings, or keeps the defaults. 'self_pub_key': self_id.pub_key, 'lookup': the stock
  // neighbor table's full keys, 'seed': a random number (the ping tags and jitter).
  void begin(FILESYSTEM* fs, const uint8_t* self_pub_key, NeighborKeyLookup lookup, void* lookup_ctx, uint32_t seed) {
    _fs = fs;
    _self = self_pub_key;
    _lookup = lookup;
    _lookup_ctx = lookup_ctx;
    _rnd = seed != 0 ? seed : 0x9E3779B9;
    if (!fs->exists(NBR_FILE)) return;
    File file = tableFileOpenRead(fs, NBR_FILE);
    if (!file) return;
    char line[48];
    bool too_long;
    while (tableFileReadLine(file, line, sizeof(line) - 1, too_long)) {
      if (!too_long && line[0] != 0) set(line, false);   // a bad line keeps that setting's default
    }
    file.close();
  }

  // forgets every count (the round-robin and a pending ping carry on)
  void clear(uint32_t now_secs) {
    memset(_entries, 0, sizeof(_entries));
    _no_path = 0;
    _direct = 0;
    _since_secs = now_secs;
  }

  // a packet received ('rssi': the radio's, in dBm), from MyMesh::logRx()
  void noteRx(const mesh::Packet* pkt, float rssi, uint32_t now_secs) {
    if (pkt->isRouteDirect()) {
      _direct++;
      return;
    }
    uint8_t hops = pkt->getPathHashCount();
    uint8_t size = pkt->getPathHashSize();
    if (size > 3 || hops * size > MAX_PATH_SIZE) return;   // not a valid path (checked before realHopCount() reads it)
    if (FirewallTable::realHopCount(pkt) == 0) {   // no path, or only dummy 000000 hashes (eg. a report): no relay yet
      _no_path++;
      return;
    }
    const uint8_t* hash = &pkt->path[(hops - 1) * size];

    Entry& e = _entries[hash[0]];
    uint8_t kept = e.flags & EXT_LEN_MASK;
    uint8_t ext = size - 1;
    uint8_t both = kept < ext ? kept : ext;
    if (both > 0 && memcmp(e.hash_ext, &hash[1], both) != 0) e.flags |= SHARED;
    if (ext > kept && (e.flags & SHARED) == 0) {   // keep the longer hash (a shared entry keeps the first one)
      memcpy(e.hash_ext, &hash[1], ext);
      e.flags = (e.flags & ~EXT_LEN_MASK) | ext;
    }

    int32_t snr = pkt->_snr;
    int32_t r = roundDbm(rssi);
    e.count++;
    e.snr_sum += snr;
    e.rssi_sum += r;
    e.last_secs = now_secs;
  }

  // From MyMesh::loop(), first: a ping that waited more than NBR_PING_QUEUE_WAIT in the send queue is given up on
  // (uncounted). True with its tag, for MyMesh to take it out of the send queue. Call again until false.
  bool takeStalePing(uint64_t now_ms, uint32_t& tag) {
    for (int i = 0; i < 2; i++) {
      Ping& p = _pings[i];
      if (p.state != PING_QUEUED || now_ms <= p.at + NBR_PING_QUEUE_WAIT) continue;
      p.state = PING_IDLE;
      if (i == MANUAL) manualEnded("not sent, the send queue is busy");
      tag = p.tag;
      return true;
    }
    return false;
  }

  // From MyMesh::loop(), after takeStalePing(): ends the pings past their deadline (unanswered: a scheduled one stays
  // counted as sent only), then picks a ping to send: a 'ping <hash>' request first, then the round-robin's, if
  // it's due. One of each can be in flight at once, and neither waits for the other. True if MyMesh is to send a
  // TRACE now with 'tag', 'flags' and the route 'hash' ('hash_len' bytes); the ping counts as queued from now (call
  // notePingNotMade() if it couldn't be). Call again until false.
  bool takePing(uint64_t now_ms, uint32_t now_secs, uint8_t* hash, uint8_t& hash_len, uint8_t& flags, uint32_t& tag) {
    for (int i = 0; i < 2; i++) {
      Ping& p = _pings[i];
      if ((p.state == PING_SENT || p.state == PING_REPLIED) && now_ms > p.deadline) {
        if (i == MANUAL && p.state == PING_SENT) {
          char text[24];
          sprintf(text, "no reply in %lus", (unsigned long)((p.deadline - p.at + 500) / 1000));
          manualEnded(text);
        }
        p.state = PING_IDLE;
      }
    }
    Ping* p = nullptr;
    if (_manual == MANUAL_WAITING && _pings[MANUAL].state == PING_IDLE) {
      p = &_pings[MANUAL];
      _manual = MANUAL_ACTIVE;
      p->idx = _manual_hash[0];
      memcpy(p->hash, _manual_hash, _manual_len);
      p->hash_len = _manual_len;
    } else if (_ping_minutes > 0 && _pings[SCHEDULED].state == PING_IDLE) {
      if (_next_ping_at == 0) {   // just turned on, or the interval changed: the first ping one interval from now
        scheduleNext(now_ms);
        return false;
      }
      if (now_ms < _next_ping_at) return false;
      scheduleNext(now_ms);
      p = &_pings[SCHEDULED];
      if (!nextTarget(now_secs, p->idx, p->hash, p->hash_len)) return false;   // no one to ping
    } else {
      return false;
    }
    memcpy(hash, p->hash, p->hash_len);
    hash_len = p->hash_len;
    flags = p->hash_len == 4 ? 2 : p->hash_len - 1;   // the route's hash size: 1 << flags bytes
    do {
      tag = nextRandom();
    } while (tag == _pings[0].tag || tag == _pings[1].tag);   // the two pings' replies are told apart by tag
    p->tag = tag;
    p->state = PING_QUEUED;
    p->at = now_ms;
    return true;
  }

  // the TRACE with 'tag' from takePing() couldn't be made (packet pool empty: the turn is skipped)
  void notePingNotMade(uint32_t tag) {
    Ping* p = findPing(tag);
    if (p == nullptr) return;
    p->state = PING_IDLE;
    if (p == &_pings[MANUAL]) manualEnded("not sent, no packet free");
  }

  // From MyMesh::logTx(), each packet sent. True if it's one of our pings (MyMesh then keeps it out of DirectRetry).
  // The reply deadline is the neighbor's longest random relay wait (5 x airtime x 'delay_factor',
  // direct_tx_delay_factor, at least 1, as we don't know its own), the two airtimes, and NBR_PING_MARGIN, for both
  // kinds. Only a scheduled ping is counted: a 'ping <hash>' changes nothing stored.
  bool notePingSent(const mesh::Packet* pkt, uint32_t airtime_ms, float delay_factor, uint64_t now_ms) {
    Ping* p = ourPing(pkt);
    if (p == nullptr) return false;
    if (p->state == PING_QUEUED) {
      p->state = PING_SENT;
      p->at = now_ms;
      if (delay_factor < 1.0f) delay_factor = 1.0f;
      uint32_t wait = (uint32_t)(5 * airtime_ms * delay_factor) + 2 * airtime_ms + NBR_PING_MARGIN;
      p->deadline = now_ms + (wait < NBR_PING_MAX_WAIT ? wait : NBR_PING_MAX_WAIT);
      if (p == &_pings[SCHEDULED]) _entries[p->idx].ping_sent++;
    }
    return true;
  }

  // From MyMesh::logTxFail(): our ping couldn't be sent, so the turn is skipped (uncounted)
  void notePingSendFailed(const mesh::Packet* pkt) {
    Ping* p = ourPing(pkt);
    if (p == nullptr || p->state != PING_QUEUED) return;
    p->state = PING_IDLE;
    if (p == &_pings[MANUAL]) manualEnded("not sent, radio error");
  }

  // From MyMesh::onTraceRecv(): a TRACE that reached the end of its route ('rssi': the radio's, in dBm). Our ping's
  // reply has its tag, its route and one SNR (the neighbor's, for us). A scheduled ping's reply is counted, and a
  // second reply to it marks the entry shared. A 'ping <hash>' reply only makes its result.
  void noteTrace(const mesh::Packet* pkt, uint32_t tag, const uint8_t* path_snrs, const uint8_t* path_hashes,
                 uint8_t path_len, float rssi, uint64_t now_ms, uint32_t now_secs) {
    Ping* p = findPing(tag);
    if (p == nullptr || (p->state != PING_SENT && p->state != PING_REPLIED)) return;
    if (now_ms > p->deadline || pkt->path_len != 1) return;
    if (path_len != p->hash_len || memcmp(path_hashes, p->hash, path_len) != 0) return;
    int32_t snr = (int8_t)path_snrs[0];
    if (p == &_pings[MANUAL]) {
      p->state = PING_IDLE;   // a second reply isn't looked for
      char secs[12], theirs[12], ours[12], text[96];
      formatTenths((int32_t)((now_ms - p->at + 50) / 100), secs);
      formatTenths(quarterToTenths(snr), theirs);
      formatTenths(quarterToTenths(pkt->_snr), ours);
      sprintf(text, "reply in %ss; they hear us %s dB, we hear them %s dB %ld dBm", secs, theirs, ours,
              (long)roundDbm(rssi));
      manualEnded(text);
      return;
    }
    Entry& e = _entries[p->idx];
    if (p->state == PING_REPLIED) {
      e.flags |= SHARED;
      return;
    }
    p->state = PING_REPLIED;   // until the deadline, for a second reply
    e.ping_ok++;
    e.out_snr_sum += snr;
    e.ping_ok_secs = now_secs;
  }

  // 'ping <hash>' done: true once, with its result in 'dest' (NBR_REPLY_MAX + 1 bytes), for MyMesh to send
  bool takePingResult(char* dest) {
    if (_manual != MANUAL_DONE) return false;
    strcpy(dest, _manual_result);
    _manual = MANUAL_NONE;
    return true;
  }

  // CLI 'nbr ...' (after "nbr"):
  //   nbr                 the summary: neighbors heard, packets, no path and direct counts
  //   nbr <hash>          one neighbor (1-3 bytes hex; the first byte picks the entry)
  //   nbr show<p>         page p of NBR_PAGE_ENTRIES neighbors, most packets first, one per line
  //   nbr ping            the ping summary
  //   nbr ping<p>         page p of the neighbors pinged, most pings answered first
  //   nbr sum<p>          page p of every neighbor heard, short: "<hash> <packets> <ping %>", as many as fit
  //                       ('nbr sum': page 1)
  //   nbr clear           forgets every count
  //   nbr show            every neighbor, serial console only: handled by MyMesh (printAll())
  void handleCommand(const char* command, char* reply, uint32_t now_secs) {
    while (*command == ' ') command++;
    if (*command == 0) {
      formatSummary(reply, now_secs);
    } else if (strcmp(command, "clear") == 0) {
      clear(now_secs);
      strcpy(reply, "OK - nbr counts cleared");
    } else if (memcmp(command, "sum", 3) == 0) {
      int page = command[3] == 0 ? 1 : pageNumber(&command[3]);
      int pages = formatSum(page, reply);
      if (pages == 0) strcpy(reply, "Err - nbr: none heard");
      else if (page < 1 || page > pages) sprintf(reply, "Err - nbr: sum<1-%d>", pages);
    } else if (strcmp(command, "ping") == 0) {
      formatPingSummary(reply, now_secs);
    } else if (memcmp(command, "show", 4) == 0 || memcmp(command, "ping", 4) == 0) {
      bool pings = command[0] == 'p';
      int page = pageNumber(&command[4]);
      int pages = (countListed(pings) + NBR_PAGE_ENTRIES - 1) / NBR_PAGE_ENTRIES;
      if (pages == 0) strcpy(reply, pings ? "Err - nbr: none pinged" : "Err - nbr: none heard");
      else if (page < 1 || page > pages) sprintf(reply, "Err - nbr: %s<1-%d>", pings ? "ping" : "show", pages);
      else formatPage(pings, page, reply, now_secs);
    } else {
      uint8_t hash[3];
      int len = parseHash(command, hash, 3);
      if (len == 0) {
        strcpy(reply, "Err - use: nbr [<hash>|show<p>|sum<p>|ping[p]|clear]");
      } else {
        formatEntry(hash, len, reply, now_secs);
      }
    }
  }

  // CLI 'ping <hash>' (after "ping"): pings that neighbor now (1-4 bytes hex), or an error. No reply now (only
  // errors): the result comes later from takePingResult(). A hash shorter than 4 bytes that one full key in the stock
  // neighbor table starts with is pinged with that key's 4 bytes, so only that neighbor answers. Returns true if the
  // ping was taken: MyMesh keeps who asked, for the result.
  bool handlePing(const char* text, char* reply) {
    while (*text == ' ') text++;
    uint8_t hash[4];
    int len = parseHash(text, hash, 4);
    if (len == 0) {
      strcpy(reply, "Err - use: ping <hash> (1-4 bytes hex)");
      return false;
    }
    if (_manual != MANUAL_NONE) {
      strcpy(reply, "Err - ping: one is in progress");
      return false;
    }
    if (len < 4) {
      const uint8_t* keys[NBR_PING_KEYS];
      int n = keysOf(hash[0], keys, false);
      const uint8_t* match = nullptr;
      int matches = 0;
      for (int i = 0; i < n; i++) {
        if (memcmp(keys[i], hash, len) == 0) {
          match = keys[i];
          matches++;
        }
      }
      if (matches == 1) {
        memcpy(hash, match, 4);
        len = 4;
      }
    }
    if (len == 3) len = 2;   // a TRACE's route hashes are 1, 2 or 4 bytes: a 3-byte hash is pinged as its first 2
    if (_self != nullptr && memcmp(_self, hash, len) == 0) {   // checked on the hash that would be sent
      strcpy(reply, "Err - ping: that's our own hash");
      return false;
    }
    memcpy(_manual_hash, hash, len);
    _manual_len = (uint8_t)len;
    _manual = MANUAL_WAITING;
    reply[0] = 0;   // no reply now: the result is the reply
    return true;
  }

  // CLI: 'set nbr.* <value>' or 'get nbr.*' ('get nbr' lists them). Returns false if 'command' isn't one of these
  // (the shared CLI handles it).
  bool handleSetting(const char* command, char* reply) {
    if (memcmp(command, "set ", 4) == 0 && isOurs(&command[4])) {
      const char* err = set(&command[4], true);
      if (err != nullptr) {
        sprintf(reply, "Err - %s", err);
        return true;
      }
      strcpy(reply, save() ? "OK" : "Err - set, but saving failed");
      return true;
    }
    if (memcmp(command, "get ", 4) == 0) {
      const char* key = &command[4];
      while (*key == ' ') key++;
      if (strcmp(key, "nbr") == 0) {
        sprintf(reply, "> ping.interval=%d ping.max=%d", _ping_minutes, _ping_max);
        return true;
      }
      if (!isOurs(key)) return false;
      int n = sprintf(reply, "> ");
      if (formatValue(key, &reply[n]) < 0) strcpy(reply, "Err - unknown setting");
      return true;
    }
    return false;
  }

  // 'config show': every setting as a 'set' command
  void printSettings(Print& out) const {
    char line[48];
    for (const char* const* k = keys(); *k != nullptr; k++) {
      int n = sprintf(line, "set %s ", *k);
      formatValue(*k, &line[n]);
      out.print(line);
      out.print("\n");
    }
  }

  // 'nbr show': the summaries, then every neighbor heard (most packets first) in columns, then what the marks mean
  void printAll(Print& out, uint32_t now_secs) const {
    char line[NBR_REPLY_MAX + 1];
    formatSummary(line, now_secs);
    out.print(line);
    out.print("\n");
    formatPingSummary(line, now_secs);
    out.print(line);
    sprintf(line, "\n%-8s %9s %6s %6s %7s %11s %9s\n", "hash", "pkts", "snr", "rssi", "heard", "ping", "their snr");
    out.print(line);
    uint8_t order[NBR_ENTRIES];
    int count = sortEntries(order, false);
    bool shared = false, self = false;
    for (int k = 0; k < count; k++) {
      const Entry& e = _entries[order[k]];
      char hash[10], snr[16], rssi[16], age[12], ping[24], out_snr[16];
      formatHash(order[k], hash);
      formatSnr(e, snr, true);
      formatRssi(e, rssi, true);
      formatAge(e.last_secs, now_secs, age);
      if (e.ping_sent > 0) sprintf(ping, "%lu/%lu", (unsigned long)e.ping_ok, (unsigned long)e.ping_sent);
      else strcpy(ping, "-");
      formatOutSnr(e, out_snr, true);
      sprintf(line, "%-8s %9lu %6s %6s %7s %11s %9s\n", hash, (unsigned long)e.count, snr, rssi, age, ping, out_snr);
      out.print(line);
      if (e.flags & SHARED) shared = true;
      if (isSelf(order[k])) self = true;
    }
    if (count == 0) out.print("(none)\n");
    if (shared) out.print("* shared: 2 or more neighbors have this first byte\n");
    if (self) out.print("= our first byte: another node shares our hash\n");
  }

private:
  bool isSelf(int idx) const { return _self != nullptr && _self[0] == idx; }

  // the 'ping <hash>' in flight ended: "ping <hash>: <text>" for takePingResult()
  void manualEnded(const char* text) {
    if (_manual != MANUAL_ACTIVE) return;
    char hex[10];
    mesh::Utils::toHex(hex, _manual_hash, _manual_len);
    snprintf(_manual_result, sizeof(_manual_result), "ping %s: %s", hex, text);
    _manual = MANUAL_DONE;
  }

  // an RSSI rounded to whole dBm
  static int32_t roundDbm(float rssi) { return (int32_t)(rssi < 0 ? rssi - 0.5f : rssi + 0.5f); }

  // the pings answered, as a rounded percentage of those sent (at least 1)
  static unsigned pingPercent(const Entry& e) {
    return (unsigned)(((uint64_t)e.ping_ok * 100 + e.ping_sent / 2) / e.ping_sent);
  }

  // an SNR x 4 as tenths of a dB, rounded
  static int32_t quarterToTenths(int32_t q) {
    int32_t t = q * 10;
    return t < 0 ? (t - 2) / 4 : (t + 2) / 4;
  }

  // the ping in flight with 'tag', or nullptr
  Ping* findPing(uint32_t tag) {
    for (int i = 0; i < 2; i++) {
      if (_pings[i].state != PING_IDLE && _pings[i].tag == tag) return &_pings[i];
    }
    return nullptr;
  }

  // the ping in flight that 'pkt' is, as we send it (a TRACE with no SNRs yet), or nullptr
  Ping* ourPing(const mesh::Packet* pkt) {
    if (pkt->getPayloadType() != PAYLOAD_TYPE_TRACE || pkt->path_len != 0 || pkt->payload_len < 4) return nullptr;
    uint32_t tag;
    memcpy(&tag, pkt->payload, 4);
    return findPing(tag);
  }

  uint32_t nextRandom() {
    _rnd ^= _rnd << 13;
    _rnd ^= _rnd >> 17;
    _rnd ^= _rnd << 5;
    return _rnd;
  }

  // the next ping one interval from now, +-20%: repeaters that boot together don't ping in step
  void scheduleNext(uint64_t now_ms) {
    uint32_t interval = (uint32_t)_ping_minutes * 60000;
    _next_ping_at = now_ms + interval - interval / 5 + (uint64_t)(nextRandom() % 1000) * (interval / 5 * 2) / 1000;
  }

  // an entry pinged: heard within NBR_PING_HEARD_SECS
  bool isPingable(int idx, uint32_t now_secs) const {
    return isHeardLately(idx, now_secs) && _entries[idx].ping_sent < _ping_max;
  }

  // heard within NBR_PING_HEARD_SECS: pinged until it has had nbr.ping.max pings
  bool isHeardLately(int idx, uint32_t now_secs) const {
    const Entry& e = _entries[idx];
    return e.count > 0 && now_secs - e.last_secs <= NBR_PING_HEARD_SECS;
  }

  // entry 'idx''s full keys from the stock neighbor table, ours left out. Two or more mark it shared, if 'mark'.
  int keysOf(int idx, const uint8_t* keys[], bool mark = true) {
    if (_lookup == nullptr) return 0;
    const uint8_t* found[NBR_PING_KEYS + 1];
    int n = _lookup(_lookup_ctx, (uint8_t)idx, found, NBR_PING_KEYS + 1);
    int k = 0;
    for (int i = 0; i < n && k < NBR_PING_KEYS; i++) {
      if (_self != nullptr && memcmp(found[i], _self, 4) == 0) continue;
      keys[k++] = found[i];
    }
    if (k >= 2 && mark) _entries[idx].flags |= SHARED;
    return k;
  }

  // the next ping target, round-robin: entry 'idx' and the route hash. False if there's none.
  bool nextTarget(uint32_t now_secs, uint8_t& idx, uint8_t* hash, uint8_t& hash_len) {
    for (int step = 0; step <= NBR_ENTRIES; step++) {
      int i = _cursor;
      if (isPingable(i, now_secs)) {
        const uint8_t* keys[NBR_PING_KEYS];
        int n = keysOf(i, keys);
        if (n > 0 && _cursor_key < n) {   // a full key: 4-byte hash
          idx = (uint8_t)i;
          memcpy(hash, keys[_cursor_key], 4);
          hash_len = 4;
          if (++_cursor_key >= n) advanceCursor();
          return true;
        }
        if (n == 0 && _cursor_key == 0 && !isSelf(i)) {   // no full key: the entry's own hash, 2 bytes if known
          idx = (uint8_t)i;                                // and not shared (then every node with the byte)
          hash[0] = (uint8_t)i;
          hash_len = 1;
          if ((_entries[i].flags & EXT_LEN_MASK) > 0 && (_entries[i].flags & SHARED) == 0) {
            hash[1] = _entries[i].hash_ext[0];
            hash_len = 2;
          }
          advanceCursor();
          return true;
        }
      }
      advanceCursor();
    }
    return false;
  }

  void advanceCursor() {
    _cursor = (_cursor + 1) % NBR_ENTRIES;
    _cursor_key = 0;
  }

  // ping targets now: a full key each, or the entry itself with none. 'done': the targets of entries heard lately
  // that have had nbr.ping.max pings, so aren't pinged.
  int countTargets(uint32_t now_secs, int& done) const {
    NeighborTracking* self = const_cast<NeighborTracking*>(this);   // keysOf() may mark an entry shared
    int n = 0;
    done = 0;
    for (int i = 0; i < NBR_ENTRIES; i++) {
      if (!isHeardLately(i, now_secs)) continue;
      const uint8_t* keys[NBR_PING_KEYS];
      int k = self->keysOf(i, keys);
      if (k == 0 && !isSelf(i)) k = 1;
      if (isPingable(i, now_secs)) n += k;
      else done += k;
    }
    return n;
  }

  // entries on the 'show' list (heard), or the 'ping' list (pinged)
  bool isListed(int idx, bool pings) const {
    return pings ? _entries[idx].ping_sent > 0 : _entries[idx].count > 0;
  }

  int countListed(bool pings) const {
    int n = 0;
    for (int i = 0; i < NBR_ENTRIES; i++) if (isListed(i, pings)) n++;
    return n;
  }

  // the indexes of the entries listed, most packets first, or for 'pings' most pings answered first (ties: lower
  // hash first). Returns how many.
  int sortEntries(uint8_t* order, bool pings) const {
    int n = 0;
    for (int i = 0; i < NBR_ENTRIES; i++) {
      if (!isListed(i, pings)) continue;
      uint32_t key = pings ? _entries[i].ping_ok : _entries[i].count;
      int k = n++;
      while (k > 0 && (pings ? _entries[order[k - 1]].ping_ok : _entries[order[k - 1]].count) < key) {   // stable
        order[k] = order[k - 1];
        k--;
      }
      order[k] = (uint8_t)i;
    }
    return n;
  }

  // "nbr: 14 heard (2 shared), 18234 pkts in 3d4h; no path 2210, direct 5120"
  void formatSummary(char* reply, uint32_t now_secs) const {
    int heard = 0, shared = 0;
    uint32_t pkts = 0;
    for (int i = 0; i < NBR_ENTRIES; i++) {
      if (_entries[i].count == 0) continue;
      heard++;
      if (_entries[i].flags & SHARED) shared++;
      pkts += _entries[i].count;
    }
    char span[16];
    formatSpan(now_secs > _since_secs ? now_secs - _since_secs : 0, span);
    snprintf(reply, NBR_REPLY_MAX + 1, "nbr: %d heard (%d shared), %lu pkts in %s; no path %lu, direct %lu", heard,
             shared, (unsigned long)pkts, span, (unsigned long)_no_path, (unsigned long)_direct);
  }

  // "nbr ping: every 5m, 18 targets (3 done), cycle 1h30m; 412/430 ok" ("(n done)": targets that have had
  // nbr.ping.max pings, left out of the cycle; shown if any), or "nbr ping: off; 412/430 ok"
  void formatPingSummary(char* reply, uint32_t now_secs) const {
    uint32_t ok = 0, sent = 0;
    for (int i = 0; i < NBR_ENTRIES; i++) {
      ok += _entries[i].ping_ok;
      sent += _entries[i].ping_sent;
    }
    if (_ping_minutes == 0) {
      snprintf(reply, NBR_REPLY_MAX + 1, "nbr ping: off; %lu/%lu ok", (unsigned long)ok, (unsigned long)sent);
      return;
    }
    int done;
    int targets = countTargets(now_secs, done);
    char cycle[16], done_text[16] = "";
    formatSpan((uint32_t)targets * _ping_minutes * 60, cycle);
    if (done > 0) sprintf(done_text, " (%d done)", done);
    snprintf(reply, NBR_REPLY_MAX + 1, "nbr ping: every %dm, max %d, %d targets%s, cycle %s; %lu/%lu ok",
             _ping_minutes, _ping_max, targets, done_text, cycle, (unsigned long)ok, (unsigned long)sent);
  }

  // 'nbr <hash>': "A7: 5120 pkts, snr 6.2, rssi -87, heard 42s ago" (" (seen as A73C)" if a longer hash was seen
  // and it isn't shared, " (shared)", " (our byte)"); a shared entry's averages are "mixed snr", "their mixed snr"
  // then "ping 94/96 ok, their snr 5.1, last 3m ago" if pinged
  void formatEntry(const uint8_t* hash, int len, char* reply, uint32_t now_secs) const {
    const Entry& e = _entries[hash[0]];
    char want[8];
    mesh::Utils::toHex(want, hash, len);
    uint8_t kept = (e.flags & SHARED) ? 0 : (e.flags & EXT_LEN_MASK);   // a shared entry: any hash with its byte
    int both = kept < len - 1 ? kept : len - 1;
    if (e.count == 0 || (both > 0 && memcmp(e.hash_ext, &hash[1], both) != 0)) {
      sprintf(reply, "Err - nbr: %s not heard", want);
      return;
    }
    char hex[10], snr[16], rssi[16], age[12], seen[24] = "";
    formatHash(hash[0], hex);
    formatSnr(e, snr);
    formatRssi(e, rssi);
    formatAge(e.last_secs, now_secs, age);
    if (kept > 0) {   // not shared, and a longer hash was seen
      uint8_t bytes[3] = { hash[0], e.hash_ext[0], e.hash_ext[1] };
      strcpy(seen, " (seen as ");
      mesh::Utils::toHex(&seen[strlen(seen)], bytes, 1 + kept);
      strcat(seen, ")");
    }
    const char* mixed = (e.flags & SHARED) ? "mixed " : "";   // the averages of two or more nodes
    int n = snprintf(reply, NBR_REPLY_MAX + 1, "%s: %lu pkts, %ssnr %s, rssi %s, heard %s ago%s%s%s", hex,
                     (unsigned long)e.count, mixed, snr, rssi, age, seen, (e.flags & SHARED) ? " (shared)" : "",
                     isSelf(hash[0]) ? " (our byte)" : "");
    if (e.ping_sent == 0 || n >= NBR_REPLY_MAX) return;
    char out_snr[16], ok_age[12];
    formatOutSnr(e, out_snr);
    if (e.ping_ok > 0) formatAge(e.ping_ok_secs, now_secs, ok_age);
    snprintf(&reply[n], NBR_REPLY_MAX + 1 - n, "\nping %lu/%lu ok, their %ssnr %s, last %s%s",
             (unsigned long)e.ping_ok, (unsigned long)e.ping_sent, mixed, out_snr, e.ping_ok > 0 ? ok_age : "never",
             e.ping_ok > 0 ? " ago" : "");
  }

  // 'nbr show<p>': "A7 5120 6.2 -87 42s" for each neighbor on the page
  // 'nbr ping<p>': "A7 94/96 (98%) 5.1 3m" (replies/sent, their SNR for us, last reply) for each one pinged
  // No header, one line each, then "..." if there are more pages.
  // A shared entry's SNR and RSSI are "-" (mixed: 'nbr <hash>' has them).
  void formatPage(bool pings, int page, char* reply, uint32_t now_secs) const {
    uint8_t order[NBR_ENTRIES];
    int count = sortEntries(order, pings);
    int n = 0;
    reply[0] = 0;
    int first = (page - 1) * NBR_PAGE_ENTRIES;
    for (int k = first; k < first + NBR_PAGE_ENTRIES && k < count; k++) {
      const Entry& e = _entries[order[k]];
      char hash[10], a[16], b[16], age[12], line[64];
      formatHash(order[k], hash);
      int len;
      if (pings) {
        formatOutSnr(e, a, true);
        if (e.ping_ok > 0) formatAge(e.ping_ok_secs, now_secs, age);
        else strcpy(age, "-");
        len = snprintf(line, sizeof(line), "%s%s %lu/%lu (%u%%) %s %s", n > 0 ? "\n" : "", hash,
                       (unsigned long)e.ping_ok, (unsigned long)e.ping_sent, pingPercent(e), a, age);   // sent > 0
      } else {
        formatSnr(e, a, true);
        formatRssi(e, b, true);
        formatAge(e.last_secs, now_secs, age);
        len = snprintf(line, sizeof(line), "%s%s %lu %s %s %s", n > 0 ? "\n" : "", hash, (unsigned long)e.count, a,
                       b, age);
      }
      if (n + len > NBR_REPLY_MAX - 4) {   // doesn't fit (only with extreme values): keep room for "\n..."
        strcpy(&reply[n], n > 0 ? "\n..." : "...");
        return;
      }
      strcpy(&reply[n], line);
      n += len;
    }
    if (first + NBR_PAGE_ENTRIES < count) strcpy(&reply[n], "\n...");   // more on the next page
  }

  // 'nbr sum<p>': a line per neighbor heard, most packets first: "A7 5120 98" (hash, packets, pings answered %, or
  // "-" if never pinged; left out of every line if no neighbor has been pinged). Each page holds as many as fit, then
  // "..." if there are more; no header. Writes page 'page' in 'reply' if there is one. Returns the number of pages
  // (0: none heard).
  int formatSum(int page, char* reply) const {
    uint8_t order[NBR_ENTRIES];
    int count = sortEntries(order, false);
    bool pinged = countListed(true) > 0;
    int pages = 0;
    int k = 0;
    while (k < count) {
      pages++;
      int n = 0;
      while (k < count) {
        const Entry& e = _entries[order[k]];
        char hash[10], pct[8], line[40];
        formatHash(order[k], hash);
        if (!pinged) {
          pct[0] = 0;
        } else if (e.ping_sent > 0) {
          sprintf(pct, " %u", pingPercent(e));
        } else {
          strcpy(pct, " -");
        }
        int len = sprintf(line, "%s%s %lu%s", n > 0 ? "\n" : "", hash, (unsigned long)e.count, pct);
        if (n > 0 && n + len > NBR_REPLY_MAX - 4) break;   // the page is full (keep room for "\n...")
        if (pages == page) strcpy(&reply[n], line);
        n += len;
        k++;
      }
      if (pages == page && k < count) strcpy(&reply[n], "\n...");
    }
    return pages;
  }

  // the entry's first byte as hex (what its counts are kept by), then "*" if shared and "=" if it's ours
  void formatHash(int idx, char* dest) const {
    uint8_t first = (uint8_t)idx;
    mesh::Utils::toHex(dest, &first, 1);
    if (_entries[idx].flags & SHARED) strcat(dest, "*");
    if (isSelf(idx)) strcat(dest, "=");
  }

  // 'num' / 'den' rounded to nearest (halves away from 0). 'den' > 0.
  static int32_t divRound(int64_t num, int64_t den) {
    return (int32_t)(num >= 0 ? (num + den / 2) / den : -((-num + den / 2) / den));
  }

  // a value x 10 as "<n>.<d>" (no %f: not every platform's printf has it)
  static int formatTenths(int32_t v10, char* dest) {
    int32_t a = v10 < 0 ? -v10 : v10;
    return sprintf(dest, "%s%ld.%ld", v10 < 0 ? "-" : "", (long)(a / 10), (long)(a % 10));
  }

  // "6.2": an SNR average (dB) from the sum of 'count' readings of SNR x 4
  static void formatSnrSum(int32_t sum, uint32_t count, char* dest) {
    formatTenths(divRound((int64_t)sum * 10, (int64_t)count * 4), dest);
  }

  // The averages below. 'list': for a list line, where a shared entry's (mixed) averages are "-".
  static bool isMixed(const Entry& e, bool list) { return list && (e.flags & SHARED); }

  static void formatSnr(const Entry& e, char* dest, bool list = false) {
    if (isMixed(e, list)) strcpy(dest, "-");
    else formatSnrSum(e.snr_sum, e.count, dest);
  }

  // the SNR the neighbor heard our pings at, or "-" if none answered
  static void formatOutSnr(const Entry& e, char* dest, bool list = false) {
    if (e.ping_ok == 0 || isMixed(e, list)) strcpy(dest, "-");
    else formatSnrSum(e.out_snr_sum, e.ping_ok, dest);
  }

  // "-87": the RSSI average (whole dBm, as the radio reports it)
  static void formatRssi(const Entry& e, char* dest, bool list = false) {
    if (isMixed(e, list)) strcpy(dest, "-");
    else sprintf(dest, "%ld", (long)divRound(e.rssi_sum, e.count));
  }

  // how long ago: "<n>s", "<n>m", "<n>h" or "<n>d"
  static void formatAge(uint32_t secs, uint32_t now_secs, char* dest) {
    uint32_t age = now_secs > secs ? now_secs - secs : 0;
    if (age < 120) sprintf(dest, "%lus", (unsigned long)age);
    else if (age < 2 * 3600) sprintf(dest, "%lum", (unsigned long)(age / 60));
    else if (age < 2 * 86400) sprintf(dest, "%luh", (unsigned long)(age / 3600));
    else sprintf(dest, "%lud", (unsigned long)(age / 86400));
  }

  // a time span: "3d4h", "5h12m" or "7m"
  static void formatSpan(uint32_t secs, char* dest) {
    if (secs >= 86400) sprintf(dest, "%lud%luh", (unsigned long)(secs / 86400), (unsigned long)(secs % 86400 / 3600));
    else if (secs >= 3600) sprintf(dest, "%luh%lum", (unsigned long)(secs / 3600), (unsigned long)(secs % 3600 / 60));
    else sprintf(dest, "%lum", (unsigned long)(secs / 60));
  }

  // the page number after "show" / "ping", or 0
  static int pageNumber(const char* p) {
    if (*p < '1' || *p > '9') return 0;
    int page = 0;
    while (*p >= '0' && *p <= '9' && page <= NBR_PAGES) page = page * 10 + (*p++ - '0');
    if (*p != 0 || page > NBR_PAGES) return 0;
    return page;
  }

  // 1 to 'max' bytes of hex into 'hash'. Returns the bytes, or 0 if it isn't one.
  static int parseHash(const char* text, uint8_t* hash, int max) {
    int len = strlen(text);
    if (len < 2 || len > max * 2 || (len & 1) != 0) return 0;
    for (int i = 0; i < len; i++) if (!mesh::Utils::isHexChar(text[i])) return 0;   // fromHex() doesn't check
    if (!mesh::Utils::fromHex(hash, len / 2, text)) return 0;
    return len / 2;
  }

  // the setting keys, in NBR_FILE order
  static const char* const* keys() {
    static const char* const k[] = { "nbr.ping.interval", "nbr.ping.max", nullptr };
    return k;
  }

  // true if 'config' starts with "nbr."
  static bool isOurs(const char* config) {
    while (*config == ' ') config++;
    return memcmp(config, "nbr.", 4) == 0;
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

    int n = 0;
    for (const char* p = value; *p; p++) {
      if (*p < '0' || *p > '9' || n > 1000) return "bad value";
      n = n * 10 + (*p - '0');
    }
    if (key_len == 17 && memcmp(config, "nbr.ping.interval", 17) == 0) {
      if (n > NBR_MAX_PING_MINUTES) return "value out of range";
      _ping_minutes = n;
      _next_ping_at = 0;   // rescheduled from now
      return nullptr;
    }
    // nbr.ping.max lower: entries at or over it are done now (their counts kept); higher: they're pinged again
    if (key_len == 12 && memcmp(config, "nbr.ping.max", 12) == 0) {
      if (n < 1 || n > NBR_PING_MAX) return "value out of range";
      _ping_max = n;
      return nullptr;
    }
    return "unknown setting";
  }

  // Writes the value of setting 'key' at dest. Returns the length, or -1 if it's not a setting.
  int formatValue(const char* key, char* dest) const {
    if (strcmp(key, "nbr.ping.interval") == 0) return sprintf(dest, "%d", _ping_minutes);
    if (strcmp(key, "nbr.ping.max") == 0) return sprintf(dest, "%d", _ping_max);
    return -1;
  }

  // Saves every setting to NBR_FILE, as 'set' lines. False if it failed.
  bool save() {
    if (_fs == nullptr) return false;
    File file = tableFileOpenWrite(_fs, NBR_FILE);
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
};

