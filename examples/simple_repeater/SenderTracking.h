#pragma once

#include <stdint.h>
#include <string.h>

// Per-sender allowances (firewall tl:sendtrk with lb / lr). Every sendtrk rule has its own clock for each sender, so
// rules (eg. hop bands) never share or double count an allowance. The sender is:
//   adverts, anon requests:    4 middle bytes of the public key
//   req, resp, txt, path:      the 1-byte source hash and the first real repeater's hash (1-3 bytes, 0 if heard
//                              straight from the sender), so one clock per sender whatever the destination
// A rule without pt shares a sender's clock between the packet types it sees. An allowed packet pushes its clock
// forward limit_recovery, and it may not get more than limit_burst x limit_recovery ahead of now. When full, a new
// record replaces the one with the least time left in the whole table. RAM only.
//
// The records are one pool (three arrays) that never move, with two indexes over it:
//   buckets:          a sender's records are found by hashing its id (with a random seed, set at boot, so ids can't be
//                     chosen to fill one bucket) to one of SENDER_TRACKING_BUCKETS chains through the pool
//   tournament tree:  each node holds the record with less time left of its two children (free records count as
//                     the least of all), so the root is always the record a new sender takes. A record that changes
//                     updates only its path to the root.

#ifndef SENDER_TRACKING_SIZE
  #if defined(STM32_PLATFORM)
    #define SENDER_TRACKING_SIZE      512      // ~5.3 KB, STM32WL only has 64 KB RAM
  #else
    #define SENDER_TRACKING_SIZE      2048     // ~21 KB
  #endif
#endif
#ifndef SENDER_TRACKING_BUCKETS
  #if defined(STM32_PLATFORM)
    #define SENDER_TRACKING_BUCKETS   64       // ~8 records per bucket when full
  #else
    #define SENDER_TRACKING_BUCKETS   256      // ~8 records per bucket when full
  #endif
#endif

#define SENDER_TRACKING_MAX_RULES       32     // rule slots a record can hold (5 bits in its link)

// Longest allowance, limit_burst x limit_recovery, in minutes (~22 days). Under half the 16-bit clock range by more
// than SENDER_TRACKING_RECOVER_MINUTES, so any two clocks compare correctly across the wrap (the tree compares them).
#define SENDER_TRACKING_MAX_WINDOW      32640

// How often add() moves clocks that are behind now up to now, in minutes (see recoverAll())
#define SENDER_TRACKING_RECOVER_MINUTES 60

// The made-up senders autofill() adds for a rule: by the rule's packet type
#define SENDER_FILL_KEY   0   // adverts, anon requests: key ids
#define SENDER_FILL_HASH  1   // req, resp, txt, path: hash ids
#define SENDER_FILL_MIX   2   // no pt: 2 key ids for every hash id

static_assert(SENDER_TRACKING_SIZE >= 2 && SENDER_TRACKING_SIZE <= 2048, "record numbers are kept in 11 bits");
static_assert((SENDER_TRACKING_BUCKETS & (SENDER_TRACKING_BUCKETS - 1)) == 0 && SENDER_TRACKING_BUCKETS <= 65536,
              "the bucket count must be a power of two");
static_assert(SENDER_TRACKING_MAX_WINDOW + 2 * SENDER_TRACKING_RECOVER_MINUTES < 32768,
              "clocks must stay within half the 16-bit range of each other");

class SenderTracking {
  // the record pool: record i is _ids[i], _clocks[i], _links[i], in use if bit i of _used is set
  uint32_t _ids[SENDER_TRACKING_SIZE];              // sender: 4 middle public key bytes (adverts, anon
                                                    // requests), or the source hash and the first repeater's
                                                    // hash (1-3 bytes, unused bytes 0)
  uint16_t _clocks[SENDER_TRACKING_SIZE];           // repeater uptime in minutes when the allowance is full
                                                    // again: now, or ahead of now while recovering
  uint16_t _links[SENDER_TRACKING_SIZE];            // bits 0-10: the next record in its bucket (itself: the last),
                                                    // bits 11-15: the firewall rule slot owning this clock
  uint32_t _used[(SENDER_TRACKING_SIZE + 31) / 32]; // bit per record: in use

  // index 1: bucket chains, by sender id
  uint16_t _heads[SENDER_TRACKING_BUCKETS];         // first record of each bucket, SENDER_TRACKING_NONE = empty
  uint32_t _seed;                                   // mixed into the bucket hash, set at boot (setSeed())

  // index 2: tournament tree. Node n's children are 2n+1 and 2n+2; nodes SENDER_TRACKING_SIZE-1 and up are the
  // records (record i is node SENDER_TRACKING_SIZE-1+i), so only the internal nodes are stored.
  uint16_t _tree[SENDER_TRACKING_SIZE - 1];         // per internal node: the record with the least time left below

  int _count;              // records in use (0..SENDER_TRACKING_SIZE)
  uint32_t _last_recover;  // uptime minutes of the last recoverAll()
  uint32_t _replaced;      // records replaced while their limits were still in effect (table full), since clear()

  static const uint16_t SENDER_TRACKING_NONE = 0xFFFF;

public:
  SenderTracking(): _seed(0), _count(0), _last_recover(0), _replaced(0) { clear(); }

  // At boot, before any packet: a random seed for the bucket hash. Records already kept are forgotten.
  void setSeed(uint32_t seed) {
    _seed = seed;
    clear();
  }

  // sender id: 4 middle bytes of the public key (resists vanity-key grinding of the first bytes)
  static uint32_t keyIdOf(const uint8_t* pub_key) {
    return ((uint32_t)pub_key[8]  << 24) | ((uint32_t)pub_key[14] << 16) |
           ((uint32_t)pub_key[20] <<  8) |  (uint32_t)pub_key[26];
  }

  // sender id: the source hash, then the first repeater's hash (1-3 bytes, unused bytes 0; 0 if no repeater yet).
  // Dummy 3-byte 000000 hashes at the start of the path (see FirewallTable::realHopCount()) are skipped.
  static uint32_t hashIdOf(uint8_t src_hash, const mesh::Packet* packet) {
    uint32_t id = (uint32_t)src_hash << 24;
    uint8_t size = packet->getPathHashSize();
    uint8_t count = packet->getPathHashCount();
    for (uint8_t h = 0; h < count; h++) {
      const uint8_t* hash = &packet->path[h * size];
      if (size == 3 && hash[0] == 0 && hash[1] == 0 && hash[2] == 0) continue;   // dummy
      for (uint8_t i = 0; i < size && i < 3; i++) id |= (uint32_t)hash[i] << (16 - 8 * i);
      break;
    }
    return id;
  }

  // The sender as the firewall log shows it: adverts and anon requests the first 4 public key bytes (how nodes are
  // known, unlike the middle bytes keyIdOf() tracks), req / resp / txt / path the same id as hashIdOf(). 0 for
  // other packet types.
  static uint32_t logKeyOf(const mesh::Packet* packet) {
    uint8_t type = packet->getPayloadType();
    const uint8_t* key = nullptr;
    if (type == PAYLOAD_TYPE_ADVERT && packet->payload_len >= PUB_KEY_SIZE) {
      key = packet->payload;
    } else if (type == PAYLOAD_TYPE_ANON_REQ && packet->payload_len >= PATH_HASH_SIZE + PUB_KEY_SIZE) {
      key = &packet->payload[PATH_HASH_SIZE];
    } else if ((type == PAYLOAD_TYPE_REQ || type == PAYLOAD_TYPE_RESPONSE || type == PAYLOAD_TYPE_TXT_MSG
                || type == PAYLOAD_TYPE_PATH) && packet->payload_len >= 2 * PATH_HASH_SIZE) {
      return hashIdOf(packet->payload[PATH_HASH_SIZE], packet);
    }
    if (key == nullptr) return 0;
    return ((uint32_t)key[0] << 24) | ((uint32_t)key[1] << 16) | ((uint32_t)key[2] << 8) | (uint32_t)key[3];
  }

  // Firewall check (tl:sendtrk) for rule slot 'rule': true if the packet is over its sender's allowance of
  // 'limit_burst', then 1 per 'limit_recovery' seconds (rounded up to whole minutes). Within it: the packet is
  // counted, false. Adverts: the signed public key. Anon requests: the public key after the dest hash (can't be
  // verified). req / resp / txt / path: the source hash and first repeater hash (can't be verified). Other packet
  // types, a payload too short, or a rule slot past SENDER_TRACKING_MAX_RULES: false (not handled). Expects Packet.h
  // to be included first, as MyMesh.h does.
  bool isOverLimit(const mesh::Packet* packet, int rule, uint64_t uptime_millis, uint32_t limit_recovery,
                   uint8_t limit_burst) {
    if (rule < 0 || rule >= SENDER_TRACKING_MAX_RULES) return false;
    uint8_t type = packet->getPayloadType();
    uint32_t id;
    if (type == PAYLOAD_TYPE_ADVERT) {
      if (packet->payload_len < PUB_KEY_SIZE) return false;
      id = keyIdOf(packet->payload);
    } else if (type == PAYLOAD_TYPE_ANON_REQ) {
      if (packet->payload_len < PATH_HASH_SIZE + PUB_KEY_SIZE) return false;
      id = keyIdOf(&packet->payload[PATH_HASH_SIZE]);
    } else if (type == PAYLOAD_TYPE_REQ || type == PAYLOAD_TYPE_RESPONSE || type == PAYLOAD_TYPE_TXT_MSG
               || type == PAYLOAD_TYPE_PATH) {
      if (packet->payload_len < 2 * PATH_HASH_SIZE) return false;
      id = hashIdOf(packet->payload[PATH_HASH_SIZE], packet);
    } else {
      return false;   // not a packet type this table handles
    }
    uint32_t minutes = (limit_recovery + 59) / 60;   // senders are tracked in whole minutes
    if (minutes > 0xFFFF) minutes = 0xFFFF;
    return !add(id, (uint8_t)rule, uptime_millis, (uint16_t)minutes, limit_burst);
  }

  // For 'fw senders', before getRecord(): moves clocks that are behind now up to now, so a clock left untouched for
  // longer than the 16-bit range (no sendtrk packets for ~22 days) doesn't look ahead again
  void recover(uint64_t uptime_millis) { recoverAll((uint32_t)(uptime_millis / 60000)); }

  // For 'fw senders': records in use, and record 'i' (0..SENDER_TRACKING_SIZE-1): false if it isn't in use, else its
  // rule slot and minutes its clock is ahead of now (0: fully recovered, no limit in effect).
  int getCount() const { return _count; }
  bool getRecord(int i, uint64_t uptime_millis, int& rule, int& ahead_minutes) const {
    if (i < 0 || i >= SENDER_TRACKING_SIZE || !isUsed(i)) return false;
    rule = ruleOf(i);
    ahead_minutes = timeLeft(i, (uint16_t)(uptime_millis / 60000));
    return true;
  }

  // For 'fw senders': records replaced while their limits were still in effect (the table was full), since clear()
  uint32_t getReplaced() const { return _replaced; }

  // forgets every clock and starts the replaced count over (the rules were replaced, or 'fw senders clear')
  void clear() {
    memset(_used, 0, sizeof(_used));
    for (int b = 0; b < SENDER_TRACKING_BUCKETS; b++) _heads[b] = SENDER_TRACKING_NONE;
    _count = 0;
    _replaced = 0;
    rebuildTree();
  }

  // For testing ('fw senders autofill'): adds up to 'n' made-up senders to free records, never replacing one, a rule
  // at a time in turn: 'rule_count' rules, rule k is slot 'slots[k]', SENDER_FILL_* 'kinds[k]' and a window (lb x lr)
  // of 'windows[k]' minutes. Each gets a random id of its kind and is active: a random 1..window minutes ahead of now,
  // so some are maxed. A made-up id a rule already tracks is skipped. 'seed' starts the random numbers. Returns the
  // records added.
  int autofill(int n, int rule_count, const uint8_t* slots, const uint8_t* kinds, const uint16_t* windows,
               uint64_t uptime_millis, uint32_t seed) {
    if (rule_count <= 0) return 0;
    uint16_t now = (uint16_t)(uptime_millis / 60000);
    uint32_t rnd = seed | 1;
    int added = 0, k = 0, next = 0, tries = 0;
    while (added < n && _count < SENDER_TRACKING_SIZE && tries < 4 * SENDER_TRACKING_SIZE) {
      tries++;
      uint8_t rule = slots[k];
      uint32_t id = fillId(kinds[k], added, rnd);
      uint16_t bucket = bucketOf(id);
      if (find(id, rule, bucket) >= 0) continue;   // already tracked: another id
      while (isUsed(next)) next++;   // the next free record (there is one: _count < SENDER_TRACKING_SIZE)
      setUsed(next, true);
      _count++;
      _ids[next] = id;
      _clocks[next] = (uint16_t)(now + 1 + nextRandom(rnd) % windows[k]);
      link(next, bucket, rule);
      added++;
      k = (k + 1) % rule_count;
    }
    rebuildTree();
    return added;
  }

  // forgets rule slot 'rule's clocks (the rule was replaced or removed)
  void forgetRule(int rule) {
    bool any = false;
    for (int i = 0; i < SENDER_TRACKING_SIZE; i++) {
      if (!isUsed(i) || ruleOf(i) != rule) continue;
      unlink(i);
      setUsed(i, false);
      _count--;
      any = true;
    }
    if (any) rebuildTree();
  }

  // moves the clocks of rule slots first..last to slot + delta (the rules moved, 'fw insert' / 'fw collapse').
  // Only the rule bits change: the bucket (by sender id) and the tree (by clock) stay the same.
  void moveRules(int first, int last, int delta) {
    for (int i = 0; i < SENDER_TRACKING_SIZE; i++) {
      if (!isUsed(i)) continue;
      int rule = ruleOf(i);
      if (rule >= first && rule <= last) setRule(i, rule + delta);
    }
  }

private:
  // xorshift32: the next random number from 'state' (never 0)
  static uint32_t nextRandom(uint32_t& state) {
    state ^= state << 13;
    state ^= state >> 17;
    state ^= state << 5;
    return state;
  }

  // a made-up sender id of SENDER_FILL_* 'kind' (the 'count'th made so far, for SENDER_FILL_MIX): a random key id,
  // or a random source hash and a random first repeater hash of 1-3 bytes (never 0, so never "no repeater")
  static uint32_t fillId(uint8_t kind, int count, uint32_t& rnd) {
    if (kind == SENDER_FILL_KEY || (kind == SENDER_FILL_MIX && count % 3 != 2)) return nextRandom(rnd);
    uint32_t r = nextRandom(rnd);
    int size = 1 + (int)(nextRandom(rnd) % 3);
    uint32_t repeater = (r & 0x00FFFFFF) & ~(0x00FFFFFFu >> (8 * size));   // keep 'size' bytes from the top
    if (repeater == 0) repeater = 0x00800000;
    return (r & 0xFF000000) | repeater;
  }

  // Records a packet for clock (id, rule slot). Returns true if it's within the allowance (the clock moves
  // forward), false if it's over (nothing changes). limit_burst 0: false.
  // 'uptime_millis' must be 64-bit (32-bit millis() wraps after ~49.7 days).
  bool add(uint32_t id, uint8_t rule, uint64_t uptime_millis, uint16_t limit_recovery_minutes, uint8_t limit_burst) {
    if (limit_burst == 0) return false;   // nothing allowed: don't add the sender
    uint32_t window = (uint32_t)limit_burst * limit_recovery_minutes;
    if (limit_recovery_minutes == 0 || window > SENDER_TRACKING_MAX_WINDOW) return false;

    uint32_t now_minutes = (uint32_t)(uptime_millis / 60000);
    if (now_minutes - _last_recover >= SENDER_TRACKING_RECOVER_MINUTES) recoverAll(now_minutes);
    uint16_t now = (uint16_t)now_minutes;

    uint16_t bucket = bucketOf(id);
    int r = find(id, rule, bucket);
    if (r < 0) {   // new sender for this rule: the tree's root, a free record or the one with the least time left
      r = _tree[0];
      if (isUsed(r)) {
        if (timeLeft(r, now) > 0) _replaced++;   // its limits are lost early
        unlink(r);
      } else {
        setUsed(r, true);
        _count++;
      }
      _ids[r] = id;
      _clocks[r] = now;
      link(r, bucket, rule);
    }

    uint16_t& clock = _clocks[r];
    if ((int16_t)(clock - now) < 0) clock = now;                // 1. behind now: fully recovered
    uint16_t after = clock + limit_recovery_minutes;            // 2. push forward one timespan
    if ((uint16_t)(after - now) > window) return false;         // 3. too far ahead: over the limit (a new or
                                                                //    recovered record never is: lr <= window)
    clock = after;
    updateTree(r);   // its clock (or the whole record) changed
    return true;
  }

  // the bucket of sender 'id': a multiplicative hash of the id and the seed, its top bits
  uint16_t bucketOf(uint32_t id) const {
    uint32_t h = (id ^ _seed) * 2654435761u;
    if (SENDER_TRACKING_BUCKETS == 1) return 0;
    return (uint16_t)(h >> (32 - bucketBits()));
  }
  static constexpr int bucketBits(uint32_t n = SENDER_TRACKING_BUCKETS) {   // log2 of the bucket count
    return n > 1 ? 1 + bucketBits(n >> 1) : 0;
  }

  // record of (id, rule) in 'bucket', or -1
  int find(uint32_t id, uint8_t rule, uint16_t bucket) const {
    uint16_t i = _heads[bucket];
    if (i == SENDER_TRACKING_NONE) return -1;
    while (true) {
      if (_ids[i] == id && ruleOf(i) == rule) return i;
      uint16_t next = nextOf(i);
      if (next == i) return -1;   // the last in the bucket
      i = next;
    }
  }

  // puts record 'i' first in 'bucket', for rule slot 'rule'
  void link(uint16_t i, uint16_t bucket, uint8_t rule) {
    uint16_t next = _heads[bucket] == SENDER_TRACKING_NONE ? i : _heads[bucket];   // itself: the last
    _links[i] = (uint16_t)((rule << 11) | next);
    _heads[bucket] = i;
  }

  // takes record 'i' out of its bucket (it must be in use)
  void unlink(uint16_t i) {
    uint16_t bucket = bucketOf(_ids[i]);
    uint16_t next = nextOf(i);
    bool last = (next == i);
    if (_heads[bucket] == i) {
      _heads[bucket] = last ? SENDER_TRACKING_NONE : next;
      return;
    }
    uint16_t prev = _heads[bucket];
    while (nextOf(prev) != i) prev = nextOf(prev);
    setNext(prev, last ? prev : next);   // the one before it takes its place (and becomes the last if it was)
  }

  uint16_t nextOf(uint16_t i) const { return _links[i] & 0x07FF; }
  int ruleOf(uint16_t i) const { return _links[i] >> 11; }
  void setNext(uint16_t i, uint16_t next) { _links[i] = (uint16_t)((_links[i] & 0xF800) | next); }
  void setRule(uint16_t i, int rule) { _links[i] = (uint16_t)((rule << 11) | nextOf(i)); }

  bool isUsed(int i) const { return (_used[i >> 5] >> (i & 31)) & 1; }
  void setUsed(int i, bool used) {
    if (used) {
      _used[i >> 5] |= (1UL << (i & 31));
    } else {
      _used[i >> 5] &= ~(1UL << (i & 31));
    }
  }

  // minutes until record 'i' is fully recovered
  uint16_t timeLeft(int i, uint16_t now) const {
    int16_t ahead = (int16_t)(_clocks[i] - now);
    return ahead > 0 ? (uint16_t)ahead : 0;
  }

  // the record of tree node 'n': an internal node's winner, or the record itself for a leaf
  uint16_t recordAt(int n) const {
    return n >= SENDER_TRACKING_SIZE - 1 ? (uint16_t)(n - (SENDER_TRACKING_SIZE - 1)) : _tree[n];
  }

  // of records a and b, the one a new sender should take: a free one, else the one with less time left (the
  // earlier clock; clocks are within half the 16-bit range of each other, see SENDER_TRACKING_MAX_WINDOW)
  uint16_t winner(uint16_t a, uint16_t b) const {
    if (!isUsed(a)) return a;
    if (!isUsed(b)) return b;
    return (int16_t)(_clocks[b] - _clocks[a]) < 0 ? b : a;
  }

  // record 'i' changed: recomputes the nodes on its path to the root
  void updateTree(uint16_t i) {
    int n = SENDER_TRACKING_SIZE - 1 + i;
    while (n > 0) {
      int parent = (n - 1) / 2;
      _tree[parent] = winner(recordAt(2 * parent + 1), recordAt(2 * parent + 2));
      n = parent;
    }
  }

  // recomputes every node, bottom up (after many records changed at once)
  void rebuildTree() {
    for (int n = SENDER_TRACKING_SIZE - 2; n >= 0; n--) {
      _tree[n] = winner(recordAt(2 * n + 1), recordAt(2 * n + 2));
    }
  }

  // Moves clocks that are behind now up to now (no allowance changes), so none falls far enough behind to look
  // ahead after the 16-bit wrap, then rebuilds the tree. Run by add() every SENDER_TRACKING_RECOVER_MINUTES.
  void recoverAll(uint32_t now_minutes) {
    uint16_t now = (uint16_t)now_minutes;
    bool all = now_minutes - _last_recover > SENDER_TRACKING_MAX_WINDOW;
    for (int i = 0; i < SENDER_TRACKING_SIZE; i++) {
      if (!isUsed(i)) continue;
      if (all || (int16_t)(_clocks[i] - now) < 0) _clocks[i] = now;
    }
    _last_recover = now_minutes;
    rebuildTree();
  }
};
