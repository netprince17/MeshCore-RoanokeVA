#pragma once

#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <SHA256.h>
#include "SenderTracking.h"
#include "ChannelTracking.h"
#include "PacketTracking.h"
#include "RoutePolicy.h"
#include "HopPolicy.h"
#include "HopDistance.h"
#include "ChannelPolicy.h"
#include "ChannelKey.h"
#include "EmergencyComms.h"
#include "TableFile.h"
#include "TableCli.h"

// The log of recently dropped packets ('fw log')
#include "FirewallLog.h"
// 'fw log' filters (parseLogFilter()): FIREWALL_LOG_FILTER_ALL, a rule slot, or FIREWALL_LOG_NO_RULE
#define FIREWALL_LOG_FILTER_ALL     -1
#define FIREWALL_LOG_FILTER_BAD     -2    // not a filter
#define FIREWALL_LOG_FILTER_EMPTY   -3    // an empty slot
#define FIREWALL_LOG_REPLY_MAX      159   // longest 'fw log<p>' reply (the reply buffer holds 160 with the NUL)

// CPU time per rule ('fw cpu'), on every platform (build with -D FIREWALL_CPU_ENABLED=0 to leave it out, 512 bytes)
#ifndef FIREWALL_CPU_ENABLED
  #define FIREWALL_CPU_ENABLED  1
#endif
#if FIREWALL_CPU_ENABLED
  #include "FirewallCpu.h"
#endif

// Firewall rules: decide which received flood packets are forwarded (MyMesh::allowPacketForward()).
// Loaded at boot from FIREWALL_FILE, or FIREWALL_DEFAULT_RULES if nothing is saved. A rule's hop count (hp) can use
// the hop distance settings fw.d1 - fw.d3 (HopDistance.h), saved in the same file.

#ifndef FIREWALL_MAX_RULES
  #define FIREWALL_MAX_RULES    64
#endif

// FirewallRule::param_set bits: which fields are set (an unset field matches anything). 0 = empty slot.
#define FIREWALL_HAS_PACKET_TYPE           0x01
#define FIREWALL_HAS_HOP_COUNT             0x02
#define FIREWALL_HAS_LIMIT_BURST           0x04
#define FIREWALL_HAS_LIMIT_RECOVERY        0x08
#define FIREWALL_HAS_CHANNEL_HASH          0x10
#define FIREWALL_HAS_ROUTE_BYTES           0x20
#define FIREWALL_HAS_REGION                0x40
#define FIREWALL_HAS_ROUTE_TYPE            0x80
#define FIREWALL_HAS_LIMIT_SLOT            0x0100
#define FIREWALL_HAS_TABLE_LOOKUP          0x0400
#define FIREWALL_HAS_EMCOM                 0x0800   // em: kept in flags, this bit only used in negate_set (!em:N)

// FirewallRule::negate_set: the same bits, for the fields negated with '!' (FirewallTable::negatableBit(): pt, hp,
// rb, rt, ch, rg, tl, em). A negated field matches the packets the field doesn't (!pt:adv: anything but adverts).
// !ch still only applies to channel messages, and !tl to the packets its table handles (TableLookupResult). !em:N:
// the rule is checked only below emergency level N. nm / ac / en / lb / lr / ls can't be negated.

// FirewallRule::table_lookup: the one lookup table the packet is checked against (tl:)
#define FIREWALL_LOOKUP_NONE               0
#define FIREWALL_LOOKUP_ROUTE_POLICY       1      // routepol: the packet's path must match one of its routes
#define FIREWALL_LOOKUP_HOP_POLICY         2      // hoppol: the packet must be over a hop limit that applies to it
#define FIREWALL_LOOKUP_SENDER_TRACKING    3      // sendtrk: the sender is over lb / lr (adv, anonreq, req, resp, txt, path)
#define FIREWALL_LOOKUP_CHANNEL_TRACKING   4      // chantrk: the channel (channel messages) is over lb / lr
#define FIREWALL_LOOKUP_PACKET_TRACKING    5      // pkttrk: slot ls (any packet the rule matches) is over lb / lr
#define FIREWALL_LOOKUP_CHANNEL_POLICY     6      // chanpol: the channel message is on one of its channels

// FirewallRule::flags
#define FIREWALL_RULE_DISABLED             0x01   // en:0: the rule is kept but not checked
#define FIREWALL_RULE_EMCOM_SHIFT          4      // em:N: the tier N (1-8) in the high 4 bits, 0 = no em setting. The
#define FIREWALL_RULE_EMCOM_MASK           0xF0   // rule is checked only at emergency level N or above (emcomActive())

// FirewallRule::action: what a rule does with a packet it matches, once all its used checks pass
#define FIREWALL_ACTION_DROP               0
#define FIREWALL_ACTION_FORWARD            1
#define FIREWALL_ACTION_COUNT              2      // ac:count: counts the match, then the next rule decides

#define FIREWALL_NAME_LEN  8      // max characters in a rule name

// Channels named in rules (ch:#name, ch:public): a fixed list shared by all rules, each rule keeping an index into
// it. A name is free again once no rule uses it.
#ifndef FIREWALL_CHANNEL_NAMES
  #define FIREWALL_CHANNEL_NAMES  8
#endif
#define FIREWALL_CHANNEL_NAME_LEN   31    // as long as a companion's channel names (ChannelDetails::name)
#define FIREWALL_CHANNEL_KEY_SIZE   CHANNEL_KEY_SIZE   // a channel's secret: sha256 of a #name's text, first 16 bytes

#define FIREWALL_FILE  "/fw_rules_v1"   // saved rules: "set fw.d<1-3> <hops>" lines, then one "<n> - <config>"
                                        // line per rule (a new format: _v2)

// CLI (handleCommand())
#define FIREWALL_PAGE_SLOTS    6     // slots per 'fw show<p>' page (more don't fit a reply with large match counts)
#define FIREWALL_SENDER_PAGE_RULES 4 // sendtrk rules per 'fw senders<p>' page
#define FIREWALL_COMMAND_MAX   160   // longest 'fw' command
// rule field keys, in format() order, each followed by a space
#define FIREWALL_FIELD_KEYS    "nm pt hp rb rt ch rg lb lr ls tl ac en em "
// 'help fw' (one reply): the commands that work over LoRa (x<p>: a page, plain x on the serial console), then the
// ones that clear collected data (the rules stay). Serial-only commands and settings are in the docs.
#if FIREWALL_CPU_ENABLED
  #define FIREWALL_HELP_LOG_CPU  "|log<p> [<n>]|cpu<p>"
  #define FIREWALL_HELP_CLEAR    "fw senders|log|cpu clear"
#else
  #define FIREWALL_HELP_LOG_CPU  "|log<p> [<n>]"
  #define FIREWALL_HELP_CLEAR    "fw senders|log clear"
#endif
#define FIREWALL_HELP  "fw [<n>|<name> [-] [k:v|k]]|show<p>|senders<p>" FIREWALL_HELP_LOG_CPU \
                       "|insert <n>|collapse <n>|clear|setdefault|save|reload|unsave\n" FIREWALL_HELP_CLEAR

// Default rules (loadDefaults(), when none are saved, or 'fw setdefault'): set() configs, into slots 0, 1, 2...
// "" leaves its slot empty; nullptr ends the list.
static const char* const FIREWALL_DEFAULT_RULES[] = {

  // emcom 1+, drop adverts and bot channels further than d3 (10) hops away
  "nm:emadv      pt:adv     hp:>d3                                  ac:drop em:1",
  "nm:emch1                           ch:#wardriving                ac:drop em:1",
  "nm:emch2                 hp:>d3    ch:#test                      ac:drop em:1",
  "nm:emch3                 hp:>d3    ch:#testing                   ac:drop em:1",
  "nm:emch4                 hp:>d3    ch:#bot                       ac:drop em:1",

  // emcom 2+, drop all packets further than d3 (10) hops away
  "nm:emhops3             hp:>d3                                    ac:drop em:2",

  // emcom 3+, drop messages to channels not in the channel policy table
  "nm:emchpol                         !tl:chanpol                   ac:drop em:3",

  // emcom 4+, drop all packets further than d2 (7) hops away
  "nm:emhops2             hp:>d2                                    ac:drop em:4",

  // emcom 5+, drop all packets further than d1 (4) hops away
  "nm:emhops1             hp:>d1                                    ac:drop em:5",

  // check for blocked routes first
  "nm:routepol                        tl:routepol                   ac:drop",

  // drop packets over the hop policy's limits
  "nm:hoppol                          tl:hoppol                     ac:drop",

  // track and restrict advertisements: within d1 (4) hops, within d2 (7), and further
  "nm:advlm1   pt:adv     hp:0-d1     tl:sendtrk       lb:15 lr:30m ac:drop",
  "nm:advlm2   pt:adv     hp:d1+-d2   tl:sendtrk       lb:15 lr:60m ac:drop",
  "nm:advlm3   pt:adv     hp:>d2      tl:sendtrk       lb:1  lr:3d  ac:drop",

  // track and restrict flooded anonymous requests: within d1 (4) hops, and within d2 (7)
  "nm:anrqlm1  pt:anonreq hp:0-d1     tl:sendtrk       lb:50 lr:30m ac:drop",
  "nm:anrqlm2  pt:anonreq hp:d1+-d2   tl:sendtrk       lb:50 lr:60m ac:drop",

  // track and restrict flooded requests: within d1 (4) hops, and within d2 (7)
  "nm:reqlm1   pt:req     hp:0-d1     tl:sendtrk       lb:50 lr:30m ac:drop",
  "nm:reqlm2   pt:req     hp:d1+-d2   tl:sendtrk       lb:50 lr:60m ac:drop",

  // track and restrict flooded path replies: within d1 (4) hops, and within d2 (7)
  "nm:pathlm1  pt:path    hp:0-d1     tl:sendtrk       lb:50 lr:30m ac:drop",
  "nm:pathlm2  pt:path    hp:d1+-d2   tl:sendtrk       lb:50 lr:60m ac:drop",

  // track and restrict flooded txt packets: within d1 (4) hops, and within d2 (7)
  "nm:txtlm1   pt:txt     hp:0-d1     tl:sendtrk       lb:50 lr:30m ac:drop",
  "nm:txtlm2   pt:txt     hp:d1+-d2   tl:sendtrk       lb:50 lr:60m ac:drop",

  // track and restrict flooded responses: within d1 (4) hops, and within d2 (7)
  "nm:resplm1  pt:resp    hp:0-d1     tl:sendtrk       lb:50 lr:30m ac:drop",
  "nm:resplm2  pt:resp    hp:d1+-d2   tl:sendtrk       lb:50 lr:60m ac:drop",

  // wardriving messages should not travel out of the local area
  "nm:wrdrvlm             hp:3-63   ch:#wardriving                  ac:drop",

  // require region on emcom-local channel messages
  "nm:emcmloc             rg:*      ch:#emcom-local                 ac:drop",

  // limit distant messages to each channel (further than d2 (7) hops), prioritize local messages
  // (keep grpdata separate here to prevent hidden DOS to messages)
  "nm:chanlm1  pt:grptxt  hp:0-d2     tl:chantrk        lb:8 lr:15s ac:fwd",
  "nm:chanlm2  pt:grptxt  hp:>d2      tl:chantrk        lb:6 lr:15s ac:drop",
  "nm:chanlm3  pt:grpdata hp:>d1      tl:chantrk        lb:3 lr:15s ac:drop",

  // denial of service (dos) limits
  "nm:grtxdos1 pt:grptxt  hp:>d2      tl:pkttrk    ls:0 lb:5 lr:3s ac:drop",
  "nm:grdtdos1 pt:grpdata hp:>d1      tl:pkttrk    ls:1 lb:5 lr:6s ac:drop",

  "nm:advdos1  pt:adv     hp:>d1      tl:pkttrk    ls:2 lb:5 lr:6s ac:drop",
  "nm:anrqdos1 pt:anonreq hp:>d1      tl:pkttrk    ls:3 lb:5 lr:6s ac:drop",
  "nm:reqdos1  pt:req     hp:>d1      tl:pkttrk    ls:4 lb:5 lr:6s ac:drop",
  "nm:pathdos1 pt:path    hp:>d1      tl:pkttrk    ls:5 lb:5 lr:6s ac:drop",
  "nm:txtdos1  pt:txt     hp:>d1      tl:pkttrk    ls:6 lb:5 lr:6s ac:drop",
  "nm:respdos1 pt:resp    hp:>d1      tl:pkttrk    ls:7 lb:5 lr:6s ac:drop",
  "nm:ackdos1  pt:ack     hp:>d1      tl:pkttrk    ls:8 lb:5 lr:6s ac:drop",

  // accept remaining traffic
  "nm:acptfld  rt:flood                                             ac:fwd",
  "nm:acpttfld rt:tflood                                            ac:fwd",

  nullptr
};

// a channel named in a rule: its name as ch: takes it, and its secret, for checking a message's MAC
struct FirewallChannelName {
  char     name[FIREWALL_CHANNEL_NAME_LEN + 1];   // "#name" or "public", empty = never used
  uint8_t  key[FIREWALL_CHANNEL_KEY_SIZE];
};

struct FirewallRule {
  char     name[FIREWALL_NAME_LEN + 1];   // rule name, null-terminated, empty = no name
  uint8_t  channel_name;           // ch:#name / ch:public: FirewallTable::_channel_names index + 1, 0 = by hash only
  uint16_t param_set;              // FIREWALL_HAS_* bits: which fields below are set, 0 = empty slot
  uint16_t negate_set;             // FIREWALL_HAS_* bits: which set fields are negated (!pt:adv)

  // packet matches
  uint8_t  packet_type;            // PAYLOAD_TYPE_* the rule applies to
  uint8_t  hop_min;                // lowest hop count the rule applies to (hp), 0-63
  uint8_t  route_bytes;            // path hash size the rule applies to: bytes per hop in the path, 1, 2 or 3

  // packet checks
  uint8_t  route_type;             // ROUTE_TYPE_* the packet must have (exact: scoped/un-scoped flood or direct)
  uint8_t  channel_hash;           // channel hash (payload[0] of GRP_TXT / GRP_DATA) the rule applies to
  uint8_t  table_lookup;           // FIREWALL_LOOKUP_*: the lookup table the packet is checked against
  uint8_t  limit_burst;            // packets allowed in a row: per sender, channel or slot (lb)
  uint8_t  limit_slot;             // PacketTracking slot (ls), for tl:pkttrk
  uint8_t  flags;                  // FIREWALL_RULE_* bits and the em tier (in what was padding before limit_recovery)
  uint32_t limit_recovery;         // seconds per packet earned back after the burst, 1 or more
  uint16_t region_id;              // RegionEntry::id the packet must be in, 0 = '*' (un-scoped flood packets)

  // rule action
  uint8_t  action;                 // FIREWALL_ACTION_DROP, FIREWALL_ACTION_FORWARD or FIREWALL_ACTION_COUNT
  uint8_t  hop_max;                // highest hop count the rule applies to (hp), hop_min-63

  // packet stats
  uint32_t match_count;            // times this rule has taken action (runtime counter, not a setting)
};
static_assert(sizeof(FirewallRule) == 36, "firewall rule must stay 36 bytes");
static_assert(SENDER_TRACKING_MAX_RULES <= 32, "nextSenderNumber() keeps a bit per sendtrk number");
static_assert(FIREWALL_CHANNEL_NAMES <= 32, "isPacketAllowedForward() keeps a bit per channel name");
static_assert(FIREWALL_MAX_RULES < FIREWALL_LOG_OLD_RULE, "the firewall log keeps rule slots in 8 bits");
static_assert(FIREWALL_LOG_TABLE_ROUTEPOL == FIREWALL_LOOKUP_ROUTE_POLICY && FIREWALL_LOG_TABLE_HOPPOL == FIREWALL_LOOKUP_HOP_POLICY
              && FIREWALL_LOG_TABLE_SENDTRK == FIREWALL_LOOKUP_SENDER_TRACKING
              && FIREWALL_LOG_TABLE_CHANTRK == FIREWALL_LOOKUP_CHANNEL_TRACKING
              && FIREWALL_LOG_TABLE_PKTTRK == FIREWALL_LOOKUP_PACKET_TRACKING
              && FIREWALL_LOG_TABLE_CHANPOL == FIREWALL_LOOKUP_CHANNEL_POLICY, "firewall log tables must match tl:");

class FirewallTable : private TableCli {
  FirewallRule _rules[FIREWALL_MAX_RULES];   // rules in slot order, empty slots (param_set 0) anywhere
  FirewallChannelName _channel_names[FIREWALL_CHANNEL_NAMES];   // channels named in rules (ch:#name, ch:public)
  SenderTracking _senders;                   // allowances per sender, for rules with FIREWALL_LOOKUP_SENDER_TRACKING
  uint8_t _sender_numbers[FIREWALL_MAX_RULES];   // per slot: its sendtrk number + 1 (0 = none), the rule's clocks
                                                 // in _senders. Each sendtrk rule holds one of the
                                                 // SENDER_TRACKING_MAX_RULES numbers, so up to 32 rules use sendtrk
  ChannelTracking _channels;                 // allowances per channel, for rules with FIREWALL_LOOKUP_CHANNEL_TRACKING
  PacketTracking<PACKET_TRACKING_SLOTS> _packets;   // numbered allowances, for rules with FIREWALL_LOOKUP_PACKET_TRACKING
  RoutePolicy _route_policy;                 // repeater routes, for rules with FIREWALL_LOOKUP_ROUTE_POLICY
  HopPolicy _hop_policy;                     // hop limits per packet property, for rules with FIREWALL_LOOKUP_HOP_POLICY
  HopDistance _dist;                         // the hop distance settings, fw.d1 - fw.d3 (rules' hp, hoppol limits)
  ChannelPolicy _channel_policy;             // listed channels, for rules with FIREWALL_LOOKUP_CHANNEL_POLICY
  FirewallLog _log;                          // recently dropped packets ('fw log')
#if FIREWALL_CPU_ENABLED
  FirewallCpu<FIREWALL_MAX_RULES> _cpu;      // CPU time per rule ('fw cpu')
#endif
  FILESYSTEM* _fs;                          // where the rules are saved, set by begin()
  RegionMap* _regions;                       // the region list, for rg names (rules keep region ids), set by begin()
  bool _unknown_region;                      // set by parseRegion(): the last rg name isn't in the region list
  int _skipped;                              // rules skipped by the last load() (unknown region)
  char _skipped_note[48];                    // the first one skipped, eg. "rule 5: unknown region us-vx"

public:
  FirewallTable(): _rules(), _channel_names(), _sender_numbers(), _fs(nullptr), _regions(nullptr), _unknown_region(false), _skipped(0) {
    _skipped_note[0] = 0;
    _hop_policy.setDistances(&_dist);
  }   // _rules() zero-fills: every slot starts empty

  // At boot: loads the saved rules, route policy and hop policy, or the defaults of any not saved (or that fail
  // to load, printed in debug builds). 'regions' must already be loaded, for rules with rg names. 'seed': random,
  // for the sender tracking table's bucket hash.
  void begin(FILESYSTEM* fs, RegionMap* regions, uint32_t seed) {
    _fs = fs;
    _regions = regions;
    _senders.setSeed(seed);
    _route_policy.begin(fs);
    _hop_policy.begin(fs);
    _channel_policy.begin(fs);
    if (fs->exists(FIREWALL_FILE)) {
      const char* err = load();   // falls back to the defaults if it fails
      if (err != nullptr) MESH_DEBUG_PRINTLN("FirewallTable: saved rules not loaded (%s), using the defaults", err);
      if (_skipped > 0) MESH_DEBUG_PRINTLN("FirewallTable: %d saved rules skipped (%s)", _skipped, _skipped_note);
    } else {
      loadDefaults();
    }
  }

  // Saves the hop distance settings and the rules to FIREWALL_FILE (not the match counts). Returns the number of
  // rules saved, or -1 if it failed.
  int save() {
    if (_fs == nullptr) return -1;
    File file = tableFileOpenWrite(_fs, FIREWALL_FILE);
    if (!file) return -1;
    char line[FIREWALL_COMMAND_MAX];
    int count = 0;
    bool ok = true;
    for (int i = 0; i < HOP_DIST_COUNT && ok; i++) {
      sprintf(line, "set fw.d%d %d", i + 1, _dist.get(i));
      ok = tableFileWriteLine(file, line);
    }
    for (int i = 0; i < FIREWALL_MAX_RULES && ok; i++) {
      if (getRule(i) == nullptr) continue;
      formatLine(i, line);
      ok = tableFileWriteLine(file, line);
      count++;
    }
    file.close();
    if (!ok) return -1;
    return count;
  }

  // Replaces the hop distance settings (the defaults for any not saved) and the rules with the saved ones. A rule
  // whose region isn't in the region list is skipped (its slot left
  // empty; counted in _skipped). If the file can't be read or another line fails, loads the defaults instead
  // (nothing changes if nothing is saved). Returns nullptr, or an error message.
  const char* load() {
    static char err[64];
    _skipped = 0;
    _skipped_note[0] = 0;
    if (_fs == nullptr) return "no storage";
    if (!_fs->exists(FIREWALL_FILE)) return "nothing saved";
    File file = tableFileOpenRead(_fs, FIREWALL_FILE);
    if (!file) {
      loadDefaults();
      return "can't open the saved rules";
    }
    clear();
    _dist.setDefaults();

    char line[FIREWALL_COMMAND_MAX + 1];
    int line_number = 0;
    bool too_long;
    const char* fail = nullptr;
    while (tableFileReadLine(file, line, FIREWALL_COMMAND_MAX, too_long)) {
      line_number++;
      if (too_long) {
        fail = "line too long";
        break;
      }
      // "<n> - <config>"
      const char* p = line;
      while (*p == ' ') p++;
      if (*p == 0) continue;   // blank line
      if (memcmp(p, "set ", 4) == 0) {   // a hop distance setting, "set fw.d1 4"
        fail = setDistance(&p[4]);
        if (fail != nullptr) break;
        continue;
      }
      int number = parseSlotNumber(p);
      if (number < 0 || number >= FIREWALL_MAX_RULES) {
        fail = "bad rule number";
        break;
      }
      if (*p == '-' && (p[1] == 0 || p[1] == ' ')) {
        p++;
        while (*p == ' ') p++;
      }
      fail = set(number, true, p);
      if (fail != nullptr && _unknown_region) {   // region gone from the region list: skip this rule only
        if (_skipped == 0) snprintf(_skipped_note, sizeof(_skipped_note), "rule %d: %s", number, fail);
        _skipped++;
        fail = nullptr;
      }
      if (fail != nullptr) break;
    }
    file.close();

    if (fail != nullptr) {
      snprintf(err, sizeof(err), "line %d: %s", line_number, fail);   // before loadDefaults(), which may reuse fail's buffer
      loadDefaults();
      return err;
    }
    return nullptr;
  }

  // the route policy (rules with tl:routepol)
  RoutePolicy* getRoutePolicy() { return &_route_policy; }

  // the hop policy (rules with tl:hoppol)
  HopPolicy* getHopPolicy() { return &_hop_policy; }

  // the channel policy (rules with tl:chanpol)
  ChannelPolicy* getChannelPolicy() { return &_channel_policy; }

  // Checks a flood packet against the rules in slot order. The first rule whose set fields all match decides:
  // returns true for fwd, false for drop (its match_count goes up). A count rule's match_count goes up, and the
  // next rules decide. No rule decides: false.
  // Expects Packet.h and RegionMap.h to be included first, as MyMesh.h does.

  bool isPacketAllowedForward(const mesh::Packet* packet, const RegionEntry* region, uint64_t uptime_millis,
                              uint8_t emcom_level) {
    uint8_t packet_type = packet->getPayloadType();
    uint8_t hop_count = realHopCount(packet);
    bool is_channel = (packet_type == PAYLOAD_TYPE_GRP_TXT || packet_type == PAYLOAD_TYPE_GRP_DATA)
                      && packet->payload_len > 0;
    uint32_t mac_checked = 0;   // channel names whose MAC check has run on this packet (a bit per name)
    uint32_t mac_matched = 0;   // and of those, the ones it passed

    for (int i = 0; i < FIREWALL_MAX_RULES; i++) {
      FirewallRule* r = &_rules[i];

      // empty slot: no rule here. Disabled (en:0), or em:N outside its emergency levels: kept, but not checked (nor
      // timed by 'fw cpu')
      if (r->param_set == 0 || (r->flags & FIREWALL_RULE_DISABLED) || !emcomActive(ruleEmcom(r), emcom_level)) continue;

#if FIREWALL_CPU_ENABLED
      FirewallCpu<FIREWALL_MAX_RULES>::Timer timer(_cpu, i);   // counts this rule's time on continue / return
#endif

      // packet matches, does this rule apply to the packet? A negated field (negate_set) applies to the packets
      // the field doesn't match: failed() is true when the packet doesn't pass the field, negated or not.
      uint16_t neg = r->negate_set;
      // packet type set: the rule only applies to packets of that type
      if ((r->param_set & FIREWALL_HAS_PACKET_TYPE)
          && failed(r->packet_type == packet_type, neg, FIREWALL_HAS_PACKET_TYPE)) continue;

      // hop count set: the rule only applies to packets whose hop count (repeaters passed) is in the rule's
      // range, hop_min to hop_max (a hop distance setting's hops now, for dN ends)
      if (r->param_set & FIREWALL_HAS_HOP_COUNT) {
        int lo = r->hop_min;
        int hi = r->hop_max;
        if ((r->hop_min | r->hop_max) & HOP_DIST_VAR) {
          lo = _dist.resolve(r->hop_min);
          hi = _dist.resolve(r->hop_max);
        }
        if (failed(hop_count >= lo && hop_count <= hi, neg, FIREWALL_HAS_HOP_COUNT)) continue;
      }

      // route bytes set: the rule only applies to packets whose path uses that many bytes per hop (1, 2 or 3)
      if ((r->param_set & FIREWALL_HAS_ROUTE_BYTES)
          && failed(packet->getPathHashSize() == r->route_bytes, neg, FIREWALL_HAS_ROUTE_BYTES)) continue;

      // packet checks, all of them must pass
      // route type check: the packet must have exactly that ROUTE_TYPE_* (scoped/un-scoped flood or direct)
      if ((r->param_set & FIREWALL_HAS_ROUTE_TYPE)
          && failed(packet->getRouteType() == r->route_type, neg, FIREWALL_HAS_ROUTE_TYPE)) continue;

      // channel check: the packet must be a channel message (negated too) on the rule's channel: its hash, and
      // for a named channel its MAC must also check out with the channel's secret
      if (r->param_set & FIREWALL_HAS_CHANNEL_HASH) {
        if (!is_channel) continue;
        bool on_channel = packet->payload[0] == r->channel_hash
                          && (r->channel_name == 0
                              || isNamedChannel(packet, r->channel_name - 1, mac_checked, mac_matched));
        if (failed(on_channel, neg, FIREWALL_HAS_CHANNEL_HASH)) continue;
      }

      // region check: the packet must be in the rule's region, or for 0 ('*') be an un-scoped flood packet
      if (r->param_set & FIREWALL_HAS_REGION) {
        bool in_region;
        if (r->region_id == 0) {
          in_region = packet->getRouteType() == ROUTE_TYPE_FLOOD;               // '*': un-scoped floods only
        } else {
          in_region = region != nullptr && region->id == r->region_id;          // must be in the rule's region
        }
        if (failed(in_region, neg, FIREWALL_HAS_REGION)) continue;
      }

      // table lookup check, last (the tracking tables count the packet): the packet must match the rule's table.
      // The tracking tables match a packet over its allowance; one within it is counted and goes on to the next
      // rule. Negated (!tl:), the rule applies to the packets that don't match: within their allowance, on no
      // route / channel, within every hop limit. A packet the table doesn't handle (eg. a DM for chanpol, a packet
      // no hop limit applies to) never matches, negated or not. Route / hop / channel entries that matched are
      // counted if the rule acts; a negated match has none, so the firewall log gets no key for those tables.
      int route_slot = -1;   // route policy slot that matched
      int hop_entry = -1;    // hop policy entry that matched
      int channel_slot = -1; // channel policy slot that matched
      uint8_t log_table = FIREWALL_LOOKUP_NONE;   // the table, and its key for the packet, for the firewall log
      uint32_t log_key = 0;
      if (r->param_set & FIREWALL_HAS_TABLE_LOOKUP) {
        TableLookupResult result;
        if (r->table_lookup == FIREWALL_LOOKUP_ROUTE_POLICY) {         // the path matches one of its routes
          // the path after any dummy hashes at its start (realHopCount()), so ps:start is the first real repeater
          uint8_t size = packet->getPathHashSize();
          uint8_t dummies = packet->getPathHashCount() - hop_count;
          route_slot = _route_policy.findMatch(&packet->path[dummies * size], size, hop_count);
          result = route_slot >= 0 ? LOOKUP_MATCH : LOOKUP_NO_MATCH;   // every flood packet has a path
          log_key = route_slot;
        } else if (r->table_lookup == FIREWALL_LOOKUP_HOP_POLICY) {    // over a hop limit that applies to it
          result = _hop_policy.lookup(packet, hop_count, hop_entry);
          log_key = hop_entry;
        } else if (r->table_lookup == FIREWALL_LOOKUP_SENDER_TRACKING) {   // sender over lb / lr (this rule's clock)
          result = _senders.lookup(packet, senderNumber(i), uptime_millis, r->limit_recovery, r->limit_burst);
          if (result != LOOKUP_NOT_HANDLED) log_key = SenderTracking::logKeyOf(packet);
        } else if (r->table_lookup == FIREWALL_LOOKUP_CHANNEL_TRACKING) {  // channel over lb / lr
          result = _channels.lookup(packet, uptime_millis, r->limit_recovery, r->limit_burst);
          if (result != LOOKUP_NOT_HANDLED) log_key = packet->payload[0];   // the channel hash
        } else if (r->table_lookup == FIREWALL_LOOKUP_PACKET_TRACKING) {   // slot ls over lb / lr (any packet)
          bool over = _packets.isOverLimit(r->limit_slot, uptime_millis, r->limit_recovery, r->limit_burst);
          result = over ? LOOKUP_MATCH : LOOKUP_NO_MATCH;
          log_key = r->limit_slot;
        } else if (r->table_lookup == FIREWALL_LOOKUP_CHANNEL_POLICY) {    // a channel message on one of its channels
          result = _channel_policy.lookup(packet, emcom_level, channel_slot);
          log_key = channel_slot;
        } else {
          continue;   // unknown table
        }
        if (result == LOOKUP_NOT_HANDLED) continue;
        if (failed(result == LOOKUP_MATCH, neg, FIREWALL_HAS_TABLE_LOOKUP)) continue;
        bool keyed = !(neg & FIREWALL_HAS_TABLE_LOOKUP) || r->table_lookup == FIREWALL_LOOKUP_SENDER_TRACKING
                     || r->table_lookup == FIREWALL_LOOKUP_CHANNEL_TRACKING
                     || r->table_lookup == FIREWALL_LOOKUP_PACKET_TRACKING;   // negated policy tables: no entry
        if (keyed) {
          log_table = r->table_lookup;
        } else {
          log_key = 0;
        }
      }

      // all used checks passed: the rule matches. A count rule only counts it; fwd and drop rules decide.
      r->match_count++;
      if (route_slot >= 0) _route_policy.addMatch(route_slot);
      if (hop_entry >= 0) _hop_policy.addMatch(hop_entry);
      if (channel_slot >= 0) _channel_policy.addMatch(channel_slot);
      if (r->action == FIREWALL_ACTION_COUNT) continue;   // counted only: the next rules decide
      if (r->action != FIREWALL_ACTION_FORWARD) {
        _log.add(uptime_millis, i, packet_type, packet->getRouteType(), packet->getPathHashSize(), hop_count,
                 log_table, log_key);
      }
      return r->action == FIREWALL_ACTION_FORWARD;
    }
    _log.add(uptime_millis, FIREWALL_LOG_NO_RULE, packet_type, packet->getRouteType(), packet->getPathHashSize(),
             hop_count, FIREWALL_LOOKUP_NONE, 0);
    return false;   // no rule decided: drop
  }

  // Sets rule 'number' from 'config', "key:value" fields (key:- unsets). reset: start from an empty slot (and
  // match_count 0), otherwise only the fields named change. An empty config with reset empties the slot.
  // A rule needs a match/check field, and a new rule needs ac. lb / lr go with tl:sendtrk, chantrk or pkttrk
  // (both needed, and ls for pkttrk; lb x lr at most 32640 minutes for sendtrk). All or nothing. Returns nullptr,
  // or an error message. Keys and values:
  //   nm:<name, 8>  pt:<type name|0-15>  hp:<N|A-B|<N|>N, N 0-63, dN or dN+>  rb:<1-3>
  //   rt:<tflood|flood|direct|tdirect|0-3>
  //   ch:<hex|#name|public>  rg:<region name|*>  lb:<0-255>  lr:<N minutes | Ns | Nm | Nh | Nd>
  //   tl:<routepol|hoppol|chanpol|sendtrk|chantrk|pkttrk>  ls:<0-15>  ac:<drop|fwd|count>  en:<0|1, default 1>
  //   em:<1-8>
  // A '!' before pt, hp, rb, rt, ch, rg, tl or em negates the field (!pt:adv); giving the field again without '!'
  // (or unsetting it) ends that. Not !pt with tl:sendtrk.
  const char* set(int number, bool reset, const char* config) {
    _unknown_region = false;   // set by parseRegion() if the rg name isn't in the region list
    if (number < 0 || number >= FIREWALL_MAX_RULES) return "bad rule number";

    FirewallRule r;   // parsed into a copy, written to the slot only if all fields are valid
    if (reset) {
      r = FirewallRule();
    } else {
      r = _rules[number];
    }
    bool from_empty = (r.param_set == 0);   // a new rule: it needs ac, there's no default action
    bool any_field = false;
    bool has_action = false;

    const char* p = config;
    while (true) {
      while (*p == ' ') p++;   // skip spaces between fields
      if (*p == 0) break;

      // one field: "xx:value", or "!xx:value" negated
      const char* field = p;
      while (*p != 0 && *p != ' ') p++;
      int field_len = p - field;
      bool negate = (field[0] == '!');
      if (negate) {
        field++;
        field_len--;
      }
      if (field_len < 4 || field[2] != ':') return "bad field, use xx:value or !xx:value";
      const char* v = field + 3;   // the value
      int v_len = field_len - 3;
      bool unset = (v_len == 1 && v[0] == '-');
      uint16_t field_bit = negatableBit(field);   // its FIREWALL_HAS_* bit, 0 if it can't be negated
      if (negate && field_bit == 0) return "! only goes with pt, hp, rb, rt, ch, rg, tl or em";
      if (negate && unset) return "!xx:- not used, xx:- unsets a field";
      uint32_t n;
      any_field = true;

      if (isKey(field, "nm")) {          // name
        if (unset) {
          r.name[0] = 0;
        } else {
          if (v_len > FIREWALL_NAME_LEN) return "bad nm value, up to 8 characters";
          for (int i = 0; i < v_len; i++) r.name[i] = v[i];
          r.name[v_len] = 0;
        }

      } else if (isKey(field, "pt")) {   // packet type
        if (unset) {
          r.param_set &= ~FIREWALL_HAS_PACKET_TYPE;
        } else {
          if (!parsePacketType(v, v_len, r.packet_type)) return "bad pt value, name or 0-15";
          r.param_set |= FIREWALL_HAS_PACKET_TYPE;
        }

      } else if (isKey(field, "hp")) {   // hop count: N exactly, A-B from A to B, <N less than, >N greater than
        if (unset) {
          r.param_set &= ~FIREWALL_HAS_HOP_COUNT;
        } else {
          // each N is a number, or a hop distance setting: dN its value, dN+ one more (HopDistance.h). A path holds
          // at most 63 hops: 64 is taken as 63 at the top of a range. With a setting, a range may be empty for now
          // (it matches nothing until the setting changes).
          const char* hp_err = "bad hp value, N, A-B, <N or >N: N 0-63 (B up to 64), d1-d3 or d1+-d3+";
          const char* dash = (const char*)memchr(v, '-', v_len);
          uint8_t lo, hi;
          if (v[0] == '<') {
            if (!HopDistance::parse(v + 1, v_len - 1, 63, hi) || !HopDistance::shift(hi, -1)) return hp_err;   // <0 would never match
            lo = 0;
          } else if (v[0] == '>') {
            if (!HopDistance::parse(v + 1, v_len - 1, 63, lo) || !HopDistance::shift(lo, 1)) return hp_err;    // >63 would never match
            hi = 63;
          } else if (dash != nullptr) {
            int lo_len = dash - v;
            if (!HopDistance::parse(v, lo_len, 63, lo) || !HopDistance::parse(dash + 1, v_len - lo_len - 1, 64, hi))
              return hp_err;
            if (!HopDistance::isVar(hi) && hi > 63) hi = 63;
            if (!HopDistance::isVar(lo) && !HopDistance::isVar(hi) && lo > hi) return hp_err;
          } else {
            if (!HopDistance::parse(v, v_len, 63, lo)) return hp_err;
            hi = lo;
          }
          r.hop_min = lo;
          r.hop_max = hi;
          r.param_set |= FIREWALL_HAS_HOP_COUNT;
        }

      } else if (isKey(field, "rb")) {   // route bytes per hop
        if (unset) {
          r.param_set &= ~FIREWALL_HAS_ROUTE_BYTES;
        } else {
          if (!parseDecimal(v, v_len, 3, n) || n < 1) return "bad rb value, 1-3";
          r.route_bytes = n;
          r.param_set |= FIREWALL_HAS_ROUTE_BYTES;
        }

      } else if (isKey(field, "rt")) {   // route type
        if (unset) {
          r.param_set &= ~FIREWALL_HAS_ROUTE_TYPE;
        } else {
          if (!parseRouteType(v, v_len, r.route_type)) return "bad rt value, tflood, flood, direct, tdirect or 0-3";
          r.param_set |= FIREWALL_HAS_ROUTE_TYPE;
        }

      } else if (isKey(field, "ch")) {   // channel: its hash, or its name (a #name channel or public)
        if (unset) {
          r.param_set &= ~FIREWALL_HAS_CHANNEL_HASH;
          r.channel_name = 0;
        } else if (v[0] == '#' || isWord(v, v_len, "public")) {
          const char* err = parseChannelName(v, v_len, r);
          if (err != nullptr) return err;
        } else {
          if (!parseHexByte(v, v_len, r.channel_hash)) return "bad ch value, hex 00-ff, #name or public";
          r.channel_name = 0;
          r.param_set |= FIREWALL_HAS_CHANNEL_HASH;
        }

      } else if (isKey(field, "rg")) {   // region name ('*' = un-scoped), kept as the region's id
        if (unset) {
          r.param_set &= ~FIREWALL_HAS_REGION;
        } else {
          const char* err = parseRegion(v, v_len, r.region_id);
          if (err != nullptr) return err;
          r.param_set |= FIREWALL_HAS_REGION;
        }

      } else if (isKey(field, "lb")) {   // limit burst: packets allowed in a row
        if (unset) {
          r.param_set &= ~FIREWALL_HAS_LIMIT_BURST;
        } else {
          if (!parseDecimal(v, v_len, 255, n)) return "bad lb value, 0-255";
          r.limit_burst = n;
          r.param_set |= FIREWALL_HAS_LIMIT_BURST;
        }

      } else if (isKey(field, "ls")) {   // limit slot, for tl:pkttrk
        if (unset) {
          r.param_set &= ~FIREWALL_HAS_LIMIT_SLOT;
        } else {
          if (!parseDecimal(v, v_len, PACKET_TRACKING_SLOTS - 1, n)) return "bad ls value, 0-15";
          r.limit_slot = n;
          r.param_set |= FIREWALL_HAS_LIMIT_SLOT;
        }

      } else if (isKey(field, "lr")) {   // limit recovery: time per packet earned back (minutes, or with s/m/h/d)
        if (unset) {
          r.param_set &= ~FIREWALL_HAS_LIMIT_RECOVERY;
        } else {
          if (!parseRecovery(v, v_len, r.limit_recovery)) return "bad lr value, eg. 30s, 240 (minutes), 4h or 2d";
          r.param_set |= FIREWALL_HAS_LIMIT_RECOVERY;
        }

      } else if (isKey(field, "ac")) {   // action
        if (isWord(v, v_len, "drop")) {
          r.action = FIREWALL_ACTION_DROP;
        } else if (isWord(v, v_len, "fwd")) {
          r.action = FIREWALL_ACTION_FORWARD;
        } else if (isWord(v, v_len, "count")) {
          r.action = FIREWALL_ACTION_COUNT;
        } else {
          return "bad ac value, drop, fwd or count";
        }
        has_action = true;

      } else if (isKey(field, "en")) {   // enabled: en:0 keeps the rule but doesn't check it
        if (isWord(v, v_len, "0")) {
          r.flags |= FIREWALL_RULE_DISABLED;
        } else if (isWord(v, v_len, "1")) {
          r.flags &= ~FIREWALL_RULE_DISABLED;
        } else {
          return "bad en value, 0 or 1";
        }

      } else if (isKey(field, "em")) {   // emergency tier: em:N checked from level N up, !em:N below it
        r.flags &= ~FIREWALL_RULE_EMCOM_MASK;
        if (!unset) {
          uint8_t tier;
          if (!parseEmcom(v, v_len, tier)) return "bad em value, 1-8 (em:- removes it)";
          r.flags |= tier << FIREWALL_RULE_EMCOM_SHIFT;
        }

      } else if (isKey(field, "tl")) {   // table lookup
        if (unset) {
          r.table_lookup = FIREWALL_LOOKUP_NONE;
          r.param_set &= ~FIREWALL_HAS_TABLE_LOOKUP;
        } else {
          if (!parseTableLookup(v, v_len, r.table_lookup)) return "bad tl value, routepol, hoppol, chanpol, sendtrk, chantrk or pkttrk";
          r.param_set |= FIREWALL_HAS_TABLE_LOOKUP;
        }

      } else {
        return unknownField(field);
      }

      // a field given in full: negated only if it has '!' now (an unset field isn't negated)
      if (negate) {
        r.negate_set |= field_bit;
      } else {
        r.negate_set &= ~field_bit;
      }
    }

    // the whole rule: checked here, as fields can be set in different calls
    if (r.param_set == 0) {
      if (any_field) return "rule needs a match or check field";   // eg. only nm / ac
      _rules[number] = FirewallRule();   // empty config: empty slot
      releaseSenderNumber(number);
      _log.forgetRule(number);           // its log entries are kept, as from an old rule
#if FIREWALL_CPU_ENABLED
      _cpu.forgetRule(number);
#endif
      return nullptr;
    }
    if (from_empty && !has_action) return "ac needed, drop, fwd or count";

    // limit: checked on the whole rule, as tl, lb, lr and ls can be set in different calls. lb / lr go with a
    // tracking table, ls with pkttrk. sendtrk's 16-bit clocks count minutes, so its window is limited.
    bool tracking = (r.param_set & FIREWALL_HAS_TABLE_LOOKUP)
                    && (r.table_lookup == FIREWALL_LOOKUP_SENDER_TRACKING || r.table_lookup == FIREWALL_LOOKUP_CHANNEL_TRACKING
                        || r.table_lookup == FIREWALL_LOOKUP_PACKET_TRACKING);
    bool packet_tracking = tracking && r.table_lookup == FIREWALL_LOOKUP_PACKET_TRACKING;
    bool has_limit = (r.param_set & FIREWALL_HAS_LIMIT_BURST) && (r.param_set & FIREWALL_HAS_LIMIT_RECOVERY);
    if (tracking && !has_limit) return "tl:sendtrk / chantrk / pkttrk need lb and lr";
    if (!tracking && (r.param_set & (FIREWALL_HAS_LIMIT_BURST | FIREWALL_HAS_LIMIT_RECOVERY))) {
      return "lb / lr need tl:sendtrk, chantrk or pkttrk";
    }
    if (packet_tracking && !(r.param_set & FIREWALL_HAS_LIMIT_SLOT)) return "tl:pkttrk needs ls";
    // negation: sendtrk tracks some packet types only
    if (tracking && r.table_lookup == FIREWALL_LOOKUP_SENDER_TRACKING && (r.negate_set & FIREWALL_HAS_PACKET_TYPE)) {
      return "!pt not used with tl:sendtrk";
    }
    if (!packet_tracking && (r.param_set & FIREWALL_HAS_LIMIT_SLOT)) return "ls needs tl:pkttrk";
    if (tracking && r.table_lookup == FIREWALL_LOOKUP_SENDER_TRACKING
        && (uint32_t)r.limit_burst * ((r.limit_recovery + 59) / 60) > SENDER_TRACKING_MAX_WINDOW) {
      static char err[64];
      int n = sprintf(err, "lr too long, for lb:%d the longest is lr:", r.limit_burst);
      formatRecovery((uint32_t)(SENDER_TRACKING_MAX_WINDOW / r.limit_burst) * 60, &err[n]);
      return err;
    }

    // the rule must fit a saved line and a command ("<n> - <config>"): long ch names and rg names can make it too long
    char line[FIREWALL_COMMAND_MAX + 64];
    int line_len = sprintf(line, "%d - ", number);
    if (line_len + formatConfig(&r, &line[line_len]) > FIREWALL_COMMAND_MAX - 1) {
      return "rule too long, use shorter ch or rg names";
    }

    // a sendtrk rule needs a sendtrk number for its clocks: the one the slot holds, or a free one
    bool sender_tracking = isSenderTracking(&r);
    int sender_number = senderNumber(number);
    if (sender_tracking && sender_number < 0) {
      sender_number = nextSenderNumber();
      if (sender_number < 0) return "too many tl:sendtrk rules, at most 32";
    }

    if (reset) {   // a new rule: its sender clocks start over (field edits keep them)
      r.match_count = 0;
      forgetSenders(number);
      _log.forgetRule(number);   // the old rule's log entries aren't the new rule's drops
#if FIREWALL_CPU_ENABLED
      _cpu.forgetRule(number);   // as match_count
#endif
    }
    if (sender_tracking) {
      _sender_numbers[number] = (uint8_t)(sender_number + 1);
    } else {
      releaseSenderNumber(number);   // stopped using sendtrk (if it did): its clocks are forgotten
    }
    _rules[number] = r;
    return nullptr;
  }

  // Replaces all rules with FIREWALL_DEFAULT_RULES, and the hop distance settings with HOP_DIST_DEFAULTS. A default
  // rule that fails to parse is left empty (debug builds print why).
  void loadDefaults() {
    clear();
    _dist.setDefaults();
    for (int i = 0; i < FIREWALL_MAX_RULES && FIREWALL_DEFAULT_RULES[i] != nullptr; i++) {
      const char* err = set(i, true, FIREWALL_DEFAULT_RULES[i]);
      if (err != nullptr) MESH_DEBUG_PRINTLN("FirewallTable: default rule %d: %s, left empty", i, err);
    }
  }

  // empties every slot (and forgets every sender clock, empties the firewall log and the CPU counts)
  void clear() {
    for (int i = 0; i < FIREWALL_MAX_RULES; i++) _rules[i] = FirewallRule();
    memset(_sender_numbers, 0, sizeof(_sender_numbers));
    _senders.clear();
    _log.clear();
#if FIREWALL_CPU_ENABLED
    _cpu.clear();
#endif
  }

  // number of slots holding a rule
  int getCount() const {
    int n = 0;
    for (int i = 0; i < FIREWALL_MAX_RULES; i++) {
      if (_rules[i].param_set != 0) n++;
    }
    return n;
  }

  // the rule in slot 'number' (0..FIREWALL_MAX_RULES-1), or nullptr if the slot is empty or out of range
  const FirewallRule* getRule(int number) const {
    if (number < 0 || number >= FIREWALL_MAX_RULES) return nullptr;
    if (_rules[number].param_set == 0) return nullptr;
    return &_rules[number];
  }

  // true if a packet fails a rule field: it didn't match the field ('matched' false), or the field is negated
  // ('bit' in 'negate_set') and it did
  static bool failed(bool matched, uint16_t negate_set, uint16_t bit) {
    return matched == ((negate_set & bit) != 0);
  }

  // Repeaters the packet has really passed: its path hashes, less any dummy 3-byte 000000 hashes at the start (a
  // sender can pre-fill the path with them so the packet is relayed only a few times, as reports do).
  static uint8_t realHopCount(const mesh::Packet* packet) {
    uint8_t count = packet->getPathHashCount();
    if (packet->getPathHashSize() != 3) return count;
    uint8_t dummy = 0;
    while (dummy < count) {
      const uint8_t* h = &packet->path[dummy * 3];
      if (h[0] != 0 || h[1] != 0 || h[2] != 0) break;
      dummy++;
    }
    return count - dummy;
  }

  // set() name of a PAYLOAD_TYPE_* value, or "" if it has none (use the number)
  static const char* packetTypeName(uint8_t type) {
    // names, indexed by PAYLOAD_TYPE_* value ("" = unused type)
    static const char* names[16] = { "req", "resp", "txt", "ack", "adv", "grptxt", "grpdata", "anonreq",
                                     "path", "trace", "multi", "ctrl", "", "", "", "raw" };
    if (type >= 16) return "";
    return names[type];
  }

  // set() name of a ROUTE_TYPE_* value, or "" if it has none (use the number)
  static const char* routeTypeName(uint8_t type) {
    static const char* names[4] = { "tflood", "flood", "direct", "tdirect" };   // indexed by ROUTE_TYPE_* value
    if (type >= 4) return "";
    return names[type];
  }

  // Writes the value of field 'key' of rule 'r', as set() takes it. Returns the length, or -1 if it isn't set.
  int formatField(const FirewallRule* r, const char* key, char* dest) const {
    if (isKey(key, "nm")) {
      if (r->name[0] == 0) return -1;
      return sprintf(dest, "%s", r->name);
    }
    if (isKey(key, "pt")) {
      if (!(r->param_set & FIREWALL_HAS_PACKET_TYPE)) return -1;
      const char* name = packetTypeName(r->packet_type);
      if (name[0] != 0) return sprintf(dest, "%s", name);
      return sprintf(dest, "%d", r->packet_type);
    }
    if (isKey(key, "hp")) {   // N, or a range A-B (>dN / <dN for the setting ranges only they can write)
      if (!(r->param_set & FIREWALL_HAS_HOP_COUNT)) return -1;
      return formatHops(r->hop_min, r->hop_max, dest);
    }
    if (isKey(key, "rb")) {
      if (!(r->param_set & FIREWALL_HAS_ROUTE_BYTES)) return -1;
      return sprintf(dest, "%d", r->route_bytes);
    }
    if (isKey(key, "rt")) {
      if (!(r->param_set & FIREWALL_HAS_ROUTE_TYPE)) return -1;
      return sprintf(dest, "%s", routeTypeName(r->route_type));
    }
    if (isKey(key, "ch")) {   // the channel's name if it was set by name, else its hash
      if (!(r->param_set & FIREWALL_HAS_CHANNEL_HASH)) return -1;
      if (r->channel_name != 0) return sprintf(dest, "%s", _channel_names[r->channel_name - 1].name);
      return sprintf(dest, "%02x", r->channel_hash);
    }
    if (isKey(key, "rg")) {   // the region's name ("#<id>?" if it's no longer in the region list)
      if (!(r->param_set & FIREWALL_HAS_REGION)) return -1;
      if (r->region_id == 0) return sprintf(dest, "*");
      RegionEntry* region = nullptr;
      if (_regions != nullptr) region = _regions->findById(r->region_id);
      if (region == nullptr) return sprintf(dest, "#%d?", r->region_id);
      return sprintf(dest, "%s", region->name);
    }
    if (isKey(key, "lb")) {
      if (!(r->param_set & FIREWALL_HAS_LIMIT_BURST)) return -1;
      return sprintf(dest, "%d", r->limit_burst);
    }
    if (isKey(key, "ls")) {
      if (!(r->param_set & FIREWALL_HAS_LIMIT_SLOT)) return -1;
      return sprintf(dest, "%d", r->limit_slot);
    }
    if (isKey(key, "lr")) {
      if (!(r->param_set & FIREWALL_HAS_LIMIT_RECOVERY)) return -1;
      return formatRecovery(r->limit_recovery, dest);
    }
    if (isKey(key, "tl")) {
      if (!(r->param_set & FIREWALL_HAS_TABLE_LOOKUP)) return -1;
      const char* name = tableLookupName(r->table_lookup);
      if (name[0] == 0) return sprintf(dest, "%d", r->table_lookup);
      return sprintf(dest, "%s", name);
    }
    if (isKey(key, "ac")) return sprintf(dest, "%s", actionName(r->action));
    if (isKey(key, "en")) return sprintf(dest, "%d", isEnabled(r) ? 1 : 0);
    if (isKey(key, "em")) {
      uint8_t tier = ruleEmcom(r) & EMCOM_TIER_MASK;
      if (tier == 0) return -1;
      return sprintf(dest, "%d", tier);
    }
    return -1;
  }

  // true unless rule 'r' is disabled (en:0)
  static bool isEnabled(const FirewallRule* r) {
    return !(r->flags & FIREWALL_RULE_DISABLED);
  }

  // the em setting of rule 'r', as emcomActive() takes it: the tier, and EMCOM_NEGATED for !em:N
  static uint8_t ruleEmcom(const FirewallRule* r) {
    uint8_t em = (r->flags & FIREWALL_RULE_EMCOM_MASK) >> FIREWALL_RULE_EMCOM_SHIFT;
    if (em != 0 && (r->negate_set & FIREWALL_HAS_EMCOM)) em |= EMCOM_NEGATED;
    return em;
  }

  // Writes the state notes of rule 'r' for lists, each after 'sep': "en:0" if disabled, then its em setting
  // ("em:2", "!em:1"). Returns the length, 0 if neither.
  static int formatNotes(const FirewallRule* r, const char* sep, char* dest) {
    int n = 0;
    dest[0] = 0;
    if (!isEnabled(r)) n += sprintf(&dest[n], "%sen:0", sep);
    char em[8];
    if (formatEmcom(ruleEmcom(r), em) > 0) n += sprintf(&dest[n], "%s%s", sep, em);
    return n;
  }

  // enabled rules with em:N (not !em:N) that are checked at emergency level 'level', for the 'emcom' reply
  int countEmcomRules(uint8_t level) const {
    int n = 0;
    for (int i = 0; i < FIREWALL_MAX_RULES; i++) {
      const FirewallRule* r = getRule(i);
      if (r == nullptr || !isEnabled(r)) continue;
      uint8_t em = ruleEmcom(r);
      if ((em & EMCOM_TIER_MASK) != 0 && !(em & EMCOM_NEGATED) && emcomActive(em, level)) n++;
    }
    return n;
  }

  // Writes rule 'number' as set() config (set() keeps a rule short enough for a saved line). Returns the length,
  // 0 if the slot is empty.
  int format(int number, char* dest) const {
    dest[0] = 0;
    const FirewallRule* r = getRule(number);
    if (r == nullptr) return 0;
    return formatConfig(r, dest);
  }

  // Writes rule 'r' as set() config. Returns the length.
  int formatConfig(const FirewallRule* r, char* dest) const {
    dest[0] = 0;
    int n = 0;
    for (const char* key = FIREWALL_FIELD_KEYS; *key != 0; key += 3) {
      if (isKey(key, "en") && isEnabled(r)) continue;   // en:0 only, so enabled rules read as before
      int start = n;
      if (n > 0) dest[n++] = ' ';
      n += formatFieldKey(r, key, &dest[n]);
      int len = formatField(r, key, &dest[n]);
      if (len < 0) {
        n = start;   // field not set: take its key back out
        dest[n] = 0;
      } else {
        n += len;
      }
    }
    return n;
  }

  // Writes every rule as a command that recreates it ("fw <n> - <config>"), one per line, after a
  // "set fw.enabled" line and the hop distance settings. For the serial console ('fw show'): too long for one reply.
  void printAll(Print& out, bool enabled) const {
    if (enabled) {
      out.print("set fw.enabled 1\n");
    } else {
      out.print("set fw.enabled 0\n");
    }
    char line[FIREWALL_COMMAND_MAX + 8];
    for (int i = 0; i < HOP_DIST_COUNT; i++) {
      sprintf(line, "set fw.d%d %d\n", i + 1, _dist.get(i));
      out.print(line);
    }
    for (int i = 0; i < FIREWALL_MAX_RULES; i++) {
      if (getRule(i) == nullptr) continue;
      formatLine(i, line);   // "<n> - <config>", as in the saved file
      out.print("fw ");
      out.print(line);
      out.print("\n");
    }
  }

  // Every rule's match count, for the serial console ('fw counts'): too long for one reply. "firewall on" / "off",
  // then a header and one "slot name action matches" line per rule.
  void printCounts(Print& out, bool enabled) const {
    out.print(enabled ? "firewall on\n" : "firewall off\n");
    char line[64];
    sprintf(line, "%-11s %-5s %10s\n", "rule", "ac", "matches");
    out.print(line);
    int rules = 0;
    for (int i = 0; i < FIREWALL_MAX_RULES; i++) {
      const FirewallRule* r = getRule(i);
      if (r == nullptr) continue;
      const char* name = r->name;
      if (name[0] == 0) name = "?";
      char notes[16];
      formatNotes(r, "  ", notes);
      sprintf(line, "%2d %-8s %-5s %10lu%s\n", i, name, actionName(r->action), (unsigned long)r->match_count, notes);
      out.print(line);
      rules++;
    }
    if (rules == 0) out.print("no rules\n");
  }

  // The sender tracking table, every sendtrk rule, for the serial console ('fw senders'): too long for one reply.
  //   senders: <tracked> tracked, <in use>/<size> records, <n> replaced since clear
  //   one line per sendtrk rule: slot, name, tracked, maxed (its next packet would be dropped), dropped (the
  //   rule's match count), window (lb x lr)
  // tracked: clocks still in effect. replaced: records whose limits were lost early, as the table was full.
  void printSenders(Print& out, uint64_t uptime_millis) {
    uint16_t tracked[FIREWALL_MAX_RULES];
    uint16_t maxed[FIREWALL_MAX_RULES];
    int total;
    countSenders(uptime_millis, tracked, maxed, total);

    char line[160];   // a rule line with both notes: ~135
    sprintf(line, "senders: %d tracked, %d/%d records, %lu replaced since clear\n", total, _senders.getCount(),
            SENDER_TRACKING_SIZE, (unsigned long)_senders.getReplaced());
    out.print(line);
    sprintf(line, "%-11s %8s %9s %9s  %s\n", "# rule", "tracked", "maxed", "dropped", "window");
    out.print(line);
    int rules = 0;
    for (int i = 0; i < FIREWALL_MAX_RULES; i++) {
      const FirewallRule* r = getRule(i);
      if (r == nullptr || !isSenderTracking(r)) continue;
      const char* name = r->name;
      if (name[0] == 0) name = "?";
      char window[16];
      formatWindow(senderWindowMinutes(r), window);
      // dropped: the rule's match count (an ac:fwd rule forwards those packets instead: marked "fwd"; an ac:count
      // rule only counts them: marked "count"; a !tl:sendtrk rule counts the packets within their allowance: marked
      // "within")
      bool within = (r->negate_set & FIREWALL_HAS_TABLE_LOOKUP) != 0;
      char notes[16];
      formatNotes(r, "  ", notes);
      sprintf(line, "%2d %-8s %8d %9d %9lu  %s%s%s%s\n", i, name, tracked[i], maxed[i], (unsigned long)r->match_count,
              window, notes, within ? "  (within: packets within their allowance)" : "",
              r->action == FIREWALL_ACTION_FORWARD ? "  (fwd: forwarded, not dropped)"
              : r->action == FIREWALL_ACTION_COUNT ? "  (count: counted, not dropped)" : "");
      out.print(line);
      rules++;
    }
    if (rules == 0) out.print("no sendtrk rules\n");
  }

#if FIREWALL_CPU_ENABLED
  // 'fw cpu' / 'fw cpu clear' for the serial console. 'command' is the text after "fw". 'fw cpu' prints the clock
  // ticks per microsecond, then one line per rule: slot, name, count (packets it checked), avg_us and max_us (per packet), total_ms.
  // 'fw cpu clear' resets the counts. Returns false (nothing printed) if 'command' isn't one of these.
  bool printCpu(Print& out, const char* command) {
    while (*command == ' ') command++;
    if (strcmp(command, "cpu clear") == 0) {
      _cpu.clear();
      out.print("OK - cpu counts cleared\n");
      return true;
    }
    if (strcmp(command, "cpu") != 0) return false;

    typedef FirewallCpu<FIREWALL_MAX_RULES> Cpu;
    char line[80];
    sprintf(line, "cpu: %lu ticks per us\n", (unsigned long)Cpu::ticksPerMicro());   // 1: timed with micros()
    out.print(line);
    sprintf(line, "%-11s %9s %9s %9s %10s\n", "# rule", "count", "avg_us", "max_us", "total_ms");
    out.print(line);
    int rules = 0;
    for (int i = 0; i < FIREWALL_MAX_RULES; i++) {
      const FirewallRule* r = getRule(i);
      if (r == nullptr) continue;
      const char* name = r->name;
      if (name[0] == 0) name = "?";
      const FirewallRuleCpu& c = _cpu.get(i);
      char avg[16], max[16], total[16];
      Cpu::formatTime(c.count > 0 ? c.ticks / c.count : 0, 1, avg);
      Cpu::formatTime(c.max_ticks, 1, max);
      Cpu::formatTime(c.ticks, 1000, total);
      sprintf(line, "%2d %-8s %9lu %9s %9s %10s\n", i, name, (unsigned long)c.count, avg, max, total);
      out.print(line);
      rules++;
    }
    if (rules == 0) out.print("no rules\n");
    return true;
  }
#endif

  // 'fw log' / 'fw log <n>' / 'fw log -' for the serial console: too long for one reply. 'command' is the text
  // after "fw". Prints the count since boot and the entries logged, then every logged drop (of rule n, or with no
  // rule matched), newest first:
  //   age, rule (slot and name, "- (none)": no rule matched, "- (old)": a rule since replaced), payload type,
  //   route type, hop count, the key of the rule's table ("pre a1b2c3d4", "src 3a via 9e", "ch 5e", "ls 0",
  //   "route 2 (north)", "hop req")
  // A filtered log leaves out the rule column. 'fw log csv [<n>|-]': the same drops as CSV (printLogCsv()).
  // Returns false (nothing printed) if 'command' isn't one of these, for handleCommand() to reply to.
  bool printLog(Print& out, const char* command, uint64_t uptime_millis) {
    while (*command == ' ') command++;
    if (memcmp(command, "log", 3) != 0 || (command[3] != 0 && command[3] != ' ')) return false;
    const char* p = &command[3];
    while (*p == ' ') p++;
    if (strcmp(p, "clear") == 0) return false;
    bool csv = isCommand(p, "csv");
    if (csv) p += 3;
    int filter = parseLogFilter(p);
    if (filter < FIREWALL_LOG_FILTER_ALL) return false;
    if (csv) {
      printLogCsv(out, filter, uptime_millis);
      return true;
    }

    char line[96];
    int logged = 0;
    for (int age = 0; age < _log.getCount(); age++) {
      if (logMatches(_log.getEntry(age), filter)) logged++;
    }
    int n = formatLogTotal(filter, line);
    sprintf(&line[n], " since boot, %d logged\n", logged);
    out.print(line);
    if (logged == 0) return true;
    if (filter == FIREWALL_LOG_FILTER_ALL) {
      sprintf(line, "%-5s %-12s %-8s %-7s %4s  %s\n", "# age", "rule", "type", "route", "hops", "key");
    } else {
      sprintf(line, "%-5s %-8s %-7s %4s  %s\n", "# age", "type", "route", "hops", "key");
    }
    out.print(line);

    for (int age = 0; age < _log.getCount(); age++) {
      const FirewallLogEntry* e = _log.getEntry(age);
      if (!logMatches(e, filter)) continue;
      char when[8], type[8], key[48];   // the longest key: "chan 39 (" + a 31-character name + ")"
      FirewallLog::formatAge(e->uptime_secs, uptime_millis, when);
      formatLogType(e, type);
      FirewallLog::formatKey(e, true, _route_policy, _channel_policy, key);
      const char* route = routeTypeName(e->routeType());
      if (filter == FIREWALL_LOG_FILTER_ALL) {
        char slot[4];
        const char* name;
        if (e->rule == FIREWALL_LOG_NO_RULE) {
          strcpy(slot, "-");
          name = "(none)";
        } else if (e->rule == FIREWALL_LOG_OLD_RULE) {
          strcpy(slot, "-");
          name = "(old)";
        } else {
          sprintf(slot, "%d", e->rule);
          const FirewallRule* r = getRule(e->rule);
          name = (r != nullptr && r->name[0] != 0) ? r->name : "?";
        }
        sprintf(line, "%5s %2s %-9s %-8s %-7s %4d  %s\n", when, slot, name, type, route, e->hops, key);
      } else {
        sprintf(line, "%5s %-8s %-7s %4d  %s\n", when, type, route, e->hops, key);
      }
      out.print(line);
    }
    return true;
  }

  // CLI 'set fw.d<1-3> <0-63>' and 'get fw.d<1-3>', the hop distance settings. Returns false if 'command' isn't
  // one of these (the shared CLI has fw.enabled). A change applies at once, and is saved with the rules ('fw save').
  // The reply names the rules whose hp now covers no hops (a setting moved past the range's other end).
  bool handleSetting(const char* command, char* reply) {
    bool is_set = memcmp(command, "set ", 4) == 0;
    if (!is_set && memcmp(command, "get ", 4) != 0) return false;
    const char* key = &command[4];
    while (*key == ' ') key++;
    const char* end = key;
    while (*end != 0 && *end != ' ') end++;
    int index = HopDistance::settingIndex(key, end - key);
    if (index < 0) return false;
    if (!is_set) {
      sprintf(reply, "> %d", _dist.get(index));
      return true;
    }
    const char* err = setDistance(key);
    if (err != nullptr) {
      sprintf(reply, "Err - %s", err);
      return true;
    }
    int n = sprintf(reply, "OK - not saved (fw save), rules ");
    int prefix = n;   // the rules part is left out if no rule is listed
    int list = 0;
    for (int i = 0; i < FIREWALL_MAX_RULES; i++) {
      const FirewallRule* r = getRule(i);
      if (r == nullptr || !(r->param_set & FIREWALL_HAS_HOP_COUNT)) continue;
      int lo, hi;
      if (hopRange(r, lo, hi)) continue;
      list = addSlotToList(&reply[prefix], list, i, TABLE_REPLY_MAX - prefix - 14);   // room for " match no hops"
    }
    if (list > 0) {
      strcpy(&reply[prefix + list], " match no hops");
    } else {
      reply[prefix - 8] = 0;   // no ", rules "
    }
    return true;
  }

  // CLI 'fw' ('command' is the text after "fw"). Replies, except show pages, can be pasted back as commands.
  // 'enabled': the fw.enabled setting, shown by the slot list and show pages.
  //   fw                     slots in use, eg. "0,1,2" (then " (firewall off)" if it's off)
  //   fw show                every rule, serial console only: handled by MyMesh (printAll())
  //   fw counts              every rule's match count, serial console only: handled by MyMesh (printCounts())
  //   fw show<p>            page p of FIREWALL_PAGE_SLOTS slots: "firewall on" / "firewall off", then
  //                          "slot name match_count [en:0] [em:N|!em:N]" lines (en:0: disabled)
  //   fw <n>                 rule n, eg. "nm:advlm1 pt:adv ac:fwd", "-" if empty (the same as 'fw <n> show')
  //   fw <n> <words>         key:value sets a field, key shows it, show the whole rule, - clears the slot
  //                          first. All or nothing. Replies the shown values, or "OK". An hp with a hop distance
  //                          setting shows its hops now too, eg. "hp:>d2 (8-63)".
  //   fw <name> [<words>]    the same for the rule with that name (a word that isn't a number or a command),
  //                          refused if no rule or more than one has it. Replies "OK - rule <n>" for sets, and
  //                          '-' then fields keeps the name unless nm is given.
  //   fw insert <n>          opens slot n, moving rules down to the next empty slot
  //   fw collapse <n>        removes empty slot n, moving all later slots up
  //   fw clear | setdefault | save | reload   (setdefault isn't saved until 'fw save')
  //   fw unsave              removes the saved rules (the current ones stay): the defaults load at boot
  //   fw senders             the whole sender tracking table, serial console only: handled by MyMesh (printSenders())
  //   fw senders clear       forgets every sender clock, and starts the replaced count over
  //   fw senders autofill [n] fills free records (or n of them) with made-up active senders, for testing
  //   fw senders<p>          page p of the sender tracking table (tl:sendtrk): senders still tracked (limits in
  //                          effect), then "slot name tracked/maxed (dropped)" per sendtrk rule, maxed: senders whose
  //                          next packet would be dropped, dropped: the rule's match count ("fwd" / "count" after it on a rule that
  //                          doesn't drop). 'uptime_millis': now.
  //   fw log [<n>|-]         the firewall log, serial console only: handled by MyMesh (printLog())
  //   fw log<p> [<n>|-]      page p of FIREWALL_LOG_PAGE_ENTRIES logged drops, newest first (of rule n, or with no
  //                          rule matched): "drops: <since boot>" (or "rule <n> <name>: <its match count> drops|matches", "no
  //                          rule: <n> drops"), then "<age> <slot> <type> <hops> <key>" lines (no slot when
  //                          filtered), the key without its label (see formatLogPage())
  //   fw log csv [<n>|-]     the firewall log as CSV, serial console only: handled by MyMesh (printLogCsv())
  //   fw log clear           empties the log (the counts since boot stay)
  //   fw cpu                 CPU time per rule, serial console only: handled by MyMesh (printCpu())
  //   fw cpu<p>              page p of FIREWALL_PAGE_SLOTS slots (as fw show<p>): "# count avg_us total_ms", then
  //                          "<slot> <count> <avg_us> <total_ms>" lines (see formatCpuPage())
  //   fw cpu clear           resets the CPU counts
  void handleCommand(const char* command, char* reply, bool enabled, uint64_t uptime_millis) {
    while (*command == ' ') command++;

    if (*command == 0) {   // the slots in use
      int n = 0;
      for (int i = 0; i < FIREWALL_MAX_RULES; i++) {
        if (getRule(i) == nullptr) continue;
        n = addSlotToList(reply, n, i);
      }
      if (n == 0) n = sprintf(reply, "none");
      if (!enabled) strcpy(&reply[n], " (firewall off)");

    } else if (strcmp(command, "clear") == 0) {
      clear();
      strcpy(reply, "OK - all rules cleared, no flood-routed packets are forwarded");

    } else if (isCommand(command, "insert") || isCommand(command, "collapse")) {
      bool insert = command[0] == 'i';
      const char* p = command;
      while (*p != 0 && *p != ' ') p++;   // skip the command word
      while (*p == ' ') p++;
      int number = parseSlotNumber(p);
      if (number < 0 || number >= FIREWALL_MAX_RULES || *p != 0) {
        if (insert) {
          sprintf(reply, "Err - use: fw insert <0-%d>", FIREWALL_MAX_RULES - 1);
        } else {
          sprintf(reply, "Err - use: fw collapse <0-%d>", FIREWALL_MAX_RULES - 1);
        }
        return;
      }
      if (insert) {
        insertSlot(number, reply);
      } else {
        collapseSlot(number, reply);
      }

    } else if (strcmp(command, "setdefault") == 0) {
      loadDefaults();
      sprintf(reply, "OK - %d default rules and fw.d1-3 loaded, not saved", getCount());

    } else if (strcmp(command, "save") == 0) {
      int count = save();
      if (count < 0) {
        strcpy(reply, "Err - save failed");
      } else {
        sprintf(reply, "OK - %d rules saved", count);
      }

    } else if (strcmp(command, "reload") == 0) {
      if (_fs == nullptr || !_fs->exists(FIREWALL_FILE)) {
        strcpy(reply, "Err - nothing saved, nothing changed");
        return;
      }
      const char* err = load();
      if (err != nullptr) {
        sprintf(reply, "Err - %s, defaults loaded (not saved)", err);
      } else {
        int n = sprintf(reply, "OK - %d rules loaded", getCount());
        if (_skipped > 0) sprintf(&reply[n], ", %d skipped (%s)", _skipped, _skipped_note);
      }

    } else if (isPagedCommand(command, "senders")) {   // the sender tracking table, per sendtrk rule
      const char* p = &command[7];
      if (*p == 0) {   // the whole table: serial console only, printed by MyMesh
        strcpy(reply, "Err - fw senders: serial console only, use fw senders<p>");
        return;
      }
      if (strcmp(p, " clear") == 0) {
        _senders.clear();
        strcpy(reply, "OK - senders cleared");
        return;
      }
      if (memcmp(p, " autofill", 9) == 0 && (p[9] == 0 || p[9] == ' ')) {
        autofillSenders(&p[9], uptime_millis, reply);
        return;
      }
      int page = parseSlotNumber(p);
      if (page < 1 || *p != 0) {
        strcpy(reply, "Err - use: fw senders<p>");
        return;
      }
      formatSenders(page, uptime_millis, reply);

    } else if (isPagedCommand(command, "cpu")) {   // CPU time per rule
#if FIREWALL_CPU_ENABLED
      const char* p = &command[3];
      if (*p == 0) {   // the whole table: serial console only, printed by MyMesh
        strcpy(reply, "Err - fw cpu: serial console only, use fw cpu<p>");
      } else if (strcmp(p, " clear") == 0) {
        _cpu.clear();
        strcpy(reply, "OK - cpu counts cleared");
      } else {
        int page = parseSlotNumber(p);
        if (page < 1 || (page - 1) * FIREWALL_PAGE_SLOTS >= FIREWALL_MAX_RULES || *p != 0) {
          sprintf(reply, "Err - use: fw cpu<1-%d> or fw cpu clear",
                  (FIREWALL_MAX_RULES + FIREWALL_PAGE_SLOTS - 1) / FIREWALL_PAGE_SLOTS);
        } else {
          formatCpuPage(page, reply);
        }
      }
#else
      strcpy(reply, "Err - no fw cpu in this build");
#endif

    } else if (isPagedCommand(command, "log")) {   // the firewall log: recently dropped packets
      handleLogCommand(&command[3], reply, uptime_millis);

    } else if (strcmp(command, "unsave") == 0) {   // remove the saved rules, so the defaults load at boot
      if (_fs == nullptr || !_fs->exists(FIREWALL_FILE)) {
        strcpy(reply, "OK - nothing saved");
      } else if (!_fs->remove(FIREWALL_FILE)) {
        strcpy(reply, "Err - remove failed");
      } else {
        strcpy(reply, "OK - saved rules removed, defaults load at boot (or fw setdefault)");
      }

    } else if (isPagedCommand(command, "show")) {   // a page of slots
      const char* p = &command[4];
      int page = parseSlotNumber(p);
      int first = (page - 1) * FIREWALL_PAGE_SLOTS;
      if (page < 1 || first >= FIREWALL_MAX_RULES || *p != 0) {
        sprintf(reply, "Err - use: fw show<1-%d>", (FIREWALL_MAX_RULES + FIREWALL_PAGE_SLOTS - 1) / FIREWALL_PAGE_SLOTS);
        return;
      }
      // "firewall on" / "off", then one line per rule: slot, name, match count, en:0 if disabled, its em setting
      // (the first line keeps the rules left-aligned in clients that put a prompt before it)
      int n;
      if (enabled) {
        n = sprintf(reply, "firewall on");
      } else {
        n = sprintf(reply, "firewall off");
      }
      int more = 0;
      int shown = 0;
      for (int i = first; i < first + FIREWALL_PAGE_SLOTS && i < FIREWALL_MAX_RULES; i++) {
        const FirewallRule* r = getRule(i);
        if (r == nullptr) continue;
        const char* name = r->name;
        if (name[0] == 0) name = "?";
        char item[40];
        char notes[16];
        formatNotes(r, " ", notes);
        int len = sprintf(item, "%d %s %lu%s", i, name, (unsigned long)r->match_count, notes);
        n = addLine(reply, n, item, len, more);
        shown++;
      }
      if (shown == 0 && more == 0) {   // the page's slot range, eg. "no rules 6-11"
        int last = first + FIREWALL_PAGE_SLOTS - 1;
        if (last >= FIREWALL_MAX_RULES) last = FIREWALL_MAX_RULES - 1;
        sprintf(reply, "no rules %d-%d", first, last);
      } else if (more > 0) {
        sprintf(&reply[n], "\n+%d more", more);
      }
      // "..." on its own line: a later page has rules
      for (int i = first + FIREWALL_PAGE_SLOTS; i < FIREWALL_MAX_RULES; i++) {
        if (getRule(i) != nullptr) {
          strcat(reply, "\n...");
          break;
        }
      }

    } else {   // one slot, by number or by rule name
      const char* p = command;
      int number = parseSlotNumber(p);
      bool by_name = false;
      if (number < 0) {   // not a number: a rule name
        const char* end = command;
        while (*end != 0 && *end != ' ') end++;
        number = findByName(command, end - command, reply);
        if (number < 0) return;
        by_name = true;
        p = end;
        while (*p == ' ') p++;
      } else if (number >= FIREWALL_MAX_RULES) {
        sprintf(reply, "Err - use: fw [<0-%d>|<name> [-] [key:value|key ...]]|show<p>|insert <n>|collapse <n>|clear|setdefault|save|reload|unsave|senders<p>|log<p>",
                FIREWALL_MAX_RULES - 1);
        return;
      }

      if (*p == 0) {   // no words: the whole rule
        formatRule(number, reply);
        return;
      }

      // check every word, and gather the sets into one set() config
      char config[FIREWALL_COMMAND_MAX + 1];
      int config_len = 0;
      bool reset = false;
      bool any_show = false;
      const char* q = p;
      while (true) {
        while (*q == ' ') q++;
        if (*q == 0) break;
        const char* word = q;
        while (*q != 0 && *q != ' ') q++;
        int len = q - word;

        if (len == 1 && word[0] == '-') {   // clear the slot first
          reset = true;
        } else if (len == 4 && memcmp(word, "show", 4) == 0) {   // show the whole rule
          any_show = true;
        } else if (memchr(word, ':', len) != nullptr) {   // a set: checked by set()
          if (config_len + len + 1 > FIREWALL_COMMAND_MAX) {
            strcpy(reply, "Err - command too long");
            return;
          }
          memcpy(&config[config_len], word, len);
          config_len += len;
          config[config_len++] = ' ';
        } else if (len == 2 && isFieldKey(word)) {   // a show: a field key
          any_show = true;
        } else {
          if (len > 12) len = 12;
          sprintf(reply, "Err - unknown field %.*s", len, word);
          return;
        }
      }
      config[config_len] = 0;

      // rewriting a rule found by name ('-' then fields) keeps its name, unless the fields give a new one
      if (by_name && reset && config_len > 0 && !hasNameField(config)) {
        const char* name = getRule(number)->name;
        int name_len = strlen(name);
        if (config_len + name_len + 4 > FIREWALL_COMMAND_MAX) {
          strcpy(reply, "Err - command too long");
          return;
        }
        memmove(&config[name_len + 4], config, config_len + 1);
        memcpy(config, "nm:", 3);
        memcpy(&config[3], name, name_len);
        config[name_len + 3] = ' ';
      }

      if (reset || config_len > 0) {
        const char* err = set(number, reset, config);
        if (err != nullptr) {
          sprintf(reply, "Err - %s", err);
          return;
        }
      }
      if (!any_show) {
        if (!by_name) {
          strcpy(reply, "OK");
        } else if (reset && config_len == 0) {
          sprintf(reply, "OK - rule %d cleared", number);
        } else {
          sprintf(reply, "OK - rule %d", number);
        }
        return;
      }

      // the shown values, in the order asked, after the changes
      const FirewallRule* r = getRule(number);
      int n = 0;
      int more = 0;
      reply[0] = 0;
      q = p;
      while (true) {
        while (*q == ' ') q++;
        if (*q == 0) break;
        const char* word = q;
        while (*q != 0 && *q != ' ') q++;
        int len = q - word;
        char item[FIREWALL_COMMAND_MAX];
        int item_len;
        if (len == 4 && memcmp(word, "show", 4) == 0) {   // the whole rule
          item_len = formatRule(number, item);
        } else if (len != 2 || !isFieldKey(word)) {       // a set or '-'
          continue;
        } else {
          item_len = r != nullptr ? formatFieldKey(r, word, item) : sprintf(item, "%.2s:", word);
          int v = -1;
          if (r != nullptr) v = formatField(r, word, &item[item_len]);
          if (v < 0) {
            item_len += sprintf(&item[item_len], "-");
          } else {
            item_len += v;
            if (isKey(word, "hp")) item_len += formatHopsNow(r, &item[item_len]);   // eg. " (8-63)" for >d2
          }
        }
        if (n + 1 + item_len > TABLE_REPLY_MAX) {
          more++;
          continue;
        }
        if (n > 0) reply[n++] = ' ';
        strcpy(&reply[n], item);
        n += item_len;
      }
      if (more > 0) sprintf(&reply[n], " +%d more", more);
    }
  }

private:
  // Sets a hop distance setting from "fw.d<1-3> <0-63>". Returns nullptr, or an error message.
  const char* setDistance(const char* config) {
    static char err[40];
    while (*config == ' ') config++;
    const char* end = config;
    while (*end != 0 && *end != ' ') end++;
    int index = HopDistance::settingIndex(config, end - config);
    if (index < 0) return "unknown setting";
    const char* v = end;
    while (*v == ' ') v++;
    uint32_t value;
    if (!parseDecimal(v, strlen(v), HOP_DIST_MAX, value)) {
      sprintf(err, "use: set fw.d%d <0-%d>", index + 1, HOP_DIST_MAX);
      return err;
    }
    _dist.set(index, value);
    return nullptr;
  }

  // The hops rule 'r''s hp range covers now, 'lo' to 'hi' (within 0-63). False if none: a hop distance setting has
  // moved past the range's other end.
  bool hopRange(const FirewallRule* r, int& lo, int& hi) const {
    lo = _dist.resolve(r->hop_min);
    hi = _dist.resolve(r->hop_max);
    if (lo < 0) lo = 0;
    if (hi > 63) hi = 63;
    return lo <= hi;
  }

  // Writes an hp range as set() takes it: N, A-B, or >dN / >dN+ (dN+ / dN+ plus one to 63) and <dN (0 to dN less
  // one), the forms only they can write; ranges of numbers as before. Returns the length.
  static int formatHops(uint8_t lo, uint8_t hi, char* dest) {
    if (HopDistance::isVar(lo) && hi == 63 && HopDistance::varOffset(lo) >= 1) {   // >dN, >dN+
      uint8_t v = lo;
      HopDistance::shift(v, -1);
      dest[0] = '>';
      return 1 + HopDistance::format(v, &dest[1]);
    }
    if (lo == 0 && HopDistance::isVar(hi) && HopDistance::varOffset(hi) == -1) {   // <dN
      uint8_t v = hi;
      HopDistance::shift(v, 1);
      dest[0] = '<';
      return 1 + HopDistance::format(v, &dest[1]);
    }
    int n = HopDistance::format(lo, dest);
    if (lo == hi) return n;
    dest[n++] = '-';
    return n + HopDistance::format(hi, &dest[n]);
  }

  // For an hp with a hop distance setting: writes its hops now, " (8-63)", " (8)" or " (none)". Returns the length,
  // 0 (nothing written) for an hp of numbers only.
  int formatHopsNow(const FirewallRule* r, char* dest) const {
    dest[0] = 0;
    if (!((r->hop_min | r->hop_max) & HOP_DIST_VAR)) return 0;
    int lo, hi;
    if (!hopRange(r, lo, hi)) return sprintf(dest, " (none)");
    if (lo == hi) return sprintf(dest, " (%d)", lo);
    return sprintf(dest, " (%d-%d)", lo, hi);
  }

  // handleCommand() helpers

  // true if 'command' is the word 'word', alone or followed by a space
  static bool isCommand(const char* command, const char* word) {
    int len = strlen(word);
    return memcmp(command, word, len) == 0 && (command[len] == 0 || command[len] == ' ');
  }

  // true if 'command' is the word 'word', alone or followed by a space or a page number (eg. "show2"), so a rule
  // name that only starts with the word (eg. "logger") is taken as a name
  static bool isPagedCommand(const char* command, const char* word) {
    int len = strlen(word);
    char c = command[len];
    return memcmp(command, word, len) == 0 && (c == 0 || c == ' ' || (c >= '0' && c <= '9'));
  }

  // Finds the rule named by the first 'len' characters of 'name'. Returns its slot, or -1 with the error in 'reply'
  // (no rule has that name, or more than one has: then the number is needed).
  int findByName(const char* name, int len, char* reply) const {
    int found = -1;
    int count = 0;
    for (int i = 0; i < FIREWALL_MAX_RULES; i++) {
      const FirewallRule* r = getRule(i);
      if (r == nullptr || (int)strlen(r->name) != len || memcmp(r->name, name, len) != 0) continue;
      if (count == 0) found = i;
      count++;
    }
    if (count == 1) return found;
    if (len > FIREWALL_NAME_LEN) len = FIREWALL_NAME_LEN;   // longer names can't be in the table
    if (count == 0) {
      sprintf(reply, "Err - no rule named %.*s (help fw)", len, name);
    } else {
      int n = sprintf(reply, "Err - %.*s is in slots ", len, name);
      int list = 0;
      for (int i = 0; i < FIREWALL_MAX_RULES; i++) {
        const FirewallRule* r = getRule(i);
        if (r == nullptr || (int)strlen(r->name) != len || memcmp(r->name, name, len) != 0) continue;
        list = addSlotToList(&reply[n], list, i, TABLE_REPLY_MAX - n - 16);   // room for ", use the number"
      }
      strcpy(&reply[n + list], ", use the number");
    }
    return -1;
  }

  // true if a set() config has an nm field
  static bool hasNameField(const char* config) {
    for (const char* p = config; *p != 0; p++) {
      if ((p == config || p[-1] == ' ') && memcmp(p, "nm:", 3) == 0) return true;
    }
    return false;
  }

  // true if rule 'r' checks the sender tracking table (tl:sendtrk)
  static bool isSenderTracking(const FirewallRule* r) {
    return (r->param_set & FIREWALL_HAS_TABLE_LOOKUP) && r->table_lookup == FIREWALL_LOOKUP_SENDER_TRACKING;
  }

  // a sendtrk rule's window, lb x lr, in whole minutes (as SenderTracking counts)
  static uint32_t senderWindowMinutes(const FirewallRule* r) {
    return (uint32_t)r->limit_burst * ((r->limit_recovery + 59) / 60);
  }

  // 'fw senders autofill [<n>]', 'args' the text after "autofill": fills the free records (or 'n' of them) with
  // made-up senders, spread evenly over the sendtrk rules, each with ids of the kind its packet type tracks (see
  // SenderTracking::autofill()). Rules that can't track a sender (lb 0, a window too long, a pt the table doesn't
  // handle) and disabled rules are left out.
  void autofillSenders(const char* args, uint64_t uptime_millis, char* reply) {
    while (*args == ' ') args++;
    long n = SENDER_TRACKING_SIZE;
    if (*args != 0) {
      char* end;
      n = strtol(args, &end, 10);
      if (*args < '0' || *args > '9' || *end != 0 || n < 1 || n > SENDER_TRACKING_SIZE) {
        sprintf(reply, "Err - use: fw senders autofill [<1-%d>]", SENDER_TRACKING_SIZE);
        return;
      }
    }
    uint8_t slots[FIREWALL_MAX_RULES], kinds[FIREWALL_MAX_RULES];
    uint16_t windows[FIREWALL_MAX_RULES];
    int count = 0;
    for (int i = 0; i < FIREWALL_MAX_RULES; i++) {
      const FirewallRule* r = getRule(i);
      if (r == nullptr || !isSenderTracking(r) || !isEnabled(r)) continue;   // disabled: sees no packets
      uint32_t window = senderWindowMinutes(r);
      if (window == 0 || window > SENDER_TRACKING_MAX_WINDOW) continue;   // never tracks a sender
      uint8_t kind = SENDER_FILL_MIX;
      if (r->param_set & FIREWALL_HAS_PACKET_TYPE) {
        uint8_t t = r->packet_type;
        if (t == PAYLOAD_TYPE_ADVERT || t == PAYLOAD_TYPE_ANON_REQ) {
          kind = SENDER_FILL_KEY;
        } else if (t == PAYLOAD_TYPE_REQ || t == PAYLOAD_TYPE_RESPONSE || t == PAYLOAD_TYPE_TXT_MSG
                   || t == PAYLOAD_TYPE_PATH) {
          kind = SENDER_FILL_HASH;
        } else {
          continue;   // a packet type the table doesn't track
        }
      }
      if (senderNumber(i) < 0) continue;   // never: every sendtrk rule holds a number
      slots[count] = (uint8_t)senderNumber(i);
      kinds[count] = kind;
      windows[count] = (uint16_t)window;
      count++;
    }
    if (count == 0) {
      strcpy(reply, "Err - no sendtrk rules");
      return;
    }
    int added = _senders.autofill((int)n, count, slots, kinds, windows, uptime_millis,
                                  (uint32_t)micros() ^ (uint32_t)uptime_millis);
    sprintf(reply, "OK - %d added, %d/%d records", added, _senders.getCount(), SENDER_TRACKING_SIZE);
  }

  // Counts the sender clocks still in effect (ahead of now, after moving clocks long behind up to now): 'total',
  // per rule slot 'tracked' and 'maxed' (its next packet would be over the rule's limit).
  void countSenders(uint64_t uptime_millis, uint16_t tracked[FIREWALL_MAX_RULES], uint16_t maxed[FIREWALL_MAX_RULES],
                    int& total) {
    int8_t slot_of[SENDER_TRACKING_MAX_RULES];   // per sendtrk number: the slot holding it, -1 = none
    memset(slot_of, -1, sizeof(slot_of));
    for (int i = 0; i < FIREWALL_MAX_RULES; i++) {
      if (_sender_numbers[i] != 0) slot_of[_sender_numbers[i] - 1] = (int8_t)i;
    }
    _senders.recover(uptime_millis);
    total = 0;
    for (int i = 0; i < FIREWALL_MAX_RULES; i++) tracked[i] = maxed[i] = 0;
    for (int i = 0; i < SENDER_TRACKING_SIZE; i++) {
      int number, ahead;
      if (!_senders.getRecord(i, uptime_millis, number, ahead)) continue;   // not in use
      if (ahead == 0) continue;   // fully recovered: no limit in effect
      total++;
      int slot = (number >= 0 && number < SENDER_TRACKING_MAX_RULES) ? slot_of[number] : -1;
      const FirewallRule* r = getRule(slot);
      if (r == nullptr || !isSenderTracking(r)) continue;   // never: a freed number's clocks are forgotten
      tracked[slot]++;
      uint32_t lr = (r->limit_recovery + 59) / 60;   // whole minutes, as SenderTracking counts
      if ((uint32_t)ahead + lr > senderWindowMinutes(r)) maxed[slot]++;
    }
  }

  // the sendtrk number (SenderTracking's rule number) slot 'number' holds, or -1 if none
  int senderNumber(int number) const { return (int)_sender_numbers[number] - 1; }

  // a sendtrk number no slot holds, or -1 if all SENDER_TRACKING_MAX_RULES are taken
  int nextSenderNumber() const {
    uint32_t used = 0;
    for (int i = 0; i < FIREWALL_MAX_RULES; i++) {
      if (_sender_numbers[i] != 0) used |= 1UL << (_sender_numbers[i] - 1);
    }
    for (int n = 0; n < SENDER_TRACKING_MAX_RULES; n++) {
      if (!(used & (1UL << n))) return n;
    }
    return -1;
  }

  // forgets slot 'number's sender clocks, if it holds a sendtrk number (which it keeps)
  void forgetSenders(int number) {
    if (senderNumber(number) >= 0) _senders.forgetRule(senderNumber(number));
  }

  // forgets slot 'number's sender clocks and frees its sendtrk number, if it holds one
  void releaseSenderNumber(int number) {
    forgetSenders(number);
    _sender_numbers[number] = 0;
  }

  // Writes a window in minutes as days, hours and minutes, eg. "3d", "10h", "2h30m". Returns the length.
  static int formatWindow(uint32_t minutes, char* dest) {
    unsigned long d = minutes / 1440, h = (minutes % 1440) / 60, m = minutes % 60;
    int n = 0;
    if (d > 0) n += sprintf(&dest[n], "%lud", d);
    if (h > 0) n += sprintf(&dest[n], "%luh", h);
    if (m > 0 || n == 0) n += sprintf(&dest[n], "%lum", m);
    return n;
  }

  // 'fw senders<p>': "senders: <tracked>/<size>" (records whose limits are still in effect), " (overwriting)" if
  // they all are (a new sender then replaces the one closest to fully recovered, so its limits are lost early), then
  // "# rule tracked/maxed (dropped)", then page 'page' of the sendtrk rules, "<slot> <name> <tracked>/<maxed>
  // (<dropped>)": maxed: senders whose next packet would be dropped, dropped: the rule's match count (" fwd" after
  // it for an ac:fwd rule, which forwards them, " count" for an ac:count rule, which only counts them). "..." on its own line: a later page has rules.
  void formatSenders(int page, uint64_t uptime_millis, char* reply) {
    uint16_t tracked[FIREWALL_MAX_RULES];
    uint16_t maxed[FIREWALL_MAX_RULES];
    int total;
    countSenders(uptime_millis, tracked, maxed, total);

    int n = sprintf(reply, "senders: %d/%d", total, SENDER_TRACKING_SIZE);
    if (total >= SENDER_TRACKING_SIZE) n += sprintf(&reply[n], " (overwriting)");
    n += sprintf(&reply[n], "\n# rule tracked/maxed (dropped)");

    int first = (page - 1) * FIREWALL_SENDER_PAGE_RULES;   // index of the page's first sendtrk rule
    int index = 0;
    int shown = 0;
    int more = 0;
    bool later = false;
    for (int i = 0; i < FIREWALL_MAX_RULES; i++) {
      const FirewallRule* r = getRule(i);
      if (r == nullptr || !isSenderTracking(r)) continue;
      if (index++ < first) continue;
      if (shown == FIREWALL_SENDER_PAGE_RULES) {
        later = true;
        break;
      }
      const char* name = r->name;
      if (name[0] == 0) name = "?";
      char item[64];
      char notes[16];
      formatNotes(r, " ", notes);
      // dropped: the rule's match count (an ac:fwd rule forwards those packets instead: marked "fwd"; an ac:count
      // rule only counts them: marked "count"; a !tl:sendtrk rule counts the packets within their allowance: marked
      // "within")
      int len = sprintf(item, "%d %s %d/%d (%lu%s%s)%s", i, name, tracked[i], maxed[i], (unsigned long)r->match_count,
                        (r->negate_set & FIREWALL_HAS_TABLE_LOOKUP) ? " within" : "",
                        r->action == FIREWALL_ACTION_FORWARD ? " fwd"
                        : r->action == FIREWALL_ACTION_COUNT ? " count" : "", notes);
      n = addLine(reply, n, item, len, more);
      shown++;
    }
    if (shown == 0) {
      if (index == 0) {
        strcpy(&reply[n], "\nno sendtrk rules");
      } else {
        sprintf(reply, "Err - no page %d, %d sendtrk rules", page, index);
      }
      return;
    }
    if (more > 0) n += sprintf(&reply[n], "\n+%d more", more);
    if (later) strcpy(&reply[n], "\n...");
  }

#if FIREWALL_CPU_ENABLED
  // 'fw cpu<p>': "# cnt avg_us tot_ms", then one line per rule in page 'page's FIREWALL_PAGE_SLOTS slots (as
  // fw show<p>, whose page has the names): "<slot> <count> <avg_us> <total_ms>", count: packets the rule checked,
  // avg_us with one decimal, total_ms with one decimal below 10 ms, else whole. The page's slot range if it has no rules ("no rules 6-11"), "+N more"
  // if they don't all fit (a full page fits counts of up to 6 digits), then "..." on its own line if a later page has
  // rules.
  void formatCpuPage(int page, char* reply) const {
    typedef FirewallCpu<FIREWALL_MAX_RULES> Cpu;
    const int max_lines = 159 - 13;   // a reply holds 159 (160 with the NUL): room left for "\n+N more" and "\n..."
    int first = (page - 1) * FIREWALL_PAGE_SLOTS;
    int n = sprintf(reply, "# cnt avg_us tot_ms");
    int more = 0;
    int shown = 0;
    for (int i = first; i < first + FIREWALL_PAGE_SLOTS && i < FIREWALL_MAX_RULES; i++) {
      if (getRule(i) == nullptr) continue;
      const FirewallRuleCpu& c = _cpu.get(i);
      char avg[16], total[16], item[48];
      Cpu::formatTime(c.count > 0 ? c.ticks / c.count : 0, 1, avg);
      unsigned long total_ms = Cpu::wholeMillis(c.ticks);
      if (total_ms < 10) {   // tenths while small, so a new or cheap rule doesn't just show 0
        Cpu::formatTime(c.ticks, 1000, total);
      } else {
        sprintf(total, "%lu", total_ms);
      }
      int len = sprintf(item, "%d %lu %s %s", i, (unsigned long)c.count, avg, total);
      if (n + 1 + len > max_lines) {
        more++;
        continue;
      }
      reply[n++] = '\n';
      strcpy(&reply[n], item);
      n += len;
      shown++;
    }
    if (shown == 0 && more == 0) {
      int last = first + FIREWALL_PAGE_SLOTS - 1;
      if (last >= FIREWALL_MAX_RULES) last = FIREWALL_MAX_RULES - 1;
      n = sprintf(reply, "no rules %d-%d", first, last);
    } else if (more > 0) {
      n += sprintf(&reply[n], "\n+%d more", more);
    }
    for (int i = first + FIREWALL_PAGE_SLOTS; i < FIREWALL_MAX_RULES; i++) {   // a later page has rules
      if (getRule(i) != nullptr) {
        strcpy(&reply[n], "\n...");
        break;
      }
    }
  }
#endif

  // The filter at 'p' (the rest of the command): "" all drops, "<n>" rule n's, "-" drops with no rule matched.
  int parseLogFilter(const char* p) const {
    while (*p == ' ') p++;
    if (*p == 0) return FIREWALL_LOG_FILTER_ALL;
    if (p[0] == '-' && p[1] == 0) return FIREWALL_LOG_NO_RULE;
    int number = parseSlotNumber(p);
    if (number < 0 || number >= FIREWALL_MAX_RULES || *p != 0) return FIREWALL_LOG_FILTER_BAD;
    if (getRule(number) == nullptr) return FIREWALL_LOG_FILTER_EMPTY;
    return number;
  }

  static bool logMatches(const FirewallLogEntry* e, int filter) {
    return filter == FIREWALL_LOG_FILTER_ALL || e->rule == filter;
  }

  // Writes the since-boot count for 'filter': "drops: <n>", "rule <n> <name>: <n> drops" (its match count; "matches"
  // for a fwd or count rule, which drops nothing), or "no rule: <n> drops". Returns the length.
  int formatLogTotal(int filter, char* dest) const {
    if (filter == FIREWALL_LOG_FILTER_ALL) return sprintf(dest, "drops: %lu", (unsigned long)_log.getTotal());
    if (filter == FIREWALL_LOG_NO_RULE) return sprintf(dest, "no rule: %lu drops", (unsigned long)_log.getNoRuleTotal());
    const FirewallRule* r = getRule(filter);
    const char* name = (r != nullptr && r->name[0] != 0) ? r->name : "?";
    bool drops = r == nullptr || r->action == FIREWALL_ACTION_DROP;
    return sprintf(dest, "rule %d %s: %lu %s", filter, name, r != nullptr ? (unsigned long)r->match_count : 0UL,
                   drops ? "drops" : "matches");
  }

  // Writes an entry's payload type name (its number if it has none). Returns the length.
  static int formatLogType(const FirewallLogEntry* e, char* dest) {
    const char* name = packetTypeName(e->payloadType());
    if (name[0] != 0) return sprintf(dest, "%s", name);
    return sprintf(dest, "%d", e->payloadType());
  }

  // 'fw log...' ('p' is the text after "log"): a page, 'clear', or the serial console only error.
  void handleLogCommand(const char* p, char* reply, uint64_t uptime_millis) {
    static const char* usage = "Err - use: fw log<p> [<n>|-] or fw log clear";
    if (*p == 0) {   // the whole log: serial console only, printed by MyMesh
      strcpy(reply, "Err - fw log: serial console only, use fw log<p>");
      return;
    }
    if (*p == ' ') {
      while (*p == ' ') p++;
      if (strcmp(p, "clear") == 0) {
        _log.clear();
        strcpy(reply, "OK - firewall log cleared");
        return;
      }
      if (isCommand(p, "csv")) {   // CSV: serial console only, printed by MyMesh
        strcpy(reply, "Err - fw log csv: serial console only, use fw log<p>");
        return;
      }
      int filter = parseLogFilter(p);
      if (filter == FIREWALL_LOG_FILTER_EMPTY) {
        strcpy(reply, "Err - that slot is empty");
      } else if (filter < FIREWALL_LOG_FILTER_ALL) {
        strcpy(reply, usage);
      } else {   // the whole log of one rule: serial console only, printed by MyMesh
        strcpy(reply, "Err - fw log <n>: serial console only, use fw log<p> <n>");
      }
      return;
    }
    int page = parseSlotNumber(p);   // moves past the number and its spaces
    if (page < 1) {
      strcpy(reply, usage);
      return;
    }
    int filter = parseLogFilter(p);
    if (filter == FIREWALL_LOG_FILTER_EMPTY) {
      strcpy(reply, "Err - that slot is empty");
      return;
    }
    if (filter < FIREWALL_LOG_FILTER_ALL) {
      strcpy(reply, usage);
      return;
    }
    formatLogPage(page, filter, uptime_millis, reply);
  }

  // Page 'page' of the logged drops matching 'filter', newest first: the since-boot count (formatLogTotal()),
  // then FIREWALL_LOG_PAGE_ENTRIES "<age> <slot> <type> <hops> <key>" lines ("-": no rule matched, "old": a rule
  // since replaced; no slot when filtered), the key without its label ("a1b2c3d4", "3a/9e", "5e", "0", "2",
  // "rb2"; none for a hop policy packet type entry, which repeats the type), then "..." on its own line if a later
  // page has drops. The longest 5 entries fit one reply.
  void formatLogPage(int page, int filter, uint64_t uptime_millis, char* reply) const {
    int n = formatLogTotal(filter, reply);
    int first = (page - 1) * FIREWALL_LOG_PAGE_ENTRIES;   // index of the page's first matching entry
    int index = 0;
    int shown = 0;
    bool later = false;
    for (int age = 0; age < _log.getCount(); age++) {
      const FirewallLogEntry* e = _log.getEntry(age);
      if (!logMatches(e, filter)) continue;
      if (index++ < first) continue;
      if (shown == FIREWALL_LOG_PAGE_ENTRIES) {
        later = true;
        break;
      }
      char item[48];
      int len = FirewallLog::formatAge(e->uptime_secs, uptime_millis, item);
      if (filter == FIREWALL_LOG_FILTER_ALL) {
        if (e->rule == FIREWALL_LOG_NO_RULE) {
          len += sprintf(&item[len], " -");
        } else if (e->rule == FIREWALL_LOG_OLD_RULE) {
          len += sprintf(&item[len], " old");
        } else {
          len += sprintf(&item[len], " %d", e->rule);
        }
      }
      item[len++] = ' ';
      len += formatLogType(e, &item[len]);
      len += sprintf(&item[len], " %d", e->hops);
      const HopPolicyEntry* hop = e->table == FIREWALL_LOG_TABLE_HOPPOL ? HopPolicy::getEntry((int)e->key) : nullptr;
      bool repeats_type = hop != nullptr && hop->property == HOP_POLICY_PACKET_TYPE;   // eg. 'req': the type again
      if (e->table != FIREWALL_LOG_TABLE_NONE && !repeats_type) {
        item[len++] = ' ';
        len += FirewallLog::formatKey(e, false, _route_policy, _channel_policy, &item[len]);
      }
      // The longest 5 entries fit with a count of up to 8 digits. Past 100 million drops a page of long entries
      // can run out of room: it ends early and that entry isn't shown (the next page starts after it).
      if (n + 1 + len + 4 > FIREWALL_LOG_REPLY_MAX) {
        later = true;
        break;
      }
      reply[n++] = '\n';
      memcpy(&reply[n], item, len);
      n += len;
      reply[n] = 0;
      shown++;
    }
    if (shown == 0) {
      if (page == 1) {
        strcpy(&reply[n], "\nnone logged");
      } else {
        sprintf(reply, "Err - no page %d, %d logged", page, index);
      }
      return;
    }
    if (later) strcpy(&reply[n], "\n...");
  }

  // 'fw log csv': the logged drops matching 'filter' as CSV, newest first, one line each:
  //   age_s,uptime_s,rule,name,type,route,hops,table,key
  // age_s: seconds ago ('stats csv' min_ago x 60), uptime_s: the repeater's uptime when dropped, rule: the
  // slot, or "-" (name "(none)": no rule matched, "(old)": a rule since replaced), table: the tl name, key: the
  // table's key without its label (as the pages: "a1b2c3d4", "3a/9e", "5e", "0", "2", "req"), empty without one.
  void printLogCsv(Print& out, int filter, uint64_t uptime_millis) const {
    out.print("age_s,uptime_s,rule,name,type,route,hops,table,key\n");
    uint32_t now = (uint32_t)(uptime_millis / 1000);
    for (int age = 0; age < _log.getCount(); age++) {
      const FirewallLogEntry* e = _log.getEntry(age);
      if (!logMatches(e, filter)) continue;
      char slot[4], type[8], key[32], line[96];
      const char* name;
      if (e->rule == FIREWALL_LOG_NO_RULE) {
        strcpy(slot, "-");
        name = "(none)";
      } else if (e->rule == FIREWALL_LOG_OLD_RULE) {
        strcpy(slot, "-");
        name = "(old)";
      } else {
        sprintf(slot, "%d", e->rule);
        const FirewallRule* r = getRule(e->rule);
        name = (r != nullptr && r->name[0] != 0) ? r->name : "";
      }
      formatLogType(e, type);
      FirewallLog::formatKey(e, false, _route_policy, _channel_policy, key);
      uint32_t ago = now >= e->uptime_secs ? now - e->uptime_secs : 0;
      sprintf(line, "%lu,%lu,%s,%s,%s,%s,%d,%s,%s\n", (unsigned long)ago, (unsigned long)e->uptime_secs, slot, name,
              type, routeTypeName(e->routeType()), e->hops, tableLookupName(e->table), key);
      out.print(line);
    }
  }

  // 'fw insert <n>': moves rules number.. down one, up to the first empty slot.
  void insertSlot(int number, char* reply) {
    int free_slot = -1;   // first empty slot from 'number' on
    for (int i = number; i < FIREWALL_MAX_RULES; i++) {
      if (_rules[i].param_set == 0) {
        free_slot = i;
        break;
      }
    }
    if (free_slot < 0) {
      sprintf(reply, "Err - no free slot after %d, nothing changed", number);
      return;
    }
    if (free_slot == number) {
      sprintf(reply, "OK - slot %d already empty, nothing moved", number);
      return;
    }
    for (int i = free_slot; i > number; i--) _rules[i] = _rules[i - 1];
    _rules[number] = FirewallRule();
    // free_slot was empty, so held no sendtrk number: the moved slots' numbers (and clocks) move with their rules
    for (int i = free_slot; i > number; i--) _sender_numbers[i] = _sender_numbers[i - 1];
    _sender_numbers[number] = 0;
    _log.forgetRule(free_slot);                      // left over from an old rule there, if any
    _log.moveRules(number, free_slot - 1, 1);
#if FIREWALL_CPU_ENABLED
    _cpu.moveRules(number, free_slot - 1, 1);       // over the empty free_slot
    _cpu.forgetRule(number);                         // the slot opened
#endif
    sprintf(reply, "OK - slot %d opened", number);
  }

  // 'fw collapse <n>': removes empty slot 'number', moving every later slot up one.
  void collapseSlot(int number, char* reply) {
    if (_rules[number].param_set != 0) {
      sprintf(reply, "Err - slot %d is not empty, nothing changed", number);
      return;
    }
    int last = -1;   // last slot holding a rule, after 'number'
    for (int i = number + 1; i < FIREWALL_MAX_RULES; i++) {
      if (_rules[i].param_set != 0) last = i;
    }
    if (last < 0) {
      sprintf(reply, "OK - no rules after slot %d, nothing moved", number);
      return;
    }
    for (int i = number; i < FIREWALL_MAX_RULES - 1; i++) _rules[i] = _rules[i + 1];
    _rules[FIREWALL_MAX_RULES - 1] = FirewallRule();
    // 'number' was empty, so held no sendtrk number: the later slots' numbers (and clocks) move with their rules
    for (int i = number; i < FIREWALL_MAX_RULES - 1; i++) _sender_numbers[i] = _sender_numbers[i + 1];
    _sender_numbers[FIREWALL_MAX_RULES - 1] = 0;
    _log.forgetRule(number);                                    // left over from an old rule there, if any
    _log.moveRules(number + 1, FIREWALL_MAX_RULES - 1, -1);
#if FIREWALL_CPU_ENABLED
    _cpu.moveRules(number + 1, FIREWALL_MAX_RULES - 1, -1);      // over the empty slot 'number'
    _cpu.forgetRule(FIREWALL_MAX_RULES - 1);                    // the last slot, now empty
#endif
    sprintf(reply, "OK - slot %d removed", number);
  }

  // Writes rule 'number' as its config, or "-" if the slot is empty (the slot number is in the command). Returns
  // the length.
  int formatRule(int number, char* dest) const {
    int n = format(number, dest);
    if (n == 0) n = sprintf(dest, "-");
    return n;
  }

  // Writes rule 'number' as "<n> - <config>" ("<n> -" if empty): "fw " + that recreates it. Returns the length.
  int formatLine(int number, char* dest) const {
    int n = sprintf(dest, "%d -", number);
    if (getRule(number) == nullptr) return n;
    dest[n++] = ' ';
    n += format(number, &dest[n]);
    return n;
  }

  // the FIREWALL_HAS_* bit of field 'key' if it can be negated with '!', else 0
  static uint16_t negatableBit(const char* key) {
    if (isKey(key, "pt")) return FIREWALL_HAS_PACKET_TYPE;
    if (isKey(key, "hp")) return FIREWALL_HAS_HOP_COUNT;
    if (isKey(key, "rb")) return FIREWALL_HAS_ROUTE_BYTES;
    if (isKey(key, "rt")) return FIREWALL_HAS_ROUTE_TYPE;
    if (isKey(key, "ch")) return FIREWALL_HAS_CHANNEL_HASH;
    if (isKey(key, "rg")) return FIREWALL_HAS_REGION;
    if (isKey(key, "tl")) return FIREWALL_HAS_TABLE_LOOKUP;
    if (isKey(key, "em")) return FIREWALL_HAS_EMCOM;
    return 0;
  }

  // Writes field 'key' of rule 'r' as set() takes it, "!xx:" if negated, else "xx:". Returns the length.
  static int formatFieldKey(const FirewallRule* r, const char* key, char* dest) {
    bool negated = (r->negate_set & negatableBit(key)) != 0;
    return sprintf(dest, "%s%.2s:", negated ? "!" : "", key);
  }

  // true if the 2 letters at 'key' are a rule field key (FIREWALL_FIELD_KEYS)
  static bool isFieldKey(const char* key) {
    for (const char* k = FIREWALL_FIELD_KEYS; *k != 0; k += 3) {
      if (isKey(key, k)) return true;
    }
    return false;
  }

  // Channel names (ch:#name, ch:public).

  // ch:#name or ch:public into rule 'r': the channel's hash, and its entry in _channel_names (the one with that
  // name, or a free one). A #name channel's secret is sha256 of the name's text (as the apps make it), so the case
  // matters. Returns nullptr, or an error message.
  const char* parseChannelName(const char* v, int v_len, FirewallRule& r) {
    if (v_len > FIREWALL_CHANNEL_NAME_LEN || (v[0] == '#' && v_len < 2)) {
      return "bad ch name, #name up to 31 characters or public";
    }
    int index = -1;
    for (int i = 0; i < FIREWALL_CHANNEL_NAMES && index < 0; i++) {   // a name already in the list
      const char* name = _channel_names[i].name;
      if (name[0] != 0 && (int)strlen(name) == v_len && memcmp(name, v, v_len) == 0) index = i;
    }
    for (int i = 0; i < FIREWALL_CHANNEL_NAMES && index < 0; i++) {   // or one no rule uses
      if (!isChannelNameUsed(i)) index = i;
    }
    if (index < 0) {
      static char err[48];
      sprintf(err, "too many ch names, up to %d in all rules", FIREWALL_CHANNEL_NAMES);
      return err;
    }
    FirewallChannelName& c = _channel_names[index];
    memcpy(c.name, v, v_len);
    c.name[v_len] = 0;
    channelSecretFromName(v, v_len, c.key);   // ChannelKey.h
    r.channel_hash = channelHash(c.key, FIREWALL_CHANNEL_KEY_SIZE);
    r.channel_name = index + 1;
    r.param_set |= FIREWALL_HAS_CHANNEL_HASH;
    return nullptr;
  }

  // true if a rule uses _channel_names[index]
  bool isChannelNameUsed(int index) const {
    for (int i = 0; i < FIREWALL_MAX_RULES; i++) {
      if (_rules[i].param_set != 0 && _rules[i].channel_name == index + 1) return true;
    }
    return false;
  }

  // true if channel message 'packet' is on _channel_names[index]: its MAC checks out with that channel's secret.
  // Runs the check once per packet and name ('checked' / 'matched' keep a bit per name).
  bool isNamedChannel(const mesh::Packet* packet, int index, uint32_t& checked, uint32_t& matched) const {
    uint32_t bit = 1UL << index;
    if (!(checked & bit)) {
      checked |= bit;
      if (hasChannelMac(packet, _channel_names[index].key, FIREWALL_CHANNEL_KEY_SIZE)) matched |= bit;   // ChannelKey.h
    }
    return (matched & bit) != 0;
  }

  // set() parsing helpers, on a value given by its start and length (not null-terminated).

  // decimal digits only, at most 'max'
  static bool parseDecimal(const char* s, int len, uint32_t max, uint32_t& out) {
    if (len == 0 || len > 10) return false;
    uint32_t v = 0;
    for (int i = 0; i < len; i++) {
      if (s[i] < '0' || s[i] > '9') return false;
      v = v * 10 + (s[i] - '0');
      if (v > max) return false;
    }
    out = v;
    return true;
  }

  // 1 or 2 hex digits, eg "5e"
  static bool parseHexByte(const char* s, int len, uint8_t& out) {
    if (len < 1 || len > 2) return false;
    uint8_t v = 0;
    for (int i = 0; i < len; i++) {
      char c = s[i];
      uint8_t d;
      if (c >= '0' && c <= '9') {
        d = c - '0';
      } else if (c >= 'a' && c <= 'f') {
        d = c - 'a' + 10;
      } else if (c >= 'A' && c <= 'F') {
        d = c - 'A' + 10;
      } else {
        return false;
      }
      v = (v << 4) | d;
    }
    out = v;
    return true;
  }

  // Writes an lr value in its largest whole unit: days, hours, minutes (no unit) or seconds. Returns the length.
  static int formatRecovery(uint32_t secs, char* dest) {
    unsigned long s = secs;
    if (s % 86400 == 0) return sprintf(dest, "%lud", s / 86400);
    if (s % 3600 == 0) return sprintf(dest, "%luh", s / 3600);
    if (s % 60 == 0) return sprintf(dest, "%lu", s / 60);
    return sprintf(dest, "%lus", s);
  }

  // lr value: a number of minutes, or a number with a unit: s (seconds), m (minutes), h (hours) or d (days), eg.
  // 30s, 240, 4h, 2d.
  // 1 second up to SENDER_TRACKING_MAX_WINDOW minutes. 'secs' is unchanged if it isn't valid.
  static bool parseRecovery(const char* s, int len, uint32_t& secs) {
    if (len < 1) return false;
    uint32_t unit = 60;   // no unit: minutes
    char last = s[len - 1];
    if (last == 's') {
      unit = 1;
      len--;
    } else if (last == 'm') {
      len--;
    } else if (last == 'h') {
      unit = 3600;
      len--;
    } else if (last == 'd') {
      unit = 86400;
      len--;
    }
    uint32_t n;
    uint32_t max_secs = (uint32_t)SENDER_TRACKING_MAX_WINDOW * 60;
    if (!parseDecimal(s, len, max_secs / unit, n) || n < 1) return false;
    secs = n * unit;
    return true;
  }

  // a PAYLOAD_TYPE_* number 0-15, or its name
  static bool parsePacketType(const char* s, int len, uint8_t& out) {
    for (int i = 0; i < 16; i++) {
      const char* name = packetTypeName(i);
      if (name[0] != 0 && isWord(s, len, name)) {
        out = i;
        return true;
      }
    }
    uint32_t n;
    if (!parseDecimal(s, len, 15, n)) return false;
    out = n;
    return true;
  }

  // rg value: a region name in the region list (its id goes in 'id'), or '*' (id 0, un-scoped). Returns nullptr,
  // or an error message.
  const char* parseRegion(const char* s, int len, uint16_t& id) {
    static char err[48];
    if (len == 1 && s[0] == '*') {
      id = 0;
      return nullptr;
    }
    char name[sizeof(((RegionEntry*)0)->name)];   // findByName() needs it null-terminated
    if (len >= (int)sizeof(name)) return "bad rg value, region name or *";
    memcpy(name, s, len);
    name[len] = 0;
    RegionEntry* region = nullptr;
    if (_regions != nullptr) region = _regions->findByName(name);
    if (region == nullptr) {
      snprintf(err, sizeof(err), "unknown region %s", name);
      _unknown_region = true;
      return err;
    }
    id = region->id;
    return nullptr;
  }

  // ac name of a FIREWALL_ACTION_*
  static const char* actionName(uint8_t action) {
    if (action == FIREWALL_ACTION_FORWARD) return "fwd";
    if (action == FIREWALL_ACTION_COUNT) return "count";
    return "drop";
  }

  // tl name of a FIREWALL_LOOKUP_* table, or "" if it has none
  static const char* tableLookupName(uint8_t table) {
    if (table == FIREWALL_LOOKUP_ROUTE_POLICY) return "routepol";
    if (table == FIREWALL_LOOKUP_HOP_POLICY) return "hoppol";
    if (table == FIREWALL_LOOKUP_SENDER_TRACKING) return "sendtrk";
    if (table == FIREWALL_LOOKUP_CHANNEL_TRACKING) return "chantrk";
    if (table == FIREWALL_LOOKUP_PACKET_TRACKING) return "pkttrk";
    if (table == FIREWALL_LOOKUP_CHANNEL_POLICY) return "chanpol";
    return "";
  }

  // tl value: one table name (routepol, hoppol, sendtrk, chantrk, pkttrk, chanpol)
  static bool parseTableLookup(const char* s, int len, uint8_t& out) {
    for (uint8_t table = FIREWALL_LOOKUP_ROUTE_POLICY; table <= FIREWALL_LOOKUP_CHANNEL_POLICY; table++) {
      if (isWord(s, len, tableLookupName(table))) {
        out = table;
        return true;
      }
    }
    return false;
  }

  // a ROUTE_TYPE_* number 0-3, or its name
  static bool parseRouteType(const char* s, int len, uint8_t& out) {
    for (int i = 0; i < 4; i++) {
      if (isWord(s, len, routeTypeName(i))) {
        out = i;
        return true;
      }
    }
    uint32_t n;
    if (!parseDecimal(s, len, 3, n)) return false;
    out = n;
    return true;
  }
};
