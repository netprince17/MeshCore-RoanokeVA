#pragma once

#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "TableFile.h"
#include "TableCli.h"
#include "TableLookup.h"
#include "HopDistance.h"

// Hop policy, for firewall rules with tl:hoppol: a fixed list of packet properties (route type, path hash width,
// packet type), each with an optional hop limit (repeaters passed, as the firewall's hp). A packet matches if it
// is over any limit that applies to it. A limit can be a number or a hop distance setting, dN or dN+
// (HopDistance.h). Loaded at boot from HOP_POLICY_FILE, or HOP_POLICY_DEFAULT_LIMITS.
// flood / tflood overlap upstream's flood.max.unscoped / flood.max (checked first: the lower limit wins); adverts'
// hop limit is upstream's flood.max.advert.

#define HOP_POLICY_NONE          0xFF   // _max_hops value: no limit (never a HopDistance setting's byte)
#define HOP_POLICY_MAX_HOPS      64     // highest limit that can be set (a path holds at most 63 hops, so 64 is
                                        // never exceeded: no limit in effect, but shown as 64, not '-')

// HopPolicyEntry::property: which packet property an entry checks
#define HOP_POLICY_ROUTE_TYPE    1      // value: ROUTE_TYPE_*
#define HOP_POLICY_ROUTE_BYTES   2      // value: path hash width, 1, 2 or 3 bytes
#define HOP_POLICY_PACKET_TYPE   3      // value: PAYLOAD_TYPE_*

#define HOP_POLICY_ENTRIES       22     // number of entries in the fixed list
#define HOP_POLICY_PAGE_ENTRIES  5      // entries per 'hoppol show<p>' page (fits large seen / matched counts)
#define HOP_POLICY_PAGES         ((HOP_POLICY_ENTRIES + HOP_POLICY_PAGE_ENTRIES - 1) / HOP_POLICY_PAGE_ENTRIES)
// 'help hoppol' (one reply), as FIREWALL_HELP
#define HOP_POLICY_HELP  "hoppol [name:max|name]|show<p>|clear|setdefault|save|reload|unsave"

// Default limits (loadDefaults(), when none are saved, or 'hoppol setdefault'): "name:max" pairs, entries not
// named have no limit. nullptr ends the list. d2 (7) and d3 (10) are the hop distance settings (HopDistance.h).
static const char* const HOP_POLICY_DEFAULT_LIMITS[] = {
  "req:d2",
  "anonreq:d2",
  "resp:d2",
  "path:d3",
  "ack:d3",
  "txt:d3",
  "trace:16",
  "grpdata:d2",
  "multi:d2",
  "ctrl:1",
  "raw:d2",
  nullptr
};

#define HOP_POLICY_FILE          "/hop_pol_v1"   // saved limits: "name:max" pairs, as 'hoppol' lists them (a new
                                                 // format: _v2)
#define HOP_POLICY_LINE_MAX      320    // longest line in HOP_POLICY_FILE (every entry with a 2-digit limit: ~250)

struct HopPolicyEntry {
  const char* name;    // CLI / config name
  uint8_t property;    // HOP_POLICY_ROUTE_TYPE, _ROUTE_BYTES or _PACKET_TYPE
  uint8_t value;       // the property value the entry applies to
};

class HopPolicy : private TableCli {
  uint8_t _max_hops[HOP_POLICY_ENTRIES];       // per entry: most hops allowed (a HopDistance value byte),
                                               // HOP_POLICY_NONE = no limit
  uint32_t _seen_counts[HOP_POLICY_ENTRIES];   // per entry: packets it applied to, as they passed through
  uint32_t _match_counts[HOP_POLICY_ENTRIES];  // per entry: times its limit made a firewall rule act
  FILESYSTEM* _fs;                             // where the limits are saved, set by begin()
  const HopDistance* _dist;                    // the hop distance settings (fw.d1 - fw.d3), set by setDistances()
  // per packet property value: the entry that applies to it, -1 = none (eg. adverts have no packet type entry).
  // Filled from the entry list (getEntry()), so lookup() looks the entries up instead of checking every one.
  int8_t _by_packet_type[16];                  // PAYLOAD_TYPE_* 0-15
  int8_t _by_route_type[4];                    // ROUTE_TYPE_* 0-3
  int8_t _by_route_bytes[4];                   // path hash width 1-3 (0 unused)

public:
  HopPolicy(): _fs(nullptr), _dist(nullptr) {   // no limits, counts 0
    clear();
    memset(_by_packet_type, -1, sizeof(_by_packet_type));
    memset(_by_route_type, -1, sizeof(_by_route_type));
    memset(_by_route_bytes, -1, sizeof(_by_route_bytes));
    for (int i = 0; i < HOP_POLICY_ENTRIES; i++) {
      const HopPolicyEntry* e = getEntry(i);
      if (e->property == HOP_POLICY_PACKET_TYPE && e->value < 16) {
        _by_packet_type[e->value] = i;
      } else if (e->property == HOP_POLICY_ROUTE_TYPE && e->value < 4) {
        _by_route_type[e->value] = i;
      } else if (e->property == HOP_POLICY_ROUTE_BYTES && e->value < 4) {
        _by_route_bytes[e->value] = i;
      }
    }
  }

  // the hop distance settings limits with dN / dN+ use (FirewallTable's)
  void setDistances(const HopDistance* dist) { _dist = dist; }

  // At boot (from FirewallTable::begin()): loads the saved limits, or the defaults.
  void begin(FILESYSTEM* fs) {
    _fs = fs;
    if (fs->exists(HOP_POLICY_FILE)) {
      const char* err = load();   // falls back to the defaults if it fails
      if (err != nullptr) MESH_DEBUG_PRINTLN("HopPolicy: saved limits not loaded (%s), using the defaults", err);
    } else {
      loadDefaults();
    }
  }

  // Saves the limits to HOP_POLICY_FILE (not the match counts). Returns the number saved, or -1 if it failed.
  int save() {
    if (_fs == nullptr) return -1;
    char line[HOP_POLICY_LINE_MAX + 1];
    int n = 0;
    int count = 0;
    line[0] = 0;
    for (int i = 0; i < HOP_POLICY_ENTRIES; i++) {
      if (_max_hops[i] == HOP_POLICY_NONE) continue;
      if (n > 0) line[n++] = ' ';
      n += sprintf(&line[n], "%s:", getEntry(i)->name);
      n += formatMax(&line[n], _max_hops[i]);
      count++;
    }
    File file = tableFileOpenWrite(_fs, HOP_POLICY_FILE);
    if (!file) return -1;
    bool ok = tableFileWriteLine(file, line);
    file.close();
    if (!ok) return -1;
    return count;
  }

  // Replaces the limits with the saved ones. If the file can't be read or a line fails, loads the defaults
  // instead (nothing changes if nothing is saved). Returns nullptr, or an error message.
  const char* load() {
    static char err[64];
    if (_fs == nullptr) return "no storage";
    if (!_fs->exists(HOP_POLICY_FILE)) return "nothing saved";
    File file = tableFileOpenRead(_fs, HOP_POLICY_FILE);
    if (!file) {
      loadDefaults();
      return "can't open the saved limits";
    }
    clear();

    char line[HOP_POLICY_LINE_MAX + 1];
    int line_number = 0;
    bool too_long;
    const char* fail = nullptr;
    while (tableFileReadLine(file, line, HOP_POLICY_LINE_MAX, too_long)) {
      line_number++;
      if (too_long) {
        fail = "line too long";
        break;
      }
      fail = set(line);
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

  // the fixed list of entries, in check order
  static const HopPolicyEntry* getEntry(int i) {
    static const HopPolicyEntry list[HOP_POLICY_ENTRIES] = {
      { "req",     HOP_POLICY_PACKET_TYPE, PAYLOAD_TYPE_REQ },
      { "resp",    HOP_POLICY_PACKET_TYPE, PAYLOAD_TYPE_RESPONSE },
      { "txt",     HOP_POLICY_PACKET_TYPE, PAYLOAD_TYPE_TXT_MSG },
      { "ack",     HOP_POLICY_PACKET_TYPE, PAYLOAD_TYPE_ACK },
      { "grptxt",  HOP_POLICY_PACKET_TYPE, PAYLOAD_TYPE_GRP_TXT },
      { "grpdata", HOP_POLICY_PACKET_TYPE, PAYLOAD_TYPE_GRP_DATA },
      { "anonreq", HOP_POLICY_PACKET_TYPE, PAYLOAD_TYPE_ANON_REQ },
      { "path",    HOP_POLICY_PACKET_TYPE, PAYLOAD_TYPE_PATH },
      { "trace",   HOP_POLICY_PACKET_TYPE, PAYLOAD_TYPE_TRACE },            // direct only for now
      { "multi",   HOP_POLICY_PACKET_TYPE, PAYLOAD_TYPE_MULTIPART },        // direct only for now
      { "ctrl",    HOP_POLICY_PACKET_TYPE, PAYLOAD_TYPE_CONTROL },
      { "pt12",    HOP_POLICY_PACKET_TYPE, 0x0C },                          // not used yet
      { "pt13",    HOP_POLICY_PACKET_TYPE, 0x0D },                          // not used yet
      { "pt14",    HOP_POLICY_PACKET_TYPE, 0x0E },                          // not used yet
      { "raw",     HOP_POLICY_PACKET_TYPE, PAYLOAD_TYPE_RAW_CUSTOM },
      { "direct",  HOP_POLICY_ROUTE_TYPE,  ROUTE_TYPE_DIRECT },             // direct: not checked yet
      { "tdirect", HOP_POLICY_ROUTE_TYPE,  ROUTE_TYPE_TRANSPORT_DIRECT },
      { "flood",   HOP_POLICY_ROUTE_TYPE,  ROUTE_TYPE_FLOOD },              // unscoped flood-routed packets
      { "tflood",  HOP_POLICY_ROUTE_TYPE,  ROUTE_TYPE_TRANSPORT_FLOOD },    // scoped flood-routed packets
      { "rb1",     HOP_POLICY_ROUTE_BYTES, 1 },                            // 1-byte path hashes
      { "rb2",     HOP_POLICY_ROUTE_BYTES, 2 },
      { "rb3",     HOP_POLICY_ROUTE_BYTES, 3 },
    };
    if (i < 0 || i >= HOP_POLICY_ENTRIES) return nullptr;
    return &list[i];
  }

  // Index of the entry named 'name' ('len' characters, not null-terminated), or -1.
  static int findEntry(const char* name, int len) {
    for (int i = 0; i < HOP_POLICY_ENTRIES; i++) {
      if (isWord(name, len, getEntry(i)->name)) return i;
    }
    return -1;
  }

  // Firewall check (tl:hoppol): LOOKUP_MATCH if the packet is over the limit of an entry that applies to it, 'entry'
  // the first such entry; LOOKUP_NO_MATCH if it is within every limit that applies; LOOKUP_NOT_HANDLED if no entry
  // that applies to it has a limit ('entry' -1 for both). Counts the packet as seen by every entry that applies to
  // it, limit or not: at most 3, its packet type, route type and path hash width entries, checked in list order
  // (packet types, then route types, then widths), so the first over its limit is the one a walk through the list
  // would find. 'hop_count': repeaters it has passed (FirewallTable::realHopCount()).
  TableLookupResult lookup(const mesh::Packet* packet, uint8_t hop_count, int& entry) {
    const int8_t applies[3] = { _by_packet_type[packet->getPayloadType() & 0x0F],
                                _by_route_type[packet->getRouteType() & 0x03],
                                _by_route_bytes[packet->getPathHashSize() & 0x03] };
    entry = -1;
    bool limited = false;   // an entry that applies has a limit
    for (int k = 0; k < 3; k++) {
      int i = applies[k];
      if (i < 0) continue;
      _seen_counts[i]++;
      if (_max_hops[i] == HOP_POLICY_NONE) continue;
      limited = true;
      int limit = _dist != nullptr ? _dist->resolve(_max_hops[i]) : _max_hops[i];
      if (entry < 0 && hop_count > limit) entry = i;
    }
    if (entry >= 0) return LOOKUP_MATCH;
    return limited ? LOOKUP_NO_MATCH : LOOKUP_NOT_HANDLED;
  }

  // Sets limits from "name:max" pairs (max 0-64, dN, dN+ or '-' none); entries not named don't change. All or nothing.
  // Returns nullptr, or an error message.
  const char* set(const char* config) {
    uint8_t max_hops[HOP_POLICY_ENTRIES];   // parsed into a copy, kept only if all pairs are valid
    for (int i = 0; i < HOP_POLICY_ENTRIES; i++) max_hops[i] = _max_hops[i];
    bool named[HOP_POLICY_ENTRIES] = { false };
    bool any_show = false;
    const char* err = parse(config, max_hops, named, any_show);
    if (err != nullptr) return err;
    if (any_show) return "use name:max";   // a name without a max isn't a setting
    apply(max_hops, named);
    return nullptr;
  }

  // number of entries with a limit
  int getCount() const {
    int n = 0;
    for (int i = 0; i < HOP_POLICY_ENTRIES; i++) {
      if (_max_hops[i] != HOP_POLICY_NONE) n++;
    }
    return n;
  }

  // removes every limit (and seen / match count)
  void clear() {
    for (int i = 0; i < HOP_POLICY_ENTRIES; i++) {
      _max_hops[i] = HOP_POLICY_NONE;
      _seen_counts[i] = 0;
      _match_counts[i] = 0;
    }
  }

  // counts a match for entry 'i' (when a rule acts because of it)
  void addMatch(int i) {
    if (i >= 0 && i < HOP_POLICY_ENTRIES) _match_counts[i]++;
  }

  // Replaces all limits with HOP_POLICY_DEFAULT_LIMITS. A default that fails to parse is skipped (debug builds
  // print why).
  void loadDefaults() {
    clear();
    for (int i = 0; HOP_POLICY_DEFAULT_LIMITS[i] != nullptr; i++) {
      const char* err = set(HOP_POLICY_DEFAULT_LIMITS[i]);
      if (err != nullptr) MESH_DEBUG_PRINTLN("HopPolicy: default %s: %s, skipped", HOP_POLICY_DEFAULT_LIMITS[i], err);
    }
  }

  // Writes every entry's limit ('-' none) as 'hoppol' commands that recreate them, HOP_POLICY_PAGE_ENTRIES per
  // line. For the serial console ('hoppol show'): too long for one reply.
  void printAll(Print& out) const {
    for (int i = 0; i < HOP_POLICY_ENTRIES; i++) {
      if (i % HOP_POLICY_PAGE_ENTRIES == 0) out.print("hoppol");
      char item[16];
      int n = sprintf(item, " %s:", getEntry(i)->name);
      formatMax(&item[n], _max_hops[i]);
      out.print(item);
      if (i % HOP_POLICY_PAGE_ENTRIES == HOP_POLICY_PAGE_ENTRIES - 1 || i == HOP_POLICY_ENTRIES - 1) out.print("\n");
    }
  }

  // Every entry's limit ('-' none) and counts, for the serial console ('hoppol counts'): too long for one reply. A
  // header, then one "entry limit seen matched" line per entry (seen: packets it applied to, matched: times its limit
  // made a firewall rule act). A dN / dN+ limit shows its hops now too, eg. "d2(7)".
  void printCounts(Print& out) const {
    char line[64];
    sprintf(line, "%-8s %8s %10s %10s\n", "entry", "limit", "seen", "matched");
    out.print(line);
    for (int i = 0; i < HOP_POLICY_ENTRIES; i++) {
      char limit[16];
      formatMaxNow(limit, _max_hops[i], "");
      sprintf(line, "%-8s %8s %10lu %10lu\n", getEntry(i)->name, limit, (unsigned long)_seen_counts[i],
              (unsigned long)_match_counts[i]);
      out.print(line);
    }
  }

  // CLI 'hoppol'. Replies, except show pages, can be pasted back as commands.
  //   hoppol                 entries with a limit, eg. "txt:12 path:12"
  //   hoppol <words>         name:max sets a limit (0-64, dN, dN+ or '-' none), name shows one (a dN / dN+ limit
  //                          with its hops now, eg. "req:d2 (7)"), show<p> a page of
  //                          HOP_POLICY_PAGE_ENTRIES ("OK", then "entry name seen/matched" lines).
  //                          All or nothing. Replies the shown values, or "OK".
  //   hoppol clear | setdefault | save | reload   (setdefault isn't saved until 'hoppol save')
  //   hoppol unsave          removes the saved limits (the current ones stay): the defaults load at boot
  //   hoppol show            every limit, serial console only: handled by MyMesh (printAll())
  void handleCommand(const char* command, char* reply) {
    while (*command == ' ') command++;

    if (*command == 0) {   // list the entries with a limit
      int n = 0;
      int more = 0;
      reply[0] = 0;
      for (int i = 0; i < HOP_POLICY_ENTRIES; i++) {
        if (_max_hops[i] == HOP_POLICY_NONE) continue;
        n = addValue(reply, n, i, false, more);
      }
      if (n == 0 && more == 0) {
        strcpy(reply, "no limits");
      } else if (more > 0) {
        sprintf(&reply[n], " +%d more", more);
      }

    } else if (strcmp(command, "clear") == 0) {
      clear();
      strcpy(reply, "OK - all hop limits removed");

    } else if (strcmp(command, "setdefault") == 0) {
      loadDefaults();
      sprintf(reply, "OK - %d default hop limits loaded, not saved", getCount());

    } else if (strcmp(command, "save") == 0) {
      int count = save();
      if (count < 0) {
        strcpy(reply, "Err - save failed");
      } else {
        sprintf(reply, "OK - %d hop limits saved", count);
      }

    } else if (strcmp(command, "reload") == 0) {
      if (_fs == nullptr || !_fs->exists(HOP_POLICY_FILE)) {
        strcpy(reply, "Err - nothing saved, nothing changed");
        return;
      }
      const char* err = load();
      if (err != nullptr) {
        sprintf(reply, "Err - %s, defaults loaded (not saved)", err);
      } else {
        strcpy(reply, "OK - hop limits loaded");
      }

    } else if (strcmp(command, "unsave") == 0) {   // remove the saved limits, so the defaults load at boot
      if (_fs == nullptr || !_fs->exists(HOP_POLICY_FILE)) {
        strcpy(reply, "OK - nothing saved");
      } else if (!_fs->remove(HOP_POLICY_FILE)) {
        strcpy(reply, "Err - remove failed");
      } else {
        strcpy(reply, "OK - saved limits removed, defaults load at boot (or hoppol setdefault)");
      }

    } else {
      // sets and shows, in any order: check them all, then apply the sets
      uint8_t max_hops[HOP_POLICY_ENTRIES];
      for (int i = 0; i < HOP_POLICY_ENTRIES; i++) max_hops[i] = _max_hops[i];
      bool named[HOP_POLICY_ENTRIES] = { false };
      bool any_show = false;
      const char* err = parse(command, max_hops, named, any_show);
      if (err != nullptr) {
        sprintf(reply, "Err - %s", err);
        return;
      }
      apply(max_hops, named);
      if (!any_show) {
        strcpy(reply, "OK");
        return;
      }

      // the shown entries, in the order asked, with their values after the sets. A show page starts the reply
      // with "OK", so its lines stay left-aligned in clients that put a prompt before the first line.
      int n = 0;
      int more = 0;
      reply[0] = 0;
      if (hasShowPage(command)) n = sprintf(reply, "OK");
      int last_page = 0;   // highest show page shown
      const char* p = command;
      while (true) {
        while (*p == ' ') p++;
        if (*p == 0) break;
        const char* word = p;
        while (*p != 0 && *p != ' ') p++;
        if (memchr(word, ':', p - word) != nullptr) continue;   // a set
        int page = showPage(word, p - word);
        if (page > 0) {
          if (page > last_page) last_page = page;
          int first = (page - 1) * HOP_POLICY_PAGE_ENTRIES;
          for (int i = first; i < first + HOP_POLICY_PAGE_ENTRIES && i < HOP_POLICY_ENTRIES; i++) {
            n = addValue(reply, n, i, true, more);
          }
        } else {
          n = addValue(reply, n, findEntry(word, p - word), false, more, true);
        }
      }
      if (more > 0) sprintf(&reply[n], " +%d more", more);
      if (last_page > 0 && last_page < HOP_POLICY_PAGES) strcat(reply, "\n...");   // more on the next page
    }
  }

private:
  // Parses words into 'max_hops': "name:max" sets an entry (marked in 'named'), "name" / show<p> is a show
  // (any_show). Returns nullptr, or an error message naming the bad word.
  static const char* parse(const char* config, uint8_t* max_hops, bool* named, bool& any_show) {
    static char err[48];
    const char* p = config;
    while (true) {
      while (*p == ' ') p++;   // skip spaces between words
      if (*p == 0) break;

      const char* word = p;
      while (*p != 0 && *p != ' ' && *p != ':') p++;
      int name_len = p - word;
      if (*p != ':' && showPage(word, name_len) != 0) {   // show<p>
        any_show = true;
        continue;
      }
      int i = findEntry(word, name_len);
      if (i < 0) {
        snprintf(err, sizeof(err), "unknown entry %.*s", name_len, word);
        return err;
      }

      if (*p == ':') {   // set
        p++;   // skip the ':'
        const char* v = p;
        while (*p != 0 && *p != ' ') p++;
        if (!parseMax(v, p - v, max_hops[i])) {
          snprintf(err, sizeof(err), "bad max for %s, 0-64, d1-d3, d1+-d3+ or -", getEntry(i)->name);
          return err;
        }
        named[i] = true;
      } else {           // show
        any_show = true;
      }
    }
    return nullptr;
  }

  // Takes the limits parsed by parse(), and resets the seen / match counts of the entries that were set.
  void apply(const uint8_t* max_hops, const bool* named) {
    for (int i = 0; i < HOP_POLICY_ENTRIES; i++) {
      _max_hops[i] = max_hops[i];
      if (named[i]) {
        _seen_counts[i] = 0;
        _match_counts[i] = 0;
      }
    }
  }

  // Writes a limit as set() takes it: the number, dN or dN+, or '-' for none. Returns the length.
  static int formatMax(char* dest, uint8_t max_hops) {
    if (max_hops == HOP_POLICY_NONE) return sprintf(dest, "-");
    return HopDistance::format(max_hops, dest);
  }

  // Writes a limit as formatMax(), and for dN / dN+ its hops now after 'sep', in brackets: "d2 (7)". Returns the
  // length.
  int formatMaxNow(char* dest, uint8_t max_hops, const char* sep) const {
    int n = formatMax(dest, max_hops);
    if (max_hops != HOP_POLICY_NONE && HopDistance::isVar(max_hops) && _dist != nullptr) {
      n += sprintf(&dest[n], "%s(%d)", sep, _dist->resolve(max_hops));
    }
    return n;
  }

  // the page number of a "show<p>" word ('len' characters), or 0
  static int showPage(const char* word, int len) {
    if (len < 5 || len > 6 || memcmp(word, "show", 4) != 0) return 0;
    int page = 0;
    for (int i = 4; i < len; i++) {
      if (word[i] < '0' || word[i] > '9') return 0;
      page = page * 10 + (word[i] - '0');
    }
    if (page < 1 || page > HOP_POLICY_PAGES) return 0;
    return page;
  }

  // true if any word of 'command' is a show page
  static bool hasShowPage(const char* command) {
    const char* p = command;
    while (true) {
      while (*p == ' ') p++;
      if (*p == 0) return false;
      const char* word = p;
      while (*p != 0 && *p != ' ') p++;
      if (showPage(word, p - word) != 0) return true;
    }
  }

  // Adds "name:max" for entry 'i' at reply[n] (page: an "entry name seen/matched" line), or counts
  // it in 'more' if the reply would get too long. 'now': a dN / dN+ limit with its hops now, "req:d2 (7)".
  // Returns the length.
  int addValue(char* reply, int n, int i, bool page, int& more, bool now = false) const {
    char item[40];
    int len;
    if (page) {   // "entry name seen/matched"
      len = sprintf(item, "%d %s %lu/%lu", i, getEntry(i)->name, (unsigned long)_seen_counts[i],
                    (unsigned long)_match_counts[i]);
    } else {
      len = sprintf(item, "%s:", getEntry(i)->name);
      if (now) {
        len += formatMaxNow(&item[len], _max_hops[i], " ");
      } else {
        len += formatMax(&item[len], _max_hops[i]);
      }
    }
    if (n + 1 + len > TABLE_REPLY_MAX) {
      more++;
      return n;
    }
    if (n > 0) {
      if (page) {
        reply[n++] = '\n';
      } else {
        reply[n++] = ' ';
      }
    }
    strcpy(&reply[n], item);
    return n + len;
  }

  // a limit: 0-64, dN or dN+ (HopDistance.h), or '-' for none (HOP_POLICY_NONE). 'out' is unchanged if it isn't
  // valid.
  static bool parseMax(const char* s, int len, uint8_t& out) {
    if (len == 1 && s[0] == '-') {
      out = HOP_POLICY_NONE;
      return true;
    }
    return HopDistance::parse(s, len, HOP_POLICY_MAX_HOPS, out);
  }
};
