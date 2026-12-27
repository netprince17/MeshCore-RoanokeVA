#pragma once

#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "ChannelKey.h"
#include "TableFile.h"
#include "TableCli.h"
#include "TableLookup.h"
#include "EmergencyComms.h"

// Channel policy, for firewall rules with tl:chanpol: a list of channels. A channel message (GRP_TXT / GRP_DATA)
// matches if it is on one of them: its channel hash is the entry's, and its MAC checks out with the entry's secret.
// An entry is a #name channel or public (the secret comes from the name), or a private channel: a label and its
// 16-byte key (the companion app protocol only takes 16-byte channel keys). An entry with em:N is listed only at emergency level N or above, and with !em:N only below
// level N (EmergencyComms.h). Loaded at boot from CHANNEL_POLICY_FILE, or CHANNEL_POLICY_DEFAULT_CHANNELS if nothing
// is saved.

#ifndef CHANNEL_POLICY_MAX_CHANNELS
  #define CHANNEL_POLICY_MAX_CHANNELS  80
#endif

#define CHANNEL_POLICY_NAME_LEN      31   // max characters in a channel name or label (as FIREWALL_CHANNEL_NAME_LEN)

// CLI (handleCommand())
#define CHANNEL_POLICY_PAGE_SLOTS    5    // slots per 'chanpol show<p>' page (long names end a page with "+N more")
// 'help chanpol' (one reply), as FIREWALL_HELP
#define CHANNEL_POLICY_HELP  "chanpol [<n> [-] [k:v|k]]|add <k:v>|remove <k:v>|show<p>|clear|setdefault|save|reload|unsave"
#define CHANNEL_POLICY_COMMAND_MAX   160  // longest 'chanpol' command (a 31-character label and a 32-digit key: ~80)

#define CHANNEL_POLICY_FILE  "/chan_pol_v1"   // saved channels: one "<n> - <config>" line per channel (a new format: _v2)

// Default channels (loadDefaults(), when none are saved, or 'chanpol setdefault'): set() configs, into slots 0, 1,
// 2... nullptr ends the list. Examples:
//   "ch:#wardriving",
//   "ch:public !em:1",                              (not listed during an emergency)
//   "ch:#emcomops em:1",                            (listed only during an emergency)
//   "ch:ops ck:0123456789abcdef0123456789abcdef",
static const char* const CHANNEL_POLICY_DEFAULT_CHANNELS[] = {
   "ch:public",
   "ch:#wx",
   "ch:#weather",
   "ch:#hamradio",
   "ch:#gmrs",
   "ch:#test        !em:3",
   "ch:#bot         !em:3",
   "ch:#testing     !em:3",
   "ch:#info",
   "ch:#emergency",
   "ch:#news",
   "ch:#va",
   "ch:#roanokeva",
   "ch:#cavespringva",
   "ch:#covingtonva",
   "ch:#swva",
   "ch:#southwestva",
   "ch:#newrivervalley",
   "ch:#valleymesh",
   "ch:#lynchburg",
   "ch:#emcom-local",
   "ch:#cavebot",
   "ch:#repeaters",
   "ch:#porchlight",
  nullptr
};

struct ChannelPolicyEntry {
  char    name[CHANNEL_POLICY_NAME_LEN + 1];   // "#name", "public" or a private channel's label, empty = unused
  uint8_t secret[CHANNEL_KEY_SIZE];             // the channel's secret
  uint8_t hash;                                 // the channel hash, sha256(secret)[0]
  uint8_t em;                                   // em:N tier (EMCOM_TIER_MASK, 0 = none), EMCOM_NEGATED for !em:N
};
static_assert(sizeof(ChannelPolicyEntry) == 50, "channel policy entry must stay 50 bytes");
static_assert(CHANNEL_POLICY_MAX_CHANNELS <= 255, "ChannelPolicy keeps its highest slot in use in 8 bits");

class ChannelPolicy : private TableCli {
  ChannelPolicyEntry _entries[CHANNEL_POLICY_MAX_CHANNELS];   // entries in slot order, empty slots anywhere
  uint32_t _match_counts[CHANNEL_POLICY_MAX_CHANNELS];        // per slot: times the channel made a firewall rule act
  FILESYSTEM* _fs;                                            // where the channels are saved, set by begin()
  uint8_t _last_used;                                         // one past the highest slot holding a channel, 0 =
                                                              // none: lookup() stops there (updateLastUsed())

public:
  ChannelPolicy(): _entries(), _match_counts(), _fs(nullptr), _last_used(0) { }   // zero-filled: every slot empty

  // At boot (from FirewallTable::begin()): loads the saved channels, or the defaults.
  void begin(FILESYSTEM* fs) {
    _fs = fs;
    if (fs->exists(CHANNEL_POLICY_FILE)) {
      const char* err = load();   // falls back to the defaults if it fails
      if (err != nullptr) MESH_DEBUG_PRINTLN("ChannelPolicy: saved channels not loaded (%s), using the defaults", err);
    } else {
      loadDefaults();
    }
  }

  // Saves the channels to CHANNEL_POLICY_FILE (not the match counts). Returns the number saved, or -1 if it failed.
  int save() {
    if (_fs == nullptr) return -1;
    File file = tableFileOpenWrite(_fs, CHANNEL_POLICY_FILE);
    if (!file) return -1;
    char line[CHANNEL_POLICY_COMMAND_MAX];
    int count = 0;
    bool ok = true;
    for (int i = 0; i < CHANNEL_POLICY_MAX_CHANNELS && ok; i++) {
      if (getEntry(i) == nullptr) continue;
      formatLine(i, line);
      ok = tableFileWriteLine(file, line);
      count++;
    }
    file.close();
    if (!ok) return -1;
    return count;
  }

  // Replaces the channels with the saved ones. If the file can't be read or a line fails, loads the defaults
  // instead (nothing changes if nothing is saved). Returns nullptr, or an error message.
  const char* load() {
    static char err[64];
    if (_fs == nullptr) return "no storage";
    if (!_fs->exists(CHANNEL_POLICY_FILE)) return "nothing saved";
    File file = tableFileOpenRead(_fs, CHANNEL_POLICY_FILE);
    if (!file) {
      loadDefaults();
      return "can't open the saved channels";
    }
    clear();

    char line[CHANNEL_POLICY_COMMAND_MAX + 1];
    int line_number = 0;
    bool too_long;
    const char* fail = nullptr;
    while (tableFileReadLine(file, line, CHANNEL_POLICY_COMMAND_MAX, too_long)) {
      line_number++;
      if (too_long) {
        fail = "line too long";
        break;
      }
      // "<n> - <config>"
      const char* p = line;
      while (*p == ' ') p++;
      if (*p == 0) continue;   // blank line
      int number = parseSlotNumber(p);
      if (number < 0 || number >= CHANNEL_POLICY_MAX_CHANNELS) {
        fail = "bad channel number";
        break;
      }
      if (*p == '-' && (p[1] == 0 || p[1] == ' ')) {
        p++;
        while (*p == ' ') p++;
      }
      fail = set(number, true, p);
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

  // Sets channel 'number' from 'config' (as FirewallTable::set()): ch:<#name|public|label, 31>, ck:<private key,
  // 32 hex digits>, em:<1-8> or !em:<1-8> (em:- removes it). A #name or public channel's secret comes from
  // its name, so it takes no ck. Any other ch value is a private channel's label, and needs ck; given alone it
  // renames the slot's private channel. An entry needs ch, and can't repeat another slot's channel (the same
  // secret). All or nothing. Returns nullptr, or an error message.
  const char* set(int number, bool reset, const char* config) {
    if (number < 0 || number >= CHANNEL_POLICY_MAX_CHANNELS) return "bad channel number";

    ChannelPolicyEntry e;   // parsed into a copy, written to the slot only if all fields are valid
    if (reset) {
      e = ChannelPolicyEntry();
    } else {
      e = _entries[number];
    }
    bool was_private = e.name[0] != 0 && !isSecretFromName(e.name, strlen(e.name));

    bool any_field = false;
    bool has_key = false;
    uint8_t key[CHANNEL_KEY_SIZE];
    const char* p = config;
    while (true) {
      while (*p == ' ') p++;   // skip spaces between fields
      if (*p == 0) break;

      // one field: "xx:value", or "!em:value" negated
      const char* field = p;
      while (*p != 0 && *p != ' ') p++;
      int field_len = p - field;
      bool negate = (field[0] == '!');
      if (negate) {
        field++;
        field_len--;
      }
      if (field_len < 4 || field[2] != ':') return "bad field, use xx:value";
      const char* v = field + 3;   // the value
      int v_len = field_len - 3;
      if (negate && !isKey(field, "em")) return "! only goes with em";
      any_field = true;

      if (isKey(field, "ch")) {          // channel name, or a private channel's label
        if (v_len > CHANNEL_POLICY_NAME_LEN || (v[0] == '#' && v_len < 2)) {
          return "bad ch value, #name, public or a label, up to 31 characters";
        }
        memcpy(e.name, v, v_len);
        e.name[v_len] = 0;

      } else if (isKey(field, "ck")) {   // private channel key
        if (!parseKey(v, v_len, key)) return "bad ck value, 32 hex digits";
        has_key = true;

      } else if (isKey(field, "em")) {   // emergency tier: listed from level N up, !em:N below it
        if (v_len == 1 && v[0] == '-') {
          if (negate) return "!em:- not used, em:- removes it";
          e.em = 0;
        } else {
          uint8_t tier;
          if (!parseEmcom(v, v_len, tier)) return "bad em value, 1-8 (em:- removes it)";
          e.em = tier | (negate ? EMCOM_NEGATED : 0);
        }

      } else {
        return unknownField(field);
      }
    }

    if (e.name[0] == 0) {
      if (any_field) return "ch needed";
      _entries[number] = ChannelPolicyEntry();   // reset with an empty config: empty slot
      _match_counts[number] = 0;
      updateLastUsed();
      return nullptr;
    }
    int name_len = strlen(e.name);
    if (isSecretFromName(e.name, name_len)) {   // a #name channel or public
      if (has_key) return "ck not used with #name or public";
      channelSecretFromName(e.name, name_len, e.secret);
    } else if (has_key) {                       // a private channel, with its key
      memcpy(e.secret, key, sizeof(e.secret));
    } else if (!was_private) {                  // a label with no key to keep
      return "ck needed for a private channel";
    }
    e.hash = channelHash(e.secret, CHANNEL_KEY_SIZE);

    int other = find(e.secret);
    if (other >= 0 && other != number) {
      static char err[40];
      sprintf(err, "channel already in slot %d", other);
      return err;
    }

    _entries[number] = e;
    if (reset) _match_counts[number] = 0;
    updateLastUsed();
    return nullptr;
  }

  // Firewall check (tl:chanpol): LOOKUP_MATCH if a channel message is on a channel listed at emergency level
  // 'emcom_level', 'slot' its slot; LOOKUP_NO_MATCH if it is on none of them; LOOKUP_NOT_HANDLED for other packet
  // types ('slot' -1 for both). Only slots up to the highest one in use are checked, and the MAC only for slots with
  // the message's channel hash.
  TableLookupResult lookup(const mesh::Packet* packet, uint8_t emcom_level, int& slot) const {
    slot = -1;
    uint8_t type = packet->getPayloadType();
    if (type != PAYLOAD_TYPE_GRP_TXT && type != PAYLOAD_TYPE_GRP_DATA) return LOOKUP_NOT_HANDLED;
    if (packet->payload_len < 1) return LOOKUP_NOT_HANDLED;
    uint8_t hash = packet->payload[0];
    for (int i = 0; i < _last_used; i++) {
      const ChannelPolicyEntry* e = &_entries[i];
      if (e->name[0] == 0 || e->hash != hash) continue;   // empty slot, or another channel hash
      if (!emcomActive(e->em, emcom_level)) continue;      // not listed at this emergency level
      if (hasChannelMac(packet, e->secret, CHANNEL_KEY_SIZE)) {
        slot = i;
        return LOOKUP_MATCH;
      }
    }
    return LOOKUP_NO_MATCH;
  }

  // Replaces all channels with CHANNEL_POLICY_DEFAULT_CHANNELS. A default that fails to parse is left empty
  // (debug builds print why).
  void loadDefaults() {
    clear();
    for (int i = 0; i < CHANNEL_POLICY_MAX_CHANNELS && CHANNEL_POLICY_DEFAULT_CHANNELS[i] != nullptr; i++) {
      const char* err = set(i, true, CHANNEL_POLICY_DEFAULT_CHANNELS[i]);
      if (err != nullptr) MESH_DEBUG_PRINTLN("ChannelPolicy: default channel %d: %s, left empty", i, err);
    }
  }

  // empties every slot
  void clear() {
    for (int i = 0; i < CHANNEL_POLICY_MAX_CHANNELS; i++) {
      _entries[i] = ChannelPolicyEntry();
      _match_counts[i] = 0;
    }
    _last_used = 0;
  }

  // counts a match for slot 'i' (when a rule acts because of it)
  void addMatch(int i) {
    if (i >= 0 && i < CHANNEL_POLICY_MAX_CHANNELS) _match_counts[i]++;
  }

  // number of slots holding a channel
  int getCount() const {
    int n = 0;
    for (int i = 0; i < CHANNEL_POLICY_MAX_CHANNELS; i++) {
      if (_entries[i].name[0] != 0) n++;
    }
    return n;
  }

  // the entry in slot 'i' (0..CHANNEL_POLICY_MAX_CHANNELS-1), or nullptr if the slot is empty or out of range
  const ChannelPolicyEntry* getEntry(int i) const {
    if (i < 0 || i >= CHANNEL_POLICY_MAX_CHANNELS) return nullptr;
    if (_entries[i].name[0] == 0) return nullptr;
    return &_entries[i];
  }

  // true if entry 'e' is a private channel (a label and a key)
  static bool isPrivate(const ChannelPolicyEntry* e) {
    return !isSecretFromName(e->name, strlen(e->name));
  }

  // Writes field 'key' (ch, ck, em) of entry 'e' as set() takes it, with its key ("ch:#va", "!em:1"). Returns the
  // length, or -1 (not set: no key for a #name or public channel, no em setting; or not a field).
  static int formatField(const ChannelPolicyEntry* e, const char* key, char* dest) {
    if (isKey(key, "em")) {
      int n = formatEmcom(e->em, dest);
      return n > 0 ? n : -1;
    }
    int n = sprintf(dest, "%.2s:", key);
    int v = formatValue(e, key, &dest[n]);
    return v < 0 ? -1 : n + v;
  }

  // Writes the value of field 'key' (ch, ck) of entry 'e'. Returns the length, or -1 (no key: a #name or public
  // channel, or not a field).
  static int formatValue(const ChannelPolicyEntry* e, const char* key, char* dest) {
    if (isKey(key, "ch")) return sprintf(dest, "%s", e->name);
    if (isKey(key, "ck")) {
      if (!isPrivate(e)) return -1;
      for (int i = 0; i < CHANNEL_KEY_SIZE; i++) sprintf(&dest[i * 2], "%02x", e->secret[i]);
      return CHANNEL_KEY_SIZE * 2;
    }
    return -1;
  }

  // Writes entry 'number' as set() config, eg. "ch:#wardriving", "ch:public !em:1" or "ch:ops ck:0123...". Returns
  // the length, 0 if the slot is empty.
  int format(int number, char* dest) const {
    dest[0] = 0;
    const ChannelPolicyEntry* e = getEntry(number);
    if (e == nullptr) return 0;

    int n = sprintf(dest, "ch:%s", e->name);
    if (isPrivate(e)) {
      n += sprintf(&dest[n], " ck:");
      n += formatValue(e, "ck", &dest[n]);
    }
    if ((e->em & EMCOM_TIER_MASK) != 0) {
      dest[n++] = ' ';
      n += formatEmcom(e->em, &dest[n]);
    }
    return n;
  }

  // Writes every channel as a command that recreates it ("chanpol <n> - <config>"), one per line. For the serial
  // console ('chanpol show'): too long for one reply.
  void printAll(Print& out) const {
    char line[CHANNEL_POLICY_COMMAND_MAX + 8];
    for (int i = 0; i < CHANNEL_POLICY_MAX_CHANNELS; i++) {
      if (getEntry(i) == nullptr) continue;
      formatLine(i, line);   // "<n> - <config>", as in the saved file
      out.print("chanpol ");
      out.print(line);
      out.print("\n");
    }
  }

  // Every channel's match count, for the serial console ('chanpol counts'): too long for one reply. A header, then
  // one "slot name hash matches" line per channel, with its em setting after it.
  void printCounts(Print& out) const {
    char line[64];
    sprintf(line, "%-34s %4s %10s\n", "channel", "hash", "matches");
    out.print(line);
    int channels = 0;
    for (int i = 0; i < CHANNEL_POLICY_MAX_CHANNELS; i++) {
      const ChannelPolicyEntry* e = getEntry(i);
      if (e == nullptr) continue;
      char em[8];
      formatEmcom(e->em, em);
      sprintf(line, "%2d %-31s %4.2x %10lu%s%s\n", i, e->name, (unsigned)e->hash, (unsigned long)_match_counts[i],
              em[0] != 0 ? "  " : "", em);
      out.print(line);
      channels++;
    }
    if (channels == 0) out.print("no channels\n");
  }

  // CLI 'chanpol': the same commands as 'routepol' (see RoutePolicy::handleCommand()). 'chanpol show' (every
  // channel, serial console only) is handled by MyMesh (printAll()). Show pages: "OK", then "slot name hash
  // match_count [em]" lines. Also:
  //   chanpol add <k:v ...>      a channel (as 'chanpol <n> - <k:v ...>') in the lowest empty slot
  //   chanpol remove <k:v ...>   empties the slot of the channel named by ch (and ck, for a private channel, or
  //                              its label alone if no other private channel has it)
  void handleCommand(const char* command, char* reply) {
    while (*command == ' ') command++;

    if (*command == 0) {   // the slots in use
      int n = 0;
      for (int i = 0; i < CHANNEL_POLICY_MAX_CHANNELS; i++) {
        if (getEntry(i) == nullptr) continue;
        n = addSlotToList(reply, n, i);
      }
      if (n == 0) strcpy(reply, "none");

    } else if (strcmp(command, "clear") == 0) {
      clear();
      strcpy(reply, "OK - all channels cleared");

    } else if (strcmp(command, "setdefault") == 0) {
      loadDefaults();
      sprintf(reply, "OK - %d default channels loaded, not saved", getCount());

    } else if (strcmp(command, "save") == 0) {
      int count = save();
      if (count < 0) {
        strcpy(reply, "Err - save failed");
      } else {
        sprintf(reply, "OK - %d channels saved", count);
      }

    } else if (strcmp(command, "reload") == 0) {
      if (_fs == nullptr || !_fs->exists(CHANNEL_POLICY_FILE)) {
        strcpy(reply, "Err - nothing saved, nothing changed");
        return;
      }
      const char* err = load();
      if (err != nullptr) {
        sprintf(reply, "Err - %s, defaults loaded (not saved)", err);
      } else {
        sprintf(reply, "OK - %d channels loaded", getCount());
      }

    } else if (strcmp(command, "unsave") == 0) {   // remove the saved channels, so the defaults load at boot
      if (_fs == nullptr || !_fs->exists(CHANNEL_POLICY_FILE)) {
        strcpy(reply, "OK - nothing saved");
      } else if (!_fs->remove(CHANNEL_POLICY_FILE)) {
        strcpy(reply, "Err - remove failed");
      } else {
        strcpy(reply, "OK - saved channels removed, defaults load at boot (or chanpol setdefault)");
      }

    } else if (isCommandWord(command, "add")) {   // a channel in the lowest empty slot
      const char* config = &command[3];
      while (*config == ' ') config++;
      if (*config == 0) {
        strcpy(reply, "Err - use: chanpol add ch:<#name|public|label> [ck:<key>] [em:<1-8>|!em:<1-8>]");
        return;
      }
      int slot = -1;
      for (int i = 0; i < CHANNEL_POLICY_MAX_CHANNELS && slot < 0; i++) {
        if (getEntry(i) == nullptr) slot = i;
      }
      if (slot < 0) {
        sprintf(reply, "Err - no free slot (%d in use)", CHANNEL_POLICY_MAX_CHANNELS);
        return;
      }
      const char* err = set(slot, true, config);   // all or nothing: the slot stays empty if it fails
      if (err != nullptr) {
        sprintf(reply, "Err - %s", err);
      } else {
        sprintf(reply, "OK - added in slot %d, not saved (chanpol save)", slot);
      }

    } else if (isCommandWord(command, "remove")) {   // empties the slot of a channel named by ch (and ck)
      const char* err = nullptr;
      int slot = findByConfig(&command[6], err);
      if (slot < 0) {
        sprintf(reply, "Err - %s", err);
        return;
      }
      set(slot, true, "");   // an empty config with reset empties the slot (and its match count)
      sprintf(reply, "OK - removed from slot %d, not saved (chanpol save)", slot);

    } else if (memcmp(command, "show", 4) == 0) {   // a page of slots
      const char* p = &command[4];
      int page = parseSlotNumber(p);
      int first = (page - 1) * CHANNEL_POLICY_PAGE_SLOTS;
      if (page < 1 || first >= CHANNEL_POLICY_MAX_CHANNELS || *p != 0) {
        sprintf(reply, "Err - use: chanpol show<1-%d>",
                (CHANNEL_POLICY_MAX_CHANNELS + CHANNEL_POLICY_PAGE_SLOTS - 1) / CHANNEL_POLICY_PAGE_SLOTS);
        return;
      }
      // "OK" (keeps the lines left-aligned in clients that put a prompt before the first line), then one line per
      // channel: slot, name, hash, match count, em setting
      int n = sprintf(reply, "OK");
      int more = 0;
      int shown = 0;
      for (int i = first; i < first + CHANNEL_POLICY_PAGE_SLOTS && i < CHANNEL_POLICY_MAX_CHANNELS; i++) {
        const ChannelPolicyEntry* e = getEntry(i);
        if (e == nullptr) continue;
        char item[64];
        char em[8];
        formatEmcom(e->em, em);
        int len = sprintf(item, "%d %s %02x %lu%s%s", i, e->name, (unsigned)e->hash, (unsigned long)_match_counts[i],
                          em[0] != 0 ? " " : "", em);
        n = addLine(reply, n, item, len, more);
        shown++;
      }
      if (shown == 0 && more == 0) {   // the page's slot range, eg. "no channels 5-9"
        int last = first + CHANNEL_POLICY_PAGE_SLOTS - 1;
        if (last >= CHANNEL_POLICY_MAX_CHANNELS) last = CHANNEL_POLICY_MAX_CHANNELS - 1;
        sprintf(reply, "no channels %d-%d", first, last);
      } else if (more > 0) {
        sprintf(&reply[n], "\n+%d more", more);
      }
      // "..." on its own line: a later page has channels
      for (int i = first + CHANNEL_POLICY_PAGE_SLOTS; i < CHANNEL_POLICY_MAX_CHANNELS; i++) {
        if (getEntry(i) != nullptr) {
          strcat(reply, "\n...");
          break;
        }
      }

    } else {   // one slot
      const char* p = command;
      int number = parseSlotNumber(p);
      if (number < 0 || number >= CHANNEL_POLICY_MAX_CHANNELS) {
        sprintf(reply, "Err - use: chanpol [<0-%d> [-] [key:value|key ...]]|add|remove|show<p>|clear|setdefault|save|reload|unsave", CHANNEL_POLICY_MAX_CHANNELS - 1);
        return;
      }

      if (*p == 0) {   // no words: the whole entry
        formatRule(number, reply);
        return;
      }

      // check every word, and gather the sets into one set() config
      char config[CHANNEL_POLICY_COMMAND_MAX + 1];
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
        } else if (len == 4 && memcmp(word, "show", 4) == 0) {   // show the whole entry
          any_show = true;
        } else if (memchr(word, ':', len) != nullptr) {   // a set: checked by set()
          if (config_len + len + 1 > CHANNEL_POLICY_COMMAND_MAX) {
            strcpy(reply, "Err - command too long");
            return;
          }
          memcpy(&config[config_len], word, len);
          config_len += len;
          config[config_len++] = ' ';
        } else if (len == 2 && isShowKey(word)) {   // a show: ch, ck or em
          any_show = true;
        } else {
          if (len > 12) len = 12;
          sprintf(reply, "Err - unknown field %.*s", len, word);
          return;
        }
      }
      config[config_len] = 0;

      if (reset || config_len > 0) {
        const char* err = set(number, reset, config);
        if (err != nullptr) {
          sprintf(reply, "Err - %s", err);
          return;
        }
      }
      if (!any_show) {
        strcpy(reply, "OK");
        return;
      }

      // the shown values, in the order asked, after the changes
      const ChannelPolicyEntry* e = getEntry(number);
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
        char item[CHANNEL_POLICY_COMMAND_MAX];
        int item_len;
        if (len == 4 && memcmp(word, "show", 4) == 0) {   // the whole entry
          item_len = formatRule(number, item);
        } else if (len != 2 || !isShowKey(word)) {        // a set or '-'
          continue;
        } else {
          item_len = -1;
          if (e != nullptr) item_len = formatField(e, word, item);
          if (item_len < 0) item_len = sprintf(item, "%.2s:-", word);   // not set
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
  // handleCommand() helpers

  // Writes entry 'number' as its config, or "-" if the slot is empty (the slot number is in the command). Returns
  // the length.
  int formatRule(int number, char* dest) const {
    int n = format(number, dest);
    if (n == 0) n = sprintf(dest, "-");
    return n;
  }

  // Writes entry 'number' as "<n> - <config>" ("<n> -" if empty): "chanpol " + that recreates it.
  int formatLine(int number, char* dest) const {
    int n = sprintf(dest, "%d -", number);
    if (getEntry(number) == nullptr) return n;
    dest[n++] = ' ';
    n += format(number, &dest[n]);
    return n;
  }

  // true if the 2 letters at 'key' are an entry field key (ch, ck, em)
  static bool isShowKey(const char* key) {
    return isKey(key, "ch") || isKey(key, "ck") || isKey(key, "em");
  }

  // one hex digit, or -1
  static int hexDigit(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
  }

  // ck value: 32 hex digits, a 16-byte key, into 'key' (CHANNEL_KEY_SIZE bytes). An all-zero key is refused (it has
  // no secret).
  static bool parseKey(const char* s, int len, uint8_t* key) {
    if (len != CHANNEL_KEY_SIZE * 2) return false;
    bool any = false;
    for (int b = 0; b < len / 2; b++) {
      int hi = hexDigit(s[b * 2]);
      int lo = hexDigit(s[b * 2 + 1]);
      if (hi < 0 || lo < 0) return false;
      key[b] = (uint8_t)((hi << 4) | lo);
      if (key[b] != 0) any = true;
    }
    return any;
  }

  // Sets _last_used, one past the highest slot holding a channel (0 if none), after the channels changed
  void updateLastUsed() {
    _last_used = 0;
    for (int i = CHANNEL_POLICY_MAX_CHANNELS - 1; i >= 0; i--) {
      if (_entries[i].name[0] != 0) {
        _last_used = i + 1;
        break;
      }
    }
  }

  // true if 'command' is the word 'word', alone or followed by a space
  static bool isCommandWord(const char* command, const char* word) {
    int len = strlen(word);
    return memcmp(command, word, len) == 0 && (command[len] == 0 || command[len] == ' ');
  }

  // For 'chanpol remove': the slot of the channel 'config' names, "ch:<#name|public|label> [ck:<key>]": a #name
  // channel or public by its name, a private channel by its key, or by its label alone if no other private channel
  // has that label. -1 if none, 'err' saying why.
  int findByConfig(const char* config, const char*& err) const {
    static char msg[64];
    const char* name = nullptr;
    int name_len = 0;
    uint8_t key[CHANNEL_KEY_SIZE];
    bool has_key = false;
    const char* p = config;
    while (true) {
      while (*p == ' ') p++;
      if (*p == 0) break;
      const char* field = p;
      while (*p != 0 && *p != ' ') p++;
      int field_len = p - field;
      if (field_len < 4 || field[2] != ':') {
        err = "bad field, use xx:value";
        return -1;
      }
      const char* v = field + 3;
      int v_len = field_len - 3;
      if (isKey(field, "ch")) {
        if (v_len > CHANNEL_POLICY_NAME_LEN || (v[0] == '#' && v_len < 2)) {
          err = "bad ch value, #name, public or a label, up to 31 characters";
          return -1;
        }
        name = v;
        name_len = v_len;
      } else if (isKey(field, "ck")) {
        if (!parseKey(v, v_len, key)) {
          err = "bad ck value, 32 hex digits";
          return -1;
        }
        has_key = true;
      } else {
        err = "remove takes ch, and ck for a private channel";
        return -1;
      }
    }
    if (name == nullptr) {
      err = "use: chanpol remove ch:<#name|public|label> [ck:<key>]";
      return -1;
    }
    if (isSecretFromName(name, name_len)) {   // a #name channel or public: its secret from the name
      if (has_key) {
        err = "ck not used with #name or public";
        return -1;
      }
      uint8_t secret[CHANNEL_KEY_SIZE];
      channelSecretFromName(name, name_len, secret);
      int slot = find(secret);
      if (slot < 0) {
        snprintf(msg, sizeof(msg), "%.*s isn't listed", name_len, name);
        err = msg;
      }
      return slot;
    }
    if (has_key) {   // a private channel, by its key
      int slot = find(key);
      if (slot < 0) {
        snprintf(msg, sizeof(msg), "no channel with that key");
        err = msg;
      }
      return slot;
    }
    int slot = -1;   // a private channel by its label alone: only if one has it
    for (int i = 0; i < CHANNEL_POLICY_MAX_CHANNELS; i++) {
      const ChannelPolicyEntry* e = getEntry(i);
      if (e == nullptr || !isPrivate(e) || (int)strlen(e->name) != name_len || memcmp(e->name, name, name_len) != 0) continue;
      if (slot >= 0) {
        snprintf(msg, sizeof(msg), "label in slots %d and %d, add ck", slot, i);
        err = msg;
        return -1;
      }
      slot = i;
    }
    if (slot < 0) {
      snprintf(msg, sizeof(msg), "%.*s isn't listed", name_len, name);
      err = msg;
    }
    return slot;
  }

  // slot of the channel with this secret, or -1
  int find(const uint8_t* secret) const {
    for (int i = 0; i < CHANNEL_POLICY_MAX_CHANNELS; i++) {
      const ChannelPolicyEntry* e = &_entries[i];
      if (e->name[0] != 0 && memcmp(e->secret, secret, CHANNEL_KEY_SIZE) == 0) return i;
    }
    return -1;
  }
};
