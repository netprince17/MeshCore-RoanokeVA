#pragma once

#include <stdint.h>
#include <stdio.h>
#include <string.h>

// Hop distances, for firewall rules (hp) and the hop policy (hoppol): three settings, fw.d1 - fw.d3, that a hop
// count can name in place of a number, so moving one boundary moves every rule and limit that uses it. In a hop
// value, dN is the setting's value and dN+ one more; a rule's hp also takes >dN, >dN+, <dN and <dN+, as for
// numbers. A hop value is kept in one byte: a number (0-64), or HOP_DIST_VAR with the setting and an offset (-1 to
// +2). resolve() gives its hops now, so a change to a setting applies at once. FirewallTable keeps the settings and
// saves them with its rules.

#define HOP_DIST_COUNT         3      // fw.d1 - fw.d3
#define HOP_DIST_MAX           63     // highest value of a setting
#define HOP_DIST_VAR           0x80   // in a hop value byte: a setting, not a number
#define HOP_DIST_INDEX_SHIFT   4      // bits 4-5 of a setting's byte: which setting, 0-2 (d1-d3)
#define HOP_DIST_OFFSET_MASK   0x03   // bits 0-1: its offset + 1 (0: -1, 1: none, 2: +1, 3: +2)

// fw.d1 - fw.d3 by default (and after 'fw setdefault')
static const uint8_t HOP_DIST_DEFAULTS[HOP_DIST_COUNT] = { 4, 7, 10 };

class HopDistance {
  uint8_t _d[HOP_DIST_COUNT];   // the settings' values, 0-HOP_DIST_MAX

public:
  HopDistance() { setDefaults(); }

  void setDefaults() { memcpy(_d, HOP_DIST_DEFAULTS, sizeof(_d)); }
  uint8_t get(int index) const { return _d[index]; }
  void set(int index, uint8_t value) { _d[index] = value; }

  // the hops of value byte 'v' now: a number as it is, a setting's value plus its offset (-1 to 65)
  int resolve(uint8_t v) const {
    if (!isVar(v)) return v;
    return _d[varIndex(v)] + varOffset(v);
  }

  static bool isVar(uint8_t v) { return (v & HOP_DIST_VAR) != 0; }
  static int varIndex(uint8_t v) { return (v >> HOP_DIST_INDEX_SHIFT) & 0x03; }
  static int varOffset(uint8_t v) { return (int)(v & HOP_DIST_OFFSET_MASK) - 1; }
  static uint8_t makeVar(int index, int offset) {
    return HOP_DIST_VAR | (index << HOP_DIST_INDEX_SHIFT) | (offset + 1);
  }

  // A hop value ('len' characters): a number 0-'max', dN or dN+, into 'out'. 'out' is unchanged if it isn't valid.
  static bool parse(const char* s, int len, int max, uint8_t& out) {
    if (len >= 2 && s[0] == 'd') {
      int index = s[1] - '1';
      if (index < 0 || index >= HOP_DIST_COUNT) return false;
      if (len == 2) {
        out = makeVar(index, 0);
        return true;
      }
      if (len == 3 && s[2] == '+') {
        out = makeVar(index, 1);
        return true;
      }
      return false;
    }
    if (len < 1 || len > 2) return false;
    int n = 0;
    for (int i = 0; i < len; i++) {
      if (s[i] < '0' || s[i] > '9') return false;
      n = n * 10 + (s[i] - '0');
    }
    if (n > max) return false;
    out = n;
    return true;
  }

  // Moves value byte 'v' by 'delta' (-1 or +1), for <V and >V: a number stays within 0-63, a setting's offset
  // within -1 to +2. False if it would leave them ('v' unchanged).
  static bool shift(uint8_t& v, int delta) {
    if (isVar(v)) {
      int offset = varOffset(v) + delta;
      if (offset < -1 || offset > 2) return false;
      v = makeVar(varIndex(v), offset);
      return true;
    }
    int n = v + delta;
    if (n < 0 || n > 63) return false;
    v = n;
    return true;
  }

  // Writes value byte 'v' as parse() takes it: N, dN or dN+. Returns the length, or -1 for an offset of -1 or +2
  // (only <dN and >dN+ make those, and they're written that way).
  static int format(uint8_t v, char* dest) {
    if (!isVar(v)) return sprintf(dest, "%d", v);
    int offset = varOffset(v);
    if (offset == 0) return sprintf(dest, "d%d", varIndex(v) + 1);
    if (offset == 1) return sprintf(dest, "d%d+", varIndex(v) + 1);
    dest[0] = 0;
    return -1;
  }

  // the setting index (0-2) of a 'fw.d1' - 'fw.d3' key ('len' characters), or -1
  static int settingIndex(const char* key, int len) {
    if (len != 5 || memcmp(key, "fw.d", 4) != 0) return -1;
    int index = key[4] - '1';
    if (index < 0 || index >= HOP_DIST_COUNT) return -1;
    return index;
  }
};
