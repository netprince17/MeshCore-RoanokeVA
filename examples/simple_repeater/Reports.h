#pragma once

#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "StatsHistory.h"
#include "TableFile.h"

// Reports and alerts on a channel (by default the #repeaters hashtag channel), sent scoped to one region:
// Replies (reports.enabled, off by default) and alerts (alerts.enabled, on by default) are switched separately:
//   'report'        every repeater with reports on replies, at most once per cooldown: after a random 1-8 s, plus
//                   8 s per hop the request travelled, so closer repeaters answer first. While the reply waits, any
//                   other message heard on the channel less than 3 s before it's due pushes it 3 s later; once the
//                   pushes would pass reports.hops.max x 8 s in all, the reply is dropped (the cooldown stays).
//   'report <name>' only the repeater with that name (not case-sensitive) replies, after 1-3 s, no cooldown
//   alerts          battery warn / low / crit (the slot's median reading), RX airtime high, noise floor up, primary
//                   missed (backup mode: relays sent because no primary relayed them): each after 2 completed
//                   stats slots in a row out of range, at most once per alerts cooldown, from 15 minutes after boot
//                   (noise floor: 1 hour). Battery warn and low also fire only once until the battery is back above
//                   their limit for 2 slots. Crit repeats while low, but only at a new low (100 mV below the last
//                   crit alert, which it shows the change from) or once a day. When several levels are reached at
//                   once only the worst is sent.
// Only requests sent in the region, and relayed at most reports.hops.max times, are answered; replies and alerts are
// relayed at most that many times too. Settings: 'set' / 'get' reports.* and alerts.*, saved in REPORTS_FILE.
// MyMesh only hooks it up: the channel, creating and sending the packets, and the values only it has.
// Expects Mesh.h, RegionMap.h, Utils.h and FirewallTable.h (realHopCount()) to be included first, as MyMesh.h does.

#define REPORTS_FILE                 "/reports_v1"   // saved settings: one 'set' line each ("reports.enabled 1")

#ifndef REPORTS_DEFAULT_KEY
  #define REPORTS_DEFAULT_KEY        "89db441e2814dccf0dbd2e8cc5f501a3"   // #repeaters: sha256("#repeaters")[:16]
#endif
#ifndef REPORTS_DEFAULT_REGION
  #define REPORTS_DEFAULT_REGION     "us-va"
#endif

#define REPORTS_MAX_HOPS             8         // reports.hops.max at most
#define REPORTS_MAX_TEXT             150       // "<name>: <text>" in a channel message
#define REPORTS_HOP_DELAY            8000      // 'report': a random 1 s to this, plus this per hop the request travelled (ms)
#define REPORTS_REPLY_GAP            3000      // 'report': a message heard less than this before the reply pushes it this
                                               // much later (ms)
#define REPORTS_NAMED_DELAY_MIN      1000      // 'report <name>': only one repeater replies (ms)
#define REPORTS_NAMED_DELAY_MAX      3000
#define REPORTS_ALERT_START_MILLIS   (15UL * 60 * 1000)   // no alerts this soon after boot, eg. boot loops
#define REPORTS_NOISEFLOOR_MIN_SLOTS 12        // noise floor alert: at least 1 hour of stats history first
#define REPORTS_MAX_ALERTS           4         // alerts checkAlerts() can write at once (one battery alert at most)
#define REPORTS_BATTERY_LEVELS       3         // battery alerts, least severe first: warn, low, crit
#define REPORTS_BATTERY_CRIT         2         // the crit level: no re-arm, it repeats while low (below)
#define REPORTS_BATTERY_CRIT_DROP_MV 100       // crit repeats when the battery is this much below its last crit alert,
#define REPORTS_BATTERY_CRIT_REMIND_MILLIS (24ULL * 60 * 60 * 1000)   // or this long after it, if still low


// the settings, saved in REPORTS_FILE
struct ReportSettings {
  uint8_t  enabled;               // reports.enabled: replies to 'report' / 'report <name>'
  uint8_t  key[16];               // reports.channel.key: the channel's secret
  char     region[31];            // reports.channel.region: required, the scope of everything sent and answered
  uint8_t  hops_max;              // reports.hops.max: 0-REPORTS_MAX_HOPS
  uint16_t cooldown_mins;         // reports.cooldown: between replies to 'report', 15-1440
  uint8_t  alerts_enabled;        // alerts.enabled: the alerts
  uint8_t  alert_battery[REPORTS_BATTERY_LEVELS];   // alerts.battery.warn / low / crit: tenths of a volt, 0 = off
  uint8_t  alert_noisefloor;      // alerts.noisefloor: dB above the history's average, 0 = off
  uint8_t  alert_airtime;         // alerts.airtime: RX airtime %, 0 = off
  uint8_t  alert_primary_missed;  // alerts.primary.missed: relays sent per slot, no primary relayed them, 0 = off
  uint16_t alert_cooldown_mins;   // alerts.cooldown: between repeats of the same alert, 15-1440
};

class Reports {
  ReportSettings _s;
  FILESYSTEM* _fs;
  mesh::GroupChannel _channel;      // made from _s.key
  uint64_t _next_reply_millis;      // 'report' answered again from this uptime
  uint64_t _reply_at;               // the held 'report' reply: sent at this uptime
  uint32_t _reply_pushed;           // ms it has been pushed back by messages heard
  bool _reply_pending;              // a 'report' reply is held
  bool _reply_dropped;              // the last one was dropped (pushed too far)
  uint64_t _next_battery_alert[REPORTS_BATTERY_LEVELS];   // uptime each may repeat from
  uint64_t _next_airtime_alert, _next_noisefloor_alert, _next_primary_missed_alert;
  bool _battery_fired[REPORTS_BATTERY_LEVELS];   // sent, and the battery hasn't been back above the limit since
  uint16_t _crit_alert_mv;          // the reading the last crit alert was sent at, 0 = none since it re-armed
  uint64_t _crit_alert_millis;      // and its uptime

public:
  Reports(): _fs(nullptr), _next_reply_millis(0), _reply_at(0), _reply_pushed(0), _reply_pending(false),
             _reply_dropped(false), _next_airtime_alert(0), _next_noisefloor_alert(0), _next_primary_missed_alert(0),
             _crit_alert_mv(0), _crit_alert_millis(0) {
    for (int lv = 0; lv < REPORTS_BATTERY_LEVELS; lv++) {
      _next_battery_alert[lv] = 0;
      _battery_fired[lv] = false;
    }
    setDefaults();
  }

  // At boot: loads the saved settings, or keeps the defaults.
  void begin(FILESYSTEM* fs) {
    _fs = fs;
    if (!fs->exists(REPORTS_FILE)) return;
    File file = tableFileOpenRead(fs, REPORTS_FILE);
    if (!file) return;
    char line[80];
    bool too_long;
    while (tableFileReadLine(file, line, sizeof(line) - 1, too_long)) {
      if (!too_long && line[0] != 0) set(line, false);   // a bad line keeps that setting's default
    }
    file.close();
  }

  const mesh::GroupChannel& getChannel() const { return _channel; }

  // the scope to send with and to require on requests: reports.channel.region's key from the region list, or else
  // its public hashtag key (as RegionMap does for '#' regions). False if there's none.
  bool getScope(RegionMap& regions, TransportKey& dest) const {
    if (_s.region[0] == 0) return false;
    RegionEntry* r = regions.findByName(_s.region);
    if (r && !r->isWildcard() && regions.getTransportKeysFor(*r, &dest, 1) > 0) return true;
    char tag[sizeof(_s.region) + 1];
    tag[0] = '#';
    strcpy(&tag[1], _s.region);
    mesh::Utils::sha256(dest.key, sizeof(dest.key), (const uint8_t *)tag, strlen(tag));
    return true;
  }

  // From MyMesh::searchChannelsByHash(): true if reports are on and 'hash' is the channel's
  bool isChannel(const uint8_t* hash) const {
    return _s.enabled && hash[0] == _channel.hash[0];
  }

  // From MyMesh::onGroupDataRecv(), every message on the channel ('data', 'len' bytes: timestamp, flags, then
  // "<sender>: <msg>"). A request is plain text 'report' or 'report <name>'; it's answered if it was sent in the
  // region, relayed at most reports.hops.max times, and is 'report' or 'report <node_name>':
  //   'report <node_name>'  returns true: reply now, queued with 'delay_millis'
  //   'report'              the reply is held (see isReplyDue()) and the cooldown starts; returns false
  // Any other message (not a request) pushes a held reply back (noteMessage()). Returns false.
  bool acceptRequest(const mesh::Packet* packet, uint8_t type, const uint8_t* data, size_t len, RegionMap& regions,
                     const char* node_name, mesh::RNG* rng, uint64_t uptime_millis, uint32_t& delay_millis) {
    bool text = type == PAYLOAD_TYPE_GRP_TXT && len > 5 && (data[4] >> 2) == 0;   // plain text
    bool named, mine;
    if (!text || !isRequest((const char *)&data[5], len - 5, node_name, named, mine)) {
      noteMessage(uptime_millis);
      return false;
    }
    if (!mine || packet->getPathHashCount() > _s.hops_max) return false;
    TransportKey scope;
    if (packet->getRouteType() != ROUTE_TYPE_TRANSPORT_FLOOD || !getScope(regions, scope)
        || packet->transport_codes[0] != scope.calcTransportCode(packet)) return false;   // not sent in the region

    if (named) {
      delay_millis = rng->nextInt(REPORTS_NAMED_DELAY_MIN, REPORTS_NAMED_DELAY_MAX);
      return true;
    }
    if (uptime_millis < _next_reply_millis || _reply_pending) return false;   // 'report' cooldown
    _next_reply_millis = uptime_millis + (uint64_t)_s.cooldown_mins * 60000;
    _reply_at = uptime_millis + (uint64_t)FirewallTable::realHopCount(packet) * REPORTS_HOP_DELAY
                + rng->nextInt(1000, REPORTS_HOP_DELAY + 1);
    _reply_pushed = 0;
    _reply_pending = true;
    _reply_dropped = false;
    return false;
  }

  // From MyMesh::loop(): true once the held 'report' reply is due (then it's no longer held: send it now). A reply
  // held when reports are turned off is dropped.
  bool isReplyDue(uint64_t uptime_millis) {
    if (!_reply_pending) return false;
    if (!_s.enabled) {
      _reply_pending = false;
      return false;
    }
    if (uptime_millis < _reply_at) return false;
    _reply_pending = false;
    return true;
  }

  // a 'report' reply is held (MyMesh::hasPendingWork())
  bool isReplyPending() const { return _reply_pending; }

  // alerts.enabled: alerts are sent
  bool isAlertsEnabled() const { return _s.alerts_enabled != 0; }

  // The 'report' reply, 4 lines: firmware; uptime, battery (1 V or less: left out) and airtime (60m); noise floor
  // (60m), firewall drops (24h) and neighbours ('neighbours' < 0: left out); packets sent / received / with errors
  // (24h). Items without data yet (just after boot) are left out.
  void formatReport(char* text, size_t size, const char* version, uint64_t uptime_millis, uint16_t batt_mv,
                    int neighbours, const StatsHistory& stats) const {
    StatsHistory::StatsHistoryTotals hour, day;
    stats.sumNewest(12, hour);
    stats.sumNewest(STATS_HISTORY_SLOTS, day);
    uint32_t up_hours = (uint32_t)(uptime_millis / 3600000);
    int n = snprintf(text, size, "%s\n%lud%luh", version, (unsigned long)(up_hours / 24),
                     (unsigned long)(up_hours % 24));
    if (batt_mv > 1000 && n < (int)size) {
      n += snprintf(&text[n], size - n, ", %u.%02uV", batt_mv / 1000, (batt_mv % 1000) / 10);
    }
    if (hour.slots > 0 && n < (int)size) {
      n += snprintf(&text[n], size - n, ", air %d%%/%d%% (60m)", StatsHistory::average(hour.airtime_rx_sum, hour.slots),
                    StatsHistory::average(hour.airtime_tx_sum, hour.slots));
    }
    if (n < (int)size) n += snprintf(&text[n], size - n, "\n");
    if (hour.noisefloor_slots > 0 && n < (int)size) {
      n += snprintf(&text[n], size - n, "nf %d, ", StatsHistory::average(hour.noisefloor_sum, hour.noisefloor_slots));
    }
    if (n < (int)size) n += snprintf(&text[n], size - n, "fw %lu (24h)", (unsigned long)day.fw_drops);
    if (neighbours >= 0 && n < (int)size) n += snprintf(&text[n], size - n, ", nb %d", neighbours);
    if (n < (int)size) {
      snprintf(&text[n], size - n, "\ntx %lu, rx %lu, err %lu (24h)", (unsigned long)day.tx_packets,
               (unsigned long)day.rx_packets, (unsigned long)day.rx_errors);
    }
  }

  // Writes a channel message: 'timestamp', flags (plain text), then "<node_name>: <text>" (at most
  // REPORTS_MAX_TEXT). 'data' holds 5 + REPORTS_MAX_TEXT + 1. Returns its length.
  static int buildMessage(uint8_t* data, uint32_t timestamp, const char* node_name, const char* text) {
    memcpy(data, &timestamp, 4);   // also helps make the packet hash unique
    data[4] = 0;                   // TXT_TYPE_PLAIN
    int len = snprintf((char *)&data[5], REPORTS_MAX_TEXT + 1, "%s: %s", node_name, text);
    if (len < 0) len = 0;
    if (len > REPORTS_MAX_TEXT) len = REPORTS_MAX_TEXT;
    return 5 + len;
  }

  // Makes 'pkt' a flood scoped with 'scope' (as Mesh::sendFlood() does), its path pre-filled with dummy 3-byte
  // hashes so only reports.hops.max slots are left: every repeater (stock firmware too) stops forwarding it once
  // the path is full.
  void prepareToSend(mesh::Packet* pkt, const TransportKey& scope) const {
    const int slots = MAX_PATH_SIZE / 3;
    pkt->header &= ~PH_ROUTE_MASK;
    pkt->header |= ROUTE_TYPE_TRANSPORT_FLOOD;
    pkt->transport_codes[0] = scope.calcTransportCode(pkt);
    pkt->transport_codes[1] = 0;
    int pad = slots - _s.hops_max;
    if (pad < 0) pad = 0;
    memset(pkt->path, 0, pad * 3);
    pkt->setPathHashSizeAndCount(3, pad);
  }

  // From MyMesh::loop() when a stats slot has just been stored: checks the alerts. Writes up to REPORTS_MAX_ALERTS
  // alert texts (each up to 64 chars) and returns how many. 'backup_active': backup mode is on.
  int checkAlerts(uint64_t uptime_millis, bool backup_active, const StatsHistory& stats,
                  char texts[REPORTS_MAX_ALERTS][64]) {
    int n = 0;
    if (!_s.alerts_enabled || uptime_millis < REPORTS_ALERT_START_MILLIS) return 0;
    uint64_t cooldown = (uint64_t)_s.alert_cooldown_mins * 60000;
    const StatsHistorySlot* s0 = stats.getSlot(0);
    const StatsHistorySlot* s1 = stats.getSlot(1);

    // battery, each level: the median reading below the limit in the newest 2 slots (0: no readings, eg. no battery
    // sensing) fires it, if it's armed and its cooldown is over; above the limit in both re-arms it. Crit is never
    // disarmed: while low it repeats after its cooldown, but only at a new low (REPORTS_BATTERY_CRIT_DROP_MV below
    // its last alert) or REPORTS_BATTERY_CRIT_REMIND_MILLIS after it, and a repeat shows the change since then. Only
    // the worst level that fires is sent, and the levels below it that are also low count as sent too.
    if (s0 != nullptr && s1 != nullptr) {
      bool low[REPORTS_BATTERY_LEVELS];
      int worst = -1;
      for (int lv = 0; lv < REPORTS_BATTERY_LEVELS; lv++) {
        uint16_t limit_mv = _s.alert_battery[lv] * 100;
        low[lv] = limit_mv > 0 && isBelow(s0->battery_mv, limit_mv) && isBelow(s1->battery_mv, limit_mv);
        if (limit_mv > 0 && s0->battery_mv > limit_mv && s1->battery_mv > limit_mv) {
          _battery_fired[lv] = false;
          if (lv == REPORTS_BATTERY_CRIT) _crit_alert_mv = 0;
        }
        bool due = !_battery_fired[lv] && uptime_millis >= _next_battery_alert[lv];
        if (lv == REPORTS_BATTERY_CRIT && _crit_alert_mv > 0) {   // a repeat: a new low, or the daily reminder
          due = due && (s0->battery_mv + REPORTS_BATTERY_CRIT_DROP_MV <= _crit_alert_mv
                        || uptime_millis >= _crit_alert_millis + REPORTS_BATTERY_CRIT_REMIND_MILLIS);
        }
        if (low[lv] && due) worst = lv;
      }
      if (worst >= 0) {
        static const char* const names[REPORTS_BATTERY_LEVELS] = { "warn", "low", "crit" };
        int len = sprintf(texts[n], "ALERT battery %s %u.%02uV", names[worst], s0->battery_mv / 1000,
                          (s0->battery_mv % 1000) / 10);
        if (worst == REPORTS_BATTERY_CRIT) {
          if (_crit_alert_mv > 0) {   // a repeat: the change since the last crit alert, eg. " (-0.11V in 3h)"
            int diff = (int)s0->battery_mv - (int)_crit_alert_mv;
            unsigned mag = (unsigned)(diff < 0 ? -diff : diff);
            char age[8];
            FirewallLog::formatAge((uint32_t)(_crit_alert_millis / 1000), uptime_millis, age);
            sprintf(&texts[n][len], " (%c%u.%02uV in %s)", diff < 0 ? '-' : '+', mag / 1000, (mag % 1000) / 10, age);
          }
          _crit_alert_mv = s0->battery_mv;
          _crit_alert_millis = uptime_millis;
        }
        n++;
        for (int lv = 0; lv <= worst; lv++) {
          if (!low[lv]) continue;
          _battery_fired[lv] = lv != REPORTS_BATTERY_CRIT;
          _next_battery_alert[lv] = uptime_millis + cooldown;
        }
      }
    }

    // RX airtime: at or above the limit in the newest 2 slots
    if (_s.alert_airtime > 0 && s0 != nullptr && s1 != nullptr && s0->airtime_rx_percent >= _s.alert_airtime
        && s1->airtime_rx_percent >= _s.alert_airtime && uptime_millis >= _next_airtime_alert) {
      sprintf(texts[n++], "ALERT rx airtime high %u%% (5m)", s0->airtime_rx_percent);
      _next_airtime_alert = uptime_millis + cooldown;
    }

    // noise floor: the newest 2 slots at least alert_noisefloor dB above the average of the slots before them
    if (_s.alert_noisefloor > 0 && stats.getCount() >= REPORTS_NOISEFLOOR_MIN_SLOTS && s0 != nullptr
        && s1 != nullptr && s0->noisefloor_dbm != STATS_HISTORY_NOISEFLOOR_NONE
        && s1->noisefloor_dbm != STATS_HISTORY_NOISEFLOOR_NONE && uptime_millis >= _next_noisefloor_alert) {
      int32_t sum = 0;
      int slots = 0;
      for (int age = 2; age < stats.getCount(); age++) {
        int8_t nf = stats.getSlot(age)->noisefloor_dbm;
        if (nf == STATS_HISTORY_NOISEFLOOR_NONE) continue;
        sum += nf;
        slots++;
      }
      if (slots > 0) {
        int avg = StatsHistory::average(sum, slots);
        if (s0->noisefloor_dbm >= avg + _s.alert_noisefloor && s1->noisefloor_dbm >= avg + _s.alert_noisefloor) {
          sprintf(texts[n++], "ALERT noise floor up %ddB: %ddBm (24h avg %ddBm)", s0->noisefloor_dbm - avg,
                  s0->noisefloor_dbm, avg);
          _next_noisefloor_alert = uptime_millis + cooldown;
        }
      }
    }

    // primary missed: at least alert_primary_missed relays sent (no primary relayed them) in the newest 2 slots
    if (_s.alert_primary_missed > 0 && backup_active && s0 != nullptr && s1 != nullptr
        && s0->backup_pkts_sent >= _s.alert_primary_missed && s1->backup_pkts_sent >= _s.alert_primary_missed
        && uptime_millis >= _next_primary_missed_alert) {
      sprintf(texts[n++], "ALERT primary missed %u relays (5m), skipped %u", s0->backup_pkts_sent,
              s0->backup_pkts_skipped);
      _next_primary_missed_alert = uptime_millis + cooldown;
    }
    return n;
  }

  // Every setting as a 'set' command that recreates it, one per line (as REPORTS_FILE holds them). For the serial
  // console ('reports show', 'config show').
  void printSettings(Print& out) const {
    char line[80];
    for (const char* const* k = keys(); *k != nullptr; k++) {
      int n = sprintf(line, "set %s ", *k);
      formatValue(*k, &line[n]);
      out.print(line);
      out.print("\n");
    }
  }

  // CLI 'reports show', serial console only (too long for one reply): every setting as a 'set' command, then
  // "state:" and whether each reply / alert is off, ready, or waiting out its cooldown (minutes left).
  void printAll(Print& out, uint64_t uptime_millis) const {
    printSettings(out);
    out.print("state:\n");
    if (_s.enabled && _reply_pending) {
      char line[64];
      sprintf(line, "report reply: pending, %lus left, pushed %lus\n",
              (unsigned long)((_reply_at > uptime_millis ? _reply_at - uptime_millis : 0) / 1000),
              (unsigned long)(_reply_pushed / 1000));
      out.print(line);
    } else if (_s.enabled && _reply_dropped && _next_reply_millis > uptime_millis) {
      char line[64];
      sprintf(line, "report reply: dropped (busy), cooldown, %lum left\n",
              (unsigned long)minutesLeft(_next_reply_millis, uptime_millis));
      out.print(line);
    } else {
      printWait(out, "report reply", _s.enabled, _next_reply_millis, uptime_millis);
    }
    if (!_s.alerts_enabled) {
      out.print("alerts: off\n");
      return;
    }
    if (uptime_millis < REPORTS_ALERT_START_MILLIS) {
      char line[48];
      sprintf(line, "alerts: start in %lum\n", (unsigned long)minutesLeft(REPORTS_ALERT_START_MILLIS, uptime_millis));
      out.print(line);
      return;
    }
    static const char* const what[REPORTS_BATTERY_LEVELS] = { "battery warn alert", "battery low alert",
                                                              "battery crit alert" };
    for (int lv = 0; lv < REPORTS_BATTERY_LEVELS; lv++) {
      if (_s.alert_battery[lv] > 0 && _battery_fired[lv]) {   // sent: waits to be re-armed (and its cooldown)
        char line[80];
        int n = sprintf(line, "%s: sent, re-arms above %u.%uV", what[lv], _s.alert_battery[lv] / 10,
                        _s.alert_battery[lv] % 10);
        if (_next_battery_alert[lv] > uptime_millis) {
          n += sprintf(&line[n], ", cooldown %lum left", (unsigned long)minutesLeft(_next_battery_alert[lv], uptime_millis));
        }
        strcpy(&line[n], "\n");
        out.print(line);
      } else if (lv == REPORTS_BATTERY_CRIT && _s.alert_battery[lv] > 0 && _crit_alert_mv > 0) {   // sent, still low
        char line[96];
        unsigned below = _crit_alert_mv > REPORTS_BATTERY_CRIT_DROP_MV ? _crit_alert_mv - REPORTS_BATTERY_CRIT_DROP_MV : 0;
        uint32_t remind = minutesLeft(_crit_alert_millis + REPORTS_BATTERY_CRIT_REMIND_MILLIS, uptime_millis);
        int n = sprintf(line, "%s: sent at %u.%02uV, repeats below %u.%02uV or in %lu%c", what[lv],
                        _crit_alert_mv / 1000, (_crit_alert_mv % 1000) / 10, below / 1000, (below % 1000) / 10,
                        (unsigned long)(remind >= 120 ? remind / 60 : remind), remind >= 120 ? 'h' : 'm');
        if (_next_battery_alert[lv] > uptime_millis) {
          n += sprintf(&line[n], ", cooldown %lum left", (unsigned long)minutesLeft(_next_battery_alert[lv], uptime_millis));
        }
        strcpy(&line[n], "\n");
        out.print(line);
      } else {
        printWait(out, what[lv], _s.alert_battery[lv] > 0, _next_battery_alert[lv], uptime_millis);
      }
    }
    printWait(out, "airtime alert", _s.alert_airtime > 0, _next_airtime_alert, uptime_millis);
    printWait(out, "noisefloor alert", _s.alert_noisefloor > 0, _next_noisefloor_alert, uptime_millis);
    printWait(out, "primary missed alert", _s.alert_primary_missed > 0, _next_primary_missed_alert, uptime_millis);
  }

  // CLI: 'set reports.* / alerts.* <value>' or 'get reports.* / alerts.*' ('get reports' / 'get alerts' list them).
  // Returns false if 'command' isn't one of these (the shared CLI handles it).
  bool handleCommand(const char* command, char* reply) {
    if (memcmp(command, "set ", 4) == 0 && isOurs(&command[4])) {
      const char* err = set(&command[4], true);
      if (err != nullptr) {
        sprintf(reply, "Err - %s", err);
      } else if (!save()) {
        strcpy(reply, "Err - set, but saving failed");
      } else {
        strcpy(reply, "OK");
      }
      return true;
    }
    if (memcmp(command, "get ", 4) == 0) {
      const char* key = &command[4];
      while (*key == ' ') key++;
      if (strcmp(key, "reports") == 0) {
        char hex[33];
        keyToHex(hex);
        sprintf(reply, "> enabled=%d key=%s region=%s hops=%d cooldown=%d", _s.enabled, hex, _s.region,
                _s.hops_max, _s.cooldown_mins);
        return true;
      }
      if (strcmp(key, "alerts") == 0) {
        sprintf(reply, "> enabled=%d battery.warn=%d low=%d crit=%d noisefloor=%d airtime=%d primary.missed=%d "
                "cooldown=%d", _s.alerts_enabled, _s.alert_battery[0], _s.alert_battery[1], _s.alert_battery[2],
                _s.alert_noisefloor, _s.alert_airtime, _s.alert_primary_missed, _s.alert_cooldown_mins);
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
  // whole minutes from 'now' to 'until', rounded up (0 if it has passed)
  static uint32_t minutesLeft(uint64_t until, uint64_t now) {
    if (until <= now) return 0;
    return (uint32_t)((until - now + 59999) / 60000);
  }

  // 'reports show': "<what>: off", "<what>: ready" or "<what>: cooldown, <n>m left"
  static void printWait(Print& out, const char* what, bool on, uint64_t next_millis, uint64_t uptime_millis) {
    char line[64];
    if (!on) {
      sprintf(line, "%s: off\n", what);
    } else if (next_millis > uptime_millis) {
      sprintf(line, "%s: cooldown, %lum left\n", what, (unsigned long)minutesLeft(next_millis, uptime_millis));
    } else {
      sprintf(line, "%s: ready\n", what);
    }
    out.print(line);
  }

  // true if a slot's median battery reading 'mv' (0: none) is below 'limit_mv'
  static bool isBelow(uint16_t mv, uint16_t limit_mv) {
    return mv > 0 && mv < limit_mv;
  }

  // A message heard on the channel that isn't a request: if the held reply is due in less than REPORTS_REPLY_GAP, it
  // goes REPORTS_REPLY_GAP later, or is dropped if that would push it more than reports.hops.max x REPORTS_HOP_DELAY
  // in all (the cooldown stays).
  void noteMessage(uint64_t uptime_millis) {
    if (!_reply_pending || _reply_at >= uptime_millis + REPORTS_REPLY_GAP) return;
    if (_reply_pushed + REPORTS_REPLY_GAP > (uint32_t)_s.hops_max * REPORTS_HOP_DELAY) {
      _reply_pending = false;
      _reply_dropped = true;
      return;
    }
    _reply_at += REPORTS_REPLY_GAP;
    _reply_pushed += REPORTS_REPLY_GAP;
  }

  // true if channel text ("<sender>: <msg>", 'len' chars, maybe not null-terminated) is a request: 'report' or
  // 'report <name>' (not case-sensitive). 'named': it names a repeater; 'mine': it's 'report' or 'report <node_name>'.
  static bool isRequest(const char* t, size_t len, const char* node_name, bool& named, bool& mine) {
    size_t i = 0;
    while (i + 1 < len && t[i] != 0 && !(t[i] == ':' && t[i + 1] == ' ')) i++;
    if (i + 1 >= len || t[i] != ':') return false;   // no "<sender>: "
    i += 2;
    while (i < len && t[i] == ' ') i++;
    size_t e = i;
    while (e < len && t[e] != 0) e++;
    while (e > i && (t[e - 1] == ' ' || t[e - 1] == '\r' || t[e - 1] == '\n')) e--;
    if (e - i < 6 || strncasecmp(&t[i], "report", 6) != 0) return false;
    named = false;
    mine = true;
    if (e - i > 6) {   // "report <name>": mine if it's this repeater's whole name
      if (t[i + 6] != ' ') return false;   // eg. "reports"
      size_t s = i + 6;
      while (s < e && t[s] == ' ') s++;
      size_t name_len = strlen(node_name);
      named = true;
      mine = e - s == name_len && strncasecmp(&t[s], node_name, name_len) == 0;
    }
    return true;
  }

  // the setting keys, in REPORTS_FILE order
  static const char* const* keys() {
    static const char* const k[] = { "reports.enabled", "reports.channel.key", "reports.channel.region",
                                     "reports.hops.max", "reports.cooldown", "alerts.enabled",
                                     "alerts.battery.warn", "alerts.battery.low", "alerts.battery.crit",
                                     "alerts.noisefloor", "alerts.airtime", "alerts.primary.missed", "alerts.cooldown",
                                     nullptr };
    return k;
  }

  // true if 'config' starts with "reports." or "alerts."
  static bool isOurs(const char* config) {
    while (*config == ' ') config++;
    return memcmp(config, "reports.", 8) == 0 || memcmp(config, "alerts.", 7) == 0;
  }

  void setDefaults() {
    memset(&_s, 0, sizeof(_s));
    _s.enabled = 0;
    mesh::Utils::fromHex(_s.key, sizeof(_s.key), REPORTS_DEFAULT_KEY);
    strncpy(_s.region, REPORTS_DEFAULT_REGION, sizeof(_s.region) - 1);
    _s.hops_max = 3;
    _s.cooldown_mins = 60;
    _s.alerts_enabled = 1;
    _s.alert_battery[0] = 36;   // warn
    _s.alert_battery[1] = 34;   // low
    _s.alert_battery[2] = 33;   // crit
    _s.alert_noisefloor = 10;
    _s.alert_airtime = 32;
    _s.alert_primary_missed = 24;
    _s.alert_cooldown_mins = 60;
    makeChannel();
  }

  // the channel's secret (the key, zero-padded) and hash (first byte of sha256(key))
  void makeChannel() {
    memset(&_channel, 0, sizeof(_channel));
    memcpy(_channel.secret, _s.key, sizeof(_s.key));
    mesh::Utils::sha256(_channel.hash, sizeof(_channel.hash), _s.key, sizeof(_s.key));
  }

  void keyToHex(char* hex) const {
    for (int i = 0; i < (int)sizeof(_s.key); i++) sprintf(&hex[i * 2], "%02x", _s.key[i]);
  }

  // Sets one setting from "<key> <value>". 'from_cli': trailing spaces are trimmed. Returns nullptr, or an error.
  const char* set(const char* config, bool from_cli) {
    while (*config == ' ') config++;
    const char* v = strchr(config, ' ');
    if (v == nullptr) return "use: set <setting> <value>";
    int key_len = v - config;
    while (*v == ' ') v++;
    char value[40];
    int v_len = strlen(v);
    if (from_cli) {
      while (v_len > 0 && v[v_len - 1] == ' ') v_len--;
    }
    if (v_len == 0 || v_len >= (int)sizeof(value)) return "bad value";
    memcpy(value, v, v_len);
    value[v_len] = 0;

    if (isKey(config, key_len, "reports.enabled")) {
      return setNumber(value, 0, 1, _s.enabled);
    } else if (isKey(config, key_len, "reports.channel.key")) {
      uint8_t key[sizeof(_s.key)];
      if (v_len != 32 || !isHex(value) || !mesh::Utils::fromHex(key, sizeof(key), value)) {
        return "bad key, 32 hex digits";
      }
      memcpy(_s.key, key, sizeof(_s.key));
      makeChannel();
      return nullptr;
    } else if (isKey(config, key_len, "reports.channel.region")) {
      if (v_len >= (int)sizeof(_s.region)) return "bad region, up to 30 characters";
      strcpy(_s.region, value);
      return nullptr;
    } else if (isKey(config, key_len, "reports.hops.max")) {
      return setNumber(value, 0, REPORTS_MAX_HOPS, _s.hops_max);
    } else if (isKey(config, key_len, "reports.cooldown")) {
      return setNumber16(value, 15, 1440, _s.cooldown_mins);
    } else if (isKey(config, key_len, "alerts.enabled")) {
      return setNumber(value, 0, 1, _s.alerts_enabled);
    } else if (batteryLevelOf(config, key_len) >= 0) {   // a new limit re-arms that level
      int lv = batteryLevelOf(config, key_len);
      const char* err = setNumberOrOff(value, 10, 50, _s.alert_battery[lv]);
      if (err == nullptr) {
        _battery_fired[lv] = false;
        if (lv == REPORTS_BATTERY_CRIT) _crit_alert_mv = 0;   // the next crit alert is a first one again
      }
      return err;
    } else if (isKey(config, key_len, "alerts.noisefloor")) {
      return setNumberOrOff(value, 3, 40, _s.alert_noisefloor);
    } else if (isKey(config, key_len, "alerts.airtime")) {
      return setNumberOrOff(value, 1, 100, _s.alert_airtime);
    } else if (isKey(config, key_len, "alerts.primary.missed")) {
      return setNumberOrOff(value, 1, 255, _s.alert_primary_missed);
    } else if (isKey(config, key_len, "alerts.cooldown")) {
      return setNumber16(value, 15, 1440, _s.alert_cooldown_mins);
    }
    return "unknown setting";
  }

  // Writes the value of setting 'key' at dest. Returns the length, or -1 if it's not a setting.
  int formatValue(const char* key, char* dest) const {
    if (strcmp(key, "reports.enabled") == 0) return sprintf(dest, "%d", _s.enabled);
    if (strcmp(key, "reports.channel.key") == 0) {
      keyToHex(dest);
      return 32;
    }
    if (strcmp(key, "reports.channel.region") == 0) return sprintf(dest, "%s", _s.region);
    if (strcmp(key, "reports.hops.max") == 0) return sprintf(dest, "%d", _s.hops_max);
    if (strcmp(key, "reports.cooldown") == 0) return sprintf(dest, "%d", _s.cooldown_mins);
    if (strcmp(key, "alerts.enabled") == 0) return sprintf(dest, "%d", _s.alerts_enabled);
    int lv = batteryLevelOf(key, strlen(key));
    if (lv >= 0) return sprintf(dest, "%d", _s.alert_battery[lv]);
    if (strcmp(key, "alerts.noisefloor") == 0) return sprintf(dest, "%d", _s.alert_noisefloor);
    if (strcmp(key, "alerts.airtime") == 0) return sprintf(dest, "%d", _s.alert_airtime);
    if (strcmp(key, "alerts.primary.missed") == 0) return sprintf(dest, "%d", _s.alert_primary_missed);
    if (strcmp(key, "alerts.cooldown") == 0) return sprintf(dest, "%d", _s.alert_cooldown_mins);
    return -1;
  }

  // Saves every setting to REPORTS_FILE, as 'set' lines. False if it failed.
  bool save() {
    if (_fs == nullptr) return false;
    File file = tableFileOpenWrite(_fs, REPORTS_FILE);
    if (!file) return false;
    bool ok = true;
    char line[80];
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

  // the battery level (0 warn, 1 low, 2 crit) of setting key 's' ('len' chars), or -1
  static int batteryLevelOf(const char* s, int len) {
    if (isKey(s, len, "alerts.battery.warn")) return 0;
    if (isKey(s, len, "alerts.battery.low")) return 1;
    if (isKey(s, len, "alerts.battery.crit")) return 2;
    return -1;
  }

  static bool isHex(const char* s) {
    for (; *s; s++) {
      if (!mesh::Utils::isHexChar(*s)) return false;
    }
    return true;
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
  static const char* setNumber(const char* value, int min, int max, uint8_t& out) {
    int n;
    const char* err = parseNumber(value, min, max, n);
    if (err == nullptr) out = n;
    return err;
  }
  static const char* setNumber16(const char* value, int min, int max, uint16_t& out) {
    int n;
    const char* err = parseNumber(value, min, max, n);
    if (err == nullptr) out = n;
    return err;
  }
  // 0 (off), or min-max
  static const char* setNumberOrOff(const char* value, int min, int max, uint8_t& out) {
    if (strcmp(value, "0") == 0) {
      out = 0;
      return nullptr;
    }
    return setNumber(value, min, max, out);
  }
};

