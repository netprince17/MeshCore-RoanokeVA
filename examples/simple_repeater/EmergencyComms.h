#pragma once

#include <stdint.h>
#include <stdio.h>
#include <string.h>

// Emergency comms mode (docs/emergency_comms.md): a level, 0 (no emergency) to 8, set by 'emcom' for a time, at
// most 72 hours. Firewall rules and channel policy entries with em:N take part only at level N or above, and with
// !em:N only below level N, so rules and channels for an emergency can be set up ahead of time and switched on
// with one command. The level lives in RAM only: a reboot starts at level 0. Starting, changing and ending an
// emergency each leave an alert (takeAlert()) for MyMesh to send on the reports channel.
// MyMesh only hooks it up: loop() on every pass, the 'emcom' command, and the level for the firewall.

#define EMCOM_MAX_LEVEL     8
#define EMCOM_MAX_MINUTES   (72 * 60)   // the longest emergency: 72 hours

#define EMCOM_USAGE  "use: emcom 0, or emcom <1-8> <1-72 hours>, or emcom <1-8> <1-4320>m"
// 'help emcom' (one reply), as FIREWALL_HELP
#define EMCOM_HELP   "emcom [0|<1-8> <hours>|<1-8> <minutes>m]"

// em:N settings, of firewall rules and channel policy entries: the tier in the low 4 bits (0 = no em setting),
// EMCOM_NEGATED for !em:N
#define EMCOM_TIER_MASK   0x0F
#define EMCOM_NEGATED     0x80

// true if a rule or channel with em setting 'em' takes part at emergency level 'level': always without an em
// setting, at level N or above for em:N, below level N for !em:N
static inline bool emcomActive(uint8_t em, uint8_t level) {
  uint8_t tier = em & EMCOM_TIER_MASK;
  if (tier == 0) return true;
  if (em & EMCOM_NEGATED) return level < tier;
  return level >= tier;
}

// Writes em setting 'em' as "em:N" or "!em:N". Returns the length, 0 (nothing written) without an em setting.
static inline int formatEmcom(uint8_t em, char* dest) {
  dest[0] = 0;
  if ((em & EMCOM_TIER_MASK) == 0) return 0;
  return sprintf(dest, "%sem:%d", (em & EMCOM_NEGATED) ? "!" : "", em & EMCOM_TIER_MASK);
}

// em value, 1-8, into 'em' (the tier, not negated). False if it isn't one.
static inline bool parseEmcom(const char* v, int v_len, uint8_t& em) {
  if (v_len != 1 || v[0] < '1' || v[0] > '0' + EMCOM_MAX_LEVEL) return false;
  em = v[0] - '0';
  return true;
}

class EmergencyComms {
  uint8_t _level;          // 0: no emergency
  uint64_t _end_millis;    // uptime when the emergency ends
  char _alert[48];         // an alert to send, empty if none (takeAlert())

  // writes 'minutes' as "Nh" when whole hours, else "Nm", eg. "24h", "90m". Returns the length.
  static int formatDuration(uint32_t minutes, char* dest) {
    if (minutes % 60 == 0) return sprintf(dest, "%luh", (unsigned long)(minutes / 60));
    return sprintf(dest, "%lum", (unsigned long)minutes);
  }

  // minutes left of the emergency, rounded up
  uint32_t minutesLeft(uint64_t uptime_millis) const {
    if (_level == 0 || uptime_millis >= _end_millis) return 0;
    return (uint32_t)((_end_millis - uptime_millis + 59999) / 60000);
  }

  void end(const char* why) {
    _level = 0;
    _end_millis = 0;
    sprintf(_alert, "ALERT emcom ended (%s)", why);
  }

  // the duration: N hours (1-72), "Nh", or "Nm" minutes (1-4320). False if it isn't one.
  static bool parseDuration(const char* s, uint32_t& minutes) {
    if (*s < '0' || *s > '9') return false;
    uint32_t n = 0;
    while (*s >= '0' && *s <= '9' && n <= EMCOM_MAX_MINUTES) n = n * 10 + (*s++ - '0');
    if (*s == 'm') {
      s++;
    } else {
      if (*s == 'h') s++;
      n *= 60;
    }
    if (*s != 0 || n < 1 || n > EMCOM_MAX_MINUTES) return false;
    minutes = n;
    return true;
  }

public:
  EmergencyComms() : _level(0), _end_millis(0) { _alert[0] = 0; }

  // the emergency level, 0 when there is none
  uint8_t getLevel() const { return _level; }

  // Called on every main loop pass: ends the emergency when its time is up.
  void loop(uint64_t uptime_millis) {
    if (_level != 0 && uptime_millis >= _end_millis) end("expired");
  }

  // The alert left by the last change (start, change, end), once, or nullptr. MyMesh sends it on the reports channel
  // if alerts are on.
  const char* takeAlert() {
    static char text[sizeof(_alert)];
    if (_alert[0] == 0) return nullptr;
    strcpy(text, _alert);
    _alert[0] = 0;
    return text;
  }

  // 'emcom' status: "emcom 0", or "emcom <level>, <time> left", eg. "emcom 2, 23h 59m left". Returns the length.
  int formatStatus(char* dest, uint64_t uptime_millis) const {
    if (_level == 0) return sprintf(dest, "emcom 0");
    uint32_t left = minutesLeft(uptime_millis);
    if (left >= 60) {
      return sprintf(dest, "emcom %d, %luh %lum left", _level, (unsigned long)(left / 60), (unsigned long)(left % 60));
    }
    return sprintf(dest, "emcom %d, %lum left", _level, (unsigned long)left);
  }

  // 'emcom [0|<level> <duration>]', 'args' the text after 'emcom'. Reply in 'reply': the status, or "OK - ..." /
  // "Err - ...". A change leaves an alert. True if the level or time changed.
  bool handleCommand(const char* args, char* reply, uint64_t uptime_millis) {
    while (*args == ' ') args++;
    if (*args == 0) {
      formatStatus(reply, uptime_millis);
      return false;
    }
    if (*args < '0' || *args > '0' + EMCOM_MAX_LEVEL || (args[1] != 0 && args[1] != ' ')) {
      strcpy(reply, "Err - " EMCOM_USAGE);
      return false;
    }
    uint8_t level = args[0] - '0';
    const char* p = &args[1];
    while (*p == ' ') p++;

    if (level == 0) {
      if (*p != 0) {
        strcpy(reply, "Err - " EMCOM_USAGE);
        return false;
      }
      if (_level == 0) {
        strcpy(reply, "OK - emcom 0, no emergency");
        return false;
      }
      end("by command");
      strcpy(reply, "OK - emcom 0, emergency ended");
      return true;
    }

    uint32_t minutes;
    if (!parseDuration(p, minutes)) {   // a level needs a duration
      strcpy(reply, "Err - " EMCOM_USAGE);
      return false;
    }
    char duration[8];
    formatDuration(minutes, duration);
    if (_level == 0) {
      sprintf(_alert, "ALERT emcom %d started, %s", level, duration);
    } else {
      sprintf(_alert, "ALERT emcom %d -> %d, %s", _level, level, duration);
    }
    _level = level;
    _end_millis = uptime_millis + (uint64_t)minutes * 60000;
    sprintf(reply, "OK - emcom %d for %s", level, duration);
    return true;
  }
};
