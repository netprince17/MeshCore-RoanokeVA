#pragma once

#include <Arduino.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <math.h>
#include <SHA256.h>

// CPU burn-in (docs/burn_in.md): keeps the CPU busy for a set time, to measure how much more current it draws from the
// battery. It never transmits. The work is a mix of float math, RAM copies and SHA-256 over a buffer, run in slices:
// 'pct' percent of every 10 ms slice, then it returns so the radio, the CLI and the watchdog keep running as normal.
// 'burn' shows the time left, the share of time actually spent busy, the battery and the MCU temperature at the start
// and now (or at the end of the last run). The repeater keeps relaying packets during a run.
// MyMesh only hooks it up: loop() on every pass and the 'burn' command.
// Expects MeshCore.h to be included first (mesh::MainBoard), as MyMesh.h does.

#define BURN_SLICE_US     10000    // one slice: busy for 'pct' percent of it
#define BURN_MAX_SECS     3600     // a run lasts 60 minutes at most
#if defined(STM32_PLATFORM)
  #define BURN_BUF_WORDS  64       // the work buffer: 256 bytes (STM32WL has 64 KB RAM)
#else
  #define BURN_BUF_WORDS  256      // the work buffer: 1 KB
#endif
#define BURN_HASH_WORDS   64       // bytes hashed per chunk / 4, so a chunk is short (about 0.1 ms on nRF52)

#define BURN_USAGE  "use: burn [<1-3600 seconds> [<1-100 %>]|stop]"
// 'cmds burn' (one reply), as FIREWALL_HELP
#define BURN_HELP   "burn [<seconds> [<1-100 %>]]|stop; busy CPU, no transmitting; plain burn: status"

class BurnIn {
  uint32_t _buf[BURN_BUF_WORDS];   // the work buffer
  uint32_t _start_ms;              // millis() at the start
  uint32_t _secs;                  // the run's length
  uint32_t _ran_ms;                // how long the last run lasted (once it ended)
  uint32_t _slice_start;           // micros() at the current slice's start
  uint32_t _slice_busy;            // busy microseconds in the current slice
  uint64_t _busy_us;               // busy microseconds in the whole run
  uint16_t _start_mv, _end_mv;     // battery at the start, and at the end of the last run
  float _start_temp, _end_temp;    // MCU temperature, NAN when the board can't read it
  uint8_t _pct;                    // busy percent of each slice
  bool _running, _ran;             // a run is going, a run has ended
  int _offset;                     // the buffer words the next chunk hashes
  volatile float _sink;            // keeps the float math from being optimized away

  // One chunk of work: float math, a mixing pass over the buffer, then SHA-256 over part of it.
  void work() {
    float x = _sink, y = 1.5f;
    for (int i = 0; i < 32; i++) {
      x = x * 1.000123f + sqrtf(y);
      y = y * 0.999877f + x * 1e-6f;
    }
    _sink = (x > 1e30f) ? 1.0f : x;   // keeps x finite

    for (int i = 0; i < BURN_BUF_WORDS; i++) {
      _buf[i] = (_buf[i] * 1664525u + 1013904223u) ^ _buf[(i + 1) % BURN_BUF_WORDS];
    }

    SHA256 sha;
    uint8_t hash[32];
    sha.update(&_buf[_offset], BURN_HASH_WORDS * 4);
    sha.finalize(hash, sizeof(hash));
    memcpy(&_buf[_offset], hash, sizeof(hash));
    _offset = (_offset + BURN_HASH_WORDS) % BURN_BUF_WORDS;
  }

  void end(mesh::MainBoard& board) {
    _running = false;
    _ran = true;
    _ran_ms = millis() - _start_ms;
    _end_mv = board.getBattMilliVolts();
    _end_temp = board.getMCUTemperature();
  }

  // 'burn' status in 'reply'
  void formatStatus(char* reply, mesh::MainBoard& board) const {
    if (!_running && !_ran) {
      strcpy(reply, "burn idle");
      return;
    }
    uint32_t ran_ms = _running ? millis() - _start_ms : _ran_ms;
    uint16_t mv = _running ? board.getBattMilliVolts() : _end_mv;
    float temp = _running ? board.getMCUTemperature() : _end_temp;
    uint32_t busy_tenths = ran_ms ? (uint32_t)(_busy_us / ran_ms) : 0;   // tenths of a percent: us / (ms * 1000) * 1000
    if (busy_tenths > 1000) busy_tenths = 1000;
    int n;
    if (_running) {
      n = sprintf(reply, "burn running %u%% %lu/%lus", _pct, (unsigned long)(ran_ms / 1000), (unsigned long)_secs);
    } else {
      n = sprintf(reply, "burn done %u%% %lus", _pct, (unsigned long)(ran_ms / 1000));
    }
    n += sprintf(&reply[n], " busy %lu.%lu%% batt %u->%umV", (unsigned long)(busy_tenths / 10),
                 (unsigned long)(busy_tenths % 10), _start_mv, mv);
    if (!isnan(_start_temp) && !isnan(temp)) {
      sprintf(&reply[n], " mcu %.1f->%.1fC", _start_temp, temp);
    }
  }

public:
  BurnIn() : _start_ms(0), _secs(0), _ran_ms(0), _slice_start(0), _slice_busy(0), _busy_us(0),
             _start_mv(0), _end_mv(0), _start_temp(NAN), _end_temp(NAN), _pct(0), _running(false), _ran(false),
             _offset(0), _sink(1.0f) {
    for (int i = 0; i < BURN_BUF_WORDS; i++) _buf[i] = i * 2654435761u;
  }

  bool isRunning() const { return _running; }

  // Called on every main loop pass: while running, works until this slice's busy time is used up.
  void loop(mesh::MainBoard& board) {
    if (!_running) return;
    if (millis() - _start_ms >= _secs * 1000) {
      end(board);
      return;
    }
    uint32_t now = micros();
    if (now - _slice_start >= BURN_SLICE_US) {   // a new slice
      _slice_start = now;
      _slice_busy = 0;
    }
    uint32_t budget = (uint32_t)_pct * (BURN_SLICE_US / 100);
    while (_slice_busy < budget) {
      uint32_t t = micros();
      work();
      uint32_t took = micros() - t;
      _slice_busy += took;
      _busy_us += took;
    }
  }

  // 'burn [<seconds> [<pct>]|stop]', 'args' the text after 'burn': true when handled (always), reply in 'reply'.
  bool handleCommand(const char* args, char* reply, mesh::MainBoard& board) {
    while (*args == ' ') args++;
    if (*args == 0) {
      formatStatus(reply, board);
    } else if (strcmp(args, "stop") == 0) {
      if (!_running) {
        strcpy(reply, "Err - burn not running");
      } else {
        end(board);
        formatStatus(reply, board);
      }
    } else {
      char* end_ptr;
      unsigned long secs = strtoul(args, &end_ptr, 10);
      unsigned long pct = 100;
      while (*end_ptr == ' ') end_ptr++;
      if (*end_ptr != 0) pct = strtoul(end_ptr, &end_ptr, 10);
      while (*end_ptr == ' ') end_ptr++;
      if (secs < 1 || secs > BURN_MAX_SECS || pct < 1 || pct > 100 || *end_ptr != 0 || *args < '0' || *args > '9') {
        strcpy(reply, "Err - " BURN_USAGE);
        return true;
      }
      _secs = secs;
      _pct = pct;
      _start_ms = millis();
      _slice_start = micros();
      _slice_busy = 0;
      _busy_us = 0;
      _start_mv = board.getBattMilliVolts();
      _start_temp = board.getMCUTemperature();
      _running = true;
      _ran = false;
      sprintf(reply, "OK - burn %lus at %lu%%, batt %umV", secs, pct, _start_mv);
    }
    return true;
  }
};
