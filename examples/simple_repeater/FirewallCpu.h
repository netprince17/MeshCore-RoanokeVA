#pragma once

#include <Arduino.h>
#include <stdint.h>

// CPU time per firewall rule ('fw cpu'): for each rule slot, the packets it checked, the time they took and the
// slowest one. A rule is timed from its first check to its decision, for every packet that reaches it (empty slots
// aren't). Counted since boot, 'fw cpu clear', or the rule was replaced; the counts move with their rules on
// 'fw insert' / 'fw collapse'. RAM only. Interrupts during a rule are counted in its time.
// The clock: ESP32 the CPU cycle counter; nRF52 hardware timer TIMER4 at 16 MHz, running only while a rule is timed
// (not the DWT cycle counter: turning that on makes the core's micros() use it, which wraps every 67 s); other
// Cortex-M3/M4/M7 (STM32) the DWT cycle counter, which the STM32 core turns on at boot (dwt_init(), for
// delayMicroseconds()) so it's only read here; others micros().

#if defined(NRF52_PLATFORM)
  #define FIREWALL_CPU_TIMER  NRF_TIMER4   // unused by the core, the SoftDevice (TIMER0) and the bootloader (TIMER2)
#endif

struct FirewallRuleCpu {   // 16 bytes (the 64-bit field first, so there's no padding)
  uint64_t ticks;        // clock ticks they took (64-bit: 32 bits wraps after ~54 s of CPU time at 80 MHz)
  uint32_t count;        // packets the rule checked
  uint32_t max_ticks;    // the slowest one
};
static_assert(sizeof(FirewallRuleCpu) == 16, "firewall rule cpu counts must stay 16 bytes");

template <int RULES>
class FirewallCpu {
  FirewallRuleCpu _rules[RULES];

public:
  FirewallCpu(): _rules() {
#if defined(FIREWALL_CPU_TIMER)
    FIREWALL_CPU_TIMER->TASKS_STOP = 1;
    FIREWALL_CPU_TIMER->TASKS_SHUTDOWN = 1;
    FIREWALL_CPU_TIMER->MODE = TIMER_MODE_MODE_Timer;
    FIREWALL_CPU_TIMER->BITMODE = TIMER_BITMODE_BITMODE_32Bit;
    FIREWALL_CPU_TIMER->PRESCALER = 0;                 // 16 MHz
    FIREWALL_CPU_TIMER->INTENCLR = 0xFFFFFFFF;         // no interrupts
#endif
  }

  // Starts timing one rule: returns the clock reading to pass to elapsed(). nRF52: clears and starts TIMER4.
  static inline uint32_t start() {
#if defined(FIREWALL_CPU_TIMER)
    FIREWALL_CPU_TIMER->TASKS_CLEAR = 1;
    FIREWALL_CPU_TIMER->TASKS_START = 1;
    return 0;
#elif defined(ESP32)
    return ESP.getCycleCount();
#elif defined(__ARM_ARCH_7M__) || defined(__ARM_ARCH_7EM__)
    return DWT->CYCCNT;
#else
    return micros();
#endif
  }

  // The clock ticks since start() returned 'started' (the clock wraps at 2^32 ticks, ~54 s at 80 MHz: fine for
  // timing one rule). nRF52: reads TIMER4, then stops and shuts it down (stop alone keeps it drawing current,
  // nRF52840 errata 78).
  static inline uint32_t elapsed(uint32_t started) {
#if defined(FIREWALL_CPU_TIMER)
    FIREWALL_CPU_TIMER->TASKS_CAPTURE[0] = 1;
    uint32_t t = FIREWALL_CPU_TIMER->CC[0];
    FIREWALL_CPU_TIMER->TASKS_STOP = 1;
    FIREWALL_CPU_TIMER->TASKS_SHUTDOWN = 1;
    return t - started;
#else
    return start() - started;
#endif
  }

  // clock ticks per microsecond, to show times
  static uint32_t ticksPerMicro() {
#if defined(FIREWALL_CPU_TIMER)
    return 16;
#elif defined(ESP32)
    return getCpuFrequencyMhz();
#elif defined(__ARM_ARCH_7M__) || defined(__ARM_ARCH_7EM__)
    return SystemCoreClock / 1000000;
#else
    return 1;
#endif
  }

  // counts one packet checked by rule slot 'rule', which took 'ticks'
  void add(int rule, uint32_t ticks) {
    FirewallRuleCpu& c = _rules[rule];
    c.count++;
    c.ticks += ticks;
    if (ticks > c.max_ticks) c.max_ticks = ticks;
  }

  const FirewallRuleCpu& get(int rule) const { return _rules[rule]; }

  // forgets every rule's counts
  void clear() {
    for (int i = 0; i < RULES; i++) _rules[i] = FirewallRuleCpu();
  }

  // forgets rule slot 'rule's counts (the rule was replaced or removed)
  void forgetRule(int rule) { _rules[rule] = FirewallRuleCpu(); }

  // 'fw insert' / 'fw collapse': the counts of rules first..last move with them, by 'delta' slots (the slots they
  // leave keep a copy: forget them after)
  void moveRules(int first, int last, int delta) {
    if (delta > 0) {
      for (int i = last; i >= first; i--) _rules[i + delta] = _rules[i];
    } else {
      for (int i = first; i <= last; i++) _rules[i + delta] = _rules[i];
    }
  }

  // Writes 'ticks' as microseconds ('scale' 1) or milliseconds ('scale' 1000) with one decimal, eg. "74.1".
  // Integers only (not every core's printf has floats). Returns the length.
  static int formatTime(uint64_t ticks, uint32_t scale, char* dest) {
    uint32_t per_micro = ticksPerMicro();
    if (per_micro == 0) per_micro = 1;
    uint64_t tenths = ticks * 10 / ((uint64_t)per_micro * scale);
    return sprintf(dest, "%lu.%lu", (unsigned long)(tenths / 10), (unsigned long)(tenths % 10));
  }

  // 'ticks' in whole milliseconds, rounded down ('fw cpu<p>' pages)
  static unsigned long wholeMillis(uint64_t ticks) {
    uint32_t per_micro = ticksPerMicro();
    if (per_micro == 0) per_micro = 1;
    return (unsigned long)(ticks / ((uint64_t)per_micro * 1000));
  }

  // Times one rule: counts its ticks when it goes out of scope (on 'continue' or 'return' in the rule loop).
  // One at a time (nRF52: they share TIMER4).
  class Timer {
    FirewallCpu& _cpu;
    int _rule;
    uint32_t _start;
  public:
    Timer(FirewallCpu& cpu, int rule): _cpu(cpu), _rule(rule), _start(start()) { }
    ~Timer() { _cpu.add(_rule, elapsed(_start)); }
  };
};
