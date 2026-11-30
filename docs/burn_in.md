# CPU burn-in

`burn` keeps the repeater's CPU busy for a set time, so you can measure how much more current it draws from the
battery under load. It never transmits. The repeater keeps receiving and relaying packets as normal during a run.

## Commands

| Command | |
|---|---|
| `burn <seconds> [<pct>]` | Start a run of 1 to 3600 seconds (60 minutes), busy for `pct` percent of the time (1-100, default 100). |
| `burn` | Show the run: running or done, time, the share of time actually busy, battery and MCU temperature at the start and now (or at the end). |
| `burn stop` | End the run early. |

Example:

```
burn 600
OK - burn 600s at 100%, batt 4105mV
burn
burn running 100% 312/600s busy 90.2% batt 4105->4098mV mcu 24.0->26.5C
```

The MCU temperature is left out on boards that can't read it. Nothing is saved: a reboot ends the run.

## How it works

The work is a mix of float math, a mixing pass over a buffer in RAM (1 KB, 256 bytes on STM32) and SHA-256 over
part of that buffer, run in small chunks. A run is split into 10 ms slices. In each slice it works until `pct` percent
of the slice is used, then returns to the main loop, so the radio, the CLI and the watchdog keep running. At 100% the
main loop still runs once every 10 ms, so `busy` reads about 90% on nRF52: the rest is the main loop itself, which
also keeps the CPU awake.

## Measuring the current

The firmware can only read the battery voltage, and a LiPo's voltage is nearly flat over most of its charge, so
the voltage drop over a short run says little. To get real figures:

- Put a current meter in series with the battery (a Nordic PPK2 works well), note the idle current, then run
  `burn 60` and compare.
- Or run on battery with `burn 3600`, repeated, and follow the voltage with `stats`.

With powersaving off, the main loop never sleeps, so the CPU is already awake all the time. On nRF52 boards
(RAK4631) a run adds only about 1-2 mA. On ESP32 boards the difference is larger.
