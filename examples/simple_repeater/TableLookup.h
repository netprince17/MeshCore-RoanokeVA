#pragma once

#include <stdint.h>

// The result of a firewall lookup table check (tl:): the packet matched the table, didn't, or isn't a packet the
// table handles (eg. a DM for tl:chanpol). A negated rule (!tl:) swaps LOOKUP_MATCH and LOOKUP_NO_MATCH;
// LOOKUP_NOT_HANDLED never matches, negated or not.
enum TableLookupResult : uint8_t {
  LOOKUP_NOT_HANDLED = 0,
  LOOKUP_NO_MATCH    = 1,
  LOOKUP_MATCH       = 2
};
