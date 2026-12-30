#pragma once

#include "PacketTracking.h"
#include "TableLookup.h"

// Per-channel allowances for channel messages (GRP_TXT / GRP_DATA, firewall tl:chantrk with lb / lr): two
// PacketTracking clocks for each of the 256 channel hashes, one for text messages and one for data, so a channel's
// data (bots, telemetry) never uses up its chat allowance. Channels sharing a hash share an allowance. RAM only.

class ChannelTracking {
  PacketTracking<256> _text_clocks;   // per channel hash: GRP_TXT
  PacketTracking<256> _data_clocks;   // per channel hash: GRP_DATA

public:
  // Firewall check (tl:chantrk): LOOKUP_MATCH if a channel message is over its channel's allowance (the hash in
  // payload[0]) of 'limit_burst', then 1 per 'limit_recovery' seconds: the text or data allowance, by the message's
  // type. Within it: the message is counted, LOOKUP_NO_MATCH. Other packet types: LOOKUP_NOT_HANDLED. Expects
  // Packet.h to be included first, as MyMesh.h does.
  TableLookupResult lookup(const mesh::Packet* packet, uint64_t uptime_millis, uint32_t limit_recovery,
                           uint8_t limit_burst) {
    uint8_t type = packet->getPayloadType();
    if (type != PAYLOAD_TYPE_GRP_TXT && type != PAYLOAD_TYPE_GRP_DATA) return LOOKUP_NOT_HANDLED;
    if (packet->payload_len < 1) return LOOKUP_NOT_HANDLED;
    PacketTracking<256>& clocks = (type == PAYLOAD_TYPE_GRP_TXT) ? _text_clocks : _data_clocks;
    if (clocks.isOverLimit(packet->payload[0], uptime_millis, limit_recovery, limit_burst)) return LOOKUP_MATCH;
    return LOOKUP_NO_MATCH;
  }
};
