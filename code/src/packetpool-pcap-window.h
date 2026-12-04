/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef SURICATA_PACKETPOOL_PCAP_WINDOW_H
#define SURICATA_PACKETPOOL_PCAP_WINDOW_H

unsigned PacketPoolPcapWindow(unsigned limit, uint32_t previous_batch);
void PacketPoolPcapReport(void);
Packet *PcapPopObject(void);
Packet *PcapGetPacket(uint32_t caplen);
bool PcapSingleDestination(void);
void PcapBatchBegin(void);
void PcapBatchEnd(void);
extern thread_local bool pcap_deferred_return;
extern thread_local uint32_t pcap_worker_backlog;
void PcapFlushDeferredReturn(void);

#endif
