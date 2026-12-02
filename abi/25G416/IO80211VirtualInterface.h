// Generated/verified against macOS 26.7.4 (25G422) / 25G416 IO80211VirtualInterface vtable (507 slots, size 0x130).
#pragma once
#include "IO80211SkywalkInterface.h"
#include <IOKit/IOReturn.h>
#include <stdint.h>

class IO80211Controller;
struct apple80211_debug_command;
struct peerSlotDataStats;
struct packetCounters_t;

class IO80211VirtualInterface : public IO80211SkywalkInterface {
    OSDeclareAbstractStructors(IO80211VirtualInterface)

public:
    // overrides of inherited virtuals (verified against 25G422 BootKernelExtensions.kc)
    /* 20 */ virtual void free() override;
    /* 135 */ virtual IOReturn configureReport(IOReportChannelList* a1, uint32_t a2, void* a3, void* a4) override;
    /* 136 */ virtual IOReturn updateReport(IOReportChannelList* a1, uint32_t a2, void* a3, void* a4) override;
    /* 186 */ virtual bool start(IOService* a1) override;
    /* 187 */ virtual void stop(IOService* a1) override;
    /* 194 */ virtual bool terminate(IOOptionBits a1 = 0) override;
    /* 208 */ virtual bool attach(IOService* a1) override;
    /* 209 */ virtual void detach(IOService* a1) override;
    /* 240 */ virtual IOReturn newUserClient(task_t a1, void* a2, UInt32 a3, OSDictionary* a4, IOUserClient** a5) override;
    /* 242 */ virtual const char* stringFromReturn(IOReturn a1) override;
    /* 268 */ virtual IOReturn enable(uint32_t a1) override;
    /* 287 */ virtual IOReturn prepareBSDInterface(__ifnet* a1, uint32_t a2) override;
    /* 292 */ virtual IOReturn processBSDCommand(__ifnet* a1, uint32_t a2, void* a3) override;
    /* 296 */ virtual void setInterfaceEnable(bool a1) override;
    /* 313 */ virtual uint32_t getFeatureFlags() override;
    /* 318 */ virtual IOReturn bpfTap(uint32_t a1, uint32_t a2) override;
    /* 339 */ virtual void setMulticastAddresses(ether_addr const* a1, uint32_t a2) override;
    /* 355 */ virtual IO80211PeerManager * createPeerManager() override;
    /* 357 */ virtual IOReturn postMessage(uint32_t a1, void* a2, unsigned long a3, bool a4) override;
    /* 361 */ virtual void logTxPacket(IO80211NetworkPacket* a1, PacketSkywalkScratch* a2, apple80211_wme_ac a3, bool a4) override;
    /* 362 */ virtual void logTxCompletionPacket(IO80211NetworkPacket* a1, PacketSkywalkScratch* a2, uint8_t* a3, apple80211_wme_ac a4, int a5, uint32_t a6, bool a7, bool a8) override;
    /* 364 */ virtual IOReturn inputPacket(IO80211NetworkPacket* a1, packet_info_tag* a2, ether_header* a3, bool* a4, bool a5) override;
    /* 366 */ virtual void logSkywalkTxReqPacket(IO80211NetworkPacket* a1, PacketSkywalkScratch* a2, uint8_t* a3, apple80211_wme_ac a4, bool a5) override;
    /* 367 */ virtual IOReturn pendingPackets(uint8_t a1) override;
    /* 368 */ virtual IOReturn packetSpace(uint8_t a1) override;
    /* 371 */ virtual uint32_t linkState() override;
    /* 372 */ virtual IOReturn setScanningState(uint32_t a1, bool a2, apple80211_scan_data* a3, int a4) override;
    /* 376 */ virtual void updateLinkParameters(apple80211_interface_availability* a1) override;
    /* 377 */ virtual void updateInterfaceCoexRiskPct(uint64_t a1) override;
    /* 383 */ virtual void setInterfaceNF(apple80211_channel a1, long long a2) override;
    /* 386 */ virtual void setDebugFlags(uint64_t a1, uint32_t a2) override;
    /* 387 */ virtual uint32_t debugFlags() override;
    /* 388 */ virtual void setInterfaceChipCounters(apple80211_stat_report* a1, apple80211_chip_counters_tx* a2, apple80211_chip_error_counters_tx* a3, apple80211_chip_counters_rx* a4) override;
    /* 389 */ virtual void setInterfaceMIBdot11(apple80211_stat_report* a1, apple80211_ManagementInformationBasedot11_counters* a2) override;
    /* 390 */ virtual void setFrameStats(apple80211_stat_report* a1, apple80211_frame_counters* a2) override;
    /* 391 */ virtual void setInfraSpecificFrameStats(apple80211_stat_report* a1, apple80211_infra_specific_stats* a2) override;
    /* 393 */ virtual IOReturn getWmeTxCounters(uint64_t* a1) override;
    /* 395 */ virtual bool setWoWEnabled(bool a1) override;
    /* 396 */ virtual bool wowEnabled() override;
    /* 397 */ virtual IOReturn printDataPath(userPrintCtx* a1) override;
    /* 399 */ virtual IO80211FlowQueue * findOrCreateFlowQueue(IO80211FlowQueueHash a1) override;
    /* 400 */ virtual IO80211FlowQueue * findOrCreateFlowQueueWithCache(IO80211FlowQueueHash a1, bool* a2) override;
    /* 401 */ virtual IO80211FlowQueue * findExistingFlowQueue(IO80211FlowQueueHash a1) override;
    /* 402 */ virtual IOReturn removePacketQueue(IO80211FlowQueueHash const* a1) override;
    /* 403 */ virtual void flushPacketQueues() override;
    /* 404 */ virtual IOReturn cachePeer(ether_addr* a1, uint32_t* a2) override;
    /* 405 */ virtual bool shouldLog(uint64_t a1) override;
    /* 406 */ virtual void vlogDebug(uint64_t a1, char const* a2, __builtin_va_list a3) override;
    /* 407 */ virtual void vlogDebugBPF(uint64_t a1, char const* a2, __builtin_va_list a3) override;
    /* 410 */ virtual IO80211PeerManager * getP2PSkywalkPeerMgr() override;
    /* 412 */ virtual IO80211Peer * findPeer(ether_addr& a1) override;
    /* 441 */ virtual uint32_t getEventPipeSize() override;
    /* 442 */ virtual IOReturn createEventPipe(IO80211APIUserClient* a1) override;

    // new virtuals introduced by IO80211VirtualInterface (slots 463..506)
    /* 463 */ virtual bool init(IO80211Controller*, ether_addr*, unsigned int, const char*);
    /* 464 */ virtual void _abi_464() __asm__("__ZN23IO80211VirtualInterface12setLinkStateE16IO80211LinkStatej");
    /* 465 */ virtual void _abi_465() __asm__("__ZN23IO80211VirtualInterface13forwardPacketEP20IO80211NetworkPacket");
    /* 466 */ virtual void _abi_466() __asm__("__ZN23IO80211VirtualInterface11handleIoctlEP7__ifnetmPv");
    /* 467 */ virtual void _abi_467() __asm__("__ZN23IO80211VirtualInterface14addPeerToCacheEPh");
    /* 468 */ virtual void _abi_468() __asm__("__ZN23IO80211VirtualInterface19deletePeerFromCacheEPh");
    /* 469 */ virtual void _abi_469() __asm__("__ZN23IO80211VirtualInterface14handleDebugCmdEP24apple80211_debug_command");
    /* 470 */ virtual void _abi_470() __asm__("__ZN23IO80211VirtualInterface20getPeerSlotDataStatsEP10ether_addrbP17peerSlotDataStats");
    /* 471 */ virtual void _abi_471() __asm__("__ZN23IO80211VirtualInterface16getPeerDataStatsEP10ether_addrbP16packetCounters_t");
    /* 472 */ virtual void _abi_472() __asm__("__ZN23IO80211VirtualInterface18clearPeerDataStatsEP10ether_addrb");
    /* 473 */ virtual void _abi_473() __asm__("__ZN23IO80211VirtualInterface34setAwdlCurrentChannelSequenceIndexEj");
    /* 474 */ virtual void _abi_474() __asm__("__ZN23IO80211VirtualInterface22isOutputFlowControlledEv");
    /* 475 */ virtual void _abi_475() __asm__("__ZN23IO80211VirtualInterface23setOutputFlowControlledEv");
    /* 476 */ virtual void _abi_476() __asm__("__ZN23IO80211VirtualInterface25clearOutputFlowControlledEv");
    /* 477 */ virtual void _abi_477() __asm__("__ZN23IO80211VirtualInterface15flushFlowQueuesEP10ether_addr");
    /* 478 */ virtual void _abi_478() __asm__("__ZN23IO80211VirtualInterface18configureAQMOutputEv");
    /* 479 */ virtual void _abi_479() __asm__("__ZN23IO80211VirtualInterface11attachToBpfEv");
    /* 480 */ virtual void _abi_480() __asm__("__ZN23IO80211VirtualInterface14configureIfnetEv");
    /* 481 */ virtual void _abi_481() __asm__("__ZN23IO80211VirtualInterface5resetEv");
    /* 482 */ virtual void _abi_482() __asm__("__ZN23IO80211VirtualInterface25dupAndTransmitMcastPacketEP20IO80211NetworkPacketPhS2_");
    /* 483 */ virtual void _abi_483() __asm__("__ZN23IO80211VirtualInterface19freeMulticastPacketEP20IO80211NetworkPacket");
    /* 484 */ virtual void _abi_484() __asm__("__ZN23IO80211VirtualInterface22triggerAWDLMulticastTxEjh");
    /* 485 */ virtual void _abi_485() __asm__("__ZN23IO80211VirtualInterface14p2pMulticastTxEPP20IO80211NetworkPacketj");
    /* 486 */ virtual void _abi_486() __asm__("__ZN23IO80211VirtualInterface14p2pMulticastTxEjb");
    /* 487 */ virtual void _abi_487() __asm__("__ZN23IO80211VirtualInterface22signalMulticastPacketsEjj");
    /* 488 */ virtual void _abi_488() __asm__("__ZN23IO80211VirtualInterface25sendPendingPacketsToStackEPP20IO80211NetworkPacketj");
    /* 489 */ virtual void _abi_489() __asm__("__ZN23IO80211VirtualInterface18freePendingPacketsEPP20IO80211NetworkPacketj");
    /* 490 */ virtual IOReturn setMacAddress(ether_addr&) = 0;
    /* 491 */ virtual void _abi_491() __asm__("__ZN23IO80211VirtualInterface33_RESERVEDIO80211VirtualInterface0Ev");
    /* 492 */ virtual void _abi_492() __asm__("__ZN23IO80211VirtualInterface33_RESERVEDIO80211VirtualInterface1Ev");
    /* 493 */ virtual void _abi_493() __asm__("__ZN23IO80211VirtualInterface33_RESERVEDIO80211VirtualInterface2Ev");
    /* 494 */ virtual void _abi_494() __asm__("__ZN23IO80211VirtualInterface33_RESERVEDIO80211VirtualInterface3Ev");
    /* 495 */ virtual void _abi_495() __asm__("__ZN23IO80211VirtualInterface33_RESERVEDIO80211VirtualInterface4Ev");
    /* 496 */ virtual void _abi_496() __asm__("__ZN23IO80211VirtualInterface33_RESERVEDIO80211VirtualInterface5Ev");
    /* 497 */ virtual void _abi_497() __asm__("__ZN23IO80211VirtualInterface33_RESERVEDIO80211VirtualInterface6Ev");
    /* 498 */ virtual void _abi_498() __asm__("__ZN23IO80211VirtualInterface33_RESERVEDIO80211VirtualInterface7Ev");
    /* 499 */ virtual void _abi_499() __asm__("__ZN23IO80211VirtualInterface33_RESERVEDIO80211VirtualInterface8Ev");
    /* 500 */ virtual void _abi_500() __asm__("__ZN23IO80211VirtualInterface33_RESERVEDIO80211VirtualInterface9Ev");
    /* 501 */ virtual void _abi_501() __asm__("__ZN23IO80211VirtualInterface34_RESERVEDIO80211VirtualInterface10Ev");
    /* 502 */ virtual void _abi_502() __asm__("__ZN23IO80211VirtualInterface34_RESERVEDIO80211VirtualInterface11Ev");
    /* 503 */ virtual void _abi_503() __asm__("__ZN23IO80211VirtualInterface34_RESERVEDIO80211VirtualInterface12Ev");
    /* 504 */ virtual void _abi_504() __asm__("__ZN23IO80211VirtualInterface34_RESERVEDIO80211VirtualInterface13Ev");
    /* 505 */ virtual void _abi_505() __asm__("__ZN23IO80211VirtualInterface34_RESERVEDIO80211VirtualInterface14Ev");
    /* 506 */ virtual void _abi_506() __asm__("__ZN23IO80211VirtualInterface34_RESERVEDIO80211VirtualInterface15Ev");

protected:
    uint8_t iO80211VirtualInterfaceOpaque[0x130 - sizeof(IO80211SkywalkInterface)];
};
static_assert(sizeof(IO80211VirtualInterface) == 0x130, "IO80211VirtualInterface must be 0x130 bytes (25G416/25G422)");
