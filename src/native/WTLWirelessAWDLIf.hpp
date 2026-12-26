// SPDX-License-Identifier: ISC
// WTLWirelessAWDLIf: native IO80211AWDLProtocol virtual interface ("awdl0") for WTLWirelessNative on macOS 26 Tahoe.
#pragma once
#include "IO80211AWDLProtocol.h"
#include "MtkCoreApi.h"
#include "skywalk_min.h"
#include <IOKit/IOLocks.h>
#include <IOKit/IOTimerEventSource.h>
#include <IOKit/IOWorkLoop.h>
#include <net/ethernet.h>
#include <stdint.h>

class WTLWirelessNative;

class WTLWirelessAWDLIf : public IO80211AWDLProtocol {
    OSDeclareDefaultStructors(WTLWirelessAWDLIf)

public:
    IOReturn initializeNetwork(WTLWirelessNative *controller, IOWorkLoop *workLoop, const ether_addr &address);
    void stop(IOService *provider) override;
    void free() override;

    // IO80211VirtualInterface pure virtual
    IOReturn setMacAddress(ether_addr &addr) override;
    uint32_t getHardwareAssists() override { return 0; }

    // IO80211AWDLProtocol pure virtuals (63 slots)
    IOReturn getSSID(apple80211_ssid_data *d) override;
    IOReturn getCHANNEL(apple80211_channel_data *d) override;
    IOReturn getBSSID(apple80211_bssid_data *d) override;
    IOReturn getSTATE(apple80211_state_data *d) override;
    IOReturn getAWDL_SYNC_PARAMS(apple80211_awdl_sync_params *d) override;
    IOReturn getAWDL_SYNC_ENABLED(apple80211_awdl_sync_enabled *d) override;
    IOReturn getAWDL_EXTENSION_STATE_MACHINE_PARAMETERS(apple80211_awdl_extension_state_machine_parameter *d) override;
    IOReturn getAWDL_ELECTION_ID(apple80211_awdl_election_id *d) override;
    IOReturn getAWDL_ELECTION_METRIC(apple80211_awdl_election_metric *d) override;
    IOReturn getAWDL_SYNCHRONIZATION_CHANNEL_SEQUENCE(apple80211_awdl_sync_channel_sequence *d) override;
    IOReturn getPEER_CACHE_MAXIMUM_SIZE(apple80211_peer_cache_maximum_size *d) override;
    IOReturn getAWDL_MASTER_CHANNEL(apple80211_awdl_master_channel *d) override;
    IOReturn getAWDL_SYNC_STATE(apple80211_awdl_sync_state *d) override;
    IOReturn getAWDL_ELECTION_RSSI_THRESHOLDS(apple80211_awdl_election_rssi_thresholds *d) override;
    IOReturn getAWDL_PRESENCE_MODE(apple80211_awdl_presence_mode *d) override;
    IOReturn getAWDL_ELECTION_PARAMS(apple80211_awdl_election_params *d) override;
    IOReturn getAWDL_DEVICE_CAPABILITIES(apple80211_awdl_device_capabilities *d) override;
    IOReturn getAWDL_SECONDARY_MASTER_CHANNEL(apple80211_awdl_secondary_master_channel *d) override;
    IOReturn getAWDL_AF_TX_MODE(apple80211_awdl_af_tx_mode *d) override;
    IOReturn getAWDL_MIN_RATE(apple80211_awdl_min_rate *d) override;
    IOReturn getAWDL_ENCRYPTION_TYPE(apple80211_encrypt *d) override;
    IOReturn getAWDL_TXCAL_PERIOD(apple80211_awdl_txcal_period *d) override;
    IOReturn getAWDL_DEV_STATS(apple80211_awdl_dev_stats *d) override;
    IOReturn getAWDL_DFSP_CONFIG(apple80211_awdl_dfsp_config *d) override;
    IOReturn getAWDL_CCA(apple80211_awdl_cca *d) override;
    IOReturn getAWDL_AF_SECONDARY_PAYLOAD_CAPABILITIES(apple80211_awdl_cap *d) override;
    IOReturn getLLW_PARAMS(apple80211_llw_params *d) override;

    IOReturn setSSID(apple80211_ssid_data *d) override;
    IOReturn setCHANNEL(apple80211_channel_data *d) override;
    IOReturn setAWDL_SYNC_PARAMS(apple80211_awdl_sync_params *d) override;
    IOReturn setAWDL_SYNC_ENABLED(apple80211_awdl_sync_enabled *d) override;
    IOReturn setAWDL_EXTENSION_STATE_MACHINE_PARAMETERS(apple80211_awdl_extension_state_machine_parameter *d) override;
    IOReturn setAWDL_ELECTION_ID(apple80211_awdl_election_id *d) override;
    IOReturn setAWDL_BSSID(apple80211_awdl_bssid *d) override;
    IOReturn setAWDL_ELECTION_METRIC(apple80211_awdl_election_metric *d) override;
    IOReturn setAWDL_SYNCHRONIZATION_CHANNEL_SEQUENCE(apple80211_awdl_sync_channel_sequence *d) override;
    IOReturn setAWDL_MASTER_CHANNEL(apple80211_awdl_master_channel *d) override;
    IOReturn setAWDL_SYNC_STATE(apple80211_awdl_sync_state *d) override;
    IOReturn setAWDL_ELECTION_RSSI_THRESHOLDS(apple80211_awdl_election_rssi_thresholds *d) override;
    IOReturn setAWDL_PRESENCE_MODE(apple80211_awdl_presence_mode *d) override;
    IOReturn setPEER_CACHE_CONTROL(apple80211_peer_cache_control *d) override;
    IOReturn setAWDL_OOB_REQUEST(apple80211_awdl_oob_request *d) override;
    IOReturn setAWDL_SYNC_FRAME_TEMPLATE(apple80211_awdl_sync_frame_template *d) override;
    IOReturn setAWDL_ELECTION_PARAMS(apple80211_awdl_election_params *d) override;
    IOReturn setAWDL_PEER_TRAFFIC_REGISTRATION(apple80211_awdl_peer_traffic_registration *d) override;
    IOReturn setAWDL_SECONDARY_MASTER_CHANNEL(apple80211_awdl_secondary_master_channel *d) override;
    IOReturn setAWDL_AF_TX_MODE(apple80211_awdl_af_tx_mode *d) override;
    IOReturn setAWDL_MIN_RATE(apple80211_awdl_min_rate *d) override;
    IOReturn setAWDL_ENCRYPTION_KEYS(apple80211_key *d) override;
    IOReturn setAWDL_ENCRYPTION_TYPE(apple80211_encrypt *d) override;
    IOReturn setAWDL_OOB_AUTO_REQUEST(apple80211_awdl_oob_request *d) override;
    IOReturn setAWDL_TXCAL_PERIOD(apple80211_awdl_txcal_period *d) override;
    IOReturn setAWDL_AWDL_ADVERTISERS(awdl_peer_advert_add *d) override;
    IOReturn setAWDL_DFSP_CONFIG(apple80211_awdl_dfsp_config *d) override;
    IOReturn setAWDL_DFSP_UCSA_CONFIG(apple80211_awdl_dfsp_ucsa_config *d) override;
    IOReturn setCOMPANION_SKYWALK_IF_CREATE(apple80211_companion_skywalk_if_create *d) override;
    IOReturn setAWDL_OOB_SEC_PAYLOAD_REQUEST(apple80211_awdl_af_sec_payload_request *d) override;
    IOReturn setLLW_PARAMS(apple80211_llw_params *d) override;
    IOReturn setTX_RATE(apple80211_tx_rate *d) override;
    IOReturn setP2P_COEX_PROTECTION(apple80211_p2p_coex_protection *d) override;
    IOReturn setPSF_DWELL(apple80211_awdl_psf_dwell_params *d) override;
    IOReturn setAWDL_CONFIG(apple80211_awdl_config_request *d) override;
    IOReturn setAWDL_RTG_PEER_STATS_CONFIG(apple80211_rtg_peer_stats_cfg *d) override;

    bool isSyncEnabled() const { return syncEnabled != 0; }
    uint32_t masterChannel() const { return masterCh; }
    const uint8_t *awdlAddress() const { return localAddr; }

private:
    struct RxActSlot {
        uint16_t len;
        uint8_t ch;
        int8_t rssi;
        uint8_t bytes[1536];
    };
    struct RxDataSlot {
        uint16_t len;
        uint8_t ch;
        int8_t rssi;
        uint8_t bytes[1600];
    };
    static constexpr uint32_t kRxActRing = 32;
    static constexpr uint32_t kRxDataRing = 512;
    static constexpr uint32_t kPendingTxMax = 256;
    static constexpr uint32_t kTxBatchMax = 128;

    static uint32_t txSubAction(OSObject *owner, IOSkywalkTxSubmissionQueue *q, IOSkywalkPacket *const *pkts, uint32_t count, void *ref);
    static uint32_t rxSubAction(OSObject *owner, IOSkywalkRxSubmissionQueue *q, IOSkywalkPacket *const *pkts, uint32_t count, void *ref);
    static void timerFired(OSObject *owner, IOTimerEventSource *sender);
    static void cbRxAction(void *ctx, const uint8_t *frame, uint32_t len, uint8_t channel, int8_t rssi);
    static void cbRxData(void *ctx, const uint8_t *frame, uint32_t len, uint8_t channel, int8_t rssi);
    static IOReturn gatedPushConfig(OSObject *owner, void *cfg, void *, void *, void *);
    static IOReturn gatedTxAction(OSObject *owner, void *buf, void *len, void *ch, void *);
    static IOReturn gatedTxData(OSObject *owner, void *buf, void *len, void *ch, void *resOut);
    static IOReturn gatedTxDataBatch(OSObject *owner, void *items, void *count, void *, void *);

    void onTick();
    void pushCoreConfig();
    void drainRxAction();
    void drainRxData();
    void completeTx();
    void postAwStartIfDue();
    void sendPeriodicAction();
    uint32_t buildActionFrame(bool isMif, uint8_t *out, uint32_t cap);
    void releaseNetworkResources();
    void noteIoctl(const char *name);

    WTLWirelessNative *ctl = nullptr;
    const mtk_awdl_ops *awdlOps = nullptr;
    void *core = nullptr;
    IOWorkLoop *coreLoop = nullptr;
    IOWorkLoop *queueLoop = nullptr;
    IOTimerEventSource *awdlTimer = nullptr;
    IOLock *rxLock = nullptr;

    IOSkywalkPacketBufferPool *txPool = nullptr;
    IOSkywalkPacketBufferPool *rxPool = nullptr;
    IOSkywalkTxSubmissionQueue *txSub = nullptr;
    IOSkywalkTxCompletionQueue *txComp = nullptr;
    IOSkywalkRxSubmissionQueue *rxSub = nullptr;
    IOSkywalkRxCompletionQueue *rxComp = nullptr;
    uint32_t addedQueues = 0;
    bool nativeStarted = false;
    bool registered = false;
    bool coreBound = false;

    RxActSlot *rxActRing = nullptr;
    uint32_t rxActHead = 0, rxActTail = 0;
    RxDataSlot *rxDataRing = nullptr;
    uint32_t rxDataHead = 0, rxDataTail = 0;
    uint8_t *actFrameBuf = nullptr;
    uint8_t *txBatchBuf = nullptr;
    mtk_awdl_tx_item txBatchItems[kTxBatchMax] = {};
    uint8_t *svcMergeBuf = nullptr;
    // Per-peer TLV 0x02 Service Response cache (keyed by peer MAC + TLV 0x06 SUI) matching AWDLServiceMerge.hpp
    static constexpr uint32_t kSvcCacheBytes = 1536;
    static constexpr uint32_t kSvcRecMax = 48;
    struct SvcCache {
        uint8_t peer[6];
        uint16_t sui;
        bool valid;
        uint32_t records;
        uint32_t used;
        uint16_t offsets[kSvcRecMax];
        uint16_t lengths[kSvcRecMax];
        uint8_t bytes[kSvcCacheBytes];
    };
    SvcCache *svcCache = nullptr;
    uint32_t svcMerges = 0;
    IOSkywalkPacket *pendingTx[kPendingTxMax] = {};
    uint32_t pendingTxCount = 0;

    uint8_t localAddr[6] = {};
    uint8_t bssid[6] = {0x00, 0x25, 0x00, 0xff, 0x94, 0x73};

    // Stored AWDL parameters from macOS IO80211AWDLPeerManager
    uint32_t syncEnabled = 0;
    uint32_t syncState = 0;
    // Synchronized AW clock & election state tracked from peer TLV 0x04/0x18 and macOS ELECTION_PARAMS
    bool hasPeerClock = false;
    uint16_t peerAwSeq = 0;
    uint32_t peerAnchorEaw = 0;
    uint64_t peerEawEndUs = 0;
    uint64_t peerEawUs = 65536ULL;
    uint64_t peerClockUs = 0;
    uint8_t peerAddr[6] = {};
    bool hasPeerElec = false;
    uint8_t peerElecMaster[6] = {};
    uint8_t peerElecSync[6] = {};
    uint32_t peerElecMasterCounter = 0;
    uint32_t peerElecHeight = 0;
    uint32_t peerElecMasterMetric = 0;
    uint64_t peerElecUs = 0;
    bool macElecValid = false;
    uint8_t macElecHop = 0;
    uint8_t macElecRoot[6] = {};
    uint32_t macElecRootMetric = 0;
    uint32_t macElecSelfMetric = 0;
    uint64_t macElecUs = 0;
    bool macElecHaveParent = false;
    uint8_t macElecParent[6] = {};
    uint64_t macElecParentUs = 0;
    uint32_t lastPostedEaw = 0xffffffffu;
    uint32_t awStartPosted = 0;
    bool txActLoggedPsf = false;
    bool txActLoggedMif = false;
    uint32_t masterCh = 149;
    uint32_t secMasterCh = 0;
    uint32_t presenceMode = 0;
    uint32_t electionId = 0;
    uint32_t electionMetric = 0;
    uint32_t afTxMode = 0;
    uint8_t syncParams[0x40] = {};
    bool hasSyncParams = false;
    uint8_t extParams[0x20] = {};
    bool hasExtParams = false;
    uint8_t rssiThresh[0x20] = {};
    bool hasRssiThresh = false;
    uint8_t chanSeq[0x190] = {};
    bool hasChanSeq = false;
    uint8_t syncTemplate[0x500] = {};
    uint32_t syncTemplateLen = 0;
    uint8_t miBody[0x4b0] = {};
    uint32_t miLen = 0;

    uint16_t actSeq = 0;
    uint16_t dataSeq = 0;
    uint32_t tickCount = 0;
    uint32_t lastActiveTick = 0;
    uint32_t ioctlCount = 0;
    uint32_t txSubCount = 0;
    uint32_t txDataSent = 0, txDataDropped = 0, txDataCompleted = 0;
    uint32_t txActSent = 0;
    uint32_t mgmtSubmitted = 0, mgmtDrop = 0;
    uint32_t rxDataDelivered = 0, rxDataDrop = 0;
    uint32_t pmStatsLastRx = 0, pmStatsLastTx = 0;
    bool pmStatsOff = false;
    void bumpPeerManagerDataStats();
};
