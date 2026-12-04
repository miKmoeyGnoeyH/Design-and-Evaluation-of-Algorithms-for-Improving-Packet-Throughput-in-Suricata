/* Copyright (C) 2007-2022 Open Information Security Foundation
 *
 * You can copy, redistribute or modify this Program under the terms of
 * the GNU General Public License version 2 as published by the Free
 * Software Foundation.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * version 2 along with this program; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA
 * 02110-1301, USA.
 */

/**
 * \file
 *
 * \author Victor Julien <victor@inliniac.net>
 *
 * Packetpool queue handlers. Packet pool is implemented as a stack.
 */

#include "suricata-common.h"
#include "tmqh-packetpool.h"
#include "tm-queuehandlers.h"
#include "tm-threads.h"
#include "threads.h"
#include "decode.h"
#include "tm-modules.h"
#include "packet.h"
#include "util-profiling.h"
#include "util-validate.h"
#include "action-globals.h"

#include "packetpool-pcap-window.h"

extern uint32_t max_pending_packets;

/* Number of freed packet to save for one pool before freeing them. */
#define MAX_PENDING_RETURN_PACKETS 32
static uint32_t max_pending_return_packets = MAX_PENDING_RETURN_PACKETS;

thread_local PktPool thread_pkt_pool;

static inline PktPool *GetThreadPacketPool(void)
{
    return &thread_pkt_pool;
}

/**
 * \brief TmqhPacketpoolRegister
 * \initonly
 */
void TmqhPacketpoolRegister (void)
{
    tmqh_table[TMQH_PACKETPOOL].name = "packetpool";
    tmqh_table[TMQH_PACKETPOOL].InHandler = TmqhInputPacketpool;
    tmqh_table[TMQH_PACKETPOOL].OutHandler = TmqhOutputPacketpool;
}

static void UpdateReturnThreshold(PktPool *pool)
{
    const float perc = (float)MIN(pool->cnt, max_pending_packets) / (float)max_pending_packets;
    uint32_t threshold = (uint32_t)(perc * (float)max_pending_return_packets);
    if (threshold != SC_ATOMIC_GET(pool->return_stack.return_threshold)) {
        SC_ATOMIC_SET(pool->return_stack.return_threshold, threshold);
    }
}

void PacketPoolWait(void)
{
    PktPool *my_pool = GetThreadPacketPool();

    if (my_pool->head == NULL) {
        SC_ATOMIC_SET(my_pool->return_stack.return_threshold, 1);

        SCMutexLock(&my_pool->return_stack.mutex);
        int rc = 0;
        while (my_pool->return_stack.cnt == 0 && rc == 0) {
            rc = SCCondWait(&my_pool->return_stack.cond, &my_pool->return_stack.mutex);
        }
        SCMutexUnlock(&my_pool->return_stack.mutex);

        UpdateReturnThreshold(my_pool);
    }
}

/** \brief a initialized packet
 *
 *  \warning Use *only* at init, not at packet runtime
 */
static void PacketPoolStorePacket(Packet *p)
{
    p->pool = GetThreadPacketPool();
    p->ReleasePacket = PacketPoolReturnPacket;
    PacketPoolReturnPacket(p);
}

static void PacketPoolGetReturnedPackets(PktPool *pool)
{
    SCMutexLock(&pool->return_stack.mutex);
    /* Move all the packets from the locked return stack to the local stack. */
    pool->head = pool->return_stack.head;
    pool->return_stack.head = NULL;
    pool->cnt += pool->return_stack.cnt;
    pool->return_stack.cnt = 0;
    SCMutexUnlock(&pool->return_stack.mutex);
}

/* Only the PCAP reader that owns the pool reads or changes this state.
 * The workers continue to use the stock packet lifetime and return stack. */
typedef struct {
    uint32_t samples, blocks, pressure, quiet, extra, peak, grow, trim;
    bool active;
    uint32_t relief_windows, short_batches;
    uint64_t relief_batches;
    uint32_t ceiling, saturated_epochs;
    uint64_t wait_at_limit, windows_grown;
    uint64_t sleep_ns, epoch_start, created, freed, failures;
} PcapPoolControl;

static thread_local PcapPoolControl pcap_ctl;

static uint64_t PcapMonoNs(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + ts.tv_nsec;
}

static void PcapPoolAdjust(PcapPoolControl *c, uint64_t now, unsigned limit)
{
    /* Ignore short or occasional stalls even when very little work is ready. */
    bool frequent = c->blocks >= 8 && c->sleep_ns >= (now - c->epoch_start) / 5;
    bool severe = frequent && c->sleep_ns >= 4000ULL * c->samples;
    bool costly = frequent && c->sleep_ns >= 1500ULL * c->samples;
    c->pressure = severe ? MIN(c->pressure + 1, 4U) : 0;
    c->quiet = costly ? 0 : MIN(c->quiet + 1, 4U);
    if (c->pressure == 4)
        c->active = true;
    else if (c->quiet == 4)
        c->active = false;
    /* Keep at most one dispatch of extra reusable objects. Release the
     * reader from the strict window when repeated stalls dominate. While in
     * relief, sample strict windows periodically before returning to reuse. */
    const uint32_t cap = MIN(limit, max_pending_packets / 4);
    if ((severe && (c->pressure >= 3 || c->sleep_ns >= 7000ULL * c->samples)) || (c->relief_windows && c->short_batches >= 8 &&
                now - c->epoch_start >= 5000ULL * c->samples))
        c->relief_windows = 24;
    else if (c->relief_windows)
        c->relief_windows--;
    /* An expensive reader wait is useful backpressure if almost every
     * packet goes to one worker. Preserve the small reusable growth there. */
    bool one_destination = PcapSingleDestination();
    if (one_destination)
        c->relief_windows = 0;
    c->grow = (one_destination && c->active && costly) ? cap - c->extra :
              (c->relief_windows && (costly || c->short_batches >= 8)) ? cap - c->extra : 0;
    c->trim = !c->active && !c->relief_windows && c->quiet == 4 ? MIN(limit / 2, c->extra) : 0;
    c->short_batches = 0;
    c->blocks = c->samples = 0;
    c->sleep_ns = 0;
    c->epoch_start = now;
}

/* The owner has an empty local stack. A worker may have returned packets
 * before the owner acquired the lock, in which case there was no wait. */
static void PcapPoolRefill(PktPool *pool, PcapPoolControl *c)
{
    PktPoolLockedStack *stack = &pool->return_stack;
    SCMutexLock(&stack->mutex);
    if (stack->cnt == 0) {
        if (SC_ATOMIC_GET(stack->return_threshold) != 1)
            SC_ATOMIC_SET(stack->return_threshold, 1);
        uint64_t start = PcapMonoNs();
        int rc = 0;
        while (stack->cnt == 0 && rc == 0)
            rc = SCCondWait(&stack->cond, &stack->mutex);
        uint64_t elapsed = PcapMonoNs() - start;
        c->sleep_ns += elapsed;
        if (c->extra && c->extra == c->ceiling)
            c->wait_at_limit += elapsed;
        c->blocks++;
    }
    pool->head = stack->head;
    pool->cnt = stack->cnt;
    stack->head = NULL;
    stack->cnt = 0;
    SCMutexUnlock(&stack->mutex);
}

/* Every pending return list already contains at least one packet, so a
 * threshold of zero and a threshold of one have identical release behavior. */
static void PcapPublishReturnThreshold(PktPool *pool, unsigned remaining)
{
    unsigned threshold = MAX(1U,(uint32_t)((uint64_t)MIN(remaining,max_pending_packets) *
                                       max_pending_return_packets / max_pending_packets));
    if (SC_ATOMIC_GET(pool->return_stack.return_threshold) != threshold)
        SC_ATOMIC_SET(pool->return_stack.return_threshold, threshold);
}

Packet *PcapPopObject(void)
{
    PktPool *pool = GetThreadPacketPool();
    if (!pool->head) {
        PacketPoolGetReturnedPackets(pool);
        if (!pool->head)
            return NULL;
    }
    Packet *p = pool->head;
    pool->head = p->next;
    pool->cnt--;
    if (pool->head)
        __builtin_prefetch(pool->head, 0, 1);
    p->pool = pool;
    PacketReinit(p);
    return p;
}

unsigned PacketPoolPcapWindow(unsigned limit, uint32_t previous_batch)
{
    PktPool *pool = GetThreadPacketPool();
    PcapPoolControl *c = &pcap_ctl;
    if (unlikely(c->epoch_start == 0))
        c->epoch_start = PcapMonoNs();
    c->samples += previous_batch;
    if (c->samples >= 1024)
        PcapPoolAdjust(c, PcapMonoNs(), limit);
    if (pool->head == NULL && c->grow)
        PacketPoolGetReturnedPackets(pool);
    /* Allocate only in response to sustained, measured backpressure, and
     * only when the owner actually has a short batch to dispatch. */
    if (c->grow && pool->cnt < limit / 4) {
        unsigned count = MIN(limit / 2, c->grow);
        c->grow -= count;
        for (unsigned i = 0; i < count; i++) {
            Packet *p = PacketGetFromAlloc();
            if (unlikely(p == NULL)) {
                c->grow = 0;
                c->failures++;
                break;
            }
            p->pool = pool;
            p->ReleasePacket = PacketPoolReturnPacket;
            p->next = pool->head;
            pool->head = p;
            pool->cnt++;
            c->extra++;
            c->created++;
        }
        c->peak = MAX(c->peak, c->extra);
    }
    /* Freed objects are interchangeable. Only pop completed, owner-local
     * packets. Leave a ready batch and never trim below the initial count. */
    while (c->trim && pool->cnt > limit) {
        Packet *p = pool->head;
        pool->head = p->next;
        pool->cnt--;
        p->next = NULL;
        PacketFree(p);
        c->trim--;
        c->extra--;
        c->freed++;
    }
    if (pool->head == NULL)
        PcapPoolRefill(pool, c);
    PcapPublishReturnThreshold(pool, pool->cnt > limit ? pool->cnt - limit : 0);
    if (c->relief_windows) {
        c->short_batches += pool->cnt < limit / 2;
        c->relief_batches++;
        return limit;
    }
    return MAX(1U, MIN(limit, pool->cnt));
}

void PacketPoolPcapReport(void)
{
    PcapPoolControl *c = &pcap_ctl;
    SCLogInfo("relief batches=%" PRIu64, c->relief_batches);
    SCLogInfo("pcap elastic pool: created=%" PRIu64 " freed=%" PRIu64
              " extra=%u peak=%u failures=%" PRIu64,
            c->created, c->freed, c->extra, c->peak, c->failures);
}

/** \brief Get a new packet from the packet pool
 *
 * Only allocates from the thread's local stack, or mallocs new packets.
 * If the local stack is empty, first move all the return stack packets to
 * the local stack.
 *  \retval Packet pointer, or NULL on failure.
 */
Packet *PacketPoolGetPacket(void)
{
    PktPool *pool = GetThreadPacketPool();
    DEBUG_VALIDATE_BUG_ON(pool->initialized == 0);
    DEBUG_VALIDATE_BUG_ON(pool->destroyed == 1);
    if (pool->head) {
        /* Stack is not empty. */
        Packet *p = pool->head;
        pool->head = p->next;
        pool->cnt--;
        p->pool = pool;
        PacketReinit(p);

        UpdateReturnThreshold(pool);
        SCLogDebug("pp: %0.2f cnt:%u max:%d threshold:%u",
                ((float)pool->cnt / (float)max_pending_packets) * (float)100, pool->cnt,
                max_pending_packets, SC_ATOMIC_GET(pool->return_stack.return_threshold));
        return p;
    }

    /* Local Stack is empty, so check the return stack, which requires
     * locking. */
    PacketPoolGetReturnedPackets(pool);

    /* Try to allocate again. Need to check for not empty again, since the
     * return stack might have been empty too.
     */
    if (pool->head) {
        /* Stack is not empty. */
        Packet *p = pool->head;
        pool->head = p->next;
        pool->cnt--;
        p->pool = pool;
        PacketReinit(p);

        UpdateReturnThreshold(pool);
        SCLogDebug("pp: %0.2f cnt:%u max:%d threshold:%u",
                ((float)pool->cnt / (float)max_pending_packets) * (float)100, pool->cnt,
                max_pending_packets, SC_ATOMIC_GET(pool->return_stack.return_threshold));
        return p;
    }

    /* Failed to allocate a packet, so return NULL. */
    /* Optionally, could allocate a new packet here. */
    return NULL;
}

/** \brief Return packet to Packet pool
 *
 */
thread_local bool pcap_deferred_return;
thread_local uint32_t pcap_worker_backlog;

static void PublishPendingPool(PktPool *my_pool)
{
    PktPool *pool = my_pool->pending_pool;
    /* Return the entire list of pending packets. */
    SCMutexLock(&pool->return_stack.mutex);
    my_pool->pending_tail->next = pool->return_stack.head;
    pool->return_stack.head = my_pool->pending_head;
    pool->return_stack.cnt += my_pool->pending_count;
    SCCondSignal(&pool->return_stack.cond);
    SCMutexUnlock(&pool->return_stack.mutex);
    /* Clear the list of pending packets to return. */
    my_pool->pending_pool = NULL;
    my_pool->pending_head = NULL;
    my_pool->pending_tail = NULL;
    my_pool->pending_count = 0;
    pcap_deferred_return = false;
}

void PcapFlushDeferredReturn(void)
{
    if (pcap_deferred_return)
        PublishPendingPool(GetThreadPacketPool());
}

void PacketPoolReturnPacket(Packet *p)
{
    PktPool *my_pool = GetThreadPacketPool();
    PktPool *pool = p->pool;
    if (pool == NULL) {
        PacketFree(p);
        return;
    }

    PacketReleaseRefs(p);

#ifdef DEBUG_VALIDATION
    BUG_ON(pool->initialized == 0);
    BUG_ON(pool->destroyed == 1);
    BUG_ON(my_pool->initialized == 0);
    BUG_ON(my_pool->destroyed == 1);
#endif /* DEBUG_VALIDATION */

    if (pool == my_pool) {
        /* Push back onto this thread's own stack, so no locking. */
        p->next = my_pool->head;
        my_pool->head = p;
        my_pool->cnt++;
    } else {
        PktPool *pending_pool = my_pool->pending_pool;
        if (pending_pool == NULL || pending_pool == pool) {
            if (pending_pool == NULL) {
                /* No pending packet, so store the current packet. */
                p->next = NULL;
                my_pool->pending_pool = pool;
                my_pool->pending_head = p;
                my_pool->pending_tail = p;
                my_pool->pending_count = 1;
            } else if (pending_pool == pool) {
                /* Another packet for the pending pool list. */
                p->next = my_pool->pending_head;
                my_pool->pending_head = p;
                my_pool->pending_count++;
            }

            uint32_t threshold = SC_ATOMIC_GET(pool->return_stack.return_threshold);
            /* No downstream work is retained. Only finished objects are sent
             * back together. Never exceed the pool's deadlock-safe bound. */
            const uint32_t burst = MIN(8U, max_pending_return_packets);
            if (threshold < burst && pcap_worker_backlog >= burst &&
                    p->pcap_cnt && p->pkt_src == PKT_SRC_WIRE) {
                threshold = burst;
                pcap_deferred_return = true;
            }
            if (my_pool->pending_count >= threshold) {
                PublishPendingPool(my_pool);
            }
        } else {
            /* Push onto return stack for this pool */
            SCMutexLock(&pool->return_stack.mutex);
            p->next = pool->return_stack.head;
            pool->return_stack.head = p;
            pool->return_stack.cnt++;
            SCCondSignal(&pool->return_stack.cond);
            SCMutexUnlock(&pool->return_stack.mutex);
        }
    }
}

void PacketPoolInit(void)
{
    pcap_worker_backlog = 0;
    pcap_deferred_return = false;
    memset(&pcap_ctl, 0, sizeof(pcap_ctl));
    PktPool *my_pool = GetThreadPacketPool();

#ifdef DEBUG_VALIDATION
    BUG_ON(my_pool->initialized);
    my_pool->initialized = 1;
    my_pool->destroyed = 0;
#endif /* DEBUG_VALIDATION */

    SCMutexInit(&my_pool->return_stack.mutex, NULL);
    SCCondInit(&my_pool->return_stack.cond, NULL);
    SC_ATOMIC_INIT(my_pool->return_stack.return_threshold);
    SC_ATOMIC_SET(my_pool->return_stack.return_threshold, 32);

    /* pre allocate packets */
    SCLogDebug("preallocating packets... packet size %" PRIuMAX "",
               (uintmax_t)SIZE_OF_PACKET);
    for (uint32_t i = 0; i < max_pending_packets; i++) {
        Packet *p = PacketGetFromAlloc();
        if (unlikely(p == NULL)) {
            FatalError("Fatal error encountered while allocating a packet. Exiting...");
        }
        PacketPoolStorePacket(p);
    }

    //SCLogInfo("preallocated %"PRIiMAX" packets. Total memory %"PRIuMAX"",
    //        max_pending_packets, (uintmax_t)(max_pending_packets*SIZE_OF_PACKET));
}

void PacketPoolDestroy(void)
{
    pcap_worker_backlog = 0;
    pcap_deferred_return = false;
    Packet *p = NULL;
    PktPool *my_pool = GetThreadPacketPool();

#ifdef DEBUG_VALIDATION
    BUG_ON(my_pool && my_pool->destroyed);
#endif /* DEBUG_VALIDATION */

    if (my_pool && my_pool->pending_pool != NULL) {
        p = my_pool->pending_head;
        while (p) {
            Packet *next_p = p->next;
            PacketFree(p);
            p = next_p;
            my_pool->pending_count--;
        }
#ifdef DEBUG_VALIDATION
        BUG_ON(my_pool->pending_count);
#endif /* DEBUG_VALIDATION */
        my_pool->pending_pool = NULL;
        my_pool->pending_head = NULL;
        my_pool->pending_tail = NULL;
    }

    while ((p = PacketPoolGetPacket()) != NULL) {
        PacketFree(p);
    }

#ifdef DEBUG_VALIDATION
    my_pool->initialized = 0;
    my_pool->destroyed = 1;
#endif /* DEBUG_VALIDATION */
}

Packet *TmqhInputPacketpool(ThreadVars *tv)
{
    return PacketPoolGetPacket();
}

void TmqhOutputPacketpool(ThreadVars *t, Packet *p)
{
    bool proot = false;

    SCEnter();
    SCLogDebug("Packet %p, p->root %p, alloced %s", p, p->root, BOOL2STR(p->pool == NULL));

    if (PacketIsTunnel(p)) {
        SCLogDebug("Packet %p is a tunnel packet: %s",
            p,p->root ? "upper layer" : "tunnel root");

        /* get a lock to access root packet fields */
        SCSpinlock *lock = p->root ? &p->root->persistent.tunnel_lock : &p->persistent.tunnel_lock;
        SCSpinLock(lock);

        if (PacketIsTunnelRoot(p)) {
            SCLogDebug("IS_TUNNEL_ROOT_PKT == TRUE");
            CaptureStatsUpdate(t, p); // TODO move out of lock

            const uint16_t outstanding = TUNNEL_PKT_TPR(p) - TUNNEL_PKT_RTV(p);
            SCLogDebug("root pkt: outstanding %u", outstanding);
            if (outstanding == 0) {
                SCLogDebug("no tunnel packets outstanding, no more tunnel "
                        "packet(s) depending on this root");
                /* if this packet is the root and there are no
                 * more tunnel packets to consider
                 *
                 * return it to the pool */
            } else {
                SCLogDebug("tunnel root Packet %p: outstanding > 0, so "
                        "packets are still depending on this root, setting "
                        "SET_TUNNEL_PKT_VERDICTED", p);
                /* if this is the root and there are more tunnel
                 * packets, return this to the pool. It's still referenced
                 * by the tunnel packets, and we will return it
                 * when we handle them */
                PacketTunnelSetVerdicted(p);

                PACKET_PROFILING_END(p);
                SCSpinUnlock(lock);
                SCReturn;
            }
        } else {
            SCLogDebug("NOT IS_TUNNEL_ROOT_PKT, so tunnel pkt");

            TUNNEL_INCR_PKT_RTV_NOLOCK(p);
            const uint16_t outstanding = TUNNEL_PKT_TPR(p) - TUNNEL_PKT_RTV(p);
            SCLogDebug("tunnel pkt: outstanding %u", outstanding);
            /* all tunnel packets are processed except us. Root already
             * processed. So return tunnel pkt and root packet to the
             * pool. */
            if (outstanding == 0 && p->root && PacketTunnelIsVerdicted(p->root)) {
                SCLogDebug("root verdicted == true && no outstanding");

                /* handle freeing the root as well*/
                SCLogDebug("setting proot = 1 for root pkt, p->root %p "
                        "(tunnel packet %p)", p->root, p);
                proot = true;

                /* fall through */

            } else {
                /* root not ready yet, or not the last tunnel packet,
                 * so get rid of the tunnel pkt only */

                SCLogDebug("NOT IS_TUNNEL_PKT_VERDICTED (%s) || "
                           "outstanding > 0 (%u)",
                        (p->root && PacketTunnelIsVerdicted(p->root)) ? "true" : "false",
                        outstanding);

                /* fall through */
            }
        }
        SCSpinUnlock(lock);

        SCLogDebug("tunnel stuff done, move on (proot %d)", proot);

    } else {
        CaptureStatsUpdate(t, p);
    }

    SCLogDebug("[packet %p][%s] %s", p,
            PacketIsTunnel(p) ? PacketIsTunnelRoot(p) ? "tunnel::root" : "tunnel::leaf"
                              : "no tunnel",
            (p->action & ACTION_DROP) ? "DROP" : "no drop");

    /* we're done with the tunnel root now as well */
    if (proot) {
        SCLogDebug("getting rid of root pkt... alloc'd %s", BOOL2STR(p->root->pool == NULL));

        PacketReleaseRefs(p->root);
        p->root->ReleasePacket(p->root);
        p->root = NULL;
    }

    PACKET_PROFILING_END(p);

    PacketReleaseRefs(p);
    p->ReleasePacket(p);

    SCReturn;
}

/**
 *  \brief Release all the packets in the queue back to the packetpool.  Mainly
 *         used by threads that have failed, and wants to return the packets back
 *         to the packetpool.
 *
 *  \param pq Pointer to the packetqueue from which the packets have to be
 *            returned back to the packetpool
 *
 *  \warning this function assumes that the pq does not use locking
 */
void TmqhReleasePacketsToPacketPool(PacketQueue *pq)
{
    Packet *p = NULL;

    if (pq == NULL)
        return;

    while ((p = PacketDequeue(pq)) != NULL) {
        DEBUG_VALIDATE_BUG_ON(p->flow != NULL);
        TmqhOutputPacketpool(NULL, p);
    }
}

/** number of packets to keep reserved when calculating the pending
 *  return packets count. This assumes we need at max 10 packets in one
 *  PacketPoolWaitForN call. The actual number is 9 now, so this has a
 *  bit of margin. */
#define RESERVED_PACKETS 10

/**
 *  \brief Set the max_pending_return_packets value
 *
 *  Set it to the max pending packets value, divided by the number
 *  of lister threads. Normally, in autofp these are the stream/detect/log
 *  worker threads.
 *
 *  The max_pending_return_packets value needs to stay below the packet
 *  pool size of the 'producers' (normally pkt capture threads but also
 *  flow timeout injection ) to avoid a deadlock where all the 'workers'
 *  keep packets in their return pools, while the capture thread can't
 *  continue because its pool is empty.
 */
void PacketPoolPostRunmodes(void)
{
    extern uint32_t max_pending_packets;
    uint32_t pending_packets = max_pending_packets;
    if (pending_packets < RESERVED_PACKETS) {
        FatalError("'max-pending-packets' setting "
                   "must be at least %d",
                RESERVED_PACKETS);
    }
    uint32_t threads = TmThreadCountThreadsByTmmFlags(TM_FLAG_FLOWWORKER_TM);
    if (threads == 0)
        return;

    uint32_t packets = (pending_packets / threads) - 1;
    if (packets < max_pending_return_packets)
        max_pending_return_packets = packets;

    /* make sure to have a margin in the return logic */
    if (max_pending_return_packets >= RESERVED_PACKETS)
        max_pending_return_packets -= RESERVED_PACKETS;

    SCLogDebug("detect threads %u, max packets %u, max_pending_return_packets %u",
            threads, packets, max_pending_return_packets);
}
