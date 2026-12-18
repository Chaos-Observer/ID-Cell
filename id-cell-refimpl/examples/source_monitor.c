/* Two temperature providers and a consumer, connected by two loopback links.
 * Route directed frames to their own link and discovery broadcasts to both. */
#include "idcell_source.h"
#include "idcell_transport.h"
#include <stdio.h>
#include <string.h>

typedef struct {
    idcell_node_t *node;
    idcell_transport_t ports[2];
    idcell_source_t source;
    int error;
} monitor_t;

typedef struct {
    double value;
    uint32_t now;
    int paused;
} probe_t;

static int route_frame(void *ctx, const uint8_t *buf, size_t len)
{
    monitor_t *m = ctx;
    static const uint8_t all[8] = {255,255,255,255,255,255,255,255};
    /* v0.11 destination DID occupies bytes 20..27 of a complete frame. */
    if (len < 28) return -1;
    const uint8_t *dst = buf + 20;
    for (int i = 0; i < 2; ++i) {
        idcell_transport_t *p = &m->ports[i];
        if (memcmp(dst, all, 8) && memcmp(dst, m->source.config.peers[i].peer.b, 8)) continue;
        if (p->send(p->ctx, buf, len) < 0) return -1;
    }
    return 0;
}

static int receive(void *ctx, uint8_t *buf, size_t cap, uint32_t timeout)
{
    monitor_t *m = ctx;
    int total = 0;
    for (int i = 0; i < 2; ++i) {
        idcell_transport_t *p = &m->ports[i];
        int n = p->recv(p->ctx, buf + total, cap - total, timeout);
        if (n < 0) return n;
        total += n;
    }
    return total;
}

static int measure(void *ctx, uint16_t index, uint8_t sub, double *value,
                   uint64_t *ts, idcell_prov_t *prov)
{
    probe_t *p = ctx;
    if (index != 2 || sub || p->paused) return IDCELL_E_UNAVAILABLE;
    *value = p->value;
    *ts = (uint64_t)p->now * 1000;
    *prov = IDCELL_PROV_MEASURED;
    return IDCELL_OK;
}

static void on_data(void *ctx, const idcell_did_t *peer, uint16_t index, uint8_t sub,
                    double value, uint64_t ts, idcell_prov_t prov, idcell_quality_t q)
{
    monitor_t *m = ctx;
    (void)ts;
    (void)prov;
    int rc = idcell_source_receive(&m->source, m->node, "Cel", peer, index, sub, value, q);
    if (rc != IDCELL_OK && rc != IDCELL_E_NOMATCH) m->error = rc;
}

#define CHECK(expr) do { if (!(expr)) { \
    fprintf(stderr, "source-monitor at %u ms: %s\n", (unsigned)now, #expr); \
    goto cleanup; \
} } while (0)

int main(void)
{
    monitor_t m = {0};
    idcell_loopback_t *links[2] = {0};
    idcell_node_t *providers[2] = {0};
    probe_t probes[2] = {{42, 0, 0}, {36, 0, 0}};
    idcell_source_installation_t probes_map[2] = {0};
    idcell_source_config_t policy = { .index = 2, .recover_ms = 500,
        .limit_input = 1, .input_min = -30, .input_max = 90,
        .limit_return = 1, .max_return_delta = 2, .max_output_rate = 10 };
    idcell_node_cfg_t cfg = { .max_perm = IDCELL_PERM_P1, .proficiency = 2,
        .t_hb_ms = 500, .lease_ttl_ms = 5000, .announce_ms = 200,
        .vendor = "Demo", .model = "Temperature", .wake_profile = IDCELL_WAKE_RADIO };
    idcell_capability_t cap = { .index = 2, .label = "pack.temperature",
        .kind = IDCELL_KIND_STATE, .dir = IDCELL_DIR_R, .perm = IDCELL_PERM_P1,
        .qty = IDCELL_QTY_TEMPERATURE, .unit = "Cel", .dtype = IDCELL_DTYPE_F64,
        .accept_count = 1, .accept_units = {"Cel"}, .conv_class = IDCELL_CONV_T1,
        .range = {-50, 100}, .precision = 0.001, .min_sync_ms = 20, .stale_ms = 300,
        .trigger = IDCELL_TRIG_LEVEL, .fail_action = IDCELL_FAIL_HOLD,
        .provenance = IDCELL_PROV_MEASURED };
    idcell_requirement_t req = { .index = 2, .label = "pack.temperature",
        .kind = IDCELL_KIND_STATE, .perm = IDCELL_PERM_P1, .qty = IDCELL_QTY_TEMPERATURE,
        .unit = "Cel", .accept_count = 1, .accept_units = {"Cel"},
        .want_ms = 100, .stale_ms = 300 };
    const idcell_link_profile_t profile = {IDCELL_MEDIA_LOOPBACK, IDCELL_TOPO_MULTI_DROP, 1, 0, 0};
    idcell_transport_t bus = {route_frame, receive, &profile, &m};
    uint32_t now = 0;
    int result = 1, previous = -1;
    memset(cfg.cred, 0x5A, sizeof(cfg.cred)); /* Demo only. */
    idcell_type_list_add(cap.accept_types, &cap.accept_type_count, IDCELL_DTYPE_F64, 0);
    idcell_type_list_add(req.accept_types, &req.accept_type_count, IDCELL_DTYPE_F64, 0);
    for (int i = 0; i < 2; ++i) {
        idcell_transport_t endpoint;
        links[i] = idcell_loopback_new();
        CHECK(links[i]);
        idcell_loopback_endpoints(links[i], &endpoint, &m.ports[i]);
        idcell_did_generate(100 + i, &cfg.did);
        probes_map[i] = (idcell_source_installation_t){
            {cfg.did, req.stale_ms}, "pack", cap.unit, cap.qty, cap.index, cap.sub
        };
        providers[i] = idcell_node_new(&cfg);
        CHECK(providers[i]);
        CHECK(idcell_node_set_transport(providers[i], &endpoint) == IDCELL_OK);
        CHECK(idcell_node_register_capability(providers[i], &cap) == IDCELL_OK);
        idcell_node_set_value_source(providers[i], measure, &probes[i]);
    }
    idcell_did_generate(102, &cfg.did);
    m.node = idcell_node_new(&cfg);
    CHECK(m.node);
    CHECK(idcell_node_set_transport(m.node, &bus) == IDCELL_OK);
    CHECK(idcell_node_register_requirement(m.node, &req) == IDCELL_OK);
    CHECK(idcell_source_candidates(&policy, "pack", req.qty, req.unit, probes_map, 2) == IDCELL_OK);
    CHECK(policy.count == 2 && idcell_source_init(&m.source, &policy) == IDCELL_OK);
    idcell_node_set_data_sink(m.node, on_data, &m);

    for (now = 0; now <= 5500; now += 10) {
        if (now == 1500) probes[0].paused = 1;
        if (now == 2600) probes[0].paused = 0;
        if (now == 3300) probes[0].value = 38;
        if (now == 4200) {
            probes[0].paused = 1;
            CHECK(idcell_node_release(m.node, &policy.peers[0].peer) == IDCELL_OK);
            CHECK(idcell_source_sync(&m.source, m.node, "Cel") == IDCELL_OK);
            CHECK(m.source.selected == 1);
            CHECK(idcell_node_renegotiate(m.node, &policy.peers[0].peer) == IDCELL_OK);
        }
        if (now == 4400) CHECK(idcell_node_sleep(providers[1], now) == IDCELL_OK);
        if (now == 4800) probes[0].paused = 0;
        for (int i = 0; i < 2; ++i) {
            probes[i].now = now;
            CHECK(idcell_node_poll(providers[i], now) == IDCELL_OK);
        }
        CHECK(idcell_node_poll(m.node, now) == IDCELL_OK && !m.error);
        CHECK(idcell_source_sync(&m.source, m.node, "Cel") == IDCELL_OK);
        if (previous != m.source.selected) {
            previous = m.source.selected;
            if (previous < 0) printf("%u ms: BAD\n", (unsigned)now);
            else printf("%u ms: %s %.2f Cel\n", (unsigned)now,
                        previous ? "backup" : "primary", m.source.value);
        }
        if (now == 1400) {
            CHECK(previous == 0 && m.source.samples[1].valid && m.source.value == 42);
            CHECK(m.source.samples[0].period_ms == 100 && m.source.samples[1].period_ms == 100);
        }
        if (now == 1900) CHECK(previous == 1 && m.source.value > 36 && m.source.value < 42);
        if (now == 3200) CHECK(previous == 1 && m.source.samples[0].valid && m.source.value == 36);
        if (now == 3700) CHECK(previous == 1);
        if (now == 4100) CHECK(previous == 0 && m.source.value == 38);
        if (now == 4200) CHECK(previous == 1 && !m.source.samples[0].valid);
        if (now == 4400) CHECK(previous == -1 && m.source.quality == IDCELL_QUALITY_BAD);
        if (now == 5500) CHECK(previous == 0 && m.source.value == 38 && m.source.quality == IDCELL_QUALITY_GOOD);
    }
    puts("source-monitor: PASS");
    result = 0;
cleanup:
    if (m.node) idcell_node_free(m.node);
    for (int i = 0; i < 2; ++i) {
        if (providers[i]) idcell_node_free(providers[i]);
        idcell_loopback_free(links[i]);
    }
    return result;
}
