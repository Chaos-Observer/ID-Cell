/* 一个只读温度点。先确认描述符可见，再接入采样并验证对端收到的数据。 */
#include "idcell.h"
#include "idcell_transport.h"
#include <stdio.h>
#include <string.h>

typedef struct {
    double value;
    uint64_t sampled_us;
    idcell_quality_t quality;
} sample_t;

static int measure(void *ctx, uint16_t index, uint8_t sub, double *value,
                   uint64_t *ts_us, idcell_prov_t *prov)
{
    const sample_t *sample = ctx;
    if (index != 2 || sub != 0) return IDCELL_E_NODEV;
    *value = sample->value;
    *ts_us = sample->sampled_us;
    *prov = IDCELL_PROV_MEASURED;
    return IDCELL_OK;
}

static idcell_quality_t quality(void *ctx, uint16_t index, uint8_t sub)
{
    return index == 2 && sub == 0 ? ((sample_t *)ctx)->quality : IDCELL_QUALITY_BAD;
}

typedef struct {
    idcell_did_t provider;
    int count;
    uint64_t sample_time;
    double value;
    idcell_quality_t quality;
} receiver_t;

static void receive(void *ctx, const idcell_did_t *peer, uint16_t index, uint8_t sub,
                    double value, uint64_t ts, idcell_prov_t prov, idcell_quality_t q)
{
    receiver_t *r = ctx;
    r->sample_time = ts;
    if (!idcell_did_equal(&r->provider, peer) || index != 2 || sub != 0 ||
        prov != IDCELL_PROV_MEASURED) return;
    r->count++;
    r->value = value;
    r->quality = q;
}

#define CHECK(expr) do { if (!(expr)) { \
    fprintf(stderr, "capability line %d: %s\n", __LINE__, #expr); goto done; \
} } while (0)

int main(void)
{
    idcell_node_cfg_t cfg = { .vendor = "Demo", .model = "Thermometer",
        .max_perm = IDCELL_PERM_P1, .proficiency = 2, .announce_ms = 200 };
    idcell_capability_t cap = { .index = 2, .label = "water.temperature",
        .kind = IDCELL_KIND_STATE, .dir = IDCELL_DIR_R, .perm = IDCELL_PERM_P1,
        .qty = IDCELL_QTY_TEMPERATURE, .unit = "Cel", .dtype = IDCELL_DTYPE_F64,
        .accept_count = 1, .accept_units = {"Cel"}, .conv_class = IDCELL_CONV_T1,
        .range = {-20, 100}, .precision = 0.1, .min_sync_ms = 20, .stale_ms = 500,
        .trigger = IDCELL_TRIG_LEVEL, .provenance = IDCELL_PROV_MEASURED };
    idcell_requirement_t req = { .index = 2, .label = "water.temperature",
        .qty = IDCELL_QTY_TEMPERATURE, .unit = "Cel", .kind = IDCELL_KIND_STATE,
        .perm = IDCELL_PERM_P1, .accept_count = 1, .accept_units = {"Cel"},
        .want_ms = 100, .stale_ms = 500 };
    idcell_loopback_t *link = idcell_loopback_new();
    idcell_transport_t a, b;
    idcell_node_t *provider = NULL, *client = NULL;
    idcell_contract_t contract;
    receiver_t rx = {0};
    sample_t sample = {25.0, 1500000, IDCELL_QUALITY_GOOD};
    double cached = -1;
    int result = 1;
    CHECK(link);
    idcell_loopback_endpoints(link, &a, &b);
    memset(cfg.cred, 0x5A, sizeof(cfg.cred)); /* 仅用于回环演示 */
    idcell_did_generate(1, &cfg.did);
    rx.provider = cfg.did;
    provider = idcell_node_new(&cfg);
    idcell_did_generate(2, &cfg.did);
    strcpy(cfg.model, "Reader");
    client = idcell_node_new(&cfg);
    CHECK(provider && client);
    CHECK(idcell_node_set_transport(provider, &a) == IDCELL_OK);
    CHECK(idcell_node_set_transport(client, &b) == IDCELL_OK);

    /* 注册只声明能力，无需先注册设备类型。 */
    idcell_type_list_add(cap.accept_types, &cap.accept_type_count, IDCELL_DTYPE_F64, 0);
    idcell_type_list_add(req.accept_types, &req.accept_type_count, IDCELL_DTYPE_F64, 0);
    uint32_t version = idcell_node_desc_version(provider);
    cap.index = IDCELL_SVC_CLOCK_INDEX;
    CHECK(idcell_node_register_capability(provider, &cap) == IDCELL_E_RANGE);
    cap.index = 2;
    CHECK(idcell_node_register_capability(provider, &cap) == IDCELL_OK);
    CHECK(idcell_node_register_capability(provider, &cap) == IDCELL_E_IDCONFLICT);
    CHECK(idcell_node_desc_version(provider) == version + 1);
    CHECK(idcell_node_register_requirement(client, &req) == IDCELL_OK);
    idcell_node_set_data_sink(client, receive, &rx);

    for (uint32_t now = 0; now <= 2100; now += 10) {
        if (now == 1200) {
            CHECK(idcell_node_peer_cap_count(client, &rx.provider) == 1);
            CHECK(idcell_node_get_contract(client, &rx.provider, &contract) == IDCELL_OK);
            CHECK(contract.pt_count == 1 && contract.pt[0].index == 2 && !contract.pt[0].sub);
            CHECK(contract.pt[0].t_pub_ms == 100 && !strcmp(contract.pt[0].unit, "Cel"));
            puts("registered: 2/0 Cel, bound at 100 ms");
            /* 尚无缓存时发起 READ。取值源未接入，不能得到虚构的零值。 */
            CHECK(idcell_node_read(client, &rx.provider, 2, 0, &cached) == IDCELL_E_NODEV);
        }
        if (now == 1500) {
            CHECK(rx.count == 0);
            idcell_node_set_value_source(provider, measure, &sample);
            idcell_node_set_quality_source(provider, quality, &sample);
        }
        if (now == 1800) {
            CHECK(rx.count == 1 && rx.value == 25.0 && rx.quality == IDCELL_QUALITY_GOOD);
            CHECK(idcell_node_read(client, &rx.provider, 2, 0, &cached) == IDCELL_OK && cached == 25.0);
            puts("provided: 25.0 Cel GOOD");
            sample = (sample_t){25.5, 1800000, IDCELL_QUALITY_UNCERTAIN};
        }
        CHECK(idcell_node_poll(provider, now) == IDCELL_OK);
        CHECK(idcell_node_poll(client, now) == IDCELL_OK);
    }
    CHECK(rx.count == 2 && rx.value == 25.5 && rx.quality == IDCELL_QUALITY_UNCERTAIN);
    CHECK(rx.sample_time == 1800000);
    CHECK(idcell_node_read(client, &rx.provider, 2, 0, &cached) == IDCELL_E_NODEV);
    puts("provided: 25.5 Cel UNCERTAIN");
    result = 0;
done:
    if (client) idcell_node_free(client);
    if (provider) idcell_node_free(provider);
    idcell_loopback_free(link);
    return result;
}
