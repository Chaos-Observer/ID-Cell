/* 双节点回环。提供方执行写入，需求方在回调中获知最终结果。 */
#include "idcell.h"
#include "idcell_transport.h"
#include <stdio.h>
#include <string.h>

typedef struct {
    double value;
    uint32_t now, updated;
    int applied, replies, error;
    int range_reported;
} demo_t;

static int get_value(void *ctx, uint16_t index, uint8_t sub, double *value,
                     uint64_t *ts_us, idcell_prov_t *prov)
{
    demo_t *demo = ctx;
    if (index != 7 || sub != 0) return IDCELL_E_NODEV;
    *value = demo->value;
    *ts_us = (uint64_t)demo->updated * 1000;
    *prov = IDCELL_PROV_MEASURED;
    return IDCELL_OK;
}

static int set_value(void *ctx, uint16_t index, uint8_t sub, double value,
                     const char *intent, uint32_t owner)
{
    demo_t *demo = ctx;
    if (index != 7 || sub != 0) return IDCELL_E_NODEV;
    if (!intent || !*intent || !owner) return IDCELL_E_PERM;
    demo->value = value;
    demo->updated = demo->now;
    demo->applied++;
    return IDCELL_OK;
}

static void on_result(void *ctx, const idcell_did_t *peer, uint16_t index, uint8_t sub,
                      const idcell_write_result_t *r)
{
    demo_t *demo = ctx;
    (void)peer;
    if (index != 7 || sub != 0) return;
    demo->replies++;
    demo->error = r->err;
    demo->range_reported = r->has_range && r->range_lo == 0 && r->range_hi == 100 && r->value == 150;
    printf("7/0 requested=%.0f result=%s applied=%.0f\n",
           r->value, idcell_err_name((idcell_err_t)r->err), demo->value);
}

#define CHECK(expr) do { if (!(expr)) { \
    fprintf(stderr, "capability-write line %d: %s\n", __LINE__, #expr); goto done; \
} } while (0)

int main(void)
{
    idcell_node_cfg_t cfg = { .vendor = "Demo", .model = "Setpoint",
        .max_perm = IDCELL_PERM_P2, .proficiency = 2, .announce_ms = 200 };
    idcell_capability_t cap = { .index = 7, .label = "setpoint", .kind = IDCELL_KIND_STATE,
        .dir = IDCELL_DIR_RW, .invertible = 1, .fail_action = IDCELL_FAIL_OFF, .perm = IDCELL_PERM_P2, .qty = IDCELL_QTY_TEMPERATURE,
        .unit = "Cel", .accept_count = 1, .accept_units = {"Cel"}, .conv_class = IDCELL_CONV_T1,
        .dtype = IDCELL_DTYPE_F64, .range = {0, 100}, .precision = 1,
        .min_sync_ms = 50, .stale_ms = 2000 };
    idcell_requirement_t req = { .index = 7, .label = "setpoint", .kind = IDCELL_KIND_STATE,
        .perm = IDCELL_PERM_P2, .qty = IDCELL_QTY_TEMPERATURE, .unit = "Cel",
        .accept_count = 1, .accept_units = {"Cel"}, .want_ms = 100, .stale_ms = 2000 };
    idcell_loopback_t *link = idcell_loopback_new();
    idcell_transport_t a, b;
    idcell_node_t *provider = NULL, *client = NULL;
    demo_t demo = {0};
    uint32_t token = 0;
    int result = 1;
    CHECK(link);
    idcell_loopback_endpoints(link, &a, &b);
    memset(cfg.cred, 0x5A, sizeof(cfg.cred)); /* 仅用于回环演示 */
    idcell_did_generate(1, &cfg.did);
    idcell_did_t peer = cfg.did;
    provider = idcell_node_new(&cfg);
    idcell_did_generate(2, &cfg.did);
    strcpy(cfg.model, "Writer");
    client = idcell_node_new(&cfg);
    CHECK(provider && client);
    CHECK(idcell_node_set_transport(provider, &a) == IDCELL_OK);
    CHECK(idcell_node_set_transport(client, &b) == IDCELL_OK);
    idcell_type_list_add(cap.accept_types, &cap.accept_type_count, IDCELL_DTYPE_F64, 0);
    idcell_type_list_add(req.accept_types, &req.accept_type_count, IDCELL_DTYPE_F64, 0);
    idcell_capability_t invalid = cap;
    invalid.invertible = 0;
    CHECK(idcell_node_register_capability(provider, &invalid) == IDCELL_E_UNSAFE);
    invalid = cap;
    invalid.fail_action = (idcell_fail_t)255;
    CHECK(idcell_node_register_capability(provider, &invalid) == IDCELL_E_UNSAFE);
    CHECK(idcell_node_register_capability(provider, &cap) == IDCELL_OK);
    CHECK(idcell_node_register_requirement(client, &req) == IDCELL_OK);
    idcell_node_set_value_source(provider, get_value, &demo);
    idcell_node_set_write_result_sink(client, on_result, &demo);

    for (uint32_t now = 0; now <= 2100; now += 10) {
        demo.now = now;
        if (now == 1200) {
            CHECK(idcell_node_owner_token(client, &peer, &token) == IDCELL_OK);
            /* 本地预检通过，但此时提供方尚未接入设备写回调。 */
            CHECK(idcell_node_write(client, 7, 0, 30, token, "set setpoint") == IDCELL_OK);
            CHECK(demo.replies == 0);
        }
        if (now == 1500) {
            CHECK(demo.replies == 1 && demo.error == IDCELL_E_NODEV && !demo.applied);
            idcell_node_set_setter(provider, set_value, &demo);
            CHECK(idcell_node_write(client, 7, 0, 50, token, "set setpoint") == IDCELL_OK);
        }
        if (now == 1800) {
            CHECK(demo.replies == 2 && demo.error == IDCELL_OK && demo.value == 50);
            CHECK(idcell_node_write(client, 7, 0, 150, token, "test range") == IDCELL_OK);
        }
        CHECK(idcell_node_poll(provider, now) == IDCELL_OK);
        CHECK(idcell_node_poll(client, now) == IDCELL_OK);
    }
    CHECK(demo.replies == 3 && demo.error == IDCELL_E_RANGE && demo.range_reported);
    CHECK(demo.applied == 1 && demo.value == 50);
    double actual = 0;
    CHECK(idcell_node_read(client, &peer, 7, 0, &actual) == IDCELL_OK && actual == 50);
    result = 0;
done:
    if (client) idcell_node_free(client);
    if (provider) idcell_node_free(provider);
    idcell_loopback_free(link);
    return result;
}
