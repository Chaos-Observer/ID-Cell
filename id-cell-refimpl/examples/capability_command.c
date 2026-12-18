/* FR-019 / FR-039。一个契约同时绑定状态和命令。用虚拟时钟驱动真实 C 回环。 */
#include "idcell.h"
#include "idcell_transport.h"
#include <stdio.h>
#include <string.h>

typedef struct {
    uint32_t now, accepted_at, elapsed;
    unsigned starts, acks, done, rejected, samples;
    uint64_t id;
    idcell_err_t result;
    char reason[64];
} demo_t;

static int sample(void *ud, uint16_t index, uint8_t sub, double *value,
                  uint64_t *ts_us, idcell_prov_t *prov)
{
    demo_t *d = ud;
    if (index != 8 || sub) return IDCELL_E_NODEV;
    ++d->samples;
    *value = 25;
    *ts_us = (uint64_t)d->now * 1000;
    *prov = IDCELL_PROV_MEASURED;
    return IDCELL_OK;
}

/* 真实设备只在 first 时发起一次动作，之后查询驱动完成状态，不阻塞 poll。 */
static int execute(void *ud, uint16_t index, uint8_t sub, uint64_t id, double arg,
                   const char *intent, int first, uint32_t elapsed, char *reason, size_t cap)
{
    demo_t *d = ud;
    if (index != 9 || sub || !id || !*intent) return IDCELL_E_NODEV;
    if (first) ++d->starts;
    if (elapsed < 500) return IDCELL_CMD_PENDING;
    if (arg == 0) {
        snprintf(reason, cap, "motor blocked");
        return IDCELL_E_UNSAFE;
    }
    return IDCELL_OK;
}

static void receive(void *ud, const idcell_did_t *peer, uint16_t index, uint8_t sub,
                    uint64_t id, idcell_command_phase_t phase, idcell_err_t result,
                    const char *reason)
{
    demo_t *d = ud;
    (void)peer;
    if (index != 9 || sub) return;
    d->id = id;
    d->result = result;
    snprintf(d->reason, sizeof(d->reason), "%s", reason ? reason : "");
    if (phase == IDCELL_CMD_ACCEPTED) {
        ++d->acks;
        d->accepted_at = d->now;
    } else if (phase == IDCELL_CMD_DONE) {
        ++d->done;
        d->elapsed = d->now - d->accepted_at;
    } else if (phase == IDCELL_CMD_REJECTED) ++d->rejected;
    printf("%u ms #%llu %s %s %s\n", d->now, (unsigned long long)id,
           phase == IDCELL_CMD_ACCEPTED ? "ACK" : phase == IDCELL_CMD_DONE ? "DONE" :
           phase == IDCELL_CMD_REJECTED ? "REJECT" : "TIMEOUT", idcell_err_name(result), d->reason);
}

#define CHECK(expr) do { if (!(expr)) { \
    fprintf(stderr, "capability-command line %d: %s\n", __LINE__, #expr); goto done; \
} } while (0)

int main(void)
{
    idcell_node_cfg_t cfg = { .vendor = "Demo", .model = "Motor", .max_perm = IDCELL_PERM_P2,
        .proficiency = 2, .announce_ms = 200 };
    idcell_capability_t point = { .index = 8, .label = "speed", .kind = IDCELL_KIND_STATE,
        .dir = IDCELL_DIR_R, .perm = IDCELL_PERM_P2, .qty = IDCELL_QTY_RATIO,
        .unit = "%", .accept_count = 1, .accept_units = {"%"}, .conv_class = IDCELL_CONV_T1,
        .dtype = IDCELL_DTYPE_F64, .range = {0, 100}, .precision = 1,
        .min_sync_ms = 20, .stale_ms = 2000 };
    idcell_requirement_t req = { .index = 8, .label = "speed", .kind = IDCELL_KIND_STATE,
        .perm = IDCELL_PERM_P2, .qty = IDCELL_QTY_RATIO, .unit = "%",
        .accept_count = 1, .accept_units = {"%"}, .want_ms = 100, .stale_ms = 2000 };
    idcell_loopback_t *link = idcell_loopback_new();
    idcell_transport_t a, b;
    idcell_node_t *motor = NULL, *client = NULL;
    demo_t d = {0};
    idcell_contract_t contract;
    idcell_write_options_t opt = { .command_id = 101, .valid_for_ms = 1000 };
    uint32_t token = 0;
    unsigned before = 0;
    int status = 1;

    CHECK(link);
    idcell_loopback_endpoints(link, &a, &b);
    memset(cfg.cred, 0x5A, sizeof(cfg.cred)); /* 仅用于回环演示 */
    idcell_did_generate(1, &cfg.did);
    idcell_did_t peer = cfg.did;
    motor = idcell_node_new(&cfg);
    idcell_did_generate(2, &cfg.did);
    strcpy(cfg.model, "Controller");
    client = idcell_node_new(&cfg);
    CHECK(motor && client);
    CHECK(idcell_node_set_transport(motor, &a) == IDCELL_OK);
    CHECK(idcell_node_set_transport(client, &b) == IDCELL_OK);
    /* 百分比使用演示专用扩展 schema，双方显式注册相同的布局。 */
    const idcell_schema_def_t percent = {
        .schema_id = 0x44454D0000000001ULL, .field_count = 1,
        .fields = {{ .name = "value", .value_type = "f64", .unit = "%", .critical = 1, .required = 1 }}
    };
    CHECK(idcell_node_register_schema(motor, &percent) == IDCELL_OK);
    CHECK(idcell_node_register_schema(client, &percent) == IDCELL_OK);
    point.schema_count = req.schema_count = 1;
    point.schema_set[0] = req.schema_set[0] = percent.schema_id;
    idcell_type_list_add(point.accept_types, &point.accept_type_count, IDCELL_DTYPE_F64, 0);
    idcell_type_list_add(req.accept_types, &req.accept_type_count, IDCELL_DTYPE_F64, 0);
    CHECK(idcell_node_register_capability(motor, &point) == IDCELL_OK);
    CHECK(idcell_node_register_requirement(client, &req) == IDCELL_OK);
    point.index = req.index = 9;
    strcpy(point.label, "run");
    strcpy(req.label, "run");
    point.kind = req.kind = IDCELL_KIND_COMMAND;
    point.dir = IDCELL_DIR_W;
    point.invertible = 1;
    point.fail_action = IDCELL_FAIL_OFF;
    req.want_ms = 200;
    CHECK(idcell_node_register_capability(motor, &point) == IDCELL_OK);
    CHECK(idcell_node_register_requirement(client, &req) == IDCELL_OK);
    idcell_node_set_value_source(motor, sample, &d);
    idcell_node_set_command_handler(motor, execute, &d);
    idcell_node_set_command_result_sink(client, receive, &d);

    for (d.now = 0; d.now <= 3100; d.now += 10) {
        if (d.now == 1200) {
            CHECK(idcell_node_get_contract(client, &peer, &contract) == IDCELL_OK);
            CHECK(contract.pt_count == 2);
            for (int k = 0; k < 2; ++k) {
                CHECK(contract.pt[k].index == 8 + k);
                CHECK(contract.pt[k].t_pub_ms == (k == 0 ? 100 : 200));
            }
            CHECK(idcell_node_owner_token(client, &peer, &token) == IDCELL_OK);
            CHECK(idcell_node_command(client, 8, 0, 1, token, "run", &opt) == IDCELL_E_PERM);
            CHECK(idcell_node_write(client, 9, 0, 1, token, "run") == IDCELL_E_PERM);
            CHECK(idcell_node_command(client, 9, 0, 1, token, "run", &opt) == IDCELL_OK);
            before = d.samples;
        }
        if (d.now == 1400) {
            CHECK(d.acks == 1 && !d.done && d.id == 101 && d.starts == 1);
            CHECK(idcell_node_command(client, 9, 0, 1, token, "run", &opt) == IDCELL_E_STATE);
        }
        if (d.now == 1800) {
            CHECK(d.done == 1 && d.result == IDCELL_OK && d.elapsed == 500);
            CHECK(d.samples >= before + 4);
            ++opt.command_id;
            CHECK(idcell_node_command(client, 9, 0, 0, token, "stop", &opt) == IDCELL_OK);
        }
        if (d.now == 2400) {
            CHECK(d.acks == 2 && d.done == 2 && d.id == 102 && d.elapsed == 500);
            CHECK(d.result == IDCELL_E_UNSAFE && strcmp(d.reason, "motor blocked") == 0);
            /* 同一幂等键、相同参数，回放原失败结果。 */
            CHECK(idcell_node_command(client, 9, 0, 0, token, "stop", &opt) == IDCELL_OK);
        }
        if (d.now == 2600) {
            CHECK(d.done == 3 && d.starts == 2 && d.result == IDCELL_E_UNSAFE);
            CHECK(strcmp(d.reason, "motor blocked") == 0);
            CHECK(idcell_node_command(client, 9, 0, 1, token, "run", &opt) == IDCELL_OK);
        }
        if (d.now == 2800) {
            CHECK(d.rejected == 1 && d.result == IDCELL_E_IDCONFLICT);
            ++opt.command_id;
            opt.valid_for_ms = 100;
            CHECK(idcell_node_command(client, 9, 0, 1, token, "run", &opt) == IDCELL_OK);
        }
        CHECK(idcell_node_poll(motor, d.now) == IDCELL_OK);
        CHECK(idcell_node_poll(client, d.now) == IDCELL_OK);
    }
    CHECK(d.starts == 3 && d.acks == 3 && d.done == 4 && d.id == 103);
    CHECK(d.result == IDCELL_E_LEASE && d.reason[0] && d.elapsed == 100);
    status = 0;
done:
    if (client) idcell_node_free(client);
    if (motor) idcell_node_free(motor);
    idcell_loopback_free(link);
    return status;
}
