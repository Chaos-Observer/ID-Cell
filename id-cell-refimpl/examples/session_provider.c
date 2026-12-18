/* 本机管道示例。每行十六进制字节对应一帧，空行推进虚拟时钟。 */
#include "idcell.h"
#include <stdio.h>
#include <string.h>

typedef struct {
    uint8_t input[IDCELL_MAX_FRAME];
    size_t size;
    uint32_t now;
    double setpoint;
    unsigned writes, starts;
} device_t;

static int transmit(void *ctx, const uint8_t *buf, size_t len)
{
    (void)ctx;
    for (size_t i = 0; i < len; i++) printf("%02x", buf[i]);
    return puts("") < 0 ? -1 : 0;
}

static int receive(void *ctx, uint8_t *buf, size_t cap, uint32_t timeout)
{
    device_t *d = ctx;
    (void)timeout;
    if (d->size > cap) return -1;
    int n = (int)d->size;
    memcpy(buf, d->input, d->size);
    d->size = 0;
    return n;
}

static int sample(void *ctx, uint16_t index, uint8_t sub, double *v,
                  uint64_t *ts, idcell_prov_t *prov)
{
    device_t *d = ctx;
    if (index != 7 || sub) return IDCELL_E_NODEV;
    *v = d->setpoint;
    *ts = (uint64_t)d->now * 1000;
    *prov = IDCELL_PROV_MEASURED;
    return IDCELL_OK;
}

static int apply(void *ctx, uint16_t index, uint8_t sub, double v,
                 const char *intent, uint32_t token)
{
    device_t *d = ctx;
    if (index != 7 || sub || !token || !*intent) return IDCELL_E_PERM;
    d->setpoint = v;
    d->writes++;
    return IDCELL_OK;
}

/* 恢复指定设定值。首次轮询启动，100 ms 后完成。 */
static int restore(void *ctx, uint16_t index, uint8_t sub, uint64_t id, double arg,
                   const char *intent, int first, uint32_t elapsed, char *reason, size_t cap)
{
    device_t *d = ctx;
    (void)reason; (void)cap;
    if (index != 9 || sub || !id || strcmp(intent, "restore")) return IDCELL_E_PERM;
    if (first) d->starts++;
    if (elapsed < 100) return IDCELL_CMD_PENDING;
    d->setpoint = arg;
    return IDCELL_OK;
}

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "session_provider:%d %s\n", __LINE__, #x); \
    idcell_node_free(node); return 1; } } while (0)

int main(void)
{
    device_t d = { .setpoint = 25 };
    idcell_link_profile_t link = {IDCELL_MEDIA_LOOPBACK, IDCELL_TOPO_P2P, 1, 0, 0};
    idcell_transport_t tr = { .ctx = &d, .send = transmit, .recv = receive, .profile = &link };
    idcell_node_cfg_t cfg = { .vendor = "Demo", .model = "Thermostat",
        .max_perm = IDCELL_PERM_P2, .proficiency = 2 };
    idcell_did_generate(7, &cfg.did);
    memset(cfg.cred, 0x5a, sizeof(cfg.cred)); /* 演示用预共享凭证 */
    idcell_node_t *node = idcell_node_new(&cfg);
    CHECK(node && idcell_node_set_transport(node, &tr) == IDCELL_OK);
    idcell_capability_t point = { .index = 7, .label = "setpoint", .purpose = "setpoint", .kind = IDCELL_KIND_STATE,
        .dir = IDCELL_DIR_RW, .perm = IDCELL_PERM_P2, .qty = IDCELL_QTY_TEMPERATURE,
        .unit = "Cel", .accept_count = 1, .accept_units = {"Cel"}, .conv_class = IDCELL_CONV_T1,
        .dtype = IDCELL_DTYPE_F64, .range = {0, 100}, .precision = 0.1,
        .invertible = 1, .fail_action = IDCELL_FAIL_OFF, .min_sync_ms = 20, .stale_ms = 2000 };
    idcell_type_list_add(point.accept_types, &point.accept_type_count, IDCELL_DTYPE_F64, 0);
    CHECK(idcell_node_register_capability(node, &point) == IDCELL_OK);
    point.index = 9;
    strcpy(point.label, "restore");
    strcpy(point.purpose, "restore");
    point.kind = IDCELL_KIND_COMMAND;
    point.dir = IDCELL_DIR_W;
    CHECK(idcell_node_register_capability(node, &point) == IDCELL_OK);
    idcell_node_set_value_source(node, sample, &d);
    idcell_node_set_setter(node, apply, &d);
    idcell_node_set_command_handler(node, restore, &d);

    char line[IDCELL_MAX_FRAME * 2 + 4];
    while (fgets(line, sizeof(line), stdin)) {
        size_t n = strcspn(line, "\r\n");
        CHECK(n % 2 == 0 && n / 2 <= sizeof(d.input));
        d.size = n / 2;
        for (size_t i = 0; i < d.size; i++) {
            unsigned byte;
            CHECK(sscanf(line + i*2, "%2x", &byte) == 1);
            d.input[i] = (uint8_t)byte;
        }
        d.now += 10;
        CHECK(idcell_node_poll(node, d.now) == IDCELL_OK);
        puts(".");
        fflush(stdout);
    }
    CHECK(d.writes == 1 && d.starts == 1 && d.setpoint == 25);
    idcell_node_free(node);
    return 0;
}
