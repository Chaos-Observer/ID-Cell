/* FR-039 互通测试。预置与 Rust 场景相同的绑定，仅通过标准输入输出传递完整帧。 */
#include "idcell_internal.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(expr) do { if (!(expr)) { \
    fprintf(stderr, "command_peer:%d %s\n", __LINE__, #expr); return 1; \
} } while (0)

static uint8_t input[IDCELL_MAX_FRAME];
static size_t input_len;
static unsigned starts, accepted, done;
static uint64_t current_id;
static int failed;

static int transmit(void *ctx, const uint8_t *buf, size_t len)
{
    (void)ctx;
    if (len < IDCELL_HDR_LEN) return -1;
    if (buf[5] != IDCELL_FT_CMD && buf[5] != IDCELL_FT_ACK &&
        buf[5] != IDCELL_FT_DONE && buf[5] != IDCELL_FT_ERROR) return 0;
    for (size_t i = 0; i < len; ++i) printf("%02x", buf[i]);
    puts("");
    return 0;
}

static int receive(void *ctx, uint8_t *buf, size_t cap, uint32_t timeout)
{
    (void)ctx; (void)timeout;
    size_t n = input_len;
    if (n > cap) return -1;
    memcpy(buf, input, n);
    input_len = 0;
    return (int)n;
}

static int read_frame(void)
{
    char line[IDCELL_MAX_FRAME * 2 + 4];
    if (!fgets(line, sizeof(line), stdin)) return 0;
    size_t len = strcspn(line, "\r\n");
    if (!len || len % 2 || len / 2 > sizeof(input)) return 0;
    input_len = len / 2;
    for (size_t i = 0; i < input_len; i++) {
        unsigned value;
        if (sscanf(line + 2*i, "%2x", &value) != 1) return 0;
        input[i] = (uint8_t)value;
    }
    return 1;
}

static int execute(void *ctx, uint16_t index, uint8_t sub, uint64_t id, double arg,
                   const char *intent, int first, uint32_t elapsed, char *reason, size_t size)
{
    (void)ctx;
    if (first) ++starts;
    if (index != 9 || sub || id != current_id || arg != 25.5 || strcmp(intent, "run")) failed = 1;
    if (elapsed < 100) return IDCELL_CMD_PENDING;
    if (starts == 2) {
        snprintf(reason, size, "motor blocked");
        return IDCELL_E_UNSAFE;
    }
    return IDCELL_OK;
}

static void result(void *ctx, const idcell_did_t *peer, uint16_t index, uint8_t sub, uint64_t id,
                   idcell_command_phase_t phase, idcell_err_t code, const char *reason)
{
    (void)ctx;
    if (peer->b[7] != 0x91 || index != 9 || sub || id != current_id ||
        code != IDCELL_OK || reason) failed = 1;
    if (phase == IDCELL_CMD_ACCEPTED) ++accepted;
    else if (phase == IDCELL_CMD_DONE && accepted == 1) ++done;
    else failed = 1;
}

int main(int argc, char **argv)
{
    CHECK(argc == 6);
    setvbuf(stdout, NULL, _IONBF, 0);
    int provider = strcmp(argv[1], "provider") == 0;
    idcell_node_cfg_t cfg = { .max_perm = IDCELL_PERM_P2, .proficiency = 2,
        .vendor = "Demo", .model = "WireTest", .lease_ttl_ms = 3000 };
    memset(cfg.cred, 0x5a, sizeof(cfg.cred));
    cfg.did.b[7] = provider ? 0x91 : 0x92;
    idcell_did_t other = {{0}};
    other.b[7] = provider ? 0x92 : 0x91;
    idcell_node_t *n = idcell_node_new(&cfg);
    idcell_link_profile_t profile = {IDCELL_MEDIA_LOOPBACK, IDCELL_TOPO_P2P, 1, 0, 0};
    idcell_transport_t tr = { .ctx = n, .send = transmit, .recv = receive, .profile = &profile };
    CHECK(n && idcell_node_set_transport(n, &tr) == IDCELL_OK);
    idcell_peer_t *p = peer_get_or_add(n, &other);
    CHECK(p);
    p->role = provider ? 1 : 2;
    p->stage = p->peer_stage = IDCELL_STAGE_RUNNING;
    p->has_contract = 1;
    p->contract = (idcell_contract_t){
        .binding_id = (uint32_t)strtoul(argv[2], NULL, 10), .peer = other,
        .session_id = strtoull(argv[3], NULL, 10), .grant_epoch = strtoull(argv[4], NULL, 10),
        .owner_token = (uint32_t)strtoul(argv[5], NULL, 10),
        .authority_id = 0x91, .authority_epoch = 1, .member_epoch = 1,
        .lease_ttl_ms = 3000, .arb_domain = 1, .perm = IDCELL_PERM_P2, .pt_count = 1,
        .pt = {{ .index = 9, .perm = IDCELL_PERM_P2, .dtype = IDCELL_DTYPE_F64, .schema_ref = 1 }}
    };
    p->owner_token = p->contract.owner_token;
    p->lease_deadline_ms = 3000;
    p->active_key.valid = 1;
    p->active_key.session_id = p->contract.session_id;
    memset(p->active_key.key, 0x5a, sizeof(p->active_key.key)); /* 仅用于本地验证 */
    if (provider) {
        n->grants[0] = (idcell_active_grant_t){
            .used = 1, .arb_domain = 1, .owner = other, .owner_token = p->owner_token,
            .session_id = p->contract.session_id, .grant_epoch = p->contract.grant_epoch,
            .authority_id = 0x91, .authority_epoch = 1, .member_epoch = 1, .deadline_ms = 3000
        };
        n->cap_count = 1;
        n->caps[0].index = 9;
        n->caps[0].kind = IDCELL_KIND_COMMAND;
        n->caps[0].dir = IDCELL_DIR_W;
        n->caps[0].perm = IDCELL_PERM_P2;
        n->caps[0].range[1] = 100;
        idcell_node_set_command_handler(n, execute, NULL);
        for (unsigned i = 0; i < 3; i++) {
            current_id = UINT64_C(0x800000010000002a) + ((uint64_t)i << 32);
            CHECK(read_frame());
            CHECK(idcell_node_poll(n, 100 + i*200) == IDCELL_OK);
            CHECK(idcell_node_poll(n, 200 + i*200) == IDCELL_OK);
            CHECK(!failed && starts == (i < 2 ? i + 1 : 2));
        }
    } else {
        current_id = UINT64_C(0xffffffffffffffff);
        idcell_write_options_t opt = { .command_id = current_id, .valid_for_ms = 1000 };
        idcell_node_set_command_result_sink(n, result, NULL);
        CHECK(idcell_node_command(n, 9, 0, 25.5, p->owner_token, "run", &opt) == IDCELL_OK);
        CHECK(read_frame() && idcell_node_poll(n, 100) == IDCELL_OK);
        CHECK(accepted == 1 && !done && !failed);
        CHECK(read_frame() && idcell_node_poll(n, 300) == IDCELL_OK);
        CHECK(accepted == 1 && done == 1 && !failed);
    }
    idcell_node_free(n);
    return 0;
}
