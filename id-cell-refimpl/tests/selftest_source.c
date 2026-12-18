/* Standalone boundary checks and replay of the Rust scenario runner's observations. */
#include "idcell_source.h"

#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

#define CHECK(expr) do { if (!(expr)) { \
    fprintf(stderr, "source line %d: %s\n", __LINE__, #expr); return 1; \
} } while (0)

static idcell_source_config_t config(void)
{
    idcell_source_config_t c = {0};
    c.index = 2;
    c.count = 2;
    c.peers[0].peer.b[7] = 1;
    c.peers[1].peer.b[7] = 2;
    c.peers[0].stale_ms = c.peers[1].stale_ms = 300;
    return c;
}

static int feed(idcell_source_t *s, uint32_t now, int peer, double value,
                int quality, uint32_t period)
{
    idcell_contract_point_t point = {0};
    point.index = s->config.index;
    point.sub = s->config.sub;
    point.t_pub_ms = period;
    return idcell_source_sample(s, now, &s->config.peers[peer].peer, &point,
                                value, (idcell_quality_t)quality);
}

static int boundaries(void)
{
    idcell_source_t s = {0};
    idcell_source_config_t c = config();
    idcell_contract_point_t point = {0};
    idcell_did_t unknown = {{0}};
    CHECK(idcell_source_poll(&s, 0) == IDCELL_E_STATE);
    c.peers[1].peer = c.peers[0].peer;
    CHECK(idcell_source_init(&s, &c) == IDCELL_E_DUPLICATE);
    c = config();
    c.max_output_rate = NAN;
    CHECK(idcell_source_init(&s, &c) == IDCELL_E_RANGE);
    c = config();
    c.max_return_delta = -1;
    CHECK(idcell_source_init(&s, &c) == IDCELL_E_RANGE);
    c = config();
    c.peers[0].stale_ms = 0;
    CHECK(idcell_source_init(&s, &c) == IDCELL_E_RANGE);

    c = config();
    c.max_output_rate = 10;
    CHECK(idcell_source_init(&s, &c) == IDCELL_OK);
    CHECK(s.selected == -1 && s.quality == IDCELL_QUALITY_BAD);
    CHECK(feed(&s, 0, 0, 42, IDCELL_QUALITY_GOOD, 0) == IDCELL_E_RANGE);
    point.index = c.index;
    point.t_pub_ms = 100;
    CHECK(idcell_source_sample(&s, 0, &unknown, &point, 7, 0) == IDCELL_E_NOMATCH);
    point.sub = 1;
    CHECK(idcell_source_sample(&s, 0, &c.peers[0].peer, &point, 7, 0) == IDCELL_E_NOMATCH);

    uint32_t t = UINT32_MAX - 150;
    CHECK(feed(&s, t, 0, 42, 0, 100) == IDCELL_OK);
    CHECK(feed(&s, t + 200, 1, 36, 0, 80) == IDCELL_OK);
    CHECK(idcell_source_poll(&s, t + 300) == IDCELL_OK && s.selected == 0);
    CHECK(idcell_source_poll(&s, t + 301) == IDCELL_OK && s.selected == 1);
    CHECK(fabs(s.value - 41.2) < 1e-9);
    CHECK(idcell_source_poll(&s, t + 350) == IDCELL_OK && s.value == 41.2);
    CHECK(feed(&s, t + 351, 1, 36, 0, 80) == IDCELL_OK && fabs(s.value - 40.7) < 1e-9);
    CHECK(idcell_source_poll(&s, t + 652) == IDCELL_OK && s.quality == IDCELL_QUALITY_BAD);
    CHECK(feed(&s, t + 653, 1, 12, 0, 100) == IDCELL_OK && s.value == 12);
    CHECK(feed(&s, t + 753, 1, 12, 0, 100) == IDCELL_OK);
    CHECK(feed(&s, t + 763, 1, 30, 0, 100) == IDCELL_OK && fabs(s.value - 12.1) < 1e-9);
    CHECK(feed(&s, t + 764, 1, NAN, 0, 100) == IDCELL_OK && s.selected == -1);
    CHECK(feed(&s, t + 765, 0, 45, IDCELL_QUALITY_UNCERTAIN, 100) == IDCELL_OK && s.selected == -1);
    CHECK(feed(&s, t + 770, 0, 45, 0, 100) == IDCELL_OK);
    CHECK(feed(&s, t + 1071, 1, 20, 0, 100) == IDCELL_OK && s.value == 20);

    c.recover_ms = 100;
    c.limit_return = 1;
    CHECK(idcell_source_init(&s, &c) == IDCELL_OK);
    CHECK(feed(&s, t, 1, 36, 0, 100) == IDCELL_OK);
    CHECK(feed(&s, t + 10, 0, 36, 0, 100) == IDCELL_OK);
    CHECK(feed(&s, t + 80, 0, 37, 0, 100) == IDCELL_OK);
    CHECK(feed(&s, t + 90, 1, 37, 0, 100) == IDCELL_OK && s.selected == 1);
    CHECK(idcell_source_poll(&s, t + 190) == IDCELL_OK && s.selected == 1);
    CHECK(feed(&s, t + 190, 0, 37, 0, 100) == IDCELL_OK && s.selected == 0);
    CHECK(feed(&s, t + 200, 0, 37, IDCELL_QUALITY_BAD, 100) == IDCELL_OK && s.selected == 1);
    CHECK(feed(&s, t + 210, 0, 50, 0, 100) == IDCELL_OK && s.selected == 1);
    CHECK(idcell_source_invalidate(&s, t + 220, &c.peers[1].peer) == IDCELL_OK);
    CHECK(s.selected == 0 && s.quality == IDCELL_QUALITY_GOOD);
    c = config();
    c.limit_input = 1;
    idcell_source_installation_t items[] = {
        {c.peers[1], "room", "Cel", IDCELL_QTY_TEMPERATURE, 2, 0},
        {c.peers[0], "pack", "Cel", IDCELL_QTY_TEMPERATURE, 2, 0},
        {c.peers[1], "pack", "Cel", IDCELL_QTY_TEMPERATURE, 2, 0}
    };
    CHECK(idcell_source_candidates(&c, "pack", IDCELL_QTY_TEMPERATURE, "Cel", items, 3) == IDCELL_OK);
    CHECK(c.count == 2 && c.peers[0].peer.b[7] == 1);
    CHECK(idcell_source_candidates(&c, "absent", IDCELL_QTY_TEMPERATURE, "Cel", items, 3) == IDCELL_E_NOMATCH);
    CHECK(c.count == 2);
    CHECK(idcell_source_init(&s, &c) == IDCELL_E_RANGE);
    c.input_min = -30;
    c.input_max = 90;
    CHECK(idcell_source_init(&s, &c) == IDCELL_OK);
    CHECK(feed(&s, 0, 0, 90, 0, 100) == IDCELL_OK && s.selected == 0);
    CHECK(feed(&s, 1, 1, -30, 0, 100) == IDCELL_OK && s.samples[1].valid);
    CHECK(feed(&s, 2, 0, 122, 0, 100) == IDCELL_OK && s.selected == 1);
    CHECK(s.samples[0].out_of_range && s.samples[0].value == 122);
    CHECK(feed(&s, 3, 1, -31, 0, 100) == IDCELL_OK && s.quality == IDCELL_QUALITY_BAD);
    puts("source boundaries: PASS");
    return 0;
}

/* S = received sample, I = lost contract, P = timer. Expected outputs are
 * checked only after driving the public API with the input half of each row. */
static int compare(void)
{
    idcell_source_t s;
    idcell_source_config_t c = config();
    uint32_t now, period;
    int peer, quality, selected, expected_quality, rows = 0;
    char op;
    double input, expected;
    CHECK(scanf("%" SCNu32 " %d %lf %lf %" SCNu32, &c.recover_ms, &c.limit_return,
                &c.max_return_delta, &c.max_output_rate, &c.peers[0].stale_ms) == 5);
    c.peers[1].stale_ms = c.peers[0].stale_ms;
    CHECK(scanf("%d %lf %lf", &c.limit_input, &c.input_min, &c.input_max) == 3);
    CHECK(idcell_source_init(&s, &c) == IDCELL_OK);
    while (scanf(" %c", &op) == 1) {
        CHECK(scanf("%" SCNu32 " %d %" SCNu32 " %d %lf %d %d %lf", &now, &peer,
                    &period, &quality, &input, &selected, &expected_quality, &expected) == 8);
        CHECK(peer >= 0 && peer < c.count);
        if (op == 'S') {
            CHECK(feed(&s, now, peer, input, quality, period) == IDCELL_OK);
        } else if (op == 'I') {
            CHECK(idcell_source_invalidate(&s, now, &c.peers[peer].peer) == IDCELL_OK);
        } else {
            CHECK(op == 'P' && idcell_source_poll(&s, now) == IDCELL_OK);
        }
        ++rows;
        if (s.selected != selected || (int)s.quality != expected_quality ||
            !isfinite(s.value) || fabs(s.value - expected) > 1e-9) {
            fprintf(stderr, "row %d, %" PRIu32 " ms %c%d: C (%d,%d,%.12g) Rust (%d,%d,%.12g)\n",
                    rows, now, op, peer, s.selected, (int)s.quality, s.value,
                    selected, expected_quality, expected);
            return 1;
        }
    }
    CHECK(feof(stdin) && rows > 0);
    printf("%d\n", rows);
    return 0;
}

int main(int argc, char **argv)
{
    if (IDCELL_MAX_PEERS < 2) return 2;
    if (argc == 1) return boundaries();
    if (argc == 2 && strcmp(argv[1], "--compare") == 0) return compare();
    return 2;
}
