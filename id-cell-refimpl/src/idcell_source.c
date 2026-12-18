#include "idcell_source.h"

#include <math.h>
#include <string.h>

int idcell_source_candidates(idcell_source_config_t *config, const char *object,
                             idcell_qty_t qty, const char *unit,
                             const idcell_source_installation_t *items, size_t count)
{
    if (!config || !object || !*object || !unit || !*unit || !items) return IDCELL_E_STATE;
    idcell_source_peer_t peers[IDCELL_MAX_PEERS] = {0};
    int n = 0;
    for (size_t i = 0; i < count; ++i) {
        const idcell_source_installation_t *p = &items[i];
        if (p->index != config->index || p->sub != config->sub || p->qty != qty ||
            !p->object || strcmp(p->object, object) || !p->unit || strcmp(p->unit, unit))
            continue;
        if (n >= IDCELL_MAX_PEERS || !p->source.stale_ms || p->source.stale_ms > INT32_MAX)
            return IDCELL_E_RANGE;
        for (int j = 0; j < n; ++j)
            if (idcell_did_equal(&peers[j].peer, &p->source.peer)) return IDCELL_E_DUPLICATE;
        peers[n++] = p->source;
    }
    if (!n) return IDCELL_E_NOMATCH;
    memcpy(config->peers, peers, sizeof(peers));
    config->count = n;
    return IDCELL_OK;
}

int idcell_source_init(idcell_source_t *s, const idcell_source_config_t *config)
{
    int i, j;
    if (!s || !config) return IDCELL_E_STATE;
    if (config->count < 1 || config->count > IDCELL_MAX_PEERS ||
        config->recover_ms > INT32_MAX ||
        (config->limit_input && (!isfinite(config->input_min) || !isfinite(config->input_max) ||
                                 config->input_min >= config->input_max)) ||
        !isfinite(config->max_return_delta) || config->max_return_delta < 0 ||
        !isfinite(config->max_output_rate) || config->max_output_rate < 0)
        return IDCELL_E_RANGE;
    for (i = 0; i < config->count; ++i) {
        const idcell_source_peer_t *p = &config->peers[i];
        if (!p->stale_ms || p->stale_ms > INT32_MAX) return IDCELL_E_RANGE;
        for (j = 0; j < i; ++j)
            if (idcell_did_equal(&p->peer, &config->peers[j].peer))
                return IDCELL_E_DUPLICATE;
    }
    s->config = *config;
    memset(s->samples, 0, sizeof(s->samples));
    s->selected = s->recovering = -1;
    s->since_ms = s->last_sample_ms = 0;
    s->quality = IDCELL_QUALITY_BAD;
    s->value = 0;
    return IDCELL_OK;
}

static int find_peer(const idcell_source_t *s, const idcell_did_t *peer)
{
    int i;
    for (i = 0; i < s->config.count; ++i)
        if (idcell_did_equal(peer, &s->config.peers[i].peer)) return i;
    return -1;
}

static void expire(idcell_source_t *s, uint32_t now)
{
    int i, any = 0;
    for (i = 0; i < s->config.count; ++i) {
        idcell_source_sample_t *v = &s->samples[i];
        if (v->valid && now - v->received_ms > s->config.peers[i].stale_ms) {
            v->valid = 0;
            if (s->recovering == i) s->recovering = -1;
        }
        any |= v->valid;
    }
    /* 即使没有在过期瞬间轮询，也不能沿用全部断流前的限速基线。 */
    if (!any) s->selected = s->recovering = -1;
}

static int select_peer(idcell_source_t *s, uint32_t now)
{
    const idcell_source_config_t *c = &s->config;
    int current = s->selected, best = 0;
    while (best < c->count && !s->samples[best].valid) ++best;
    /* 只有当前来源仍可用时才限制回切。 */
    if (current >= 0 && s->samples[current].valid && best != current) {
        const idcell_source_sample_t *candidate = &s->samples[best];
        if (c->limit_return &&
            fabs(candidate->value - s->samples[current].value) > c->max_return_delta) {
            s->recovering = -1;
            return current;
        }
        if (c->recover_ms) {
            if (s->recovering != best) {
                s->recovering = best;
                /* 当前来源的变化也可能使偏差重新合格，不能回溯计时。 */
                s->since_ms = c->limit_return ? now : candidate->received_ms;
            }
            /* 用样本时间确认，轮询和低优先级样本不能代替恢复样本。 */
            uint32_t elapsed = now - s->since_ms;
            uint32_t age = now - candidate->received_ms;
            if (elapsed < c->recover_ms || age > elapsed - c->recover_ms) return current;
        }
    }
    s->recovering = -1;
    return best == c->count ? -1 : best;
}

static void evaluate(idcell_source_t *s, uint32_t now, int event)
{
    int previous = s->selected;
    int selected = select_peer(s, now);
    s->selected = selected;
    if (selected < 0) {
        s->quality = IDCELL_QUALITY_BAD;
        return;
    }
    if (selected == previous && event != selected) return;

    const idcell_source_sample_t *sample = &s->samples[selected];
    double value = sample->value;
    if (previous >= 0 && s->config.max_output_rate > 0) {
        uint32_t elapsed = now - s->last_sample_ms;
        if (elapsed > sample->period_ms) elapsed = sample->period_ms;
        double step = s->config.max_output_rate * (elapsed / 1000.0);
        if (value > s->value + step) value = s->value + step;
        if (value < s->value - step) value = s->value - step;
    }
    /* 稳态也要消耗时间，全部丢失后的首个样本直接建立新基线。 */
    s->last_sample_ms = now;
    if (previous < 0 || fabs(value - s->value) >= 1e-9) s->value = value;
    s->quality = IDCELL_QUALITY_GOOD;
}

int idcell_source_sample(idcell_source_t *s, uint32_t now, const idcell_did_t *peer,
                         const idcell_contract_point_t *point, double value,
                         idcell_quality_t quality)
{
    if (!s || !peer || !point || !s->config.count) return IDCELL_E_STATE;
    int i = find_peer(s, peer);
    if (i < 0 || point->index != s->config.index || point->sub != s->config.sub)
        return IDCELL_E_NOMATCH;
    if (!point->t_pub_ms || point->t_pub_ms > INT32_MAX) return IDCELL_E_RANGE;

    expire(s, now);
    idcell_source_sample_t *v = &s->samples[i];
    v->received_ms = now;
    v->period_ms = point->t_pub_ms;
    v->value = value;
    v->out_of_range = s->config.limit_input && isfinite(value) &&
                      (value < s->config.input_min || value > s->config.input_max);
    v->valid = quality == IDCELL_QUALITY_GOOD && isfinite(value) && !v->out_of_range;
    evaluate(s, now, i);
    return IDCELL_OK;
}

int idcell_source_invalidate(idcell_source_t *s, uint32_t now, const idcell_did_t *peer)
{
    if (!s || !peer || !s->config.count) return IDCELL_E_STATE;
    int i = find_peer(s, peer);
    if (i < 0) return IDCELL_E_NOMATCH;
    s->samples[i].valid = 0;
    return idcell_source_poll(s, now);
}

int idcell_source_poll(idcell_source_t *s, uint32_t now)
{
    if (!s || !s->config.count) return IDCELL_E_STATE;
    expire(s, now);
    evaluate(s, now, -1);
    return IDCELL_OK;
}
