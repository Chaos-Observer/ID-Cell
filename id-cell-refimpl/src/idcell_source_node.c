/* Optional bridge from a consumer node to one locally configured source rule. */
#include "idcell_internal.h"
#include "idcell_source.h"
#include <string.h>

static const idcell_contract_t *active_contract(const idcell_node_t *n,
                                                 const idcell_did_t *did)
{
    if (n->asleep || idcell_node_peer_presence(n, did, n->now_ms) != IDCELL_PRESENCE_ONLINE)
        return NULL;
    for (int i = 0; i < IDCELL_MAX_PEERS; ++i) {
        const idcell_peer_t *p = &n->peers[i];
        if (p->used && idcell_did_equal(&p->did, did) && peer_lease_valid(n, p) &&
            p->stage == IDCELL_STAGE_RUNNING)
            return &p->contract;
    }
    return NULL;
}

/* Drop old samples together before selection. A retained contract alone is
 * insufficient after sleep, OFFLINE or a new generation of the binding. */
static const idcell_contract_point_t *sync_sources(idcell_source_t *s, const idcell_node_t *n,
                                                   const idcell_did_t *incoming, const char *unit)
{
    const idcell_contract_point_t *match = NULL;
    for (int i = 0; i < s->config.count; ++i) {
        const idcell_did_t *did = &s->config.peers[i].peer;
        const idcell_contract_t *c = active_contract(n, did);
        const idcell_contract_point_t *point = NULL;
        for (int j = 0; c && j < c->pt_count; ++j) {
            const idcell_contract_point_t *p = &c->pt[j];
            if (p->index == s->config.index && p->sub == s->config.sub &&
                p->t_pub_ms && p->t_pub_ms <= INT32_MAX && !strcmp(p->unit, unit)) {
                point = p;
                break;
            }
        }
        idcell_source_sample_t *v = &s->samples[i];
        if (!point || v->binding_id != c->binding_id || v->session_id != c->session_id ||
            v->grant_epoch != c->grant_epoch) {
            v->valid = 0;
            if (s->recovering == i) s->recovering = -1;
        }
        if (point && incoming && idcell_did_equal(did, incoming)) {
            v->binding_id = c->binding_id;
            v->session_id = c->session_id;
            v->grant_epoch = c->grant_epoch;
            match = point;
        }
    }
    return match;
}

int idcell_source_receive(idcell_source_t *s, const idcell_node_t *n, const char *unit,
                          const idcell_did_t *peer, uint16_t index, uint8_t sub,
                          double value, idcell_quality_t quality)
{
    if (!s || !n || !unit || !peer || !s->config.count) return IDCELL_E_STATE;
    if (index != s->config.index || sub != s->config.sub) return IDCELL_E_NOMATCH;
    const idcell_contract_point_t *point = sync_sources(s, n, peer, unit);
    if (!point) {
        idcell_source_poll(s, n->now_ms);
        return IDCELL_E_NOMATCH;
    }
    return idcell_source_sample(s, n->now_ms, peer, point, value, quality);
}

int idcell_source_sync(idcell_source_t *s, const idcell_node_t *n, const char *unit)
{
    if (!s || !n || !unit || !s->config.count) return IDCELL_E_STATE;
    sync_sources(s, n, NULL, unit);
    return idcell_source_poll(s, n->now_ms);
}
