/* 单个本地派生点的选源与连续性策略。调用方持有存储，不占用协议字段。 */
#ifndef IDCELL_SOURCE_H
#define IDCELL_SOURCE_H

#include "idcell.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    idcell_did_t peer;
    uint32_t stale_ms;      /* 本地保鲜时间，等于此值仍有效 */
} idcell_source_peer_t;

typedef struct {
    uint16_t index;
    uint8_t sub;
    int count;
    idcell_source_peer_t peers[IDCELL_MAX_PEERS]; /* 优先级从高到低 */
    uint32_t recover_ms;
    int limit_return;       /* 显式开关，允许偏差为零 */
    int limit_input;        /* 仅允许闭区间内的原始读数 */
    double input_min, input_max;
    double max_return_delta;
    double max_output_rate; /* 每秒变化上限，零表示关闭 */
} idcell_source_config_t;

typedef struct {
    double value;
    uint32_t received_ms, period_ms;
    uint32_t binding_id;
    uint64_t session_id, grant_epoch;
    int valid;
    int out_of_range;
} idcell_source_sample_t;

typedef struct {
    /* 只读结果。selected 为 peers 下标，-1 表示无来源，此时禁止使用 value。 */
    int selected;
    idcell_quality_t quality;
    double value;

    /* 以下由库管理。 */
    idcell_source_config_t config;
    idcell_source_sample_t samples[IDCELL_MAX_PEERS];
    int recovering;
    uint32_t since_ms, last_sample_ms;
} idcell_source_t;

/* 时间参数均为本地单调毫秒，时长不得超过 INT32_MAX，允许 uint32_t 回绕。
 * 必须按时间顺序调用，在无数据时也要定期 poll，重启或更换配置后重新初始化。 */
int idcell_source_init(idcell_source_t *s, const idcell_source_config_t *config);

/* 本地安装清单。各字段来自安装配置及已确认的可读能力描述。 */
typedef struct {
    idcell_source_peer_t source;
    const char *object;
    const char *unit;
    idcell_qty_t qty;
    uint16_t index;
    uint8_t sub;
} idcell_source_installation_t;

/* 以清单顺序替换 config 中的候选列表，失败时保留原配置。 */
int idcell_source_candidates(idcell_source_config_t *config, const char *object,
                             idcell_qty_t qty, const char *unit,
                             const idcell_source_installation_t *items, size_t count);

/* 仅传入活跃契约中匹配本次回调的点，值须已统一单位。
 * 非 GOOD 或非有限样本立即使该来源失效。无关 DID 或点返回 E_NOMATCH。 */
int idcell_source_sample(idcell_source_t *s, uint32_t now_ms, const idcell_did_t *peer,
                         const idcell_contract_point_t *point, double value,
                         idcell_quality_t quality);
/* 撤销契约、点变更或已知离线时调用。恢复后须收到新样本。 */
int idcell_source_invalidate(idcell_source_t *s, uint32_t now_ms, const idcell_did_t *peer);
int idcell_source_poll(idcell_source_t *s, uint32_t now_ms);

/* 使用节点时，在 data_sink 中调用 receive，每轮 node_poll 后调用 sync。
 * 两者沿用节点本地时钟，unit 为固定的目标单位。只接受在线且契约匹配的点。
 * 与手动 sample/poll 接口二选一，避免绕开契约身份校验。 */
int idcell_source_receive(idcell_source_t *s, const idcell_node_t *n, const char *unit,
                          const idcell_did_t *peer, uint16_t index, uint8_t sub,
                          double value, idcell_quality_t quality);
int idcell_source_sync(idcell_source_t *s, const idcell_node_t *n, const char *unit);

#ifdef __cplusplus
}
#endif
#endif
