/*
 * 跨实现金样本帧校验（C 侧）
 * ============================================================================
 * 与 idcell-core 的 tests/golden.rs 共用同一组线上字节：
 *   解码 → 重编码 → 必须与原文逐字节一致。
 * 任何一侧改动帧布局 / TLV 编码 / CRC / HMAC，这个测试都会失败。
 *
 * 向量由 `cargo run -p idcell-core --example golden_dump -- --c` 生成，
 * 请不要手工编辑 tests/idcell_golden_vectors.h。
 * ============================================================================
 */
#include "idcell.h"
#include "idcell_internal.h"
#include <stdio.h>
#include <string.h>

#include "idcell_golden_vectors.h"

static const uint8_t KEY[] = "idcell-lab-key"; /* 15 B，与 Rust 侧一致 */
#define KEY_LEN 15

static int hex_nibble(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static int unhex(const char *s, uint8_t *out, size_t cap)
{
    size_t n = strlen(s);
    if (n % 2 != 0 || n / 2 > cap) return -1;
    for (size_t i = 0; i < n / 2; i++) {
        int hi = hex_nibble(s[i * 2]);
        int lo = hex_nibble(s[i * 2 + 1]);
        if (hi < 0 || lo < 0) return -1;
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return (int)(n / 2);
}


/* 独立构造与 Rust 相同的示例，不能从待测字节解码后充当编码输入。 */
static int descriptor_vector(const idcell_descriptor_golden_t *v)
{
    idcell_capability_t cap = {
        .index = 47, .label = "room.dew_point",
        .kind = IDCELL_KIND_STATE, .dir = IDCELL_DIR_R, .perm = IDCELL_PERM_P1,
        .qty = IDCELL_QTY_TEMPERATURE, .unit = "Cel",
        .accept_count = 1, .accept_units = {"Cel"}, .conv_class = IDCELL_CONV_T1,
        .dtype = IDCELL_DTYPE_F64,
        .range = {-40.0, 80.0}, .precision = 0.1,
        .min_sync_ms = 100, .stale_ms = 500, .provenance = IDCELL_PROV_DERIVED
    };
    idcell_requirement_t req = {
        .label = "room.display", .qty = IDCELL_QTY_TEMPERATURE, .unit = "Cel",
        .accept_count = 1, .accept_units = {"Cel"}, .perm = IDCELL_PERM_P1,
        .index = 0xFFFF, .want_ms = 100, .stale_ms = 500,
        .range = {-20.0, 60.0}, .kind = IDCELL_KIND_STATE
    };
    uint8_t expected[1024], encoded[1024], outer[1030], digest[32], want_digest[32];
    int n = unhex(v->hex, expected, sizeof expected), len;
    uint16_t pos = 0;
#define DESC_CHECK(expr) do { if (!(expr)) { \
    printf("FAIL %s: %s\n", v->name, #expr); return 1; \
} } while (0)
    DESC_CHECK(n > 0 && v->view >= 0 && v->view <= 2);
    strcpy(cap.purpose, v->purpose);
    strcpy(req.purpose, v->purpose);
    idcell_type_list_add(cap.accept_types, &cap.accept_type_count, IDCELL_DTYPE_F64, 0);
    idcell_type_list_add(req.accept_types, &req.accept_type_count, IDCELL_DTYPE_F64, 0);
    len = v->view == 0 ? idcell_public_desc_encode(&cap, encoded, sizeof encoded) :
          v->view == 1 ? idcell_desc_encode(&cap, encoded, sizeof encoded) :
                         idcell_req_encode(&req, encoded, sizeof encoded);
    DESC_CHECK(len == n && memcmp(encoded, expected, (size_t)n) == 0);
    if (v->view == 2) {
        idcell_requirement_t decoded;
        DESC_CHECK(idcell_req_decode(expected, (uint16_t)n, &decoded) == 0);
        DESC_CHECK(!strcmp(decoded.purpose, v->purpose) &&
                   !strcmp(decoded.label, req.label) && decoded.index == 0xFFFF);
        len = idcell_req_encode(&decoded, encoded, sizeof encoded);
        DESC_CHECK(len == n && memcmp(encoded, expected, (size_t)n) == 0);
        DESC_CHECK(!v->digest[0]);
    } else {
        idcell_cap_store_t decoded;
        DESC_CHECK((v->view == 0 ? idcell_public_desc_validate(expected, (uint16_t)n) :
                    idcell_authorized_desc_validate(expected, (uint16_t)n)) == 0);
        DESC_CHECK(idcell_desc_decode(expected, (uint16_t)n, &decoded) == 0);
        DESC_CHECK(!strcmp(decoded.purpose, v->purpose) &&
                   !strcmp(decoded.label, cap.label) &&
                   !strcmp(decoded.unit, cap.unit) && decoded.qty == cap.qty &&
                   decoded.dtype == cap.dtype && decoded.min_sync_ms == 100 &&
                   decoded.stale_ms == 500 && decoded.accept_type_count == 1);
        if (v->view == 1)
            DESC_CHECK(decoded.range[0] == -40.0 && decoded.range[1] == 80.0 &&
                       decoded.precision == 0.1 && decoded.perm == IDCELL_PERM_P1 &&
                       decoded.provenance == IDCELL_PROV_DERIVED);
        DESC_CHECK(idcell_tlv_put(outer, sizeof outer, &pos, 47, 0,
                   IDCELL_TLV_CAP_DESC, expected, (uint16_t)n) == 0);
        idcell_descriptor_digest(v->view == 0, outer, pos, digest);
        DESC_CHECK(unhex(v->digest, want_digest, sizeof want_digest) == 32 &&
                   memcmp(digest, want_digest, 32) == 0);
    }
    printf("PASS %s (%d B)\n", v->name, n);
#undef DESC_CHECK
    return 0;
}

int main(void)
{
    int fail = 0;
    for (int i = 0; i < idcell_golden_count; i++) {
        const char *name = idcell_golden_vectors[i].name;
        uint8_t buf[2048];
        int n = unhex(idcell_golden_vectors[i].hex, buf, sizeof buf);
        if (n <= 0) {
            printf("FAIL %s: 非法向量\n", name);
            fail++;
            continue;
        }
        int auth = (buf[4] & 0x20) != 0;
        idcell_frame_t f;
        size_t consumed = 0;
        int rc = auth
            ? idcell_frame_decode_auth(buf, (size_t)n, KEY, KEY_LEN, &f, &consumed)
            : idcell_frame_decode(buf, (size_t)n, &f, &consumed);
        if (rc != 0 || consumed != (size_t)n) {
            printf("FAIL %s: 解码 rc=%d consumed=%zu/%d\n", name, rc, consumed, n);
            fail++;
            continue;
        }
        uint8_t out[2048];
        size_t olen = 0;
        rc = auth
            ? idcell_frame_encode_auth(&f, KEY, KEY_LEN, out, sizeof out, &olen)
            : idcell_frame_encode(&f, out, sizeof out, &olen);
        if (rc != 0 || olen != (size_t)n || memcmp(out, buf, (size_t)n) != 0) {
            printf("FAIL %s: 往返字节不一致 rc=%d len=%zu/%d\n", name, rc, olen, n);
            fail++;
            continue;
        }
        printf("PASS %s (%d B)\n", name, n);
    }
    printf("golden: %d 条向量，失败 %d\n", idcell_golden_count, fail);
    for (int i = 0; i < idcell_descriptor_golden_count; i++)
        fail += descriptor_vector(&idcell_descriptor_golden_vectors[i]);
    printf("descriptor golden: %d vectors, total failures %d\n",
           idcell_descriptor_golden_count, fail);
    return fail ? 1 : 0;
}
