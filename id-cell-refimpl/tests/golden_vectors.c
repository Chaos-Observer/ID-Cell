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
    return fail ? 1 : 0;
}
