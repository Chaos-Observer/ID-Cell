//! 安全审计记录（SEC-049~052）。
//!
//! 审计条目固定包含五个要素：谁（source_id）、何时（本地单调时间 + 可选墙钟）、
//! 何种权限（请求 perm 与授予 perm）、访问了什么（能力点 index/sub、操作类型）、
//! 结果码。导出格式为 JSON Lines，绝不包含密钥材料。

use idcell_core::Did;

/// 审计操作类型（SEC-049 要求至少覆盖认证、授权变更、租约、配置、凭证轮换与撤销）。
pub mod audit_op {
    pub const AUTH_OK: u8 = 1;
    pub const AUTH_FAIL: u8 = 2;
    pub const AUTHZ_CHANGE: u8 = 3;
    pub const LEASE_GRANT: u8 = 4;
    pub const LEASE_RELEASE: u8 = 5;
    pub const LEASE_PREEMPT: u8 = 6;
    pub const CONFIG_WRITE: u8 = 7;
    pub const CRED_ROTATE: u8 = 8;
    pub const CRED_REVOKE: u8 = 9;
    /// 被拒绝的操作（如 E_PERM）。
    pub const DENY: u8 = 10;
    /// 代理链路上的转发跳（SEC-050）。
    pub const FORWARD: u8 = 11;

    pub const COUNT: usize = 12;

    pub fn name(op: u8) -> &'static str {
        match op {
            AUTH_OK => "auth_ok",
            AUTH_FAIL => "auth_fail",
            AUTHZ_CHANGE => "authz_change",
            LEASE_GRANT => "lease_grant",
            LEASE_RELEASE => "lease_release",
            LEASE_PREEMPT => "lease_preempt",
            CONFIG_WRITE => "config_write",
            CRED_ROTATE => "cred_rotate",
            CRED_REVOKE => "cred_revoke",
            DENY => "deny",
            FORWARD => "forward",
            _ => "unknown",
        }
    }

    pub fn from_name(name: &str) -> Option<u8> {
        Some(match name {
            "auth_ok" => AUTH_OK,
            "auth_fail" => AUTH_FAIL,
            "authz_change" => AUTHZ_CHANGE,
            "lease_grant" => LEASE_GRANT,
            "lease_release" => LEASE_RELEASE,
            "lease_preempt" => LEASE_PREEMPT,
            "config_write" => CONFIG_WRITE,
            "cred_rotate" => CRED_ROTATE,
            "cred_revoke" => CRED_REVOKE,
            "deny" => DENY,
            "forward" => FORWARD,
            _ => return None,
        })
    }
}

/// 一条审计记录。
#[derive(Debug, Clone)]
pub struct AuditEntry {
    /// 本地单调时间戳（ms）。
    pub t_ms: u64,
    /// 可选墙钟（ms）；离线仿真中与单调时钟同源，不依赖对端。
    pub wall_ms: u64,
    /// 谁：发起方 source_id。
    pub actor: Did,
    /// 对端设备。
    pub peer: Did,
    /// 代理链路上的已见跳（SEC-050）。
    pub via: Vec<Did>,
    pub operation: u8,
    pub index: u16,
    pub sub: u8,
    /// 请求的权限位。
    pub req_perm: u8,
    /// 实际授予的权限位（被拒时为 0）。
    pub granted_perm: u8,
    /// 结果错误码（0 表示 OK）。
    pub result: u8,
}

impl AuditEntry {
    /// 五要素是否齐全（SEC-049）：谁 / 何时 / 权限 / 访问对象与操作 / 结果码。
    pub fn complete(&self) -> bool {
        self.t_ms > 0
            && self.actor.0 != [0u8; 8]
            && self.operation != 0
            && self.operation as usize <= audit_op::FORWARD as usize
    }

    /// 导出为单行 JSON；字段固定，绝不包含 key / nonce / HMAC 等密钥材料。
    pub fn to_json(&self) -> String {
        let via: Vec<String> = self.via.iter().map(|d| format!("\"{d}\"")).collect();
        format!(
            "{{\"t_ms\":{},\"wall_ms\":{},\"actor\":\"{}\",\"peer\":\"{}\",\"via\":[{}],\
             \"op\":\"{}\",\"index\":{},\"sub\":{},\"req_perm\":{},\"granted_perm\":{},\"result\":{}}}",
            self.t_ms,
            self.wall_ms,
            self.actor,
            self.peer,
            via.join(","),
            audit_op::name(self.operation),
            self.index,
            self.sub,
            self.req_perm,
            self.granted_perm,
            self.result
        )
    }
}
