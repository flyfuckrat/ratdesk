//! 中继握手：明文的一行 JSON + `\n`，单行上限 64 KiB（spec §7）。

use std::io::{Read, Write};

use serde::{Deserialize, Serialize};

use crate::{ProtoError, Result};

/// 单行上限（spec §7）。
pub const LINE_MAX: usize = 64 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    Target,
    Client,
    Dial,
    Ping,
}

/// 发给中继的第一行。未用到的字段按空串处理（参与 HMAC 时也是空串）。
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Hello {
    pub role: Role,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub session: String,
    #[serde(default)]
    pub auth: String,
}

impl std::fmt::Debug for Hello {
    /// `auth` 是用中继密码算出来的 HMAC，落进日志就等于给出离线爆破的素材，不打印。
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Hello")
            .field("role", &self.role)
            .field("id", &self.id)
            .field("session", &self.session)
            .field("auth", &"<redacted>")
            .finish()
    }
}

/// 中继的回应行，以及 target 长连接上下发的 `{"op":"dial","session":..}`。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Reply {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ok: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub online: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub op: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session: Option<String>,
}

/// 逐字节读到 `\n`（不含），超过 [`LINE_MAX`] 报错。
/// 必须逐字节读：换行之后的字节属于随后的 TLS 流，不能被缓冲吞掉。
pub fn read_line<R: Read + ?Sized>(r: &mut R) -> Result<String> {
    let mut buf = Vec::new();
    loop {
        if buf.len() >= LINE_MAX {
            return Err(ProtoError::TooLarge {
                len: (buf.len() + 1) as u64,
                max: LINE_MAX as u64,
            });
        }
        let mut byte = [0u8; 1];
        r.read_exact(&mut byte)?;
        if byte[0] == b'\n' {
            break;
        }
        buf.push(byte[0]);
    }
    String::from_utf8(buf).map_err(|_| ProtoError::Malformed("中继握手不是 UTF-8"))
}

/// 写一行 JSON + `\n`。
pub fn write_line<W: Write + ?Sized, T: Serialize>(w: &mut W, msg: &T) -> Result<()> {
    let mut line = serde_json::to_vec(msg)?;
    if line.len() >= LINE_MAX {
        return Err(ProtoError::TooLarge {
            len: line.len() as u64,
            max: LINE_MAX as u64,
        });
    }
    line.push(b'\n');
    w.write_all(&line)?;
    Ok(())
}
