//! 协议层错误。

use std::fmt;

pub type Result<T> = std::result::Result<T, ProtoError>;

#[derive(Debug)]
pub enum ProtoError {
    /// 底层 I/O 错误。
    Io(std::io::Error),
    /// 对端在读满之前关闭连接。
    Closed,
    /// 帧长度超过上限（spec §2）。
    TooLarge { len: u64, max: u64 },
    /// JSON 解析失败。
    Json(serde_json::Error),
    /// 结构不合法（字段缺失、长度不符、非法路径等），附简短原因。
    Malformed(&'static str),
}

impl fmt::Display for ProtoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "I/O 错误: {e}"),
            Self::Closed => f.write_str("连接被对端关闭"),
            Self::TooLarge { len, max } => write!(f, "消息过大: {len} > {max}"),
            Self::Json(e) => write!(f, "JSON 解析失败: {e}"),
            Self::Malformed(why) => write!(f, "协议格式错误: {why}"),
        }
    }
}

impl std::error::Error for ProtoError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(e) => Some(e),
            Self::Json(e) => Some(e),
            _ => None,
        }
    }
}

impl From<std::io::Error> for ProtoError {
    fn from(e: std::io::Error) -> Self {
        if e.kind() == std::io::ErrorKind::UnexpectedEof {
            Self::Closed
        } else {
            Self::Io(e)
        }
    }
}

impl From<serde_json::Error> for ProtoError {
    fn from(e: serde_json::Error) -> Self {
        Self::Json(e)
    }
}
