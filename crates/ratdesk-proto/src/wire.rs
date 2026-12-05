//! 消息帧：`u32 BE 长度 + 负载`（spec §2）。

use std::io::{Read, Write};

use crate::{ProtoError, Result};

/// 控制消息上限：64 MiB（spec §2，与 Python `MSG_MAX` 一致）。
pub const MSG_MAX: u32 = 64 * 1024 * 1024;

/// 读一个帧的负载；长度超过 `max` 返回 [`crate::ProtoError::TooLarge`]，
/// 读到一半对端关闭返回 [`crate::ProtoError::Closed`]。长度为 0 时返回空 `Vec`。
pub fn read_packet<R: Read + ?Sized>(r: &mut R, max: u32) -> Result<Vec<u8>> {
    let mut header = [0u8; 4];
    r.read_exact(&mut header)?;
    let len = u32::from_be_bytes(header);
    if len > max {
        return Err(ProtoError::TooLarge {
            len: u64::from(len),
            max: u64::from(max),
        });
    }
    let mut payload = vec![0u8; len as usize];
    r.read_exact(&mut payload)?;
    Ok(payload)
}

/// 写一个帧（长度头 + 负载），调用方负责 flush。
pub fn write_packet<W: Write + ?Sized>(w: &mut W, payload: &[u8]) -> Result<()> {
    let len = u32::try_from(payload.len()).map_err(|_| ProtoError::TooLarge {
        len: payload.len() as u64,
        max: u64::from(u32::MAX),
    })?;
    w.write_all(&len.to_be_bytes())?;
    w.write_all(payload)?;
    Ok(())
}

/// 读一条 JSON 消息；空负载解码为空对象 `{}`；负载不是 JSON 对象时报错。
pub fn read_json<R: Read + ?Sized>(
    r: &mut R,
) -> Result<serde_json::Map<String, serde_json::Value>> {
    let payload = read_packet(r, MSG_MAX)?;
    if payload.is_empty() {
        return Ok(serde_json::Map::new());
    }
    match serde_json::from_slice::<serde_json::Value>(&payload)? {
        serde_json::Value::Object(map) => Ok(map),
        _ => Err(ProtoError::Malformed("JSON 负载不是对象")),
    }
}

/// 把可序列化的值编码为 UTF-8 JSON（中文不转义）后写成一个帧。
pub fn write_json<W: Write + ?Sized, T: serde::Serialize + ?Sized>(
    w: &mut W,
    msg: &T,
) -> Result<()> {
    let payload = serde_json::to_vec(msg)?;
    write_packet(w, &payload)
}
