//! 批量传输的条目头：`u32 BE 名长 + utf8 rel + u64 BE size`，名长 0 表示结束（spec §5）。

use std::io::{Read, Write};

use crate::{ProtoError, Result};

/// rel 的字节长度上限（spec §5）。
pub const REL_MAX: u32 = 4096;

/// 写一个条目头；调用方随后写 `size` 个字节的文件内容。
///
/// 发送方向不校验、也不改写 `rel`：`get_begin` 的清单里是什么名字，线上就是什么名字。
/// 类 Unix 上文件名里带 `:`、`\` 是合法的，参考实现原样发送（py:1117）；
/// 在这里校验会让含这类文件的目录整批下载失败。校验规则只用于接收方向。
/// Note: 为什么校验只在接收方向，见 .agents/notes/implemented/bug-fix/2026-12-04-rust-wire-codecs-validate-on-receive-only.md
pub fn write_entry_header<W: Write + ?Sized>(w: &mut W, rel: &str, size: u64) -> Result<()> {
    let bytes = rel.as_bytes();
    let len = u32::try_from(bytes.len()).map_err(|_| ProtoError::TooLarge {
        len: bytes.len() as u64,
        max: u64::from(u32::MAX),
    })?;
    w.write_all(&len.to_be_bytes())?;
    w.write_all(bytes)?;
    w.write_all(&size.to_be_bytes())?;
    Ok(())
}

/// 写结束标记（`u32 0`）。
pub fn write_eof<W: Write + ?Sized>(w: &mut W) -> Result<()> {
    w.write_all(&0u32.to_be_bytes())?;
    Ok(())
}

/// 读一个条目头；读到结束标记返回 `Ok(None)`。名长超过 [`REL_MAX`] 或不是 UTF-8 时报错。
pub fn read_entry_header<R: Read + ?Sized>(r: &mut R) -> Result<Option<(String, u64)>> {
    let mut len_buf = [0u8; 4];
    r.read_exact(&mut len_buf)?;
    let len = u32::from_be_bytes(len_buf);
    if len == 0 {
        return Ok(None);
    }
    if len > REL_MAX {
        return Err(ProtoError::Malformed("批量路径过长"));
    }
    let mut rel_buf = vec![0u8; len as usize];
    r.read_exact(&mut rel_buf)?;
    let rel =
        String::from_utf8(rel_buf).map_err(|_| ProtoError::Malformed("批量路径不是 UTF-8"))?;
    let mut size_buf = [0u8; 8];
    r.read_exact(&mut size_buf)?;
    Ok(Some((rel, u64::from_be_bytes(size_buf))))
}

/// 校验并规范化相对路径：`\` 转成 `/`、去掉首尾 `/`；
/// 任何一段为空、等于 `..` 或含 `:` 都拒绝（spec §5）。返回规范化后的各段。
pub fn validate_rel(rel: &str) -> Result<Vec<String>> {
    let normalized = rel.replace('\\', "/");
    let trimmed = normalized.trim_matches('/');
    if trimmed.is_empty() {
        return Err(ProtoError::Malformed("非法相对路径"));
    }
    let mut parts = Vec::new();
    for part in trimmed.split('/') {
        if part.is_empty() || part == ".." || part.contains(':') {
            return Err(ProtoError::Malformed("非法相对路径"));
        }
        parts.push(part.to_owned());
    }
    Ok(parts)
}
