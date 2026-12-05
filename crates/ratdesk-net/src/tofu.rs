//! 控制端 TOFU：`~/.ratdesk/known_hosts.json`（spec §1.1、§8；py:1369–1398）。
//! 文件格式是持久化契约：`{label: 小写 sha256 hex}`，与 Python 共用。

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::Path;

/// 校验结论。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// 首次见到，已记录。
    FirstSeen,
    /// 与记录一致。
    Match,
    /// 与记录不一致（可能中间人，也可能对端重装）：由调用方决定是否继续。
    Mismatch { recorded: String },
}

/// 按 `label`（主机标识，格式照 Python）校验并按需记录指纹。
pub fn check(
    known_hosts: &Path,
    label: &str,
    fingerprint: &str,
    trust_new: bool,
) -> io::Result<Verdict> {
    let mut known = read(known_hosts)?;
    if let Some(recorded) = known.get(label) {
        if recorded == fingerprint {
            return Ok(Verdict::Match);
        }
        return Ok(Verdict::Mismatch {
            recorded: recorded.clone(),
        });
    }
    if !trust_new {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("首次连接 {label}，需要信任其证书指纹"),
        ));
    }
    known.insert(label.to_owned(), fingerprint.to_owned());
    write(known_hosts, &known)?;
    Ok(Verdict::FirstSeen)
}

fn read(path: &Path) -> io::Result<BTreeMap<String, String>> {
    if !path.exists() {
        return Ok(BTreeMap::new());
    }
    let text = fs::read_to_string(path)?;
    if text.trim().is_empty() {
        return Ok(BTreeMap::new());
    }
    serde_json::from_str(&text).map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("known_hosts 解析失败: {e}"),
        )
    })
}

fn write(path: &Path, known: &BTreeMap<String, String>) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let text = serde_json::to_string_pretty(known)
        .map_err(|e| io::Error::other(format!("known_hosts 序列化失败: {e}")))?;
    fs::write(path, text)
}
