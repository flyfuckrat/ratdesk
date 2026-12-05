//! 主机名与用户名。握手响应和 `info` 会把它们回给控制端。
//!
//! Windows 服务、systemd、cron 这类服务进程里常常没有 `COMPUTERNAME`、`HOSTNAME`、`USERNAME`、`USER`
//! 这些环境变量，所以优先走系统接口，取不到才退回环境变量（参考实现用的是
//! `platform.node()` 和 `getpass.getuser()`）。

/// 本机主机名。
pub fn host_name() -> String {
    system_host_name()
        .or_else(|| env_first(&["COMPUTERNAME", "HOSTNAME"]))
        .unwrap_or_else(|| "unknown".into())
}

/// 当前用户名。
pub fn user_name() -> String {
    system_user_name()
        .or_else(|| env_first(&["USERNAME", "USER", "LOGNAME"]))
        .unwrap_or_else(|| "unknown".into())
}

/// 依次找第一个非空的环境变量。
fn env_first(keys: &[&str]) -> Option<String> {
    keys.iter()
        .filter_map(|key| std::env::var(key).ok())
        .find(|value| !value.trim().is_empty())
}

#[cfg(windows)]
fn system_host_name() -> Option<String> {
    use windows::Win32::System::WindowsProgramming::GetComputerNameW;

    let mut buffer = [0u16; 256];
    let mut len = buffer.len() as u32;
    // SAFETY: 缓冲区可写，长度与传入的 nSize 一致；GetComputerNameW 只往这块缓冲区写。
    unsafe { GetComputerNameW(Some(windows::core::PWSTR(buffer.as_mut_ptr())), &mut len) }.ok()?;
    // 返回的 len 不含结尾的 NUL。
    non_empty(String::from_utf16_lossy(&buffer[..len as usize]))
}

#[cfg(windows)]
fn system_user_name() -> Option<String> {
    use windows::Win32::System::WindowsProgramming::GetUserNameW;

    // Windows 用户名最长 UNLEN 个字符，缓冲要再留一个位置给结尾的 NUL。
    const UNLEN: usize = 256;
    let mut buffer = [0u16; UNLEN + 1];
    let mut len = buffer.len() as u32;
    // SAFETY: 缓冲区可写，长度与传入的 pcbBuffer 一致；GetUserNameW 只往这块缓冲区写。
    unsafe { GetUserNameW(Some(windows::core::PWSTR(buffer.as_mut_ptr())), &mut len) }.ok()?;
    // 返回的 len 含结尾的 NUL。
    non_empty(String::from_utf16_lossy(
        &buffer[..len.saturating_sub(1) as usize],
    ))
}

#[cfg(windows)]
fn non_empty(text: String) -> Option<String> {
    (!text.trim().is_empty()).then(|| text.trim().to_owned())
}

#[cfg(target_os = "linux")]
fn system_host_name() -> Option<String> {
    std::fs::read_to_string("/proc/sys/kernel/hostname")
        .ok()
        .map(|text| text.trim().to_owned())
        .filter(|text| !text.is_empty())
}

#[cfg(target_os = "linux")]
fn system_user_name() -> Option<String> {
    // /proc/self/status 的 Uid 行：真实、有效、保存、文件系统 uid，取第一个。
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    let uid = status
        .lines()
        .find_map(|line| line.strip_prefix("Uid:"))
        .and_then(|rest| rest.split_whitespace().next())?;
    let passwd = std::fs::read_to_string("/etc/passwd").ok()?;
    passwd.lines().find_map(|line| {
        let mut fields = line.split(':');
        let name = fields.next()?;
        fields.next()?; // 口令字段
        (fields.next()? == uid).then(|| name.to_owned())
    })
}

#[cfg(not(any(windows, target_os = "linux")))]
fn system_host_name() -> Option<String> {
    None
}

#[cfg(not(any(windows, target_os = "linux")))]
fn system_user_name() -> Option<String> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identity_is_never_empty() {
        // 只断言非空：具体值取决于机器，不该写死。
        assert!(!host_name().trim().is_empty());
        assert!(!user_name().trim().is_empty());
    }

    #[cfg(windows)]
    #[test]
    fn windows_identity_comes_from_the_system_api() {
        // 和环境变量里的值对得上（大小写可能不同），说明不靠环境变量也能拿到同一结果。
        let computer = std::env::var("COMPUTERNAME").expect("会话里应有 COMPUTERNAME");
        assert_eq!(
            system_host_name().unwrap().to_ascii_uppercase(),
            computer.to_ascii_uppercase()
        );
        let user = std::env::var("USERNAME").expect("会话里应有 USERNAME");
        assert_eq!(
            system_user_name().unwrap().to_ascii_uppercase(),
            user.to_ascii_uppercase()
        );
    }
}
