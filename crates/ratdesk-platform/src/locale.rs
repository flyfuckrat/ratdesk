//! 子进程输出的字节解码。
//!
//! 参考实现的 `_decode_out` 依次严格尝试 utf-8、gbk、cp936、locale、latin-1：cmd 类工具的输出是系统代码页，
//! git 类工具的输出是 UTF-8。标准库只带 UTF-8，Windows 上用系统的 `MultiByteToWideChar` 按代码页严格解码，
//! 不引入第三方的编码表。只按 UTF-8 解码的话，中文 Windows 上系统命令里的中文会全部变成替换符。

/// GBK / CP936 的代码页号。
#[cfg(windows)]
const CP_GBK: u32 = 936;

/// 把子进程输出解码成文本，顺序同参考实现：UTF-8 → GBK → 系统 ANSI / OEM 代码页 → latin-1。
/// latin-1 对任何字节都成立，所以结果里不会出现替换符。
pub fn decode_command_output(bytes: &[u8]) -> String {
    if let Ok(text) = std::str::from_utf8(bytes) {
        return text.to_owned();
    }
    decode_system(bytes).unwrap_or_else(|| latin1(bytes))
}

#[cfg(windows)]
fn decode_system(bytes: &[u8]) -> Option<String> {
    use windows::Win32::Globalization::{GetACP, GetOEMCP};

    // SAFETY: 两个函数都没有参数，只返回一个整数。
    let (ansi, oem) = unsafe { (GetACP(), GetOEMCP()) };
    [CP_GBK, ansi, oem]
        .into_iter()
        .find_map(|code_page| decode_code_page(bytes, code_page))
}

#[cfg(not(windows))]
fn decode_system(_bytes: &[u8]) -> Option<String> {
    // 类 Unix 平台的控制台输出基本是 UTF-8，其余交给 latin-1。
    None
}

fn latin1(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| char::from(*byte)).collect()
}

/// 用指定代码页严格解码；遇到该代码页下的非法字节时返回 `None`。
#[cfg(windows)]
pub fn decode_code_page(bytes: &[u8], code_page: u32) -> Option<String> {
    use windows::Win32::Globalization::{MB_ERR_INVALID_CHARS, MultiByteToWideChar};

    if bytes.is_empty() {
        return Some(String::new());
    }
    // SAFETY: 入参切片的长度由绑定函数填入 cbMultiByte；输出缓冲传 None 只查询需要的长度。
    let needed = unsafe { MultiByteToWideChar(code_page, MB_ERR_INVALID_CHARS, bytes, None) };
    if needed <= 0 {
        return None;
    }
    let mut wide = vec![0u16; needed as usize];
    // SAFETY: wide 的长度就是上一步系统给出的需求量。
    let written =
        unsafe { MultiByteToWideChar(code_page, MB_ERR_INVALID_CHARS, bytes, Some(&mut wide)) };
    if written != needed {
        return None;
    }
    String::from_utf16(&wide).ok()
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    #[test]
    fn utf8_needs_no_code_page() {
        assert_eq!(decode_command_output("中文 ok".as_bytes()), "中文 ok");
    }

    #[test]
    fn gbk_bytes_decode_through_code_page_936() {
        // 「中文」的 GBK 编码；显式指定代码页，结果不依赖测试机的区域设置。
        assert_eq!(
            decode_code_page(&[0xd6, 0xd0, 0xce, 0xc4], 936).unwrap(),
            "中文"
        );
    }

    #[test]
    fn incomplete_leading_byte_is_rejected() {
        // 936 下 0xD6 是双字节的首字节，单独出现属于非法序列，不能悄悄解成别的东西。
        assert_eq!(decode_code_page(&[0xd6], 936), None);
    }

    #[test]
    fn bytes_no_code_page_accepts_fall_back_to_latin1() {
        // 同参考实现的最后一档：latin-1 对任何字节都成立，输出里不会出现替换符。
        assert_eq!(decode_command_output(&[0xff, b'a']), "ÿa");
    }
}
