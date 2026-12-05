//! `RealFs` 在真实文件系统上的行为：链接的跟随与不跟随、目录清单、删除、悬空链接。
//!
//! 这些是需要真实依赖的集成测试：在系统临时目录下建独立目录，离开作用域时删除。
#![allow(clippy::unwrap_used)]

mod common;

use std::collections::HashMap;
use std::fs;
use std::io;
use std::path::Path;
#[cfg(windows)]
use std::process::{Command, Stdio};
#[cfg(windows)]
use std::time::{Duration, Instant};

#[cfg(windows)]
use common::{HELPER_DEADLINE, run_helper};
use common::{TempDir, write_file};
use ratdesk_core::fs::{Fs, Meta};
use ratdesk_core::session::Session;
use ratdesk_platform::realfs::RealFs;

/// 建一个指向 `target` 的目录链接：Windows 用 junction（不需要特权），类 Unix 用符号链接。
/// 两者必须在同一个目录下、名字里不含空格（原因见 Windows 分支）。
fn make_dir_link(link: &Path, target: &Path) {
    #[cfg(windows)]
    {
        // mklink 经由 cmd 启动，而 cmd /c 对引号有自己的一套规则，带空格的路径靠不住。
        // 所以把工作目录设到父目录，链接和目标都用不含空格的相对名字来建。
        let name = link.file_name().unwrap().to_str().unwrap();
        let target_name = target.file_name().unwrap().to_str().unwrap();
        assert_eq!(
            link.parent(),
            target.parent(),
            "junction 和目标要放在同一个目录下"
        );
        assert!(!name.contains(' ') && !target_name.contains(' '));
        let mut command = Command::new("cmd");
        command
            .current_dir(link.parent().unwrap())
            .args(["/c", "mklink", "/J"])
            .arg(name)
            .arg(target_name);
        let output = run_helper(&mut command, HELPER_DEADLINE)
            .unwrap_or_else(|error| panic!("mklink 没有正常结束: {error}"));
        assert!(
            output.status.success(),
            "mklink /J 失败: {}",
            ratdesk_platform::locale::decode_command_output(&output.stderr)
        );
    }
    #[cfg(not(windows))]
    {
        std::os::unix::fs::symlink(target, link).unwrap();
    }
}

/// 尽力建一个指向文件的符号链接；当前会话没有权限（Windows 未开开发者模式）时返回 false。
fn try_make_file_link(link: &Path, target: &Path) -> bool {
    #[cfg(windows)]
    {
        std::os::windows::fs::symlink_file(target, link).is_ok()
    }
    #[cfg(not(windows))]
    {
        std::os::unix::fs::symlink(target, link).unwrap();
        true
    }
}

/// 让目录暂时列不出来；离开作用域即恢复，断言失败的路径上也不会留下删不掉的目录。
struct Unreadable {
    #[cfg(windows)]
    _handle: fs::File,
    #[cfg(not(windows))]
    dir: std::path::PathBuf,
    #[cfg(not(windows))]
    original: fs::Permissions,
}

#[cfg(windows)]
fn unreadable(dir: &Path) -> Unreadable {
    use std::os::windows::fs::OpenOptionsExt;
    const FILE_SHARE_NONE: u32 = 0;
    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
    // 独占打开目录句柄且不共享：期间任何进程（包括本进程）再打开它列目录都会得到共享冲突。
    // 不动 ACL，不需要额外权限，也不会留下改不回来的目录。
    let handle = fs::OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_NONE)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(dir)
        .expect("应能独占打开目录");
    Unreadable { _handle: handle }
}

#[cfg(not(windows))]
fn unreadable(dir: &Path) -> Unreadable {
    use std::os::unix::fs::PermissionsExt;
    let original = fs::metadata(dir).unwrap().permissions();
    fs::set_permissions(dir, fs::Permissions::from_mode(0o000)).unwrap();
    Unreadable {
        dir: dir.to_path_buf(),
        original,
    }
}

impl Drop for Unreadable {
    fn drop(&mut self) {
        #[cfg(not(windows))]
        let _ = fs::set_permissions(&self.dir, self.original.clone());
    }
}

/// 取出目录清单里名为 `name` 的那一项。
fn entry_of(entries: Vec<(String, Meta)>, name: &str) -> Meta {
    entries
        .into_iter()
        .find(|(found, _)| found == name)
        .unwrap_or_else(|| panic!("目录清单里应有 {name}"))
        .1
}

#[test]
fn metadata_follows_links_and_symlink_metadata_does_not() {
    let dir = TempDir::new();
    let real = dir.path().join("real");
    fs::create_dir(&real).unwrap();
    write_file(&real.join("f.txt"), b"abc");
    let link = dir.path().join("link");
    make_dir_link(&link, &real);

    // 跟随：拿到的是目标的元数据，看不出这里有个链接。
    assert_eq!(
        RealFs.metadata(&link).unwrap(),
        RealFs.metadata(&real).unwrap()
    );
    assert_eq!(
        RealFs.metadata(&link.join("f.txt")).unwrap(),
        RealFs.metadata(&real.join("f.txt")).unwrap()
    );
    assert_eq!(
        RealFs.canonicalize(&link).unwrap(),
        RealFs.canonicalize(&real).unwrap()
    );

    // 不跟随：路径本身是链接。Windows 上 junction 在参考实现的 os.lstat 里也是目录，目录位保留；
    // 类 Unix 上符号链接不是目录。
    let own = RealFs.symlink_metadata(&link).unwrap();
    assert!(own.is_link);
    assert_eq!(own.is_dir, cfg!(windows));

    let file_link = dir.path().join("file-link");
    if !try_make_file_link(&file_link, &real.join("f.txt")) {
        eprintln!("当前会话无权创建符号链接，跳过文件符号链接的断言");
        return;
    }
    assert_eq!(
        RealFs.metadata(&file_link).unwrap(),
        RealFs.metadata(&real.join("f.txt")).unwrap()
    );
    let own = RealFs.symlink_metadata(&file_link).unwrap();
    assert!(own.is_link && !own.is_dir);
    // 目录清单不跟随链接：列出的是链接自身的元数据，不是目标的大小。
    let listed = entry_of(RealFs.read_dir(dir.path()).unwrap(), "file-link");
    assert!(listed.is_link && !listed.is_dir);
    assert_eq!(listed.len, own.len);
}

#[test]
fn listing_reports_links_and_refuses_unreadable_dirs() {
    let dir = TempDir::new();
    let real = dir.path().join("real");
    fs::create_dir(&real).unwrap();
    write_file(&real.join("f.txt"), b"abc");
    let locked = dir.path().join("locked");
    fs::create_dir(&locked).unwrap();
    write_file(&locked.join("inside.txt"), b"x");
    let link = dir.path().join("link");
    make_dir_link(&link, &real);

    let entries: HashMap<String, Meta> = RealFs.read_dir(dir.path()).unwrap().into_iter().collect();
    assert_eq!(entries.len(), 3);
    assert!(entries["real"].is_dir && !entries["real"].is_link);
    assert!(entries["locked"].is_dir && !entries["locked"].is_link);
    // 目录链接带链接标记；Windows 上同时带目录位（ls 里显示成文件夹），大小为 0。
    assert!(entries["link"].is_link);
    assert_eq!(entries["link"].is_dir, cfg!(windows));
    assert_eq!(entries["link"].len, 0);

    let guard = unreadable(&locked);
    match RealFs.read_dir(&locked) {
        // 类 Unix 上以 root 运行时权限位不生效：这条断言做不了，只提示。
        Ok(_) if cfg!(not(windows)) => eprintln!("以特权身份运行，跳过不可读目录的断言"),
        Ok(entries) => panic!("被独占打开的目录不应能列出来: {entries:?}"),
        Err(error) => {
            // 类 Unix 上是权限错误；Windows 上是共享冲突，不会和「目录不存在」混淆。
            if cfg!(not(windows)) {
                assert_eq!(error.kind(), io::ErrorKind::PermissionDenied, "{error}");
            } else {
                assert_ne!(error.kind(), io::ErrorKind::NotFound, "{error}");
            }
        }
    }
    drop(guard);
    // 恢复之后又能列出来。
    assert_eq!(RealFs.read_dir(&locked).unwrap().len(), 1);
}

#[test]
fn remove_all_deletes_the_link_itself() {
    let dir = TempDir::new();
    let real = dir.path().join("real");
    fs::create_dir(&real).unwrap();
    write_file(&real.join("f.txt"), b"abc");
    let link = dir.path().join("link");
    make_dir_link(&link, &real);

    RealFs.remove_all(&link).unwrap();
    assert!(RealFs.symlink_metadata(&link).is_err());
    // 目标内容原样保留。
    assert_eq!(fs::read(real.join("f.txt")).unwrap(), b"abc");

    // 普通目录递归删除；不存在时报错而不是悄悄成功。
    RealFs.remove_all(&real).unwrap();
    assert!(RealFs.symlink_metadata(&real).is_err());
    assert!(RealFs.remove_all(&real).is_err());
}

#[test]
fn dangling_link_is_missing_when_followed() {
    let dir = TempDir::new();
    let real = dir.path().join("real");
    fs::create_dir(&real).unwrap();
    let link = dir.path().join("link");
    make_dir_link(&link, &real);
    fs::remove_dir(&real).unwrap();

    assert_eq!(
        RealFs.metadata(&link).unwrap_err().kind(),
        io::ErrorKind::NotFound
    );
    assert!(RealFs.canonicalize(&link).is_err());
    let own = RealFs.symlink_metadata(&link).unwrap();
    assert!(own.is_link);
    // 链接还在，目标读得出来：--root 守卫据此把写入解析到 root 外并拒绝。
    let target = RealFs.read_link(&link).unwrap();
    assert_eq!(target.file_name(), real.file_name());

    RealFs.remove_all(&link).unwrap();
    assert!(RealFs.symlink_metadata(&link).is_err());
}

#[cfg(windows)]
#[test]
fn helper_commands_are_bounded() {
    // 辅助命令自己卡住时，run_helper 必须在期限内带着 TimedOut 返回，并结束整棵进程树。
    // ping 回环要跑将近一分钟，远超这里的期限；不用 pause / timeout，它们在 stdin 被重定向时会立刻退出。
    let mut command = Command::new("cmd");
    command
        .args(["/c", "ping"])
        .args(["-n", "60", "127.0.0.1"])
        .stdin(Stdio::null());
    let deadline = Duration::from_millis(500);
    let started = Instant::now();
    let error = run_helper(&mut command, deadline).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::TimedOut, "{error}");
    assert!(
        started.elapsed() < HELPER_DEADLINE,
        "超时后应及时返回，实际等了 {:?}",
        started.elapsed()
    );
}

/// `--root` 指向还没建的目录时，守卫也要认得出 root 里的路径。真实文件系统的 canonicalize 带
/// Windows 的 `\\?\` 前缀，root 取回退值时不带，两边前缀不一致会让 root 里的路径全部被误判越界。
/// 内存实现没有这个前缀，复现不出来，所以放在真实文件系统上测。
#[test]
fn root_that_does_not_exist_yet_is_still_a_root() {
    let dir = TempDir::new();
    let root = dir.path().join("fresh-root");
    let session = Session::new(Some(root.clone()), dir.path().to_path_buf());

    let inside = session
        .resolve(&RealFs, "sub/file.txt")
        .expect("root 里的路径应当放行");
    assert_eq!(inside, root.join("sub").join("file.txt"));
    let outside = session.resolve(&RealFs, "..").unwrap_err();
    assert_eq!(outside.kind(), io::ErrorKind::PermissionDenied, "{outside}");
}
