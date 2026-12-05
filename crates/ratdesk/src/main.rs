//! RatDesk 单二进制入口：`serve` / `relay` 已接 WP3；`connect` 属 WP7。
#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use ratdesk_core::clock::SystemClock;
use ratdesk_core::desktop::DesktopRegistry;
use ratdesk_core::fs::Fs;
use ratdesk_core::lockout::Lockout;
use ratdesk_core::platform::Platform;
use ratdesk_core::server::{ServerConfig, ServerCtx};
use ratdesk_core::tokens::Tokens;
use ratdesk_net::{cert, listen, relay, tls};
use ratdesk_platform::cli::CliSystem;
use ratdesk_platform::realfs::RealFs;
use ratdesk_proto::DEFAULT_PORT;
use ratdesk_proto::auth;

fn main() -> ExitCode {
    match run(std::env::args().skip(1).collect()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{error}");
            ExitCode::FAILURE
        }
    }
}

fn run(args: Vec<String>) -> Result<(), String> {
    match args.first().map(String::as_str) {
        Some("serve") => serve(&args[1..]),
        Some("relay") => relay_cmd(&args[1..]),
        Some("connect") => Err("connect（控制端）属 WP7，尚未实现".into()),
        Some("-h") | Some("--help") | None => {
            print_help();
            Ok(())
        }
        Some(other) => Err(format!("未知子命令: {other}（用 --help 查看用法）")),
    }
}

fn print_help() {
    println!(
        "ratdesk {}\n\n\
         用法:\n  \
         ratdesk serve --password <密码> [--port {DEFAULT_PORT}] [--root DIR] [--allow CIDR] [--no-exec] [--read-only] [--relay HOST[:PORT[:PASSWORD]]]\n  \
         ratdesk relay --password <密码> [--port 47780] [--insecure-relay]\n\n\
         connect / GUI 尚未实现。",
        env!("CARGO_PKG_VERSION")
    );
}

fn serve(args: &[String]) -> Result<(), String> {
    let mut password = None;
    let mut password_file = None;
    let mut port = DEFAULT_PORT;
    let mut bind_host = "0.0.0.0".to_owned();
    let mut root = None;
    let mut allow = Vec::new();
    let mut relay_addr = None;
    let mut no_exec = false;
    let mut read_only = false;

    let mut index = 0;
    while index < args.len() {
        match args[index].as_str() {
            "--password" => password = Some(next_arg(args, &mut index, "--password")?),
            "--password-file" => {
                password_file = Some(next_arg(args, &mut index, "--password-file")?)
            }
            "--port" => port = parse_num(&next_arg(args, &mut index, "--port")?, "--port")?,
            "--listen" => bind_host = next_arg(args, &mut index, "--listen")?,
            "--root" => root = Some(PathBuf::from(next_arg(args, &mut index, "--root")?)),
            "--allow" => {
                allow = next_arg(args, &mut index, "--allow")?
                    .split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
                    .collect();
            }
            "--relay" => relay_addr = Some(next_arg(args, &mut index, "--relay")?),
            "--no-exec" => no_exec = true,
            "--read-only" => read_only = true,
            "-h" | "--help" => {
                print_help();
                return Ok(());
            }
            other => return Err(format!("未知参数: {other}")),
        }
        index += 1;
    }

    if let Some(path) = password_file {
        let text =
            std::fs::read_to_string(&path).map_err(|e| format!("读取密码文件 {path} 失败: {e}"))?;
        password = text.lines().next().map(|line| line.trim().to_owned());
    }
    let password = password
        .or_else(|| std::env::var("RATDESK_PASSWORD").ok())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "serve 需要 --password（或 RATDESK_PASSWORD）".to_owned())?;

    let data_dir = data_dir()?;
    let cert = cert::load_or_create(&data_dir)
        .map_err(|e| format!("加载证书 {} 失败: {e}", data_dir.display()))?;
    let server_tls = tls::server_config(&cert).map_err(|e| format!("TLS 配置失败: {e}"))?;
    let ident = auth::ident_from_fp(&cert.fingerprint);

    let platform = Arc::new(Platform {
        name: "cli",
        capturer: None,
        injector: None,
        clipboard: None,
        system: Box::new(CliSystem),
    });
    let fs: Arc<dyn Fs> = Arc::new(RealFs);
    let process_cwd = std::env::current_dir().map_err(|e| format!("读取当前目录失败: {e}"))?;
    let ctx = Arc::new(ServerCtx {
        config: ServerConfig {
            password,
            root,
            no_exec,
            read_only,
            app_version: format!("rust-{}", env!("CARGO_PKG_VERSION")),
        },
        fs,
        platform,
        clock: Arc::new(SystemClock::default()),
        tokens: Tokens::default(),
        lockout: Lockout::default(),
        desktop: DesktopRegistry::default(),
        process_cwd,
    });

    let bind = format!("{bind_host}:{port}")
        .parse()
        .map_err(|e| format!("监听地址 {bind_host}:{port} 非法: {e}"))?;
    println!(
        "RatDesk 服务端 v{}  端口: {port}",
        env!("CARGO_PKG_VERSION")
    );
    println!("本机ID(中继用): {ident}");
    if relay_addr.is_some() {
        println!("已启用中继注册");
    }
    listen::serve(
        ctx,
        listen::ListenOptions {
            bind,
            allow,
            relay: relay_addr,
            ident,
        },
        server_tls,
    )
    .map_err(|e| format!("监听失败: {e}"))
}

fn relay_cmd(args: &[String]) -> Result<(), String> {
    let mut port = ratdesk_proto::DEFAULT_RELAY_PORT;
    let mut bind = "0.0.0.0".to_owned();
    let mut password = None;
    let mut insecure = false;
    let mut index = 0;
    while index < args.len() {
        match args[index].as_str() {
            "--port" => port = parse_num(&next_arg(args, &mut index, "--port")?, "--port")?,
            "--listen" => bind = next_arg(args, &mut index, "--listen")?,
            "--password" => password = Some(next_arg(args, &mut index, "--password")?),
            "--insecure-relay" => insecure = true,
            "-h" | "--help" => {
                print_help();
                return Ok(());
            }
            other => return Err(format!("未知参数: {other}")),
        }
        index += 1;
    }
    if password.is_none() {
        password = std::env::var("RATDESK_RELAY_PASSWORD").ok();
    }
    if password.as_deref().unwrap_or("").is_empty() {
        if !insecure {
            return Err(
                "中继是公网入口，必须设 --password；仅隔离内网测试可用 --insecure-relay".into(),
            );
        }
        password = None;
    }
    let bind: std::net::SocketAddr = format!("{bind}:{port}")
        .parse()
        .map_err(|e| format!("监听地址非法: {e}"))?;
    println!(
        "RatDesk 中继服务器 v{}  端口: {port}",
        env!("CARGO_PKG_VERSION")
    );
    println!(
        "中继密码认证: {}",
        if password.is_some() {
            "已启用"
        } else {
            "未启用"
        }
    );
    relay::relay_server(bind, password).map_err(|e| format!("中继监听失败: {e}"))
}

fn next_arg(args: &[String], index: &mut usize, flag: &str) -> Result<String, String> {
    *index += 1;
    args.get(*index)
        .cloned()
        .ok_or_else(|| format!("{flag} 缺少值"))
}

fn parse_num<T: std::str::FromStr>(value: &str, flag: &str) -> Result<T, String> {
    value
        .parse()
        .map_err(|_| format!("{flag} 的值非法: {value}"))
}

fn data_dir() -> Result<PathBuf, String> {
    let home = std::env::var_os("USERPROFILE")
        .or_else(|| std::env::var_os("HOME"))
        .ok_or_else(|| "找不到 USERPROFILE/HOME，无法定位 ~/.ratdesk".to_owned())?;
    Ok(PathBuf::from(home).join(".ratdesk"))
}
