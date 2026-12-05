//! core 的契约测试。纯声明的现在就跑；依赖桩函数的标 `#[ignore = "WPn 未实现"]`，对应工作包完成时删掉。
//! 规则：测试红了只修实现，不改断言。
#![allow(clippy::unwrap_used)]

use std::path::Path;
use std::time::Duration;

use ratdesk_core::desktop::quality;
use ratdesk_core::lockout::{FAIL_MAX, LOCK_FOR, Lockout};
use ratdesk_core::resume::{Sidecar, sidecar_path};
use ratdesk_core::tokens::{TOKEN_TTL, TokenRec, Tokens};
use ratdesk_proto::msg::Monitor;

/// Python 端 json.dump 写出的 sidecar（py:1021）必须能被 Rust 读；Rust 写出的键名必须一致。
#[test]
fn sidecar_format_matches_python() {
    let py = r#"{"size": 1048576, "nstreams": 2, "done": [[0, 524288]]}"#;
    let s: Sidecar = serde_json::from_str(py).unwrap();
    assert_eq!(
        s,
        Sidecar {
            size: 1_048_576,
            nstreams: Some(2),
            done: vec![(0, 524_288)]
        }
    );
    let back: serde_json::Value = serde_json::to_value(&s).unwrap();
    assert_eq!(back, serde_json::from_str::<serde_json::Value>(py).unwrap());
}

#[test]
fn sidecar_path_appends_lpart() {
    assert_eq!(
        sidecar_path(Path::new("d/a.zip")),
        Path::new("d/a.zip.lpart")
    );
}

#[test]
fn lockout_after_eight_failures() {
    let l = Lockout::default();
    let t0 = Duration::from_secs(100);
    for _ in 0..FAIL_MAX - 1 {
        l.record_failure("1.2.3.4", t0);
    }
    assert!(l.allowed("1.2.3.4", t0), "7 次失败还不该锁");
    l.record_failure("1.2.3.4", t0);
    assert!(!l.allowed("1.2.3.4", t0));
    assert!(l.allowed("5.6.7.8", t0), "锁定按来源区分");
    assert!(l.allowed("1.2.3.4", t0 + LOCK_FOR + Duration::from_millis(1)));
}

#[test]
fn tokens_renew_on_use_and_expire() {
    let t = Tokens::default();
    let tok = t
        .issue(
            TokenRec::Speed {
                size: 1,
                down: true,
            },
            Duration::ZERO,
        )
        .unwrap();
    assert_eq!(tok.len(), 64, "32 字节随机数的 hex");
    let half = TOKEN_TTL / 2;
    assert!(t.get(&tok, half).is_some());
    // 刚才那次使用续了期：从 half 起再过不到 TTL 仍有效
    assert!(
        t.get(&tok, half + TOKEN_TTL - Duration::from_secs(1))
            .is_some()
    );
    assert!(t.get(&tok, half * 10 + TOKEN_TTL * 3).is_none());
    assert!(t.get("nope", Duration::ZERO).is_none());
}

#[test]
fn max_scale_rule() {
    let m = |w| {
        vec![Monitor {
            x: 0,
            y: 0,
            w,
            h: 1080,
            primary: true,
        }]
    };
    assert_eq!(quality::max_scale(0, &m(3840)), 1, "没传 view_w");
    assert_eq!(
        quality::max_scale(1728, &m(1920)),
        1,
        "只差 11%，不降（v1.15 修正）"
    );
    assert_eq!(quality::max_scale(1280, &m(2560)), 2);
    assert_eq!(quality::max_scale(800, &m(3840)), 4, "上限 4");
}
