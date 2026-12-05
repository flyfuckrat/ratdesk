//! 黄金向量验收：期望值来自参考实现 pc/ratdesk.py（spec/vectors/gen_vectors.py 生成）。
//!
//! 规则：测试红了只修实现；不改断言、不改 v2.json。
//! WP1 完成时删掉每个 `#[ignore = "WP1 未实现"]`，`cargo test -p ratdesk-proto` 必须全绿。
// 测试辅助函数不是 #[test]，clippy.toml 的 allow-unwrap-in-tests 管不到它们。
#![allow(clippy::unwrap_used)]

use ratdesk_proto::desktop::{self, FrameHeader, FrameMeta, Rect, StreamPacket};
use ratdesk_proto::{auth, hex, ranges, wire};
use serde_json::Value;

const VECTORS: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../spec/vectors/v2.json"
));

fn vectors() -> Value {
    serde_json::from_str(VECTORS).expect("v2.json 解析失败")
}

fn s<'a>(v: &'a Value, k: &str) -> &'a str {
    v[k].as_str().unwrap_or_else(|| panic!("缺字段 {k}"))
}

fn u(v: &Value, k: &str) -> u64 {
    v[k].as_u64().unwrap_or_else(|| panic!("缺字段 {k}"))
}

/// 测试专用的 base64 解码（不为测试引入依赖）。
fn b64(s: &str) -> Vec<u8> {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = Vec::new();
    let (mut acc, mut bits) = (0u32, 0u32);
    for c in s.bytes().filter(|&c| c != b'=') {
        let v = T.iter().position(|&t| t == c).expect("非法 base64") as u32;
        acc = (acc << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    out
}

fn rects_of(v: &Value) -> Vec<Rect> {
    v["rects"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| {
            let n = |i: usize| r[i].as_u64().unwrap() as u16;
            Rect {
                x: n(0),
                y: n(1),
                w: n(2),
                h: n(3),
            }
        })
        .collect()
}

#[test]
fn vectors_match_proto_ver() {
    assert_eq!(
        u(&vectors(), "proto_ver"),
        u64::from(ratdesk_proto::PROTO_VER)
    );
}

#[test]
fn auth_key_and_proofs() {
    for c in vectors()["auth"].as_array().unwrap() {
        assert_eq!(u(c, "iters"), u64::from(auth::PBKDF_ITERS));
        let salt = hex::decode(s(c, "salt")).unwrap();
        let nc = hex::decode(s(c, "nc")).unwrap();
        let key = auth::derive_key(s(c, "password"), &salt);
        assert_eq!(
            hex::encode(&key),
            s(c, "key"),
            "password={:?}",
            s(c, "password")
        );
        assert_eq!(auth::proof_client(&key, &nc, &salt), s(c, "proof_c"));
        assert_eq!(auth::proof_server(&key, &salt, &nc), s(c, "proof_s"));
        assert!(auth::proof_eq(
            s(c, "proof_c"),
            &s(c, "proof_c").to_uppercase()
        ));
        assert!(!auth::proof_eq(s(c, "proof_c"), s(c, "proof_s")));
    }
}

#[test]
fn relay_auth_digests() {
    for c in vectors()["relay_auth"].as_array().unwrap() {
        let pw = c["password"].as_str();
        assert_eq!(
            auth::relay_auth(pw, s(c, "role"), s(c, "session"), s(c, "id")),
            s(c, "auth")
        );
    }
}

#[test]
fn ident_from_fingerprint() {
    for c in vectors()["ident_from_fp"].as_array().unwrap() {
        assert_eq!(auth::ident_from_fp(s(c, "fp")), s(c, "id"));
    }
}

#[test]
fn split_ranges_and_auto_streams() {
    let v = vectors();
    for c in v["split_ranges"].as_array().unwrap() {
        let want: Vec<(u64, u64)> = c["ranges"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| (r[0].as_u64().unwrap(), r[1].as_u64().unwrap()))
            .collect();
        let got = ranges::split_ranges(u(c, "size"), u(c, "k") as u32);
        assert_eq!(got, want, "size={} k={}", u(c, "size"), u(c, "k"));
    }
    for c in v["auto_streams"].as_array().unwrap() {
        assert_eq!(
            u64::from(ranges::auto_streams(u(c, "size"))),
            u(c, "streams")
        );
    }
}

fn sha256_hex(b: &[u8]) -> String {
    use sha2::Digest;
    hex::encode(&sha2::Sha256::digest(b))
}

/// 把 Python 写出的完整线路字节解成：帧头 + 拼好的原始像素。
fn decode_python_wire(wire_bytes: &[u8]) -> (FrameHeader, Vec<u8>, Vec<Vec<u8>>) {
    let mut cur = std::io::Cursor::new(wire_bytes);
    let head = wire::read_packet(&mut cur, wire::MSG_MAX).unwrap();
    let hdr = match desktop::classify(&head).unwrap() {
        StreamPacket::Frame(h) => h,
        other => panic!("首包应是帧头，实际 {other:?}"),
    };
    let mut raw = Vec::new();
    let mut chunks = Vec::new();
    for _ in 0..hdr.nchunk {
        let pkt = wire::read_packet(&mut cur, wire::MSG_MAX).unwrap();
        desktop::decode_chunk(&pkt, &mut raw).unwrap();
        chunks.push(pkt);
    }
    assert_eq!(cur.position() as usize, wire_bytes.len(), "线路字节有剩余");
    (hdr, raw, chunks)
}

#[test]
fn frames_decode_python_wire() {
    for f in vectors()["frames"].as_array().unwrap() {
        let (hdr, raw, _) = decode_python_wire(&b64(s(f, "wire_b64")));
        assert_eq!(
            hdr.encode(),
            hex::decode(s(f, "header")).unwrap(),
            "{}",
            s(f, "name")
        );
        assert_eq!(FrameHeader::decode(&hdr.encode()).unwrap(), hdr);
        assert_eq!(
            (u64::from(hdr.sw), u64::from(hdr.sh)),
            (u(f, "sw"), u(f, "sh"))
        );
        assert_eq!(u64::from(hdr.scale), u(f, "scale"));
        assert_eq!(hdr.full, f["full"].as_bool().unwrap());
        assert_eq!(hdr.rects, rects_of(f));
        assert_eq!(raw.len() as u64, u(f, "raw_len"));
        assert_eq!(sha256_hex(&raw), s(f, "raw_sha256"));
        if let Some(r) = f["raw_b64"].as_str() {
            assert_eq!(raw, b64(r));
        }
    }
}

#[test]
fn frames_encode_roundtrip() {
    for f in vectors()["frames"].as_array().unwrap() {
        let (hdr, raw, py_chunks) = decode_python_wire(&b64(s(f, "wire_b64")));
        let meta = FrameMeta {
            sw: hdr.sw,
            sh: hdr.sh,
            scale: hdr.scale,
            full: hdr.full,
        };
        let pkts = desktop::encode_frame(meta, &hdr.rects, &raw, 1, desktop::DESKTOP_CHUNK);
        // 帧头逐字节一致；块的压缩字节允许和 Python 不同（zlib 实现不同），但「压不动就发原文」的判定要一致。
        assert_eq!(pkts[0], hex::decode(s(f, "header")).unwrap());
        assert_eq!(pkts.len(), py_chunks.len() + 1);
        let mut back = Vec::new();
        for (ours, theirs) in pkts[1..].iter().zip(&py_chunks) {
            let stored = |p: &[u8]| p[0..4] == p[4..8];
            assert_eq!(stored(ours), stored(theirs), "未压缩判定与 Python 不一致");
            desktop::decode_chunk(ours, &mut back).unwrap();
        }
        assert_eq!(back, raw);
    }
}

#[test]
fn apply_and_extract_rects_roundtrip() {
    let (sw, sh) = (16u16, 8u16);
    let mut buf = vec![0u8; usize::from(sw) * usize::from(sh) * desktop::BPP];
    let rects = [
        Rect {
            x: 1,
            y: 2,
            w: 3,
            h: 2,
        },
        Rect {
            x: 15,
            y: 7,
            w: 1,
            h: 1,
        },
    ];
    let raw: Vec<u8> = (0..rects.iter().map(Rect::byte_len).sum::<usize>())
        .map(|i| i as u8)
        .collect();
    desktop::apply_rects(&mut buf, sw, sh, &rects, &raw).unwrap();
    let mut back = Vec::new();
    for r in rects {
        desktop::extract_rect(&buf, usize::from(sw) * desktop::BPP, r, &mut back);
    }
    assert_eq!(back, raw);
    // 越界矩形必须报错，且缓冲不变
    let before = buf.clone();
    assert!(
        desktop::apply_rects(
            &mut buf,
            sw,
            sh,
            &[Rect {
                x: 15,
                y: 0,
                w: 2,
                h: 1
            }],
            &[0; 8]
        )
        .is_err()
    );
    assert_eq!(buf, before);
}
