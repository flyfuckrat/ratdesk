//! 远程桌面 stream 连接上的二进制包：帧头、数据块、矩形回填（spec §6.2）。

use std::io::{Read, Write};

use flate2::Compression;
use flate2::read::ZlibDecoder;
use flate2::write::ZlibEncoder;

use crate::msg::StreamNotice;
use crate::{ProtoError, Result};

/// 帧头首字节。
pub const FRAME_TAG: u8 = 0x02;
/// 发送方默认分块大小（发送方策略，接收方不得依赖，spec §6.2）。
pub const DESKTOP_CHUNK: usize = 128 * 1024;
/// 每像素字节数（BGRX）。
pub const BPP: usize = 4;

/// 帧空间里的矩形。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rect {
    pub x: u16,
    pub y: u16,
    pub w: u16,
    pub h: u16,
}

impl Rect {
    /// 该矩形的 BGRX 像素字节数。
    pub fn byte_len(&self) -> usize {
        usize::from(self.w) * usize::from(self.h) * BPP
    }
}

/// 帧头（spec §6.2）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FrameHeader {
    pub sw: u16,
    pub sh: u16,
    /// flags bit0。
    pub full: bool,
    pub scale: u8,
    pub rects: Vec<Rect>,
    pub nchunk: u32,
    pub raw_total: u32,
}

impl FrameHeader {
    /// 编码为帧负载（含首字节 0x02，不含外层 u32 长度）。
    pub fn encode(&self) -> Vec<u8> {
        let nrect = u16::try_from(self.rects.len()).expect("帧矩形数超过 u16");
        let mut out = Vec::with_capacity(9 + self.rects.len() * 8 + 8);
        out.push(FRAME_TAG);
        out.extend_from_slice(&self.sw.to_be_bytes());
        out.extend_from_slice(&self.sh.to_be_bytes());
        out.push(if self.full { 1 } else { 0 });
        out.push(self.scale);
        out.extend_from_slice(&nrect.to_be_bytes());
        for rect in &self.rects {
            out.extend_from_slice(&rect.x.to_be_bytes());
            out.extend_from_slice(&rect.y.to_be_bytes());
            out.extend_from_slice(&rect.w.to_be_bytes());
            out.extend_from_slice(&rect.h.to_be_bytes());
        }
        out.extend_from_slice(&self.nchunk.to_be_bytes());
        out.extend_from_slice(&self.raw_total.to_be_bytes());
        out
    }

    /// 从帧负载解码；首字节不是 0x02、长度和 nrect 对不上时报错。
    /// 还要校验 `raw_total == Σ rect.byte_len()`，不符就报错。
    pub fn decode(payload: &[u8]) -> Result<Self> {
        if payload.len() < 9 || payload[0] != FRAME_TAG {
            return Err(ProtoError::Malformed("帧头长度不足或标记错误"));
        }
        let sw = u16::from_be_bytes([payload[1], payload[2]]);
        let sh = u16::from_be_bytes([payload[3], payload[4]]);
        let full = payload[5] & 1 != 0;
        let scale = payload[6];
        let nrect = u16::from_be_bytes([payload[7], payload[8]]);
        let expected = 9 + usize::from(nrect) * 8 + 8;
        if payload.len() != expected {
            return Err(ProtoError::Malformed("帧头长度与 nrect 不符"));
        }
        let mut rects = Vec::with_capacity(usize::from(nrect));
        let mut off = 9;
        for _ in 0..nrect {
            rects.push(Rect {
                x: u16::from_be_bytes([payload[off], payload[off + 1]]),
                y: u16::from_be_bytes([payload[off + 2], payload[off + 3]]),
                w: u16::from_be_bytes([payload[off + 4], payload[off + 5]]),
                h: u16::from_be_bytes([payload[off + 6], payload[off + 7]]),
            });
            off += 8;
        }
        let nchunk = u32::from_be_bytes([
            payload[off],
            payload[off + 1],
            payload[off + 2],
            payload[off + 3],
        ]);
        let raw_total = u32::from_be_bytes([
            payload[off + 4],
            payload[off + 5],
            payload[off + 6],
            payload[off + 7],
        ]);
        let total: usize = rects.iter().map(Rect::byte_len).sum();
        if total != raw_total as usize {
            return Err(ProtoError::Malformed("raw_total 与矩形面积不符"));
        }
        Ok(Self {
            sw,
            sh,
            full,
            scale,
            rects,
            nchunk,
            raw_total,
        })
    }
}

/// stream 连接上一条帧负载的分类（按首字节，spec §6.2）。
#[derive(Debug)]
pub enum StreamPacket {
    /// 首字节 `{`：JSON 通知。
    Notice(crate::msg::StreamNotice),
    /// 首字节 0x02：帧头，随后有 `nchunk` 个数据块。
    Frame(FrameHeader),
}

/// 按首字节分类一条 stream 负载。未知首字节报错；未知的 JSON `op` 不报错，
/// 解成 [`crate::msg::StreamNotice::Unknown`]（向后兼容）。
pub fn classify(payload: &[u8]) -> Result<StreamPacket> {
    match payload.first() {
        Some(b'{') => {
            let notice: StreamNotice = serde_json::from_slice(payload)?;
            Ok(StreamPacket::Notice(notice))
        }
        Some(&FRAME_TAG) => FrameHeader::decode(payload).map(StreamPacket::Frame),
        _ => Err(ProtoError::Malformed("未知 stream 包首字节")),
    }
}

/// 编码一个数据块负载：`u32 comp_len | u32 raw_len | data`。
/// zlib（`level`）压缩后若 `>= raw.len() * 0.9` 就发原始数据（与 Python 发送方一致）。
pub fn encode_chunk(raw: &[u8], level: u32) -> Vec<u8> {
    let compressed = {
        let mut encoder = ZlibEncoder::new(Vec::new(), Compression::new(level.min(9)));
        encoder
            .write_all(raw)
            .ok()
            .and_then(|()| encoder.finish().ok())
    };
    let payload = match compressed {
        Some(data) if (data.len() as u128) * 10 < (raw.len() as u128) * 9 => data,
        _ => raw.to_vec(),
    };
    let mut out = Vec::with_capacity(8 + payload.len());
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend_from_slice(&(raw.len() as u32).to_be_bytes());
    out.extend_from_slice(&payload);
    out
}

/// 一个数据块解压后的上限（py:5927）。声明值超过它直接拒绝：不去分配、也不去解压。
/// Note: 上界为什么必须在分配之前查，见 .agents/notes/implemented/bug-fix/2026-12-04-rust-wire-codecs-validate-on-receive-only.md
pub const CHUNK_RAW_MAX: u32 = 512 << 20;

/// 解一个数据块负载，把原始字节追加到 `out`；`comp_len == raw_len` 表示未压缩。
/// 解压后长度不等于 `raw_len` 时报错。
pub fn decode_chunk(payload: &[u8], out: &mut Vec<u8>) -> Result<()> {
    if payload.len() < 8 {
        return Err(ProtoError::Malformed("数据块长度不足"));
    }
    let comp_len = u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]) as usize;
    let raw_len = u32::from_be_bytes([payload[4], payload[5], payload[6], payload[7]]);
    if raw_len > CHUNK_RAW_MAX {
        return Err(ProtoError::TooLarge {
            len: u64::from(raw_len),
            max: u64::from(CHUNK_RAW_MAX),
        });
    }
    let raw_len = raw_len as usize;
    if payload.len() != 8 + comp_len {
        return Err(ProtoError::Malformed("数据块长度不一致"));
    }
    let data = &payload[8..];
    if comp_len == raw_len {
        if data.len() != raw_len {
            return Err(ProtoError::Malformed("未压缩块长度不一致"));
        }
        out.extend_from_slice(data);
        return Ok(());
    }
    let mut decoder = ZlibDecoder::new(data).take(raw_len as u64 + 1);
    let mut decoded = Vec::with_capacity(raw_len.min(1024 * 1024));
    decoder
        .read_to_end(&mut decoded)
        .map_err(|_| ProtoError::Malformed("zlib 解压失败"))?;
    if decoded.len() != raw_len {
        return Err(ProtoError::Malformed("解压长度与 raw_len 不符"));
    }
    out.extend_from_slice(&decoded);
    Ok(())
}

/// 一帧的元信息（帧头里除矩形和分块计数以外的部分）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameMeta {
    pub sw: u16,
    pub sh: u16,
    pub scale: u8,
    pub full: bool,
}

/// 把整帧编码成要依次发送的帧负载：`[帧头, 块 1, 块 2, ...]`，按 `chunk` 字节切块。
/// `raw` 是各矩形依次按行主序紧凑排列的 BGRX 像素。
pub fn encode_frame(
    meta: FrameMeta,
    rects: &[Rect],
    raw: &[u8],
    level: u32,
    chunk: usize,
) -> Vec<Vec<u8>> {
    let chunk = chunk.max(1);
    let nchunk = raw.len().div_ceil(chunk);
    let header = FrameHeader {
        sw: meta.sw,
        sh: meta.sh,
        full: meta.full,
        scale: meta.scale,
        rects: rects.to_vec(),
        nchunk: u32::try_from(nchunk).expect("分块数超过 u32"),
        raw_total: u32::try_from(raw.len()).expect("帧原始字节数超过 u32"),
    };
    let mut packets = Vec::with_capacity(nchunk + 1);
    packets.push(header.encode());
    for part in raw.chunks(chunk) {
        packets.push(encode_chunk(part, level));
    }
    packets
}

/// 把 `raw`（各矩形紧凑像素，按 `rects` 顺序）回填到 `sw × sh` 的 BGRX 缓冲。
/// 矩形越界或 `raw` 长度不符时报错，缓冲保持不变。
pub fn apply_rects(buf: &mut [u8], sw: u16, sh: u16, rects: &[Rect], raw: &[u8]) -> Result<()> {
    let stride = usize::from(sw) * BPP;
    if buf.len() != stride * usize::from(sh) {
        return Err(ProtoError::Malformed("缓冲尺寸不符"));
    }
    let expected: usize = rects.iter().map(Rect::byte_len).sum();
    if raw.len() != expected {
        return Err(ProtoError::Malformed("原始像素长度与矩形不符"));
    }
    for rect in rects {
        let x = usize::from(rect.x);
        let y = usize::from(rect.y);
        let w = usize::from(rect.w);
        let h = usize::from(rect.h);
        if x + w > usize::from(sw) || y + h > usize::from(sh) {
            return Err(ProtoError::Malformed("矩形越界"));
        }
    }
    let mut off = 0;
    for rect in rects {
        let x = usize::from(rect.x) * BPP;
        let y = usize::from(rect.y);
        let row_bytes = usize::from(rect.w) * BPP;
        for row in 0..usize::from(rect.h) {
            let dst = (y + row) * stride + x;
            buf[dst..dst + row_bytes].copy_from_slice(&raw[off..off + row_bytes]);
            off += row_bytes;
        }
    }
    Ok(())
}

/// 从 `stride` 字节每行的 BGRX 缓冲里，按行把一个矩形拷成紧凑块，追加到 `out`。
pub fn extract_rect(buf: &[u8], stride: usize, r: Rect, out: &mut Vec<u8>) {
    let x = usize::from(r.x) * BPP;
    let y = usize::from(r.y);
    let row_bytes = usize::from(r.w) * BPP;
    for row in 0..usize::from(r.h) {
        let src = (y + row) * stride + x;
        out.extend_from_slice(&buf[src..src + row_bytes]);
    }
}
