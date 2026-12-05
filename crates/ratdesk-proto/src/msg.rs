//! JSON 消息类型（spec §4、§5、§6）。
//!
//! 兼容规则（spec §2）：未知字段一律忽略，缺字段取默认值。所以这里的结构体
//! 不加 `deny_unknown_fields`，可缺的字段都带 `#[serde(default)]`。
//! 控制操作的参数和响应字段多、各不相同，`ratdesk-core` 按 op 用 `serde_json::Map` 处理；
//! 这里只定义握手、数据连接首条消息和桌面两条连接上的固定消息。

use serde::{Deserialize, Serialize};

/// `auth1` 请求（spec §4.1）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Auth1 {
    pub op: String,
    /// 16 字节随机数的 hex。
    pub nc: String,
    #[serde(default)]
    pub ver: u32,
    #[serde(default)]
    pub app: String,
}

/// `auth2` 请求（spec §4.1）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Auth2 {
    pub op: String,
    pub proof: String,
}

/// 数据连接首条消息（spec §5）。它**不含** `op` 键，被控端靠这一点区分连接类型。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DataHello {
    pub token: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub offset: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub length: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idx: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub k: Option<u32>,
}

/// 画质档（spec §6.1）。非法值按 `Auto` 处理。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Quality {
    #[default]
    Auto,
    Fluent,
    Hd,
    Eco,
}

impl Quality {
    /// 宽松解析：未知或缺失一律 `Auto`（spec §6.1）。
    pub fn parse_lenient(s: Option<&str>) -> Self {
        match s {
            Some("auto") => Self::Auto,
            Some("fluent") => Self::Fluent,
            Some("hd") => Self::Hd,
            Some("eco") => Self::Eco,
            _ => Self::Auto,
        }
    }
}

/// 显示器（`desktop_begin.monitors` 的元素），虚拟屏坐标。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Monitor {
    pub x: i32,
    pub y: i32,
    pub w: u32,
    pub h: u32,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub primary: bool,
}

/// `info.caps`（spec §4.4）。缺失时控制端按「全能力 Windows」处理，见 [`Caps::legacy`]。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Caps {
    pub platform: String,
    pub desktop: bool,
    pub screen: bool,
    pub exec: bool,
    pub clip: bool,
    pub msg: bool,
    /// 能否写远端剪贴板（`clip_set`、桌面输入通道的 `clip`）。
    #[serde(default)]
    pub clip_write: bool,
    /// 被控端以 `--read-only` 启动。
    #[serde(default)]
    pub read_only: bool,
    /// 被控端以 `--no-exec` 启动。
    #[serde(default)]
    pub no_exec: bool,
}

impl Caps {
    /// 旧被控端没有 `caps` 时使用的假定值。
    pub fn legacy() -> Self {
        Self {
            platform: "win".into(),
            desktop: true,
            screen: true,
            exec: true,
            clip: true,
            clip_write: true,
            msg: true,
            read_only: false,
            no_exec: false,
        }
    }
}

/// `ls.entries` 的元素（spec §4.4）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entry {
    pub n: String,
    pub d: bool,
    pub s: u64,
    pub m: i64,
}

fn default_true() -> bool {
    true
}

/// stream 连接上的 JSON 通知（S→C，spec §6.2）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum StreamNotice {
    /// 光标形状名（未知形状控制端按 `arrow` 显示）。
    Cursor {
        shape: String,
    },
    Clip {
        text: String,
    },
    Paused {
        #[serde(default)]
        reason: String,
        #[serde(default)]
        msg: String,
    },
    Resumed,
    StreamEnd {
        #[serde(default)]
        msg: String,
    },
    /// 不认识的 op：忽略，不断开（向后兼容）。
    #[serde(other)]
    Unknown,
}

/// input 连接上的消息（C→S，spec §6.3）。除 `Bye` 外被控端不回应。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum InputEvent {
    /// 鼠标绝对移动，帧空间坐标。
    Mm {
        #[serde(default)]
        x: i32,
        #[serde(default)]
        y: i32,
    },
    /// 按下：1 左 2 右 3 中 4 X1 5 X2。
    Md {
        #[serde(default = "default_btn")]
        btn: u8,
    },
    Mu {
        #[serde(default = "default_btn")]
        btn: u8,
    },
    /// 垂直滚动，>0 向上，单位「格」。
    Wh {
        #[serde(default)]
        d: i32,
    },
    /// 水平滚动，>0 向右。
    Whh {
        #[serde(default)]
        d: i32,
    },
    /// Windows 虚拟键码 1..254。
    Kd {
        #[serde(default)]
        vk: u32,
    },
    Ku {
        #[serde(default)]
        vk: u32,
    },
    Release,
    /// 画质档；非法值按 auto（用 [`Quality::parse_lenient`]）。
    Quality {
        #[serde(default)]
        q: Option<String>,
    },
    Resync,
    Mon {
        #[serde(default)]
        i: i64,
    },
    Clipsync {
        #[serde(default = "default_true")]
        on: bool,
    },
    Clip {
        #[serde(default)]
        text: String,
    },
    View {
        #[serde(default)]
        ro: bool,
    },
    Bye,
    /// 不认识的 op：忽略（向后兼容）。
    #[serde(other)]
    Unknown,
}

fn default_btn() -> u8 {
    1
}
