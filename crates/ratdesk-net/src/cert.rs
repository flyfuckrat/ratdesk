//! 被控端证书：`~/.ratdesk/server_cert.pem` + `server_key.pem`（spec §8）。
//! **已有就原样读取，绝不重新生成**——重新生成会改变指纹和目标机 ID（spec §1.1）。

use std::fs;
use std::io::{self, BufReader};
use std::path::Path;

use ratdesk_proto::auth;
use rustls::pki_types::PrivateKeyDer;

/// 私钥的 DER 编码种类。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyKind {
    Pkcs1,
    Pkcs8,
    Sec1,
}

/// 已加载的证书与私钥。
pub struct CertBundle {
    pub cert_der: Vec<u8>,
    /// PKCS#1（Python 端写出的 `RSA PRIVATE KEY`）、PKCS#8（rcgen 新生成）或 SEC1 DER。
    pub key_der: Vec<u8>,
    pub key_kind: KeyKind,
    /// `ratdesk_proto::auth::fingerprint(cert_der)`。
    pub fingerprint: String,
}

impl std::fmt::Debug for CertBundle {
    /// `key_der` 是私钥本身，不能进 Debug 输出。
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CertBundle")
            .field("cert_der", &self.cert_der.len())
            .field("key_der", &"<redacted>")
            .field("key_kind", &self.key_kind)
            .field("fingerprint", &self.fingerprint)
            .finish()
    }
}

/// 从数据目录读取证书；两个文件都不存在时才用 rcgen 生成新的（私钥文件权限尽量收紧）。
/// 只有一个文件存在属于损坏状态：报错，不覆盖。
pub fn load_or_create(data_dir: &Path) -> io::Result<CertBundle> {
    let cert_path = data_dir.join("server_cert.pem");
    let key_path = data_dir.join("server_key.pem");
    let cert_exists = cert_path.exists();
    let key_exists = key_path.exists();

    if cert_exists != key_exists {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "证书文件不完整：{} / {} 只存在一个；请修复或删除后重新生成",
                cert_path.display(),
                key_path.display()
            ),
        ));
    }

    if !cert_exists {
        fs::create_dir_all(data_dir)?;
        let generated = rcgen::generate_simple_self_signed(vec!["ratdesk".to_owned()])
            .map_err(|e| io::Error::other(format!("生成证书失败: {e}")))?;
        fs::write(&cert_path, generated.cert.pem())?;
        fs::write(&key_path, generated.signing_key.serialize_pem())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600));
        }
        let cert_der = generated.cert.der().to_vec();
        let key_der = generated.signing_key.serialize_der();
        let fingerprint = auth::fingerprint(&cert_der);
        return Ok(CertBundle {
            cert_der,
            key_der,
            key_kind: KeyKind::Pkcs8,
            fingerprint,
        });
    }

    let mut cert_reader = BufReader::new(fs::File::open(&cert_path)?);
    let cert_der = rustls_pemfile::certs(&mut cert_reader)
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "证书文件为空"))??
        .to_vec();

    let mut key_reader = BufReader::new(fs::File::open(&key_path)?);
    let key = rustls_pemfile::private_key(&mut key_reader)?
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "私钥文件为空"))?;
    let (key_der, key_kind) = match key {
        PrivateKeyDer::Pkcs1(key) => (key.secret_pkcs1_der().to_vec(), KeyKind::Pkcs1),
        PrivateKeyDer::Pkcs8(key) => (key.secret_pkcs8_der().to_vec(), KeyKind::Pkcs8),
        PrivateKeyDer::Sec1(key) => (key.secret_sec1_der().to_vec(), KeyKind::Sec1),
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "不支持的私钥编码",
            ));
        }
    };
    let fingerprint = auth::fingerprint(&cert_der);
    Ok(CertBundle {
        cert_der,
        key_der,
        key_kind,
        fingerprint,
    })
}
