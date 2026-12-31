//! .fcvault 容器格式与加解密核心。
//!
//! 布局(全部小端):
//! ```text
//! magic "FCV1" (4)
//! flags u32            // bit0: 加密成功后删除源文件夹
//! argon2 m_cost u32 (KiB) | t_cost u32 | p_cost u32
//! kdf_salt [16]
//! manifest_len u64 | manifest_nonce [12] | manifest_ct (含 16 字节 tag)
//! entry_count u64
//! 每个条目:
//!   rel_path_len u32 | rel_path (UTF-8, '/' 分隔)
//!   is_dir u8 | mode u32 (unix 权限,Windows 上为 0)
//!   mtime i64 (unix 秒)
//!   file_size u64 (目录为 0)
//!   chunk_count u64
//!   每块: ct_len u32 | nonce [12] | ct (明文 ≤ 1 MiB + 16 字节 tag)
//! ```
//! 文件分块 AES-256-GCM,nonce = 随机 8 字节前缀 + 块序号(u32 LE),
//! AAD = 路径哈希 || 块序号 || 是否末块,防止块重排/截断/跨文件调换。

use std::fs::{self, File};
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use argon2::{Algorithm, Argon2, Params, Version};
use rand::RngCore;
use walkdir::WalkDir;
use zeroize::Zeroizing;

pub const MAGIC: &[u8; 4] = b"FCV1";
pub const CHUNK: usize = 1024 * 1024;
const TAG: usize = 16;
/// Argon2id:64 MiB / 3 轮 / 1 并行度,交互式解锁约几百毫秒。
const M_COST: u32 = 64 * 1024;
const T_COST: u32 = 3;
const P_COST: u32 = 1;

#[derive(Debug)]
pub enum Error {
    Io(io::Error),
    BadFormat(&'static str),
    WrongPassword,
    Exists(PathBuf),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Io(e) => write!(f, "IO 错误: {e}"),
            Error::BadFormat(s) => write!(f, "文件格式损坏或不支持: {s}"),
            Error::WrongPassword => write!(f, "密码错误或文件已损坏"),
            Error::Exists(p) => write!(f, "目标已存在,拒绝覆盖: {}", p.display()),
        }
    }
}
impl std::error::Error for Error {}
impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        Error::Io(e)
    }
}

type Result<T> = std::result::Result<T, Error>;

fn derive_key(password: &str, salt: &[u8], m: u32, t: u32, p: u32) -> Result<Zeroizing<[u8; 32]>> {
    let params = Params::new(m, t, p, Some(32)).map_err(|_| Error::BadFormat("argon2 参数"))?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = Zeroizing::new([0u8; 32]);
    argon
        .hash_password_into(password.as_bytes(), salt, key.as_mut())
        .map_err(|_| Error::BadFormat("argon2 计算失败"))?;
    Ok(key)
}

fn path_hash(rel: &str) -> [u8; 8] {
    // FNV-1a 64:仅用于 AAD 域分隔,不承担密码学强度(GCM tag 保证完整性)。
    let mut h: u64 = 0xcbf29ce484222325;
    for b in rel.as_bytes() {
        h ^= *b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    h.to_le_bytes()
}

fn chunk_nonce(prefix: &[u8; 8], idx: u64) -> [u8; 12] {
    let mut n = [0u8; 12];
    n[..8].copy_from_slice(prefix);
    n[8..].copy_from_slice(&(idx as u32).to_le_bytes());
    n
}

fn chunk_aad(ph: &[u8; 8], idx: u64, last: bool) -> [u8; 13] {
    let mut a = [0u8; 13];
    a[..8].copy_from_slice(ph);
    a[8..12].copy_from_slice(&(idx as u32).to_le_bytes());
    a[12] = last as u8;
    a
}

fn seal(cipher: &Aes256Gcm, nonce: &[u8; 12], aad: &[u8], plain: &[u8]) -> Result<Vec<u8>> {
    cipher
        .encrypt(Nonce::from_slice(nonce), Payload { msg: plain, aad })
        .map_err(|_| Error::BadFormat("加密失败"))
}

fn open(cipher: &Aes256Gcm, nonce: &[u8; 12], aad: &[u8], ct: &[u8]) -> Result<Vec<u8>> {
    cipher
        .decrypt(Nonce::from_slice(nonce), Payload { msg: ct, aad })
        .map_err(|_| Error::WrongPassword)
}

// ---------- 小端读写辅助 ----------

trait WriteLe: Write {
    fn u8(&mut self, v: u8) -> io::Result<()> {
        self.write_all(&[v])
    }
    fn u32(&mut self, v: u32) -> io::Result<()> {
        self.write_all(&v.to_le_bytes())
    }
    fn u64(&mut self, v: u64) -> io::Result<()> {
        self.write_all(&v.to_le_bytes())
    }
    fn i64(&mut self, v: i64) -> io::Result<()> {
        self.write_all(&v.to_le_bytes())
    }
    fn blob(&mut self, v: &[u8]) -> io::Result<()> {
        self.u64(v.len() as u64)?;
        self.write_all(v)
    }
}
impl<W: Write> WriteLe for W {}

trait ReadLe: Read {
    fn arr<const N: usize>(&mut self) -> Result<[u8; N]> {
        let mut b = [0u8; N];
        self.read_exact(&mut b)?;
        Ok(b)
    }
    fn u8(&mut self) -> Result<u8> {
        Ok(self.arr::<1>()?[0])
    }
    fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_le_bytes(self.arr()?))
    }
    fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_le_bytes(self.arr()?))
    }
    fn i64(&mut self) -> Result<i64> {
        Ok(i64::from_le_bytes(self.arr()?))
    }
    fn blob(&mut self, max: usize) -> Result<Vec<u8>> {
        let n = self.u64()? as usize;
        if n > max {
            return Err(Error::BadFormat("长度字段超限"));
        }
        let mut v = vec![0u8; n];
        self.read_exact(&mut v)?;
        Ok(v)
    }
}
impl<R: Read> ReadLe for R {}

fn mtime_of(meta: &fs::Metadata) -> i64 {
    meta.modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn set_mtime(path: &Path, secs: i64) {
    if secs <= 0 {
        return;
    }
    let t = UNIX_EPOCH + Duration::from_secs(secs as u64);
    // 尽力恢复修改时间;失败不影响数据。
    if let Ok(f) = fs::OpenOptions::new().write(true).open(path) {
        let _ = f.set_modified(t);
    }
}

/// 收集目录条目(含空目录),相对路径用 '/' 分隔,按路径排序保证确定性。
fn collect(root: &Path) -> Result<Vec<(String, PathBuf, fs::Metadata)>> {
    let mut out = Vec::new();
    for e in WalkDir::new(root).min_depth(1).sort_by_file_name() {
        let e = e.map_err(|e| Error::Io(e.into()))?;
        let rel = e
            .path()
            .strip_prefix(root)
            .unwrap()
            .components()
            .map(|c| c.as_os_str().to_string_lossy())
            .collect::<Vec<_>>()
            .join("/");
        let meta = e.metadata().map_err(|err| Error::Io(err.into()))?;
        out.push((rel, e.path().to_path_buf(), meta));
    }
    Ok(out)
}

/// 加密 `src` 目录到 `dest`(.fcvault)。成功后若 `delete_src` 则删除源目录。
pub fn encrypt_dir(src: &Path, dest: &Path, password: &str, delete_src: bool) -> Result<u64> {
    if !src.is_dir() {
        return Err(Error::BadFormat("源不是文件夹"));
    }
    if dest.exists() {
        return Err(Error::Exists(dest.to_path_buf()));
    }
    let entries = collect(src)?;

    let mut salt = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut salt);
    let key = derive_key(password, &salt, M_COST, T_COST, P_COST)?;
    let cipher = Aes256Gcm::new(key.as_ref().into());

    // 临时文件写完再改名,中途失败不留半成品。
    let tmp = dest.with_extension("fcvault.tmp");
    let count = {
        let mut w = BufWriter::new(File::create(&tmp)?);
        w.write_all(MAGIC)?;
        w.u32(delete_src as u32)?;
        w.u32(M_COST)?;
        w.u32(T_COST)?;
        w.u32(P_COST)?;
        w.write_all(&salt)?;

        // manifest:源文件夹名,解密时据此还原。
        let name = src
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|| "folder".into());
        let manifest = serde_json::json!({ "name": name, "version": 1 });
        let mplain = serde_json::to_vec(&manifest).map_err(|_| Error::BadFormat("manifest"))?;
        let mut mn = [0u8; 12];
        rand::thread_rng().fill_bytes(&mut mn);
        let mct = seal(&cipher, &mn, b"FCV1-manifest", &mplain)?;
        w.blob(&mct)?;
        w.write_all(&mn)?;

        w.u64(entries.len() as u64)?;
        for (rel, path, meta) in &entries {
            let ph = path_hash(rel);
            let rb = rel.as_bytes();
            if rb.len() > u32::MAX as usize {
                return Err(Error::BadFormat("路径过长"));
            }
            w.u32(rb.len() as u32)?;
            w.write_all(rb)?;
            let is_dir = meta.is_dir();
            w.u8(is_dir as u8)?;
            w.u32(0)?; // mode 预留
            w.i64(mtime_of(meta))?;
            let size = if is_dir { 0 } else { meta.len() };
            w.u64(size)?;
            let chunks = if is_dir { 0 } else { size.div_ceil(CHUNK as u64) };
            w.u64(chunks)?;
            if !is_dir {
                let mut f = BufReader::new(File::open(path)?);
                let mut prefix = [0u8; 8];
                rand::thread_rng().fill_bytes(&mut prefix);
                let mut buf = vec![0u8; CHUNK];
                let mut remaining = size;
                for i in 0..chunks {
                    let want = remaining.min(CHUNK as u64) as usize;
                    f.read_exact(&mut buf[..want])?;
                    remaining -= want as u64;
                    let last = remaining == 0;
                    let nonce = chunk_nonce(&prefix, i);
                    let aad = chunk_aad(&ph, i, last);
                    let ct = seal(&cipher, &nonce, &aad, &buf[..want])?;
                    w.u32(ct.len() as u32)?;
                    w.write_all(&nonce)?;
                    w.write_all(&ct)?;
                }
            }
        }
        w.flush()?;
        entries.len() as u64
    };
    fs::rename(&tmp, dest)?;
    if delete_src {
        fs::remove_dir_all(src)?;
    }
    Ok(count)
}

struct Header {
    cipher: Aes256Gcm,
    folder_name: String,
    delete_src_flag: bool,
}

fn read_header(r: &mut impl Read, password: &str) -> Result<Header> {
    if &r.arr::<4>()? != MAGIC {
        return Err(Error::BadFormat("不是 .fcvault 文件"));
    }
    let flags = r.u32()?;
    let (m, t, p) = (r.u32()?, r.u32()?, r.u32()?);
    if m > 4 * 1024 * 1024 || t > 64 || p > 16 {
        return Err(Error::BadFormat("KDF 参数异常"));
    }
    let salt = r.arr::<16>()?;
    let key = derive_key(password, &salt, m, t, p)?;
    let cipher = Aes256Gcm::new(key.as_ref().into());
    let mct = r.blob(1 << 20)?;
    let mn = r.arr::<12>()?;
    let mplain = open(&cipher, &mn, b"FCV1-manifest", &mct)?;
    let v: serde_json::Value =
        serde_json::from_slice(&mplain).map_err(|_| Error::BadFormat("manifest 解析失败"))?;
    let name = v["name"]
        .as_str()
        .ok_or(Error::BadFormat("manifest 缺少名称"))?
        .to_string();
    if name.is_empty()
        || name.contains(['/', '\\', ':'])
        || name == "."
        || name == ".."
    {
        return Err(Error::BadFormat("非法文件夹名"));
    }
    Ok(Header { cipher, folder_name: name, delete_src_flag: flags & 1 != 0 })
}

/// 校验相对路径合法(防目录穿越)。
fn safe_rel(rel: &str) -> Result<()> {
    if rel.is_empty() || rel.len() > 4096 || rel.contains('\\') || rel.contains(':') {
        return Err(Error::BadFormat("非法路径"));
    }
    for c in rel.split('/') {
        if c.is_empty() || c == "." || c == ".." {
            return Err(Error::BadFormat("非法路径分量"));
        }
    }
    Ok(())
}

/// 解密 `src`(.fcvault)到 `parent` 目录下,还原原文件夹名。返回还原路径。
pub fn decrypt_vault(src: &Path, parent: &Path, password: &str) -> Result<PathBuf> {
    let mut r = BufReader::new(File::open(src)?);
    let h = read_header(&mut r, password)?;
    let target = parent.join(&h.folder_name);
    if target.exists() {
        return Err(Error::Exists(target));
    }
    // 先解到临时目录,全部成功后再改名到位。
    let staging = parent.join(format!(".fcvault-tmp-{}", std::process::id()));
    if staging.exists() {
        fs::remove_dir_all(&staging)?;
    }
    let result = (|| -> Result<()> {
        fs::create_dir_all(&staging)?;
        let n = r.u64()?;
        if n > 10_000_000 {
            return Err(Error::BadFormat("条目数异常"));
        }
        let mut dirs: Vec<(PathBuf, i64)> = Vec::new();
        for _ in 0..n {
            let plen = r.u32()? as usize;
            if plen > 4096 {
                return Err(Error::BadFormat("路径过长"));
            }
            let mut pb = vec![0u8; plen];
            r.read_exact(&mut pb)?;
            let rel = String::from_utf8(pb).map_err(|_| Error::BadFormat("路径编码"))?;
            safe_rel(&rel)?;
            let is_dir = r.u8()? != 0;
            let _mode = r.u32()?;
            let mtime = r.i64()?;
            let size = r.u64()?;
            let chunks = r.u64()?;
            let out = staging.join(rel.replace('/', std::path::MAIN_SEPARATOR_STR));
            if is_dir {
                fs::create_dir_all(&out)?;
                dirs.push((out, mtime));
                continue;
            }
            if let Some(p) = out.parent() {
                fs::create_dir_all(p)?;
            }
            let ph = path_hash(&rel);
            let mut w = BufWriter::new(File::create(&out)?);
            let mut written = 0u64;
            let expect_chunks = size.div_ceil(CHUNK as u64);
            if chunks != expect_chunks {
                return Err(Error::BadFormat("块数与大小不符"));
            }
            for i in 0..chunks {
                let clen = r.u32()? as usize;
                if clen < TAG || clen > CHUNK + TAG {
                    return Err(Error::BadFormat("块长度异常"));
                }
                let nonce = r.arr::<12>()?;
                let mut ct = vec![0u8; clen];
                r.read_exact(&mut ct)?;
                let last = i + 1 == chunks;
                let aad = chunk_aad(&ph, i, last);
                let plain = open(&h.cipher, &nonce, &aad, &ct)?;
                written += plain.len() as u64;
                if written > size {
                    return Err(Error::BadFormat("解密数据超出声明大小"));
                }
                w.write_all(&plain)?;
            }
            if written != size {
                return Err(Error::BadFormat("大小校验失败"));
            }
            w.flush()?;
            drop(w);
            set_mtime(&out, mtime);
        }
        // 目录时间戳倒序恢复(先子后父)。
        dirs.sort_by(|a, b| b.0.components().count().cmp(&a.0.components().count()));
        for (p, mt) in dirs {
            set_mtime(&p, mt);
        }
        Ok(())
    })();
    match result {
        Ok(()) => {
            fs::rename(&staging, &target)?;
            Ok(target)
        }
        Err(e) => {
            let _ = fs::remove_dir_all(&staging);
            Err(e)
        }
    }
}

/// 探测文件头,判断是否为 .fcvault(不校验密码)。
pub fn is_vault(path: &Path) -> bool {
    File::open(path)
        .and_then(|mut f| {
            let mut m = [0u8; 4];
            f.read_exact(&mut m)?;
            Ok(&m == MAGIC)
        })
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmpdir(tag: &str) -> PathBuf {
        use std::sync::atomic::{AtomicU64, Ordering};
        static SEQ: AtomicU64 = AtomicU64::new(0);
        // 测试并行运行,进程号不足以区分,加自增序号保证唯一。
        let n = SEQ.fetch_add(1, Ordering::SeqCst);
        let p = std::env::temp_dir().join(format!(
            "fcv-test-{tag}-{}-{n}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        p
    }

    fn make_tree(root: &Path) {
        fs::create_dir_all(root.join("sub/empty")).unwrap();
        fs::write(root.join("a.txt"), "你好,世界").unwrap();
        fs::write(root.join("sub/b.bin"), vec![7u8; CHUNK * 2 + 123]).unwrap();
        fs::write(root.join("zero.dat"), []).unwrap();
    }

    #[test]
    fn roundtrip() {
        let base = tmpdir("rt");
        let src = base.join("我的文件夹");
        make_tree(&src);
        let vault = base.join("我的文件夹.fcvault");
        let n = encrypt_dir(&src, &vault, "pw123", false).unwrap();
        assert_eq!(n, 5);
        let out_parent = base.join("out");
        fs::create_dir_all(&out_parent).unwrap();
        let restored = decrypt_vault(&vault, &out_parent, "pw123").unwrap();
        assert_eq!(restored, out_parent.join("我的文件夹"));
        assert_eq!(fs::read_to_string(restored.join("a.txt")).unwrap(), "你好,世界");
        assert_eq!(fs::read(restored.join("sub/b.bin")).unwrap(), vec![7u8; CHUNK * 2 + 123]);
        assert_eq!(fs::read(restored.join("zero.dat")).unwrap(), Vec::<u8>::new());
        assert!(restored.join("sub/empty").is_dir());
        fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn wrong_password_fails_and_leaves_nothing() {
        let base = tmpdir("wp");
        let src = base.join("d");
        make_tree(&src);
        let vault = base.join("d.fcvault");
        encrypt_dir(&src, &vault, "right", false).unwrap();
        let out = base.join("out");
        fs::create_dir_all(&out).unwrap();
        let err = decrypt_vault(&vault, &out, "wrong").unwrap_err();
        assert!(matches!(err, Error::WrongPassword), "实际错误: {err:?}");
        // 解密失败不应留下任何还原产物(源目录 d 本来就保留)。
        assert!(!out.join("d").exists());
        assert_eq!(fs::read_dir(&out).unwrap().count(), 0);
        fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn tamper_detected() {
        let base = tmpdir("tm");
        let src = base.join("d");
        fs::create_dir_all(&src).unwrap();
        fs::write(src.join("f.txt"), "hello").unwrap();
        let vault = base.join("d.fcvault");
        encrypt_dir(&src, &vault, "pw", false).unwrap();
        let mut bytes = fs::read(&vault).unwrap();
        let last = bytes.len() - 1;
        bytes[last] ^= 0xff; // 翻转密文最后一位
        fs::write(&vault, bytes).unwrap();
        let out = base.join("out");
        fs::create_dir_all(&out).unwrap();
        let err = decrypt_vault(&vault, &out, "pw").unwrap_err();
        assert!(matches!(err, Error::WrongPassword), "实际错误: {err:?}");
        assert_eq!(fs::read_dir(&out).unwrap().count(), 0);
        fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn delete_source_flag() {
        let base = tmpdir("del");
        let src = base.join("d");
        make_tree(&src);
        let vault = base.join("d.fcvault");
        encrypt_dir(&src, &vault, "pw", true).unwrap();
        assert!(!src.exists());
        let restored = decrypt_vault(&vault, &base, "pw").unwrap();
        assert!(restored.join("a.txt").exists());
        fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn refuses_overwrite() {
        let base = tmpdir("ow");
        let src = base.join("d");
        make_tree(&src);
        let vault = base.join("d.fcvault");
        encrypt_dir(&src, &vault, "pw", false).unwrap();
        let err = decrypt_vault(&vault, &base, "pw").unwrap_err();
        assert!(matches!(err, Error::Exists(_)));
        fs::remove_dir_all(&base).unwrap();
    }
}