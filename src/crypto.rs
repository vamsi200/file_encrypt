use crate::config::KdfConfig;
use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm, Nonce,
};
use argon2::{password_hash::rand_core::OsRng, Algorithm, Argon2, Params, Version};
use rand::RngCore;
use std::{
    fs::File,
    io::{self, BufReader, BufWriter, Read, Seek, SeekFrom, Write},
    path::Path,
};

use zeroize::Zeroizing;
const MAGIC: &[u8; 16] = b"FENC\0\x92\x81\x17\xA4\xC3\xB6\xD2\xE1\xF0\x55\xAA";
const HEADER: usize = 49;
const CHUNK: usize = 4096;

fn invalid(s: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, s)
}

fn cipher(password: &str, salt: &[u8], kdf: KdfConfig) -> io::Result<Aes256Gcm> {
    kdf.validate()?;
    let params = Params::new(kdf.memory_cost, kdf.iterations, kdf.parallelism, Some(32))
        .map_err(|e| io::Error::other(e.to_string()))?;
    let mut key = Zeroizing::new([0u8; 32]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(password.as_bytes(), salt, &mut *key)
        .map_err(|e| io::Error::other(e.to_string()))?;
    Aes256Gcm::new_from_slice(&*key).map_err(|_| invalid("Invalid key"))
}

fn header(kdf: KdfConfig) -> [u8; HEADER] {
    let mut h = [0; HEADER];
    h[..16].copy_from_slice(MAGIC);
    h[16] = 1;
    h[17..21].copy_from_slice(&kdf.memory_cost.to_be_bytes());
    h[21..25].copy_from_slice(&kdf.iterations.to_be_bytes());
    h[25..29].copy_from_slice(&kdf.parallelism.to_be_bytes());
    OsRng.fill_bytes(&mut h[29..]);
    h
}

fn nonce(h: &[u8; HEADER], index: u64) -> [u8; 12] {
    let mut n = [0; 12];
    n[..4].copy_from_slice(&h[45..49]);
    n[4..].copy_from_slice(&index.to_be_bytes());
    n
}

fn aad(h: &[u8; HEADER], index: u64, len: u32) -> [u8; HEADER + 12] {
    let mut a = [0; HEADER + 12];
    a[..HEADER].copy_from_slice(h);
    a[HEADER..HEADER + 8].copy_from_slice(&index.to_be_bytes());
    a[HEADER + 8..].copy_from_slice(&len.to_be_bytes());
    a
}

fn encrypt<R: Read, W: Write>(
    mut r: R,
    mut w: W,
    password: &str,
    kdf: KdfConfig,
) -> io::Result<()> {
    let h = header(kdf);
    let c = cipher(password, &h[29..45], kdf)?;
    w.write_all(&h)?;
    let mut buf = Zeroizing::new([0u8; CHUNK]);
    let mut i = 0u64;
    loop {
        let n = r.read(&mut buf[..])?;
        let len = n as u32;
        let ct = c
            .encrypt(
                Nonce::from_slice(&nonce(&h, i)),
                Payload {
                    msg: &buf[..n],
                    aad: &aad(&h, i, len),
                },
            )
            .map_err(|_| invalid("Encryption failed"))?;
        w.write_all(&len.to_be_bytes())?;
        w.write_all(&ct)?;
        if n == 0 {
            break;
        }
        i = i.checked_add(1).ok_or_else(|| invalid("Too many chunks"))?;
    }
    w.flush()
}

fn decrypt<R: Read + Seek, W: Write>(mut r: R, mut w: W, password: &str) -> io::Result<()> {
    let mut prefix = [0; 16];
    r.read_exact(&mut prefix)?;
    if &prefix != MAGIC {
        r.seek(SeekFrom::Start(0))?;
        return legacy(r, w, password);
    }

    let mut h = [0; HEADER];
    h[..16].copy_from_slice(&prefix);
    r.read_exact(&mut h[16..])?;
    if h[16] != 1 {
        return Err(invalid("Unsupported encrypted format version"));
    }
    let field = |i: usize| u32::from_be_bytes(h[i..i + 4].try_into().unwrap());
    let kdf = KdfConfig {
        memory_cost: field(17),
        iterations: field(21),
        parallelism: field(25),
    };
    let c = cipher(password, &h[29..45], kdf)?;
    let mut i = 0u64;
    let mut buf = [0u8; CHUNK + 16];

    loop {
        let mut len = [0; 4];
        r.read_exact(&mut len)?;
        let len = u32::from_be_bytes(len);
        if len as usize > CHUNK {
            return Err(invalid("Invalid chunk length"));
        }
        r.read_exact(&mut buf[..len as usize + 16])?;
        let p = Zeroizing::new(
            c.decrypt(
                Nonce::from_slice(&nonce(&h, i)),
                Payload {
                    msg: &buf[..len as usize + 16],
                    aad: &aad(&h, i, len),
                },
            )
            .map_err(|_| invalid("Authentication failed"))?,
        );
        if len == 0 {
            let mut extra = [0];
            if r.read(&mut extra)? != 0 {
                return Err(invalid("Trailing data"));
            }
            break;
        }
        w.write_all(&p)?;
        i = i.checked_add(1).ok_or_else(|| invalid("Too many chunks"))?;
    }
    w.flush()
}

fn legacy<R: Read, W: Write>(mut r: R, mut w: W, password: &str) -> io::Result<()> {
    let mut salt = [0; 16];
    r.read_exact(&mut salt)?;
    let c = cipher(password, &salt, KdfConfig::HARDENED)?;
    let mut buf = [0; CHUNK + 16];

    loop {
        let mut nonce = [0; 12];
        if r.read(&mut nonce[..1])? == 0 {
            break;
        }
        r.read_exact(&mut nonce[1..])?;
        let mut len = [0; 4];
        r.read_exact(&mut len)?;
        let n = u32::from_be_bytes(len) as usize;
        if !(16..=CHUNK + 16).contains(&n) {
            return Err(invalid("Invalid legacy chunk length"));
        }
        r.read_exact(&mut buf[..n])?;
        let p = Zeroizing::new(
            c.decrypt(Nonce::from_slice(&nonce), &buf[..n])
                .map_err(|_| invalid("Legacy authentication failed"))?,
        );
        w.write_all(&p)?;
    }
    w.flush()
}

pub fn process(
    input: &Path,
    output: &Path,
    password: &str,
    kdf: Option<KdfConfig>,
) -> io::Result<()> {
    let parent = output
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    if output.symlink_metadata().is_ok() {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "Output already exists",
        ));
    }

    let r = BufReader::new(File::open(input)?);
    let mut tmp = tempfile::NamedTempFile::new_in(parent)?;
    {
        let w = BufWriter::new(tmp.as_file_mut());
        match kdf {
            Some(k) => encrypt(r, w, password, k)?,
            None => decrypt(r, w, password)?,
        }
    }
    tmp.as_file().sync_all()?;
    tmp.persist_noclobber(output).map_err(|e| e.error)?;
    Ok(())
}
