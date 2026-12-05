//! Pure-Rust streaming FIPS 180-4 SHA-256 implementation.

use std::{
    fmt::Write as _,
    fs::{self, OpenOptions},
    io::Read,
    path::Path,
};

const K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

const INITIAL_STATE: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

/// Streaming FIPS 180-4 SHA-256 hasher.
#[derive(Clone, Debug)]
pub struct Sha256 {
    state: [u32; 8],
    buffer: [u8; 64],
    buf_len: usize,
    total_bytes: u64,
}

impl Default for Sha256 {
    fn default() -> Self {
        Self::new()
    }
}

impl Sha256 {
    pub fn new() -> Self {
        Self {
            state: INITIAL_STATE,
            buffer: [0u8; 64],
            buf_len: 0,
            total_bytes: 0,
        }
    }

    pub fn update(&mut self, mut data: &[u8]) {
        self.total_bytes = self.total_bytes.wrapping_add(data.len() as u64);

        if self.buf_len > 0 {
            let need = 64 - self.buf_len;
            let take = data.len().min(need);
            self.buffer[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 64 {
                let block = self.buffer;
                compress_block(&mut self.state, &block);
                self.buf_len = 0;
            }
        }

        let (chunks, rem) = data.as_chunks::<64>();
        for chunk in chunks {
            compress_block(&mut self.state, chunk);
        }

        if !rem.is_empty() {
            self.buffer[..rem.len()].copy_from_slice(rem);
            self.buf_len = rem.len();
        }
    }

    pub fn finalize(mut self) -> [u8; 32] {
        let bit_len = self.total_bytes.wrapping_mul(8);
        self.buffer[self.buf_len] = 0x80;
        self.buf_len += 1;

        if self.buf_len > 56 {
            self.buffer[self.buf_len..].fill(0);
            let block = self.buffer;
            compress_block(&mut self.state, &block);
            self.buffer.fill(0);
        } else {
            self.buffer[self.buf_len..56].fill(0);
        }

        self.buffer[56..64].copy_from_slice(&bit_len.to_be_bytes());
        let final_block = self.buffer;
        compress_block(&mut self.state, &final_block);

        let mut digest = [0u8; 32];
        for (slot, &word) in digest
            .as_chunks_mut::<4>()
            .0
            .iter_mut()
            .zip(self.state.iter())
        {
            *slot = word.to_be_bytes();
        }
        digest
    }

    pub fn finalize_hex(self) -> String {
        let digest = self.finalize();
        let mut out = String::with_capacity(64);
        for byte in digest {
            let _ = write!(out, "{byte:02x}");
        }
        out
    }
}

fn compress_block(state: &mut [u32; 8], block: &[u8; 64]) {
    let mut w = [0u32; 64];
    for (slot, &chunk) in w[..16].iter_mut().zip(block.as_chunks::<4>().0.iter()) {
        *slot = u32::from_be_bytes(chunk);
    }
    for i in 16..64 {
        let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
        let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16]
            .wrapping_add(s0)
            .wrapping_add(w[i - 7])
            .wrapping_add(s1);
    }

    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
    for (&k_i, &w_i) in K.iter().zip(w.iter()) {
        let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let ch = (e & f) ^ ((!e) & g);
        let temp1 = h
            .wrapping_add(s1)
            .wrapping_add(ch)
            .wrapping_add(k_i)
            .wrapping_add(w_i);
        let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let temp2 = s0.wrapping_add(maj);

        h = g;
        g = f;
        f = e;
        e = d.wrapping_add(temp1);
        d = c;
        c = b;
        b = a;
        a = temp1.wrapping_add(temp2);
    }

    state[0] = state[0].wrapping_add(a);
    state[1] = state[1].wrapping_add(b);
    state[2] = state[2].wrapping_add(c);
    state[3] = state[3].wrapping_add(d);
    state[4] = state[4].wrapping_add(e);
    state[5] = state[5].wrapping_add(f);
    state[6] = state[6].wrapping_add(g);
    state[7] = state[7].wrapping_add(h);
}

/// Pure-Rust FIPS 180-4 SHA-256 hex digest (lowercase).
pub fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hasher.finalize_hex()
}

pub fn sha256_prefix16(text: &str) -> String {
    sha256_hex(text.as_bytes())[..16].to_string()
}

/// Compute lowercase SHA-256 hex digest of a regular non-symlink file with an optional byte cap.
pub(crate) fn sha256_file_hex_bounded(
    path: &Path,
    max_bytes: Option<u64>,
) -> Result<String, String> {
    let pre_meta = fs::symlink_metadata(path)
        .map_err(|e| format!("Failed inspecting `{}`: {e}", path.display()))?;
    if pre_meta.file_type().is_symlink() || !pre_meta.is_file() {
        return Err(format!(
            "Refusing symlinked or non-regular file `{}`.",
            path.display()
        ));
    }
    if let Some(limit) = max_bytes
        && pre_meta.len() > limit
    {
        return Err(format!(
            "Refusing oversized file `{}` (exceeds {limit} bytes).",
            path.display()
        ));
    }

    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    let nofollow = super::state::unix_o_nofollow();
    #[cfg(unix)]
    if nofollow != 0 {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(nofollow);
    }

    let mut file = opts
        .open(path)
        .map_err(|e| format!("Failed opening `{}`: {e}", path.display()))?;
    let fmeta = file
        .metadata()
        .map_err(|e| format!("Failed inspecting `{}`: {e}", path.display()))?;
    if !fmeta.is_file() {
        return Err(format!("Refusing non-regular file `{}`.", path.display()));
    }
    #[cfg(unix)]
    if nofollow == 0 {
        use std::os::unix::fs::MetadataExt;
        if pre_meta.dev() != fmeta.dev() || pre_meta.ino() != fmeta.ino() {
            return Err(format!(
                "Refusing file `{}` replaced during open.",
                path.display()
            ));
        }
    }
    if let Some(limit) = max_bytes
        && fmeta.len() > limit
    {
        return Err(format!(
            "Refusing oversized file `{}` (exceeds {limit} bytes).",
            path.display()
        ));
    }

    let mut hasher = Sha256::new();
    let mut buf = [0u8; 16 * 1024];
    let mut total_read: u64 = 0;
    loop {
        let n = match file.read(&mut buf) {
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(format!("Failed reading `{}`: {e}", path.display())),
        };
        if n == 0 {
            break;
        }
        total_read = total_read.saturating_add(n as u64);
        if let Some(limit) = max_bytes
            && total_read > limit
        {
            return Err(format!(
                "Refusing oversized file `{}` (exceeds {limit} bytes).",
                path.display()
            ));
        }
        hasher.update(&buf[..n]);
    }
    Ok(hasher.finalize_hex())
}

/// Compute lowercase SHA-256 hex digest of a regular non-symlink file using streaming reads.
pub fn sha256_file_hex(path: &Path) -> Result<String, String> {
    sha256_file_hex_bounded(path, None)
}

/// Verify a regular non-symlink file against an expected 64-char hex SHA-256 digest with an optional byte cap.
pub(crate) fn verify_file_sha256_bounded(
    path: &Path,
    expected_hex: &str,
    max_bytes: Option<u64>,
) -> Result<String, String> {
    let expected = expected_hex.trim().to_ascii_lowercase();
    if expected.len() != 64 || !expected.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!("Invalid expected SHA-256 digest `{expected_hex}`."));
    }
    let actual = sha256_file_hex_bounded(path, max_bytes)?;
    if actual != expected {
        return Err(format!(
            "SHA-256 verification failed for `{}`: expected `{expected}`, got `{actual}`.",
            path.display()
        ));
    }
    Ok(actual)
}

/// Verify a file against an expected 64-char hex SHA-256 digest in pure Rust.
pub fn verify_file_sha256(path: &Path, expected_hex: &str) -> Result<String, String> {
    verify_file_sha256_bounded(path, expected_hex, None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use tempfile::{NamedTempFile, TempDir};

    #[test]
    fn fips_180_4_vectors_and_streaming_match() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            sha256_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
        // FIPS 180-4 / NIST block boundary vectors (55, 56, 63, 64, 65 bytes) and 1M `'a'`.
        assert_eq!(
            sha256_hex(&[b'a'; 55]),
            "9f4390f8d30c2dd92ec9f095b65e2b9ae9b0a925a5258e241c9f1e910f734318"
        );
        assert_eq!(
            sha256_hex(&[b'a'; 56]),
            "b35439a4ac6f0948b6d6f9e3c6af0f5f590ce20f1bde7090ef7970686ec6738a"
        );
        assert_eq!(
            sha256_hex(&[b'a'; 63]),
            "7d3e74a05d7db15bce4ad9ec0658ea98e3f06eeecf16b4c6fff2da457ddc2f34"
        );
        assert_eq!(
            sha256_hex(&[b'a'; 64]),
            "ffe054fe7ae0cb6dc65c3af9b61d5209f439851db43d0ba5997337df154668eb"
        );
        assert_eq!(
            sha256_hex(&[b'a'; 65]),
            "635361c48bb9eab14198e76ea8ab7f1a41685d6ad62aa9146d301d4f17eb0ae0"
        );
        let mut million = Sha256::new();
        let thousand = [b'a'; 1000];
        for _ in 0..1000 {
            million.update(&thousand);
        }
        assert_eq!(
            million.finalize_hex(),
            "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
        );

        let payload = vec![b'x'; 131_079];
        let one_shot = sha256_hex(&payload);
        let mut streaming = Sha256::new();
        for chunk in payload.chunks(17) {
            streaming.update(chunk);
        }
        assert_eq!(streaming.finalize_hex(), one_shot);

        let mut tmp = NamedTempFile::new().expect("temp file");
        tmp.write_all(&payload).expect("write payload");
        tmp.flush().expect("flush");
        assert_eq!(verify_file_sha256(tmp.path(), &one_shot).unwrap(), one_shot);
        assert_eq!(
            verify_file_sha256(
                tmp.path(),
                &format!("  {} \n", one_shot.to_ascii_uppercase())
            )
            .unwrap(),
            one_shot
        );
        assert!(
            verify_file_sha256(
                tmp.path(),
                "0000000000000000000000000000000000000000000000000000000000000000"
            )
            .is_err()
        );
        assert!(verify_file_sha256(tmp.path(), &"a".repeat(63)).is_err());
        assert!(verify_file_sha256(tmp.path(), &"a".repeat(65)).is_err());
        assert!(verify_file_sha256(tmp.path(), &format!("{}g", "a".repeat(63))).is_err());
        assert!(sha256_file_hex_bounded(tmp.path(), Some(1024)).is_err());
    }

    #[test]
    fn sha256_file_rejects_directories_and_symlinks() {
        let tmp = TempDir::new().unwrap();
        let target = tmp.path().join("target.bin");
        std::fs::write(&target, b"hello").unwrap();
        assert!(sha256_file_hex(tmp.path()).is_err());

        #[cfg(unix)]
        {
            let link = tmp.path().join("link.bin");
            std::os::unix::fs::symlink(&target, &link).unwrap();
            let err = sha256_file_hex(&link).unwrap_err();
            assert!(
                err.contains("symlink") || err.contains("Too many levels"),
                "unexpected symlink error: {err}"
            );
            assert!(verify_file_sha256(&link, &sha256_hex(b"hello")).is_err());
        }
    }
}
