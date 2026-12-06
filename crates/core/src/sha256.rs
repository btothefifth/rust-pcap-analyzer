//! SHA-256 for content identity, not a signature or proof of provenance.
//! Known-answer vectors are in the tests below; golden outputs pin the hashes the tools print.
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
#[derive(Clone)]
pub struct Sha256 {
    state: [u32; 8],
    buffer: [u8; 64],
    used: usize,
    bytes: u64,
}
impl Default for Sha256 {
    fn default() -> Self {
        Self::new()
    }
}
impl Sha256 {
    pub fn new() -> Self {
        Self {
            state: [
                0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
                0x5be0cd19,
            ],
            buffer: [0; 64],
            used: 0,
            bytes: 0,
        }
    }
    pub fn update(&mut self, mut data: &[u8]) {
        self.bytes = self.bytes.wrapping_add(data.len() as u64);
        if self.used != 0 {
            let n = (64 - self.used).min(data.len());
            self.buffer[self.used..self.used + n].copy_from_slice(&data[..n]);
            self.used += n;
            data = &data[n..];
            if self.used == 64 {
                let block = self.buffer;
                self.compress(&block);
                self.used = 0;
            }
        }
        let mut chunks = data.chunks_exact(64);
        for chunk in chunks.by_ref() {
            let block: &[u8; 64] = chunk.try_into().expect("64-byte chunk");
            self.compress(block);
        }
        data = chunks.remainder();
        if !data.is_empty() {
            self.buffer[..data.len()].copy_from_slice(data);
            self.used = data.len();
        }
    }
    fn compress(&mut self, block: &[u8; 64]) {
        let mut w = [0u32; 64];
        let mut i = 0;
        while i < 16 {
            let p = i * 4;
            w[i] = u32::from_be_bytes([block[p], block[p + 1], block[p + 2], block[p + 3]]);
            i += 1;
        }
        while i < 64 {
            let x = w[i - 15];
            let y = w[i - 2];
            let s0 = x.rotate_right(7) ^ x.rotate_right(18) ^ (x >> 3);
            let s1 = y.rotate_right(17) ^ y.rotate_right(19) ^ (y >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
            i += 1;
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = self.state;
        macro_rules! round {
            ($a:ident, $b:ident, $c:ident, $d:ident, $e:ident, $f:ident, $g:ident, $h:ident, $idx:expr) => {{
                let s1 = $e.rotate_right(6) ^ $e.rotate_right(11) ^ $e.rotate_right(25);
                let ch = ($e & $f) ^ (!$e & $g);
                let t1 = $h
                    .wrapping_add(s1)
                    .wrapping_add(ch)
                    .wrapping_add(K[$idx])
                    .wrapping_add(w[$idx]);
                let s0 = $a.rotate_right(2) ^ $a.rotate_right(13) ^ $a.rotate_right(22);
                let maj = ($a & $b) ^ ($a & $c) ^ ($b & $c);
                $d = $d.wrapping_add(t1);
                $h = t1.wrapping_add(s0.wrapping_add(maj));
            }};
        }
        macro_rules! round8 {
            ($base:expr) => {{
                round!(a, b, c, d, e, f, g, h, $base);
                round!(h, a, b, c, d, e, f, g, $base + 1);
                round!(g, h, a, b, c, d, e, f, $base + 2);
                round!(f, g, h, a, b, c, d, e, $base + 3);
                round!(e, f, g, h, a, b, c, d, $base + 4);
                round!(d, e, f, g, h, a, b, c, $base + 5);
                round!(c, d, e, f, g, h, a, b, $base + 6);
                round!(b, c, d, e, f, g, h, a, $base + 7);
            }};
        }
        round8!(0);
        round8!(8);
        round8!(16);
        round8!(24);
        round8!(32);
        round8!(40);
        round8!(48);
        round8!(56);
        self.state[0] = self.state[0].wrapping_add(a);
        self.state[1] = self.state[1].wrapping_add(b);
        self.state[2] = self.state[2].wrapping_add(c);
        self.state[3] = self.state[3].wrapping_add(d);
        self.state[4] = self.state[4].wrapping_add(e);
        self.state[5] = self.state[5].wrapping_add(f);
        self.state[6] = self.state[6].wrapping_add(g);
        self.state[7] = self.state[7].wrapping_add(h);
    }
    pub fn finalize(mut self) -> [u8; 32] {
        let bits = self.bytes.wrapping_mul(8);
        self.buffer[self.used] = 0x80;
        self.used += 1;
        if self.used > 56 {
            self.buffer[self.used..].fill(0);
            let block = self.buffer;
            self.compress(&block);
            self.buffer.fill(0);
        } else {
            self.buffer[self.used..56].fill(0);
        }
        self.buffer[56..64].copy_from_slice(&bits.to_be_bytes());
        let block = self.buffer;
        self.compress(&block);
        let mut out = [0u8; 32];
        for (i, word) in self.state.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }
}
pub fn digest(data: &[u8]) -> [u8; 32] {
    if data.len() == 1 {
        static SINGLE_BYTE: std::sync::OnceLock<[[u8; 32]; 256]> = std::sync::OnceLock::new();
        let table = SINGLE_BYTE.get_or_init(|| {
            let mut out = [[0u8; 32]; 256];
            for (i, slot) in out.iter_mut().enumerate() {
                *slot = digest_short(&[i as u8]);
            }
            out
        });
        return table[usize::from(data[0])];
    }
    if data.len() <= 55 {
        return digest_short(data);
    }
    let mut h = Sha256::new();
    h.update(data);
    h.finalize()
}
fn digest_short(data: &[u8]) -> [u8; 32] {
    let mut block = [0u8; 64];
    block[..data.len()].copy_from_slice(data);
    block[data.len()] = 0x80;
    let bits = (data.len() as u64).wrapping_mul(8);
    block[56..64].copy_from_slice(&bits.to_be_bytes());
    let mut h = Sha256::new();
    h.compress(&block);
    let mut out = [0u8; 32];
    for (i, word) in h.state.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}
/// Lowercase hexadecimal text; the encoder itself lives in [`crate::hex`].
pub fn hex(data: &[u8]) -> String {
    crate::hex::encode(data)
}

#[cfg(test)]
mod tests {
    use super::{digest, hex, Sha256};

    fn pattern(n: usize) -> Vec<u8> {
        (0..n).map(|i| ((i * 7 + 3) % 256) as u8).collect()
    }

    #[test]
    fn known_answers_cover_the_single_byte_short_and_block_paths() {
        // FIPS 180-2 vectors, and the pattern lengths around the one-block
        // padding boundary computed with Python's hashlib.
        let cases: [(&[u8], &str); 4] = [
            (
                b"",
                "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            ),
            (
                b"abc",
                "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            ),
            (
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
                "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
            ),
            (
                b"\xff",
                "a8100ae6aa1940d0b663bb31cd466142ebbdbd5187131b92d93818987832eb89",
            ),
        ];
        for (data, expected) in cases {
            assert_eq!(hex(&digest(data)), expected);
        }
        for (n, expected) in [
            (
                55,
                "e7313d333c272e639f790978283f9eb392e843d0f29b7016828bb1daa4aac70b",
            ),
            (
                56,
                "4324d65f3c103567f5589c710bc08f8523f929a9272e3af36fc968e52abc6c27",
            ),
            (
                64,
                "39e3d7b6b5d075d37d053ad89b24b41bef4f3c29760c84447cab3f3be1882241",
            ),
            (
                119,
                "9ce7368e4daf32341631b492e80359dc9f594b48453cd0dd5bf0b19279cc177e",
            ),
        ] {
            assert_eq!(hex(&digest(&pattern(n))), expected, "length {n}");
        }
        assert_eq!(
            hex(&digest(&vec![b'a'; 1_000_000])),
            "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
        );
    }

    #[test]
    fn one_shot_digest_matches_streaming_updates_at_every_split() {
        for n in 0..=200 {
            let data = pattern(n);
            let expected = digest(&data);
            for chunk in [1, 3, 55, 63, 64, 65] {
                let mut h = Sha256::new();
                for part in data.chunks(chunk) {
                    h.update(part);
                }
                assert_eq!(h.finalize(), expected, "length {n}, chunk {chunk}");
            }
        }
        for byte in 0..=255u8 {
            let mut h = Sha256::new();
            h.update(&[byte]);
            assert_eq!(digest(&[byte]), h.finalize(), "byte {byte}");
        }
    }
}
