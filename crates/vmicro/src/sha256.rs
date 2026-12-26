//! Bounded streaming SHA-256 shared by native engine and provider fixtures.

// Small std-only SHA-256 implementation so --version hashes the executable
// without adding a runtime dependency.
/// Incremental SHA-256: images are hashed while they stream through
/// bounded chunks, so peak memory never scales with the bundle size.
#[derive(Clone)]
#[allow(
    clippy::redundant_pub_crate,
    reason = "Shared private binary and native fixture visibility; unreachable_pub forbids public export"
)]
pub(super) struct Sha256State {
    h: [u32; 8],
    len_bytes: u64,
    tail: [u8; 64],
    tail_len: usize,
}

impl Sha256State {
    pub(super) const fn new() -> Self {
        Self {
            h: [
                0x6a09_e667u32,
                0xbb67_ae85,
                0x3c6e_f372,
                0xa54f_f53a,
                0x510e_527f,
                0x9b05_688c,
                0x1f83_d9ab,
                0x5be0_cd19,
            ],
            len_bytes: 0,
            tail: [0; 64],
            tail_len: 0,
        }
    }

    pub(super) fn update(&mut self, mut data: &[u8]) {
        self.len_bytes = self.len_bytes.wrapping_add(data.len() as u64);
        if self.tail_len > 0 {
            let take = (64 - self.tail_len).min(data.len());
            self.tail[self.tail_len..self.tail_len + take].copy_from_slice(&data[..take]);
            self.tail_len += take;
            data = &data[take..];
            if self.tail_len == 64 {
                let block = self.tail;
                sha256_compress(&mut self.h, &block);
                self.tail_len = 0;
            }
        }
        let (blocks, rest) = data.as_chunks::<64>();
        for block in blocks {
            sha256_compress(&mut self.h, block);
        }
        if !rest.is_empty() {
            self.tail[..rest.len()].copy_from_slice(rest);
            self.tail_len = rest.len();
        }
    }

    pub(super) fn finish_bytes(mut self) -> [u8; 32] {
        let bit_len = self.len_bytes.wrapping_mul(8);
        let rem = (self.tail_len + 1) % 64;
        let zeros = (56 + 64 - rem) % 64;
        let mut block = [0u8; 128];
        block[..self.tail_len].copy_from_slice(&self.tail[..self.tail_len]);
        let mut i = self.tail_len;
        block[i] = 0x80;
        i += 1;
        i += zeros; // the padding bytes are already zero
        block[i..i + 8].copy_from_slice(&bit_len.to_be_bytes());
        i += 8;
        debug_assert_eq!(i % 64, 0);
        for chunk in block[..i].as_chunks::<64>().0 {
            sha256_compress(&mut self.h, chunk);
        }
        let mut bytes = [0_u8; 32];
        for (word, output) in self.h.into_iter().zip(bytes.as_chunks_mut::<4>().0) {
            *output = word.to_be_bytes();
        }
        bytes
    }

    pub(super) fn finish_hex(self) -> String {
        let mut hex = String::with_capacity(64);
        for byte in self.finish_bytes() {
            use std::fmt::Write as _;
            // fmt::Write for `String` is infallible.
            let _ = write!(hex, "{byte:02x}");
        }
        hex
    }
}

// The working variables a..h follow the SHA-256 specification's own
// single-letter naming (FIPS 180-4 section 6.2.2).
// Structural debt (r11-s3 inventory): long CLI/provider orchestration function; a behavior-preserving split needs its own reviewed brief.
#[allow(clippy::too_many_lines)]
#[allow(clippy::many_single_char_names)]
fn sha256_compress(h: &mut [u32; 8], block: &[u8; 64]) {
    const K: [u32; 64] = [
        0x428a_2f98,
        0x7137_4491,
        0xb5c0_fbcf,
        0xe9b5_dba5,
        0x3956_c25b,
        0x59f1_11f1,
        0x923f_82a4,
        0xab1c_5ed5,
        0xd807_aa98,
        0x1283_5b01,
        0x2431_85be,
        0x550c_7dc3,
        0x72be_5d74,
        0x80de_b1fe,
        0x9bdc_06a7,
        0xc19b_f174,
        0xe49b_69c1,
        0xefbe_4786,
        0x0fc1_9dc6,
        0x240c_a1cc,
        0x2de9_2c6f,
        0x4a74_84aa,
        0x5cb0_a9dc,
        0x76f9_88da,
        0x983e_5152,
        0xa831_c66d,
        0xb003_27c8,
        0xbf59_7fc7,
        0xc6e0_0bf3,
        0xd5a7_9147,
        0x06ca_6351,
        0x1429_2967,
        0x27b7_0a85,
        0x2e1b_2138,
        0x4d2c_6dfc,
        0x5338_0d13,
        0x650a_7354,
        0x766a_0abb,
        0x81c2_c92e,
        0x9272_2c85,
        0xa2bf_e8a1,
        0xa81a_664b,
        0xc24b_8b70,
        0xc76c_51a3,
        0xd192_e819,
        0xd699_0624,
        0xf40e_3585,
        0x106a_a070,
        0x19a4_c116,
        0x1e37_6c08,
        0x2748_774c,
        0x34b0_bcb5,
        0x391c_0cb3,
        0x4ed8_aa4a,
        0x5b9c_ca4f,
        0x682e_6ff3,
        0x748f_82ee,
        0x78a5_636f,
        0x84c8_7814,
        0x8cc7_0208,
        0x90be_fffa,
        0xa450_6ceb,
        0xbef9_a3f7,
        0xc671_78f2,
    ];
    let mut w = [0u32; 64];
    for (i, chunk) in block.as_chunks::<4>().0.iter().enumerate() {
        w[i] = u32::from_be_bytes(*chunk);
    }
    for i in 16..64 {
        let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
        let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16]
            .wrapping_add(s0)
            .wrapping_add(w[i - 7])
            .wrapping_add(s1);
    }
    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = *h;
    for i in 0..64 {
        let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let ch = (e & f) ^ (!e & g);
        let t1 = hh
            .wrapping_add(s1)
            .wrapping_add(ch)
            .wrapping_add(K[i])
            .wrapping_add(w[i]);
        let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let t2 = s0.wrapping_add(maj);
        hh = g;
        g = f;
        f = e;
        e = d.wrapping_add(t1);
        d = c;
        c = b;
        b = a;
        a = t1.wrapping_add(t2);
    }
    for (state, value) in h.iter_mut().zip([a, b, c, d, e, f, g, hh]) {
        *state = state.wrapping_add(value);
    }
}
