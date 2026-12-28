//! Pure-Rust decoder for Windows 11 Start Menu pinned layout (`start2.bin`).
use crate::config::StartFolder;

const SEED_XOR_SYM: u32 = 0x3B21_D91E;
const SEED_XOR_PAD: u32 = 0x00AF_4D97;

struct Mt19937 {
    mt: [u32; 624],
    idx: usize,
}

impl Mt19937 {
    fn new(seed: u32) -> Self {
        let mut mt = [0u32; 624];
        mt[0] = seed;
        for i in 1..624 {
            let prev = mt[i - 1];
            mt[i] = 1_812_433_253u32.wrapping_mul(prev ^ (prev >> 30)).wrapping_add(i as u32);
        }
        Self { mt, idx: 624 }
    }

    fn twist(&mut self) {
        for i in 0..624 {
            let y = (self.mt[i] & 0x8000_0000) | (self.mt[(i + 1) % 624] & 0x7FFF_FFFF);
            let mag = if y & 1 != 0 { 0x9908_B0DF } else { 0 };
            self.mt[i] = self.mt[(i + 397) % 624] ^ (y >> 1) ^ mag;
        }
        self.idx = 0;
    }

    fn gen(&mut self) -> u32 {
        if self.idx >= 624 {
            self.twist();
        }
        let mut y = self.mt[self.idx];
        self.idx += 1;
        y ^= y >> 11;
        y ^= (y << 7) & 0x9D2C_5680;
        y ^= (y << 15) & 0xEFC6_0000;
        y ^= y >> 18;
        y
    }

    fn discard(&mut self, n: u32) {
        for _ in 0..n {
            let _ = self.gen();
        }
    }
}

fn uniform_uint(mt: &mut Mt19937, r: u32) -> u32 {
    if r == 0 {
        return 0;
    }
    if r == u32::MAX {
        return mt.gen();
    }
    let b = r + 1;
    loop {
        let v = mt.gen();
        if !(u32::MAX / b <= v / b && u32::MAX % b != r) {
            return v % b;
        }
    }
}

fn alpha_numeric(seed: u32, len: usize) -> Vec<u8> {
    let mut mt = Mt19937::new(seed);
    let mut v;
    loop {
        v = mt.gen();
        if v / 0x3E9 <= 0x417873 {
            break;
        }
    }
    mt.discard(v % 0x3E9);
    let mut out = Vec::with_capacity(len);
    for _ in 0..len {
        loop {
            v = mt.gen();
            if v / 0x60 <= 0x02AA_AAA9 {
                break;
            }
        }
        out.push(((v % 0x60) + 0x20) as u8);
    }
    out
}

fn derive_key_iv(ft_low: u32, ft_high: u32) -> ([u8; 32], [u8; 16]) {
    let mut m = Mt19937::new(ft_high ^ ft_low ^ SEED_XOR_SYM);
    let key_seed = m.gen();
    let key_len = 64 + uniform_uint(&mut m, 64) as usize;
    let iv_seed = m.gen();
    let key_vec = alpha_numeric(key_seed, key_len);
    let iv_vec = alpha_numeric(iv_seed, 16);
    let mut key = [0u8; 32];
    let mut iv = [0u8; 16];
    key.copy_from_slice(&key_vec[..32]);
    iv.copy_from_slice(&iv_vec[..16]);
    (key, iv)
}

#[rustfmt::skip]
const SBOX: [u8; 256] = [
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16,
];

#[rustfmt::skip]
const INV_SBOX: [u8; 256] = [
    0x52,0x09,0x6a,0xd5,0x30,0x36,0xa5,0x38,0xbf,0x40,0xa3,0x9e,0x81,0xf3,0xd7,0xfb,
    0x7c,0xe3,0x39,0x82,0x9b,0x2f,0xff,0x87,0x34,0x8e,0x43,0x44,0xc4,0xde,0xe9,0xcb,
    0x54,0x7b,0x94,0x32,0xa6,0xc2,0x23,0x3d,0xee,0x4c,0x95,0x0b,0x42,0xfa,0xc3,0x4e,
    0x08,0x2e,0xa1,0x66,0x28,0xd9,0x24,0xb2,0x76,0x5b,0xa2,0x49,0x6d,0x8b,0xd1,0x25,
    0x72,0xf8,0xf6,0x64,0x86,0x68,0x98,0x16,0xd4,0xa4,0x5c,0xcc,0x5d,0x65,0xb6,0x92,
    0x6c,0x70,0x48,0x50,0xfd,0xed,0xb9,0xda,0x5e,0x15,0x46,0x57,0xa7,0x8d,0x9d,0x84,
    0x90,0xd8,0xab,0x00,0x8c,0xbc,0xd3,0x0a,0xf7,0xe4,0x58,0x05,0xb8,0xb3,0x45,0x06,
    0xd0,0x2c,0x1e,0x8f,0xca,0x3f,0x0f,0x02,0xc1,0xaf,0xbd,0x03,0x01,0x13,0x8a,0x6b,
    0x3a,0x91,0x11,0x41,0x4f,0x67,0xdc,0xea,0x97,0xf2,0xcf,0xce,0xf0,0xb4,0xe6,0x73,
    0x96,0xac,0x74,0x22,0xe7,0xad,0x35,0x85,0xe2,0xf9,0x37,0xe8,0x1c,0x75,0xdf,0x6e,
    0x47,0xf1,0x1a,0x71,0x1d,0x29,0xc5,0x89,0x6f,0xb7,0x62,0x0e,0xaa,0x18,0xbe,0x1b,
    0xfc,0x56,0x3e,0x4b,0xc6,0xd2,0x79,0x20,0x9a,0xdb,0xc0,0xfe,0x78,0xcd,0x5a,0xf4,
    0x1f,0xdd,0xa8,0x33,0x88,0x07,0xc7,0x31,0xb1,0x12,0x10,0x59,0x27,0x80,0xec,0x5f,
    0x60,0x51,0x7f,0xa9,0x19,0xb5,0x4a,0x0d,0x2d,0xe5,0x7a,0x9f,0x93,0xc9,0x9c,0xef,
    0xa0,0xe0,0x3b,0x4d,0xae,0x2a,0xf5,0xb0,0xc8,0xeb,0xbb,0x3c,0x83,0x53,0x99,0x61,
    0x17,0x2b,0x04,0x7e,0xba,0x77,0xd6,0x26,0xe1,0x69,0x14,0x63,0x55,0x21,0x0c,0x7d,
];

const RCON: [u8; 7] = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40];

fn sub_word(w: u32) -> u32 {
    let b = w.to_be_bytes();
    u32::from_be_bytes([SBOX[b[0] as usize], SBOX[b[1] as usize], SBOX[b[2] as usize], SBOX[b[3] as usize]])
}

fn expand_key_256(key: &[u8; 32]) -> [[u8; 16]; 15] {
    let mut w = [0u32; 60];
    for i in 0..8 {
        w[i] = u32::from_be_bytes([key[4 * i], key[4 * i + 1], key[4 * i + 2], key[4 * i + 3]]);
    }
    for i in 8..60 {
        let mut temp = w[i - 1];
        if i % 8 == 0 {
            temp = sub_word(temp.rotate_left(8)) ^ ((RCON[i / 8 - 1] as u32) << 24);
        } else if i % 8 == 4 {
            temp = sub_word(temp);
        }
        w[i] = w[i - 8] ^ temp;
    }
    let mut rk = [[0u8; 16]; 15];
    for r in 0..15 {
        for c in 0..4 {
            let b = w[r * 4 + c].to_be_bytes();
            rk[r][c * 4..c * 4 + 4].copy_from_slice(&b);
        }
    }
    rk
}

fn gmul(mut a: u8, mut b: u8) -> u8 {
    let mut p = 0u8;
    for _ in 0..8 {
        if b & 1 != 0 {
            p ^= a;
        }
        let hi = a & 0x80;
        a <<= 1;
        if hi != 0 {
            a ^= 0x1B;
        }
        b >>= 1;
    }
    p
}

fn add_round_key(s: &mut [u8; 16], k: &[u8; 16]) {
    for i in 0..16 {
        s[i] ^= k[i];
    }
}

fn inv_sub_bytes(s: &mut [u8; 16]) {
    for b in s.iter_mut() {
        *b = INV_SBOX[*b as usize];
    }
}

fn inv_shift_rows(s: &mut [u8; 16]) {
    let t = *s;
    // Row 1: shift right by 1
    s[1] = t[13];
    s[5] = t[1];
    s[9] = t[5];
    s[13] = t[9];
    // Row 2: shift right by 2
    s[2] = t[10];
    s[6] = t[14];
    s[10] = t[2];
    s[14] = t[6];
    // Row 3: shift right by 3
    s[3] = t[7];
    s[7] = t[11];
    s[11] = t[15];
    s[15] = t[3];
}

fn inv_mix_columns(s: &mut [u8; 16]) {
    for c in 0..4 {
        let i = c * 4;
        let (a0, a1, a2, a3) = (s[i], s[i + 1], s[i + 2], s[i + 3]);
        s[i] = gmul(a0, 14) ^ gmul(a1, 11) ^ gmul(a2, 13) ^ gmul(a3, 9);
        s[i + 1] = gmul(a0, 9) ^ gmul(a1, 14) ^ gmul(a2, 11) ^ gmul(a3, 13);
        s[i + 2] = gmul(a0, 13) ^ gmul(a1, 9) ^ gmul(a2, 14) ^ gmul(a3, 11);
        s[i + 3] = gmul(a0, 11) ^ gmul(a1, 13) ^ gmul(a2, 9) ^ gmul(a3, 14);
    }
}

fn decrypt_block(rk: &[[u8; 16]; 15], block: &[u8; 16]) -> [u8; 16] {
    let mut s = *block;
    add_round_key(&mut s, &rk[14]);
    for r in (1..14).rev() {
        inv_shift_rows(&mut s);
        inv_sub_bytes(&mut s);
        add_round_key(&mut s, &rk[r]);
        inv_mix_columns(&mut s);
    }
    inv_shift_rows(&mut s);
    inv_sub_bytes(&mut s);
    add_round_key(&mut s, &rk[0]);
    s
}

/// Decrypt an AES-256-CBC buffer with strict PKCS#7 unpadding.
pub fn aes256_cbc_decrypt(key: &[u8; 32], iv: &[u8; 16], ct: &[u8]) -> Option<Vec<u8>> {
    if ct.is_empty() || !ct.len().is_multiple_of(16) {
        return None;
    }
    let rk = expand_key_256(key);
    let mut out = Vec::with_capacity(ct.len());
    let mut prev = *iv;
    for chunk in ct.as_chunks::<16>().0 {
        let mut dec = decrypt_block(&rk, chunk);
        for i in 0..16 {
            dec[i] ^= prev[i];
        }
        out.extend_from_slice(&dec);
        prev = *chunk;
    }
    let pad = *out.last()? as usize;
    if pad == 0 || pad > 16 || pad > out.len() {
        return None;
    }
    if !out[out.len() - pad..].iter().all(|&b| b as usize == pad) {
        return None;
    }
    out.truncate(out.len() - pad);
    Some(out)
}

fn strip_prefix(id: &str) -> &str {
    id.strip_prefix("P~").or_else(|| id.strip_prefix("W~")).unwrap_or(id)
}

/// Parse the decrypted `start2.bin` JSON payload into Smooth's unified `start_pins` and `start_folders`.
pub fn parse_pinned_json(plain: &str) -> Option<(Vec<String>, Vec<StartFolder>)> {
    let val: serde_json::Value = serde_json::from_str(plain).ok()?;
    let list = val.get("pinnedList")?.as_array()?;
    let mut pins = Vec::new();
    let mut folders = Vec::new();
    for entry in list {
        let is_folder = entry.get("pinType").and_then(|v| v.as_u64()) == Some(2) || entry.get("items").is_some_and(|v| v.is_array());
        if is_folder {
            let name_raw = entry.get("name").and_then(|v| v.as_str()).unwrap_or("").trim();
            let name = if name_raw.is_empty() { "Folder".to_string() } else { name_raw.to_string() };
            let mut apps = Vec::new();
            if let Some(items) = entry.get("items").and_then(|v| v.as_array()) {
                for it in items {
                    if let Some(id) = it.get("id").and_then(|v| v.as_str()) {
                        let clean = strip_prefix(id).trim();
                        if !clean.is_empty() {
                            apps.push(clean.to_string());
                        }
                    }
                }
            }
            if !apps.is_empty() {
                pins.push(format!("folder:{name}"));
                folders.push(StartFolder { name, apps });
            }
        } else if let Some(id) = entry.get("id").and_then(|v| v.as_str()) {
            let clean = strip_prefix(id).trim();
            if !clean.is_empty() {
                pins.push(clean.to_string());
            }
        }
    }
    (!pins.is_empty()).then_some((pins, folders))
}

/// Decode a Windows 11 `start2.bin` container directly into Smooth's Start menu layout.
pub fn decode(buf: &[u8]) -> Option<(Vec<String>, Vec<StartFolder>)> {
    if buf.len() < 0x2C + 0x200 {
        return None;
    }
    let ft_low = u32::from_le_bytes(buf[0x20..0x24].try_into().ok()?);
    let ft_high = u32::from_le_bytes(buf[0x24..0x28].try_into().ok()?);
    let total_len = u32::from_le_bytes(buf[0x28..0x2C].try_into().ok()?) as usize;
    let ct_len = total_len.checked_sub(0x200)?;
    if ct_len < 16 || !ct_len.is_multiple_of(16) {
        return None;
    }
    let mut pad_mt = Mt19937::new(SEED_XOR_PAD ^ ft_low);
    let pre_pad = (pad_mt.gen() & 0x1FF) as usize;
    let start = 0x2Cusize.checked_add(pre_pad)?;
    let end = start.checked_add(ct_len)?;
    let ct = buf.get(start..end)?;
    let (key, iv) = derive_key_iv(ft_low, ft_high);
    let plain_bytes = aes256_cbc_decrypt(&key, &iv, ct)?;
    let plain = String::from_utf8(plain_bytes).ok()?;
    parse_pinned_json(&plain)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nist_fips_197_aes256_decrypt_vector() {
        let key: [u8; 32] = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d,
            0x1e, 0x1f,
        ];
        let ct: [u8; 16] = [0x8e, 0xa2, 0xb7, 0xca, 0x51, 0x67, 0x45, 0xbf, 0xea, 0xfc, 0x49, 0x90, 0x4b, 0x49, 0x60, 0x89];
        let expected: [u8; 16] = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff];
        let rk = expand_key_256(&key);
        assert_eq!(decrypt_block(&rk, &ct), expected);
    }

    #[test]
    fn parses_mixed_pins_and_folders_in_exact_order() {
        let json = r#"{
            "pinnedList": [
                {"id": "P~Microsoft.WindowsCalculator_8wekyb3d8bbwe!App"},
                {"id": "{1234}", "pinType": 2, "name": "Office", "items": [
                    {"id": "W~Microsoft.Office.WINWORD.EXE.15"},
                    {"id": "W~Microsoft.Office.EXCEL.EXE.15"}
                ]},
                {"id": "W~Microsoft.VisualStudioCode"}
            ]
        }"#;
        let (pins, folders) = parse_pinned_json(json).unwrap();
        assert_eq!(pins, vec!["Microsoft.WindowsCalculator_8wekyb3d8bbwe!App", "folder:Office", "Microsoft.VisualStudioCode"]);
        assert_eq!(folders.len(), 1);
        assert_eq!(folders[0].name, "Office");
        assert_eq!(folders[0].apps, vec!["Microsoft.Office.WINWORD.EXE.15", "Microsoft.Office.EXCEL.EXE.15"]);
    }
}
