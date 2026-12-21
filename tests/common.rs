//! Test data helpers. Secrets are generated at runtime, so no file in this repository contains a
//! credential-shaped literal (GitHub push protection would reject it, and so would leakscan).

#![allow(dead_code)]

pub const B62: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
pub const B32: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
pub const B64: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
pub const URLSAFE: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// Deterministic pseudo-random string (xorshift), different per seed.
pub fn rand(alphabet: &str, n: usize, seed: u64) -> String {
    let chars: Vec<char> = alphabet.chars().collect();
    let mut x = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    (0..n)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            chars[(x % chars.len() as u64) as usize]
        })
        .collect()
}

pub fn aws_key_id(seed: u64) -> String {
    ["AK", "IA"].concat() + &rand(B32, 16, seed)
}

pub fn github_token(seed: u64) -> String {
    ["gh", "p_"].concat() + &rand(B62, 36, seed)
}
