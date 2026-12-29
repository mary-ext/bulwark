//! Argon2 passwords and HMAC-signed sessions.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use argon2::password_hash::phc::PasswordHash;
use argon2::password_hash::{PasswordHasher, PasswordVerifier};
use argon2::Argon2;
use aws_lc_rs::hmac;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use base64::Engine;
use rand::Rng;
use serde::{Deserialize, Serialize};

/// hash a plaintext password with Argon2id.
///
/// # Errors
///
/// returns an error if the salt or password cannot be hashed.
pub fn hash_password(password: &str) -> anyhow::Result<String> {
	let mut salt = [0u8; 16];
	rand::rng().fill_bytes(&mut salt);
	let hash: PasswordHash = Argon2::default()
		.hash_password_with_salt(password.as_bytes(), &salt)
		.map_err(|e| anyhow::anyhow!("hash error: {e}"))?;
	Ok(hash.to_string())
}

/// verify a password against a stored Argon2 hash.
pub fn verify_password(password: &str, hash: &str) -> bool {
	match PasswordHash::new(hash) {
		Ok(parsed) => Argon2::default()
			.verify_password(password.as_bytes(), &parsed)
			.is_ok(),
		Err(_) => false,
	}
}

/// cookie name for the session token.
pub const SESSION_COOKIE: &str = "bw_session";

/// session lifetime before inactivity expires it.
pub const SESSION_TTL_SECS: u64 = 14 * 24 * 3600;

/// generates a base64url-encoded signing secret.
pub fn generate_secret() -> String {
	let mut bytes = [0u8; 32];
	rand::rng().fill_bytes(&mut bytes);
	B64.encode(bytes)
}

/// fixed HS256 header; verification ignores token-supplied algorithms.
const JWT_HEADER_B64: &str = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"; // {"alg":"HS256","typ":"JWT"}

#[derive(Serialize, Deserialize)]
struct Claims {
	/// issued-at (unix seconds).
	iat: u64,
	/// expiry (unix seconds).
	exp: u64,
}

/// issues and verifies stateless HMAC-signed sessions.
pub struct SessionSigner {
	key: hmac::Key,
	ttl: Duration,
}

impl SessionSigner {
	/// builds a signer from a base64url secret or its raw bytes.
	pub fn new(secret_b64: &str, ttl: Duration) -> Self {
		let secret = B64
			.decode(secret_b64)
			.unwrap_or_else(|_| secret_b64.as_bytes().to_vec());
		Self {
			key: hmac::Key::new(hmac::HMAC_SHA256, &secret),
			ttl,
		}
	}

	fn sign(&self, signing_input: &str) -> String {
		B64.encode(hmac::sign(&self.key, signing_input.as_bytes()))
	}

	/// issue a new session token valid for `ttl`.
	///
	/// # Panics
	///
	/// panics if the claims cannot be serialized, which cannot happen for plain integers.
	pub fn issue(&self) -> String {
		let now = now_unix();
		let claims = Claims {
			iat: now,
			exp: now + self.ttl.as_secs(),
		};
		let payload = B64.encode(serde_json::to_vec(&claims).expect("claims serialize"));
		let signing_input = format!("{JWT_HEADER_B64}.{payload}");
		let sig = self.sign(&signing_input);
		format!("{signing_input}.{sig}")
	}

	/// verify a token's signature, header, and expiry. returns true if valid.
	pub fn verify(&self, token: &str) -> bool {
		!matches!(self.check(token), SessionVerdict::Invalid)
	}

	/// verifies a token and requests renewal after half its lifetime.
	pub fn check(&self, token: &str) -> SessionVerdict {
		let Some(claims) = self.verify_inner(token) else {
			return SessionVerdict::Invalid;
		};
		let now = now_unix();
		if now >= claims.exp {
			SessionVerdict::Invalid
		} else if now >= claims.iat + self.ttl.as_secs() / 2 {
			SessionVerdict::Refresh
		} else {
			SessionVerdict::Valid
		}
	}

	/// verifies the signature and header without checking expiry.
	fn verify_inner(&self, token: &str) -> Option<Claims> {
		let mut parts = token.splitn(4, '.');
		let header = parts.next()?;
		let payload = parts.next()?;
		let sig = parts.next()?;
		if parts.next().is_some() || header != JWT_HEADER_B64 {
			return None;
		}
		let expected = B64.decode(sig).ok()?;
		let signing_input = format!("{header}.{payload}");
		hmac::verify(&self.key, signing_input.as_bytes(), &expected).ok()?;

		serde_json::from_slice(&B64.decode(payload).ok()?).ok()
	}
}

/// outcome of verifying a session token.
#[derive(Debug, PartialEq, Eq)]
pub enum SessionVerdict {
	/// missing, malformed, mis-signed, or expired.
	Invalid,
	/// valid and still fresh — no action needed.
	Valid,
	/// valid but past half its lifetime — caller should re-issue the cookie.
	Refresh,
}

fn now_unix() -> u64 {
	SystemTime::now()
		.duration_since(UNIX_EPOCH)
		.map(|d| d.as_secs())
		.unwrap_or(0)
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn hash_and_verify() {
		let h = hash_password("hunter2").unwrap();
		assert!(verify_password("hunter2", &h));
		assert!(!verify_password("wrong", &h));
	}

	#[test]
	fn verifies_hash_from_argon2_0_5() {
		// hashes persisted before the argon2 0.6 upgrade must keep working.
		let h = "$argon2id$v=19$m=19456,t=2,p=1$BwcHBwcHBwcHBwcHBwcHBw$YKyQnOC5V1VGBUUiy3+cYg1ACUwGPnP6VMRgR0vdBWA";
		assert!(verify_password("hunter2", h));
		assert!(!verify_password("wrong", h));
	}

	#[test]
	fn fresh_token_is_valid() {
		let s = SessionSigner::new(&generate_secret(), Duration::from_secs(3600));
		assert_eq!(s.check(&s.issue()), SessionVerdict::Valid);
		assert!(s.verify(&s.issue()));
		assert_eq!(s.check("bogus"), SessionVerdict::Invalid);
		assert_eq!(s.check("a.b.c"), SessionVerdict::Invalid);
	}

	#[test]
	fn signatures_are_standard_hs256() {
		// the example from RFC 7515, appendix A.1.
		let secret = "AyM1SysPpbyDfgZld3umj1qzKObwVMkoqQ-EstJQLr_T-1qS0gZH75aKtMN3Yj0iPS4hcgUuTwjAzZr1Z9CAow";
		let signer = SessionSigner::new(secret, Duration::ZERO);
		let input = "eyJ0eXAiOiJKV1QiLA0KICJhbGciOiJIUzI1NiJ9.eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ";
		assert_eq!(
			signer.sign(input),
			"dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
		);
	}

	#[test]
	fn past_half_life_asks_to_refresh() {
		let s = SessionSigner::new(&generate_secret(), Duration::from_secs(1));
		assert_eq!(s.check(&s.issue()), SessionVerdict::Refresh);
	}

	#[test]
	fn expired_token_rejected() {
		let s = SessionSigner::new(&generate_secret(), Duration::from_secs(0));
		assert_eq!(s.check(&s.issue()), SessionVerdict::Invalid);
	}

	#[test]
	fn tampered_or_foreign_token_rejected() {
		let secret = generate_secret();
		let s = SessionSigner::new(&secret, Duration::from_secs(60));
		let t = s.issue();

		let other = SessionSigner::new(&generate_secret(), Duration::from_secs(60));
		assert!(!s.verify(&other.issue()));

		let mut bytes = t.into_bytes();
		let mid = bytes.len() / 2;
		bytes[mid] ^= 1;
		assert!(!s.verify(&String::from_utf8(bytes).unwrap()));
	}
}
