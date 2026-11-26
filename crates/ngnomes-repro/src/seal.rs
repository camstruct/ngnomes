//! A record only the harness's own script could have written.
//!
//! The debuggers' scripts (`hang.py`, `observer.py`) are handed a token
//! the harness draws for each run. They read it and delete it before the
//! program exists, in a debugger the kernel holds non-dumpable, and never
//! write it again: the first line of their record is the HMAC-SHA256 of
//! the rest under it (`seal`). A program that rewrites the record, or a
//! process it leaves behind, can read the seal but cannot make one for
//! other words, so code takes a record only where its seal matches
//! (`open`).

use sha2::{Digest, Sha256};

/// What the seal's line starts with.
pub const MARK: &str = "ngnomes-seal ";

/// The HMAC-SHA256 of `body` under `key` (RFC 2104), in hex: what
/// Python's `hmac.new(key, body, hashlib.sha256).hexdigest()` gives.
pub fn mac(key: &[u8], body: &[u8]) -> String {
    const BLOCK: usize = 64;
    let mut k = [0u8; BLOCK];
    if key.len() > BLOCK {
        k[..32].copy_from_slice(&Sha256::digest(key));
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let mut inner = Sha256::new();
    inner.update(k.map(|b| b ^ 0x36));
    inner.update(body);
    let inner = inner.finalize();
    let mut outer = Sha256::new();
    outer.update(k.map(|b| b ^ 0x5c));
    outer.update(inner);
    outer.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

/// A record sealed under `key`, as the scripts write it: the seal's line,
/// then the body. For tests and for readers repeating a run.
pub fn seal(key: &str, body: &str) -> String {
    let body = body.trim();
    format!("{MARK}{}\n{body}", mac(key.as_bytes(), body.as_bytes()))
}

/// The body of a record whose seal is the one `key` gives it; why not,
/// where it is not. The body is read without the whitespace around it,
/// which the scripts never write and a transport may add.
pub fn open<'a>(key: &str, text: &'a str) -> Result<&'a str, &'static str> {
    let (line, body) = text.trim_start().split_once('\n').ok_or("the record carries no seal")?;
    let given = line.trim().strip_prefix(MARK.trim_end()).map(str::trim).ok_or("the record carries no seal")?;
    let body = body.trim();
    let wanted = mac(key.as_bytes(), body.as_bytes());
    // Compared whole, whatever the first difference.
    let differs = given.len() != wanted.len() || given.bytes().zip(wanted.bytes()).fold(0u8, |acc, (a, b)| acc | (a ^ b)) != 0;
    if key.is_empty() || differs {
        return Err("the record's seal is not the one its words take under the run's token");
    }
    Ok(body)
}

/// The body of a record that carries a seal, unchecked: for a record a
/// run stored once its seal had matched (`hang-record`), read again
/// without the run's token. `None` for a record without one.
pub fn sealed_body(text: &str) -> Option<&str> {
    let (line, body) = text.trim_start().split_once('\n')?;
    line.trim().starts_with(MARK.trim_end()).then(|| body.trim())
}

/// The body of a record, sealed or not, for a reader that decides
/// nothing by it.
pub fn body(text: &str) -> &str {
    sealed_body(text).unwrap_or(text.trim())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The HMAC is RFC 4231's, which Python's `hmac` module gives.
    #[test]
    fn the_seal_is_rfc_4231s_hmac_sha256() {
        assert_eq!(mac(&[0x0b; 20], b"Hi There"), "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7");
        assert_eq!(mac(b"Jefe", b"what do ya want for nothing?"), "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");
        // A key longer than the block is hashed first.
        assert_eq!(mac(&[0xaa; 131], b"Test Using Larger Than Block-Size Key - Hash Key First"), "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54");
        // As `hmac.new(b"t0ken", b'{"pid": 7}', hashlib.sha256).hexdigest()` gives it.
        assert_eq!(mac(b"t0ken", b"{\"pid\": 7}"), "5312221ee15591edda641f775e0ce3f76fe08aee6d680023d5ff84fd41d1c239");
    }

    /// A record is opened only with the seal its own words take under the
    /// run's token: another body, another token, no seal or an empty key
    /// open nothing, and the whitespace a transport adds changes nothing.
    #[test]
    fn a_record_opens_only_under_its_own_seal() {
        let sealed = seal("t0ken", "{\"pid\": 7}");
        assert!(sealed.starts_with(MARK) && sealed.ends_with("\n{\"pid\": 7}"), "{sealed}");
        assert_eq!(open("t0ken", &sealed), Ok("{\"pid\": 7}"));
        assert_eq!(open("t0ken", &format!("\n{sealed}\n")), Ok("{\"pid\": 7}"));
        assert!(open("other", &sealed).is_err());
        assert!(open("t0ken", &sealed.replace("\"pid\": 7", "\"pid\": 8")).is_err(), "another body under the same seal");
        assert!(open("t0ken", "{\"pid\": 7}").is_err(), "no seal");
        assert!(open("", &seal("", "{}")).is_err(), "no key, no record");
        assert_eq!(sealed_body(&sealed), Some("{\"pid\": 7}"));
        assert_eq!(sealed_body("{\"pid\": 7}"), None);
        assert_eq!(body("{\"pid\": 7}\n"), "{\"pid\": 7}");
    }
}
