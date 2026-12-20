use rattle_security::{hash_password, needs_rehash, pbkdf2_hmac_sha256, sign_token, verify_password, verify_token, SecurityError, TokenError};

fn check(name: &str, ok: bool, f: &mut u32) {
    if ok { println!("ok   {}", name); } else { println!("FAIL {}", name); *f += 1; }
}

fn hex(b: &[u8]) -> String {
    let mut s = String::new();
    for x in b { s.push_str(&format!("{:02x}", x)); }
    s
}

fn main() {
    let mut f: u32 = 0;
    // expected values computed with Python's hashlib.pbkdf2_hmac (an independent implementation)
    check("pbkdf2 password/salt c=1", hex(&pbkdf2_hmac_sha256(b"password", b"salt", 1, 32)) == "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b", &mut f);
    check("pbkdf2 password/salt c=2", hex(&pbkdf2_hmac_sha256(b"password", b"salt", 2, 32)) == "ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43", &mut f);
    check("pbkdf2 password/salt c=4096", hex(&pbkdf2_hmac_sha256(b"password", b"salt", 4096, 32)) == "c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a", &mut f);
    check("pbkdf2 two blocks (64 bytes, RFC 7914 input)", hex(&pbkdf2_hmac_sha256(b"passwd", b"salt", 1, 64)) == "55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc49ca9cccf179b645991664b39d77ef317c71b845b1e30bd509112041d3a19783", &mut f);
    check("pbkdf2 with NUL bytes, 16 bytes out", hex(&pbkdf2_hmac_sha256(b"pass\0word", b"sa\0lt", 4096, 16)) == "89b69d0516f829893c696226650a8687", &mut f);
    check("pbkdf2 empty password, 40 bytes out", hex(&pbkdf2_hmac_sha256(b"", b"salt", 1, 40)) == "f135c27993baf98773c5cdb40a5706ce6a345cde61b000a67858650cd6a324d750bd4208531a69f9", &mut f);
    // password strings
    let salt: Vec<u8> = (0u8..16).collect();
    let stored = hash_password("correct horse", &salt, 10000).unwrap();
    check("hash string equals the independent computation", stored == "pbkdf2-sha256$10000$AAECAwQFBgcICQoLDA0ODw$5RUHDgNTp9sBOWGYS4e6u57cz_Sq3_TQgaDP_8MW6L8", &mut f);
    check("the right password verifies", verify_password("correct horse", &stored) == Ok(true), &mut f);
    check("a wrong password does not", verify_password("correct horsf", &stored) == Ok(false) && verify_password("", &stored) == Ok(false), &mut f);
    check("a different salt gives a different hash", hash_password("correct horse", &[1u8; 16], 10000).unwrap() != stored, &mut f);
    check("weak parameters are refused when hashing", hash_password("x", &[0u8; 15], 10000) == Err(SecurityError("salt must be at least 16 bytes")) && hash_password("x", &[0u8; 16], 9999).is_err(), &mut f);
    check("overlong passwords are refused / never verify", hash_password(&"a".repeat(1025), &salt, 10000).is_err() && verify_password(&"a".repeat(1025), &stored) == Ok(false), &mut f);
    let bad_stored = ["", "x", "pbkdf2-sha256$10000$AA$AA", "md5$10000$AAAA$AAAA", "pbkdf2-sha256$1$AAECAwQFBgcICQoLDA0ODw$5RUHDgNTp9sBOWGYS4e6u57cz_Sq3_TQgaDP_8MW6L8", "pbkdf2-sha256$abc$AAECAwQFBgcICQoLDA0ODw$5RUHDgNTp9sBOWGYS4e6u57cz_Sq3_TQgaDP_8MW6L8", "pbkdf2-sha256$999999999999$AAECAwQFBgcICQoLDA0ODw$5RUHDgNTp9sBOWGYS4e6u57cz_Sq3_TQgaDP_8MW6L8", "pbkdf2-sha256$10000$!!$AAAA", "a$b$c$d$e"];
    let mut i = 0;
    while i < bad_stored.len() { check(&format!("malformed stored value {:?} is an error, never true", bad_stored[i]), verify_password("anything", bad_stored[i]).is_err(), &mut f); i += 1; }
    check("needs_rehash", needs_rehash(&stored, 20000) && !needs_rehash(&stored, 10000) && needs_rehash("garbage", 1), &mut f);
    // tokens
    let key: Vec<u8> = (32u8..64).collect();
    let tok = sign_token(&key, "session", 2000, b"user=42").unwrap();
    check("token equals the independent computation", tok == "AAAAAAAAB9B1c2VyPTQy.d3by4Sj3eqkQ_DN_UBgOFUI7dEOgLlXtxisPeatou1g", &mut f);
    check("valid token returns its payload", verify_token(&key, "session", 1999, &tok) == Ok(b"user=42".to_vec()), &mut f);
    check("expired at the expiry instant", verify_token(&key, "session", 2000, &tok) == Err(TokenError::Expired) && verify_token(&key, "session", 9999, &tok) == Err(TokenError::Expired), &mut f);
    check("another purpose is refused", verify_token(&key, "password-reset", 1, &tok) == Err(TokenError::BadSignature), &mut f);
    check("a purpose of the same length is refused too", verify_token(&key, "sessioX", 1, &tok) == Err(TokenError::BadSignature), &mut f);
    check("another key is refused", verify_token(&[7u8; 32], "session", 1, &tok) == Err(TokenError::BadSignature), &mut f);
    let parts: Vec<&str> = tok.split('.').collect();
    let flipped = format!("{}.{}", parts[0], format!("{}{}", if parts[1].starts_with('A') { "B" } else { "A" }, &parts[1][1..]));
    check("a changed tag is refused", verify_token(&key, "session", 1, &flipped) == Err(TokenError::BadSignature), &mut f);
    // tampering with the body (payload or the expiry) invalidates the tag; try every position
    let body: Vec<u8> = match rattle_base64::decode_url(parts[0]) { Ok(b) => b, Err(_) => Vec::new() };
    let mut all_rejected = true;
    let mut p = 0;
    while p < body.len() {
        let mut b2 = body.clone();
        b2[p] ^= 1;
        let t2 = format!("{}.{}", rattle_base64::encode_url(&b2, false), parts[1]);
        if verify_token(&key, "session", 1, &t2) != Err(TokenError::BadSignature) { all_rejected = false; }
        p += 1;
    }
    check("flipping any single bit-position of the body (expiry or payload) is refused", all_rejected, &mut f);
    check("extending the expiry by hand is refused", { let mut b2 = body.clone(); b2[7] = 0xff; verify_token(&key, "session", 5000, &format!("{}.{}", rattle_base64::encode_url(&b2, false), parts[1])) == Err(TokenError::BadSignature) }, &mut f);
    let junk = ["", ".", "a", "a.b.c", "!!.!!", "AAAA.AAAA", &"A".repeat(9000)];
    let mut j = 0;
    while j < junk.len() { check(&format!("junk token {:?} is Malformed or BadSignature", &junk[j][..junk[j].len().min(12)]), match verify_token(&key, "session", 1, junk[j]) { Err(TokenError::Malformed) | Err(TokenError::BadSignature) => true, _ => false }, &mut f); j += 1; }
    check("short keys and empty purposes are refused", sign_token(&[1u8; 31], "s", 1, b"x").is_err() && sign_token(&key, "", 1, b"x").is_err() && verify_token(&[1u8; 31], "s", 1, &tok) == Err(TokenError::Malformed), &mut f);
    check("empty payload works", verify_token(&key, "p", 0, &sign_token(&key, "p", 1, b"").unwrap()) == Ok(Vec::new()), &mut f);
    if f != 0 { println!("{} failure(s)", f); std::process::exit(1); }
    println!("all passed");
}
