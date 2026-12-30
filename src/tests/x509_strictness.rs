// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

//! The certificates x509-cert refuses where x509-parser read them. Every
//! certificate this crate reads (the client certificate check in keys.rs,
//! the subjectAltName match in http.rs) goes through
//! `x509_cert::Certificate::from_der`, so that is what is pinned.

use x509_cert::der::Decode;
use x509_cert::Certificate;

fn good() -> Vec<u8> {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let params = rcgen::CertificateParams::new(vec!["pinned.example".to_string()]).unwrap();
    params.self_signed(&key).unwrap().der().to_vec()
}

#[test]
fn x509_cert_refusals_are_pinned() {
    let good = good();
    assert!(Certificate::from_der(&good).is_ok());
    for (what, der) in refused_since_x509_cert(&good) {
        assert!(Certificate::from_der(&der).is_err(), "x509-cert now reads {what}: the pin is out of date");
    }
    for (what, der) in still_read(&good) {
        assert!(Certificate::from_der(&der).is_ok(), "{what}");
    }
}

// ---- taking a certificate apart and putting it back ---------------------------
//
// The certificates below are a good one with one field re-encoded. Nothing
// here signs again: the parse is what is pinned, not the signature.

/// One DER TLV of `der`: its tag, its contents, and what follows it.
fn read_tlv(der: &[u8]) -> (u8, &[u8], &[u8]) {
    let (length, header) = if der[1] < 0x80 {
        (der[1] as usize, 2)
    } else {
        let count = (der[1] & 0x7f) as usize;
        (der[2..2 + count].iter().fold(0usize, |length, byte| length << 8 | *byte as usize), 2 + count)
    };
    (der[0], &der[header..header + length], &der[header + length..])
}

/// The whole TLVs inside `contents`, in order.
fn children(mut contents: &[u8]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    while !contents.is_empty() {
        let (_, _, rest) = read_tlv(contents);
        out.push(contents[..contents.len() - rest.len()].to_vec());
        contents = rest;
    }
    out
}

fn tlv(tag: u8, contents: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    if contents.len() < 0x80 {
        out.push(contents.len() as u8);
    } else {
        let bytes: Vec<u8> = contents.len().to_be_bytes().into_iter().skip_while(|byte| *byte == 0).collect();
        out.push(0x80 | bytes.len() as u8);
        out.extend(bytes);
    }
    out.extend_from_slice(contents);
    out
}

/// The TBSCertificate's fields: version, serial, signature algorithm,
/// issuer, validity, subject, public key, extensions.
fn tbs_fields(cert: &[u8]) -> Vec<Vec<u8>> {
    let (_, body, _) = read_tlv(cert);
    let parts = children(body);
    let (_, tbs, _) = read_tlv(&parts[0]);
    children(tbs)
}

/// `cert` with TBSCertificate field `index` replaced.
fn with_tbs_field(cert: &[u8], index: usize, field: Vec<u8>) -> Vec<u8> {
    let (_, body, _) = read_tlv(cert);
    let mut parts = children(body);
    let mut fields = tbs_fields(cert);
    fields[index] = field;
    parts[0] = tlv(0x30, &fields.concat());
    tlv(0x30, &parts.concat())
}

/// `cert` with its validity's notBefore (0) or notAfter (1) replaced.
fn with_time(cert: &[u8], which: usize, time: Vec<u8>) -> Vec<u8> {
    let fields = tbs_fields(cert);
    let (_, validity, _) = read_tlv(&fields[4]);
    let mut times = children(validity);
    times[which] = time;
    with_tbs_field(cert, 4, tlv(0x30, &times.concat()))
}

/// `cert` with one extension only, keyUsage, its critical BOOLEAN encoded as
/// the single octet `critical`.
fn with_key_usage_critical(cert: &[u8], critical: u8) -> Vec<u8> {
    let fields = tbs_fields(cert);
    let index = fields.iter().position(|field| field[0] == 0xa3).expect("the certificate has extensions");
    let key_usage = tlv(0x30, &[tlv(0x06, &[0x55, 0x1d, 0x0f]), tlv(0x01, &[critical]), tlv(0x04, &tlv(0x03, &[0x05, 0xa0]))].concat());
    with_tbs_field(cert, index, tlv(0xa3, &tlv(0x30, &key_usage)))
}

/// Each certificate x509-cert refuses and x509-parser accepted, and why.
/// The owner has not yet decided whether to accept these refusals or to read
/// such certificates some other way; until then this list pins them, so a
/// change in either direction shows here.
fn refused_since_x509_cert(good: &[u8]) -> Vec<(&'static str, Vec<u8>)> {
    let mut trailing = good.to_vec();
    trailing.extend_from_slice(&[0x00, 0x00]);
    vec![
        ("a serial number of 22 octets (x509-cert allows 21: RFC 5280's 20 and a sign octet)", with_tbs_field(good, 1, tlv(0x02, &[0x01; 22]))),
        ("a serial number with a redundant leading 00", with_tbs_field(good, 1, tlv(0x02, &[0x00, 0x01]))),
        ("bytes after the certificate", trailing),
        ("a notBefore before 1970 (UTCTime 1950)", with_time(good, 0, tlv(0x17, b"500101000000Z"))),
        ("a UTCTime without seconds", with_time(good, 0, tlv(0x17, b"2501010000Z"))),
        ("a UTCTime with an offset", with_time(good, 0, tlv(0x17, b"250101000000+0100"))),
        ("a GeneralizedTime with a fraction", with_time(good, 1, tlv(0x18, b"20500101000000.5Z"))),
        ("a critical BOOLEAN encoded 01, not FF", with_key_usage_critical(good, 0x01)),
    ]
}

/// The same edits made in their DER form are read: the refusals above are
/// the field, not the splicing.
fn still_read(good: &[u8]) -> Vec<(&'static str, Vec<u8>)> {
    vec![
        ("the certificate put back as it was", with_tbs_field(good, 1, tbs_fields(good)[1].clone())),
        ("a serial number of 20 octets", with_tbs_field(good, 1, tlv(0x02, &[0x01; 20]))),
        ("a serial number of 21 octets", with_tbs_field(good, 1, tlv(0x02, &[0x01; 21]))),
        ("a notBefore of 1970 (UTCTime 700101000000Z)", with_time(good, 0, tlv(0x17, b"700101000000Z"))),
        ("a GeneralizedTime notAfter in 2050", with_time(good, 1, tlv(0x18, b"20500101000000Z"))),
        ("a critical BOOLEAN encoded FF", with_key_usage_critical(good, 0xff)),
    ]
}
