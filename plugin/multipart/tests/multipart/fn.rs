use super::*;

#[test]
fn test_multipart_parse_sanitize_sniff_and_limits() {
    let config: MultipartConfig = MultipartConfig::default()
        .with_max_file_bytes(1024)
        .with_allowed_mime_prefixes(["image/png"]);
    let plugin: MultipartPlugin = MultipartPlugin::new(config);
    let mut body: Vec<u8> = Vec::new();
    body.extend_from_slice(
        b"--BOUND\r\nContent-Disposition: form-data; name=\"title\"\r\n\r\nhello world\r\n",
    );
    body.extend_from_slice(
        b"--BOUND\r\nContent-Disposition: form-data; name=\"avatar\"; filename=\"../../etc/evil.png\"\r\nContent-Type: text/plain\r\n\r\n",
    );
    body.extend_from_slice(&[0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x01]);
    body.extend_from_slice(b"\r\n--BOUND--\r\n");
    let parsed: ParsedMultipart = plugin
        .parse_bytes("multipart/form-data; boundary=BOUND", &body)
        .unwrap();
    assert_eq!(parsed.field("title"), Some("hello world"));
    let file: &UploadedFile = parsed.file("avatar").unwrap();
    assert_eq!(file.get_filename(), "evil.png");
    assert_eq!(file.get_content_type(), "image/png");
    assert_eq!(file.get_data().len(), 10);
    let mut bad_mime_body: Vec<u8> = Vec::new();
    bad_mime_body.extend_from_slice(
        b"--BOUND\r\nContent-Disposition: form-data; name=\"doc\"; filename=\"a.pdf\"\r\nContent-Type: image/png\r\n\r\n%PDF-1.7\r\n--BOUND--\r\n",
    );
    assert_eq!(
        plugin.parse_bytes("multipart/form-data; boundary=BOUND", &bad_mime_body),
        Err(MultipartError::DisallowedMime)
    );
}
