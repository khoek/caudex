use super::shell_quote;

#[schematic::supertest]
fn quoted_argument_preserves_text(value: String) {
    let quoted = shell_quote(&value);
    if value.is_empty() {
        assert_eq!(quoted, "''");
    } else if value
        .chars()
        .all(|ch| ch.is_ascii_alphanumeric() || "/._-:".contains(ch))
    {
        assert_eq!(quoted, value);
    } else {
        let mut expected = String::from("'");
        for ch in value.chars() {
            if ch == '\'' {
                expected.push_str("'\"'\"'");
            } else {
                expected.push(ch);
            }
        }
        expected.push('\'');
        assert_eq!(quoted, expected);
    }
}

#[test]
fn shell_receives_one_unchanged_argument() {
    for value in [
        "",
        "/tmp/demo-path",
        "https://example.com",
        "abc'def",
        "''",
        "🦀 $HOME\n*; `false`",
    ] {
        quoted_argument_preserves_text(value.to_owned());
        let output = std::process::Command::new("/bin/sh")
            .args([
                "-c",
                &format!(
                    "set -- {}; test \"$#\" = 1 && printf %s \"$1\"",
                    shell_quote(value)
                ),
            ])
            .output()
            .unwrap();
        assert!(output.status.success());
        assert_eq!(output.stdout, value.as_bytes());
    }
    for byte in 0..=127 {
        quoted_argument_preserves_text(char::from(byte).to_string());
    }
}
