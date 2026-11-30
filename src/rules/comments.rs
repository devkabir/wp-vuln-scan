/// Remove // # and /* */ comments (roughly; ignores comment markers inside strings poorly but good enough).
pub fn strip_comments(line: &str, in_block: &mut bool) -> String {
    let mut out = String::new();
    let b = line.as_bytes();
    let mut i = 0;
    let mut quote: Option<u8> = None;
    while i < b.len() {
        if *in_block {
            if b[i] == b'*' && b.get(i + 1) == Some(&b'/') {
                *in_block = false;
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }
        let c = b[i];
        if let Some(q) = quote {
            if c == b'\\' {
                i += 2;
                out.push_str(line.get(i - 2..i.min(b.len())).unwrap_or(""));
                continue;
            }
            if c == q {
                quote = None;
            }
        } else if c == b'\'' || c == b'"' {
            quote = Some(c);
        } else if c == b'/' && b.get(i + 1) == Some(&b'*') {
            *in_block = true;
            i += 2;
            continue;
        } else if (c == b'/' && b.get(i + 1) == Some(&b'/')) || c == b'#' {
            break;
        }
        let start = i;
        i += 1;
        while i < b.len() && !line.is_char_boundary(i) {
            i += 1;
        }
        out.push_str(&line[start..i]);
    }
    out
}
