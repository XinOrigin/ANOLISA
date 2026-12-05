use super::non_empty_lines;

/// `path:line[:col]:text` listings: at least 3 non-empty lines, and at least
/// 80% of the inspected ones carry a path-like prefix and a line number.
pub(super) fn is_search_results(scan: &str) -> bool {
    let mut total = 0usize;
    let mut hits = 0usize;
    for line in non_empty_lines(scan).take(50) {
        total += 1;
        if line_is_search_hit(line) {
            hits += 1;
        }
    }
    total >= 3 && hits * 10 >= total * 8
}

fn line_is_search_hit(line: &str) -> bool {
    let Some(colon) = line.find(':') else {
        return false;
    };
    let path = &line[..colon];
    // Require a path-looking prefix so `12:30:00` timestamps and indented/test-runner rows
    // (such as Playwright `[chromium] › tests/a.spec.ts:12:5 › ...`) do not match.
    if path.is_empty()
        || path.starts_with(char::is_whitespace)
        || path.contains(" › ")
        || path.contains(" > ")
        || has_line_progress_prefix(path)
        || !(path.contains('/') || path.contains('.'))
    {
        return false;
    }
    let rest = &line[colon + 1..];
    let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
    digits >= 1 && rest.as_bytes().get(digits) == Some(&b':')
}

fn has_line_progress_prefix(path: &str) -> bool {
    let Some(inner) = path.strip_prefix('[') else {
        return false;
    };
    let Some((progress, _)) = inner.split_once("] ") else {
        return false;
    };
    let Some((current, total)) = progress.split_once('/') else {
        return false;
    };
    !current.is_empty()
        && current.bytes().all(|b| b.is_ascii_digit())
        && !total.is_empty()
        && total.bytes().all(|b| b.is_ascii_digit())
}
