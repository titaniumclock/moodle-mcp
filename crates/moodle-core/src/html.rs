pub const DEFAULT_FIELD_MAX_BYTES: usize = 6 * 1024;
pub const DEFAULT_RESPONSE_MAX_BYTES: usize = 80 * 1024;

pub fn sanitize_html(input: &str, max_bytes: usize) -> String {
    let cleaned = html_to_plain_text(input);
    truncate_utf8(&cleaned, max_bytes)
}

pub fn truncate_utf8(input: &str, max_bytes: usize) -> String {
    if input.len() <= max_bytes {
        return input.to_string();
    }

    let cut = input.floor_char_boundary(max_bytes);
    let omitted_chars = input[cut..].chars().count();
    let prefix = input[..cut].trim_end();
    format!("{prefix}\n[truncated: {omitted_chars} chars omitted]")
}

fn html_to_plain_text(input: &str) -> String {
    let mut out = String::with_capacity(input.len().min(4096));
    let mut cursor = 0;
    let mut skip_until: Option<&str> = None;
    let mut active_link: Option<(String, String)> = None;

    while cursor < input.len() {
        if let Some(end_tag) = skip_until {
            if let Some(pos) = find_ascii_case_insensitive(&input[cursor..], end_tag) {
                cursor += pos + end_tag.len();
                skip_until = None;
            } else {
                break;
            }
            continue;
        }

        let Some(lt_rel) = input[cursor..].find('<') else {
            let decoded = decode_entities(&input[cursor..]);
            append_text(&mut out, &mut active_link, &decoded);
            break;
        };

        if lt_rel > 0 {
            let decoded = decode_entities(&input[cursor..cursor + lt_rel]);
            append_text(&mut out, &mut active_link, &decoded);
        }

        let tag_start = cursor + lt_rel;
        let Some(gt_rel) = input[tag_start + 1..].find('>') else {
            let decoded = decode_entities(&input[tag_start..]);
            append_text(&mut out, &mut active_link, &decoded);
            break;
        };

        let tag_body = &input[tag_start + 1..tag_start + 1 + gt_rel];
        cursor = tag_start + 1 + gt_rel + 1;

        let trimmed = tag_body.trim();
        if trimmed.is_empty() || trimmed.starts_with('!') {
            continue;
        }

        let is_closing = trimmed.starts_with('/');
        let name_slice = if is_closing { &trimmed[1..] } else { trimmed };
        let tag_name = name_slice
            .split(|c: char| c.is_ascii_whitespace() || c == '/')
            .next()
            .unwrap_or("")
            .to_ascii_lowercase();

        if !is_closing {
            match tag_name.as_str() {
                "script" => {
                    skip_until = Some("</script>");
                    continue;
                }
                "style" => {
                    skip_until = Some("</style>");
                    continue;
                }
                "svg" => {
                    skip_until = Some("</svg>");
                    continue;
                }
                "br" => {
                    append_newline(&mut out, &mut active_link);
                    continue;
                }
                "p" | "div" | "tr" | "h1" | "h2" | "h3" | "h4" | "h5" | "h6" => {
                    append_newline(&mut out, &mut active_link);
                    continue;
                }
                "li" => {
                    append_newline(&mut out, &mut active_link);
                    append_text(&mut out, &mut active_link, "- ");
                    continue;
                }
                "td" | "th" => {
                    append_text(&mut out, &mut active_link, " | ");
                    continue;
                }
                "a" => {
                    if let Some(href) = extract_attribute(trimmed, "href") {
                        let cleaned_href = sanitize_uri(&decode_entities(&href));
                        active_link = Some((cleaned_href, String::new()));
                    }
                    continue;
                }
                "img" => {
                    let alt = extract_attribute(trimmed, "alt")
                        .map(|v| decode_entities(&v))
                        .unwrap_or_default();
                    if let Some(src) = extract_attribute(trimmed, "src") {
                        let cleaned_src = sanitize_uri(&decode_entities(&src));
                        let rendered = if cleaned_src == "[inline-data-omitted]" {
                            "[inline-data-omitted]".to_string()
                        } else if alt.trim().is_empty() {
                            format!("[image]({cleaned_src})")
                        } else {
                            format!("[{}]({cleaned_src})", alt.trim())
                        };
                        append_text(&mut out, &mut active_link, &rendered);
                    }
                    continue;
                }
                _ => {}
            }
        } else {
            match tag_name.as_str() {
                "a" => {
                    if let Some((href, label)) = active_link.take() {
                        let trimmed_label = label.trim();
                        if trimmed_label.is_empty() || trimmed_label == href {
                            out.push_str(&href);
                        } else {
                            out.push_str(&format!("[{trimmed_label}]({href})"));
                        }
                    }
                }
                "p" | "div" | "li" | "tr" | "h1" | "h2" | "h3" | "h4" | "h5" | "h6" => {
                    append_newline(&mut out, &mut active_link);
                }
                _ => {}
            }
        }
    }

    if let Some((href, label)) = active_link.take() {
        let trimmed_label = label.trim();
        if trimmed_label.is_empty() {
            out.push_str(&href);
        } else {
            out.push_str(&format!("[{trimmed_label}]({href})"));
        }
    }

    collapse_whitespace(&out)
}

fn sanitize_uri(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed
        .get(..5)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("data:"))
    {
        return "[inline-data-omitted]".to_string();
    }

    trimmed.to_string()
}

fn append_text(out: &mut String, active_link: &mut Option<(String, String)>, text: &str) {
    if let Some((_, label)) = active_link {
        label.push_str(text);
    } else {
        out.push_str(text);
    }
}

fn append_newline(out: &mut String, active_link: &mut Option<(String, String)>) {
    if let Some((_, label)) = active_link {
        label.push(' ');
    } else if !out.ends_with('\n') && !out.is_empty() {
        out.push('\n');
    }
}

fn extract_attribute(tag_body: &str, attr_name: &str) -> Option<String> {
    let lower = tag_body.to_ascii_lowercase();
    let needle = format!("{attr_name}=");
    let mut search_from = 0;

    while let Some(rel) = lower[search_from..].find(&needle) {
        let idx = search_from + rel;
        let preceded_by_sep = idx > 0
            && tag_body.as_bytes()[idx - 1].is_ascii_whitespace();
        if !preceded_by_sep {
            search_from = idx + needle.len();
            continue;
        }

        let after_eq = tag_body[idx + needle.len()..].trim_start();
        let bytes = after_eq.as_bytes();
        if bytes.is_empty() {
            return None;
        }

        if bytes[0] == b'"' || bytes[0] == b'\'' {
            let quote = bytes[0] as char;
            let rest = &after_eq[1..];
            let end = rest.find(quote)?;
            return Some(rest[..end].to_string());
        }

        let end = after_eq
            .find(|c: char| c.is_ascii_whitespace() || c == '/')
            .unwrap_or(after_eq.len());
        return Some(after_eq[..end].to_string());
    }

    None
}

fn find_ascii_case_insensitive(haystack: &str, needle_lower: &str) -> Option<usize> {
    let n_bytes = needle_lower.as_bytes();
    let h_bytes = haystack.as_bytes();
    if n_bytes.is_empty() || n_bytes.len() > h_bytes.len() {
        return None;
    }

    for start in 0..=h_bytes.len() - n_bytes.len() {
        if h_bytes[start..start + n_bytes.len()].eq_ignore_ascii_case(n_bytes) {
            return Some(start);
        }
    }

    None
}

fn decode_entities(input: &str) -> String {
    if !input.contains('&') {
        return input.to_string();
    }

    let mut out = String::with_capacity(input.len());
    let mut cursor = 0;

    while let Some(rel) = input[cursor..].find('&') {
        let start = cursor + rel;
        out.push_str(&input[cursor..start]);

        let rest = &input[start + 1..];
        let Some(semi) = rest.find(';').filter(|&pos| pos > 0 && pos <= 10) else {
            out.push('&');
            cursor = start + 1;
            continue;
        };

        let entity = &rest[..semi];
        if let Some(decoded) = decode_single_entity(entity) {
            out.push_str(&decoded);
            cursor = start + 1 + semi + 1;
        } else {
            out.push('&');
            cursor = start + 1;
        }
    }

    out.push_str(&input[cursor..]);
    out
}

fn decode_single_entity(entity: &str) -> Option<String> {
    match entity {
        "amp" => Some("&".to_string()),
        "lt" => Some("<".to_string()),
        "gt" => Some(">".to_string()),
        "quot" => Some("\"".to_string()),
        "apos" | "#39" => Some("'".to_string()),
        "nbsp" => Some(" ".to_string()),
        _ => {
            let num = entity.strip_prefix('#')?;
            let code = if let Some(hex) = num.strip_prefix('x').or_else(|| num.strip_prefix('X')) {
                u32::from_str_radix(hex, 16).ok()?
            } else {
                num.parse::<u32>().ok()?
            };
            char::from_u32(code).map(|ch| ch.to_string())
        }
    }
}

fn collapse_whitespace(input: &str) -> String {
    let mut lines = Vec::new();
    let mut blank_run = 0usize;

    for raw_line in input.lines() {
        let collapsed: String = raw_line.split_whitespace().collect::<Vec<_>>().join(" ");
        if collapsed.is_empty() {
            blank_run += 1;
            if blank_run == 1 && !lines.is_empty() {
                lines.push(String::new());
            }
        } else {
            blank_run = 0;
            lines.push(collapsed);
        }
    }

    while lines.last().is_some_and(String::is_empty) {
        lines.pop();
    }

    lines.join("\n")
}
