//! Assemble GitHub bodies from the agent's prose and publisher-owned text.

use anyhow::{Result, ensure};
use regex::Regex;
use std::ops::Range;
use std::sync::LazyLock;

use crate::collect::{markdown::outside_code, sanitize::utf16_len};

/// GitHub's body limit, counted in UTF-16 code units by its handlers.
pub const MAX_BODY_UNITS: usize = 65_536;

const TRUNCATED: &str = "\n\ntruncated; full text in the run artifact";

/// The trailing Markdown block, if any, that could swallow the next paragraph.
#[derive(Clone, Copy, Default)]
enum Block {
    #[default]
    Text,
    Fence(u8, usize),
    Comment,
    Pre,
}

static PRE_OPEN: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)<pre(?:[ \t/>]|$)").expect("pre opening tag"));
static PRE_CLOSE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)</pre[ \t]*>").expect("pre closing tag"));
static DETAILS: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)<(/?)details(?:\s[^>]*)?>").expect("details tags"));

struct Regions {
    code: Vec<Range<usize>>,
    details: Vec<(Range<usize>, bool)>,
}

/// A cut cannot turn code the sanitizer skipped into live prose. Reuse
/// its full-body regions, including spans whose delimiters are on different
/// lines. Record whole details tags here too, ignoring literal tags in code.
fn protected_regions(prose: &str) -> Regions {
    let (mut code, mut tags) = (Vec::new(), Vec::new());
    let mut previous = 0;
    outside_code(prose, &mut |text, _, _| {
        let start = text.as_ptr() as usize - prose.as_ptr() as usize;
        if start > previous {
            code.push(previous..start);
        }
        tags.extend(DETAILS.captures_iter(text).map(|tag| {
            let m = tag.get(0).expect("whole details tag");
            (start + m.start()..start + m.end(), tag[1].is_empty())
        }));
        previous = start + text.len();
        String::new()
    });
    if previous < prose.len() {
        code.push(previous..prose.len());
    }
    Regions {
        code,
        details: tags,
    }
}

impl Block {
    fn line(&mut self, line: &str) {
        let line = line.trim_end_matches(['\n', '\r']);
        let indent = line.bytes().take_while(|&b| b == b' ').count();
        let text = &line[indent..];
        let fence = |mark| text.bytes().take_while(|&b| b == mark).count();
        if let Self::Fence(mark, count) = *self {
            let n = fence(mark);
            if indent <= 3 && n >= count && text[n..].trim().is_empty() {
                *self = Self::Text;
            }
            return;
        }
        if matches!(self, Self::Text) && indent <= 3 {
            if let Some(mark @ (b'`' | b'~')) = text.bytes().next() {
                let n = fence(mark);
                if n >= 3 && (mark != b'`' || !text[n..].contains('`')) {
                    *self = Self::Fence(mark, n);
                    return;
                }
            }
            if !text.starts_with('\t') && text.starts_with("<!--") {
                *self = Self::Comment;
            }
        }
        if matches!(self, Self::Comment) && text.contains("-->") {
            *self = Self::Text;
        }
        if matches!(self, Self::Pre) && PRE_CLOSE.is_match(text) {
            *self = Self::Text;
        } else if matches!(self, Self::Text)
            && indent <= 3
            && let Some(open) = PRE_OPEN.find(text).filter(|m| m.start() == 0)
            && !PRE_CLOSE.is_match(&text[open.end()..])
        {
            *self = Self::Pre;
        }
    }
}

/// Keep both publisher-owned ends intact. If prose must be shortened, take
/// a complete-line prefix that ends outside an open block and say where the
/// full text is.
pub fn fit(prefix: &str, prose: &str, suffix: &str) -> Result<String> {
    fit_with_fallback(prefix, prose, suffix, "")
}

/// `fit`, with a publisher-owned replacement for the first line if the cut
/// leaves no prose. Resume the explanation at the first safe Markdown line
/// boundary, which can be after the first line if it opens a span or block.
pub(super) fn fit_with_fallback(
    prefix: &str,
    prose: &str,
    suffix: &str,
    first_line: &str,
) -> Result<String> {
    let fixed = utf16_len(prefix) + utf16_len(suffix);
    if fixed + utf16_len(prose) <= MAX_BODY_UNITS {
        return Ok(format!("{prefix}{prose}{suffix}"));
    }
    let mut block = Block::Text;
    let mut details = 0usize;
    let (mut offset, mut units) = (0, 0);
    let mut cut = 0;
    let mut first_safe_end = None;
    let mut tail = "";
    let fallback_units = utf16_len(first_line);
    let marker = utf16_len(TRUNCATED);
    let regions = protected_regions(prose);
    let mut code = regions.code.into_iter().peekable();
    let mut tags = regions.details.into_iter().peekable();
    // Keep CRLF together when counting lines, without normalizing prose.
    let mut lines = prose.split_inclusive(['\r', '\n']).peekable();
    while let Some(line) = lines.next() {
        let mut end = offset + line.len();
        if line.ends_with('\r') && lines.peek() == Some(&"\n") {
            lines.next();
            end += 1;
        }
        block.line(line);
        let content = line.trim_end_matches(['\r', '\n']);
        let boundary = offset + content.len();
        while code.peek().is_some_and(|range| range.end <= end) {
            code.next();
        }
        while let Some((_, opening)) = tags.next_if(|(range, _)| range.end <= boundary) {
            if opening {
                details += 1;
            } else {
                details = details.saturating_sub(1);
            }
        }
        let line_units = utf16_len(content);
        if !content.trim().is_empty()
            && details == 0
            && matches!(block, Block::Text)
            && code.peek().is_none_or(|range| range.start >= boundary)
            && tags.peek().is_none_or(|(range, _)| range.start >= boundary)
        {
            if end > boundary && fixed + units + line_units + marker <= MAX_BODY_UNITS {
                cut = boundary;
            }
            if !first_line.is_empty() && first_safe_end.is_none() && end > boundary {
                // Leave the original line ending in the tail, along with
                // any blank lines or indentation before the explanation.
                first_safe_end = Some((boundary, units + line_units));
            } else if let Some((start, discarded)) = first_safe_end
                && fixed + fallback_units + (units + line_units - discarded) + marker
                    <= MAX_BODY_UNITS
            {
                tail = &prose[start..boundary];
            }
        }
        units += line_units + end - boundary;
        offset = end;
    }
    let (retained, tail) = if cut == 0 {
        (first_line, tail)
    } else {
        (&prose[..cut], "")
    };
    ensure!(
        fixed + utf16_len(retained) + utf16_len(tail) + marker <= MAX_BODY_UNITS,
        "publisher text leaves no room for the truncation marker in GitHub's body limit of {MAX_BODY_UNITS}"
    );
    let mut body = format!("{prefix}{retained}{tail}");
    body.push_str(if body.is_empty() {
        TRUNCATED.trim_start()
    } else {
        TRUNCATED
    });
    body.push_str(suffix);
    Ok(body)
}
