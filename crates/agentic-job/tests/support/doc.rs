//! Examples taken from the documentation by heading and fence, so that
//! tests run what readers copy.

// Each test binary uses its own part of this.
#![allow(dead_code)]

/// The docs/gitlab.md examples run in policy.rs and external.rs, by heading
/// and fence: isolation, comment-only bounds and the deterministic pipeline.
pub const GITLAB_GUIDE_EXAMPLES: [(&str, &str); 3] = [
    ("## Explicit external host isolation", "```toml\n"),
    ("## Bounds", "```toml\n"),
    ("## Minimal deterministic pipeline", "```yaml\n"),
];

/// A line outside any fenced block, or a whole fenced block.
pub struct Part<'a> {
    /// Where the line or the block's opening line starts.
    pub offset: usize,
    /// The line, or the block's opening line, such as "```toml\n".
    pub line: &'a str,
    /// A block's contents, between its opening and closing lines.
    pub body: Option<&'a str>,
}

/// The delimiter character and length of the fence LINE opens, if any.
/// A backtick fence's info string may not contain a backtick.
fn opening(line: &str) -> Option<(char, usize)> {
    let delimiter = line.chars().next().filter(|c| matches!(c, '`' | '~'))?;
    let len = line.len() - line.trim_start_matches(delimiter).len();
    let info = &line[len..];
    (len >= 3 && !(delimiter == '`' && info.contains('`'))).then_some((delimiter, len))
}

/// Whether LINE closes a fence of LEN DELIMITER characters: a run of the
/// same character at least as long, and nothing else.
fn closes(line: &str, (delimiter, len): (char, usize)) -> bool {
    let line = line.trim_end();
    line.len() >= len && line.chars().all(|c| c == delimiter)
}

/// DOC split into lines outside fenced blocks and whole fenced blocks, in
/// order. A block nobody closes runs to the end. Only unindented fences
/// count: an indented one, such as in a list item, is ordinary lines.
pub fn parts(doc: &str) -> Vec<Part<'_>> {
    let mut parts = Vec::new();
    let mut open: Option<(Part, (char, usize))> = None;
    let mut offset = 0;
    for line in doc.split_inclusive('\n') {
        match open.take() {
            Some((mut block, fence)) if closes(line, fence) => {
                let start = block.offset + block.line.len();
                block.body = Some(&doc[start..offset]);
                parts.push(block);
            }
            Some(block) => open = Some(block),
            None => {
                let part = Part {
                    offset,
                    line,
                    body: None,
                };
                match opening(line) {
                    Some(fence) => open = Some((part, fence)),
                    None => parts.push(part),
                }
            }
        }
        offset += line.len();
    }
    if let Some((mut block, _)) = open {
        block.body = Some(&doc[block.offset + block.line.len()..]);
        parts.push(block);
    }
    parts
}

/// Each markdown heading line outside a fenced block, such as `## Bounds`,
/// with the text under it up to the next such heading.
pub fn sections(doc: &str) -> Vec<(&str, &str)> {
    let headings: Vec<_> = parts(doc)
        .into_iter()
        .filter(|part| part.body.is_none() && part.line.starts_with('#'))
        .collect();
    headings
        .iter()
        .enumerate()
        .map(|(i, heading)| {
            let start = heading.offset + heading.line.len();
            let end = headings.get(i + 1).map_or(doc.len(), |next| next.offset);
            (heading.line.trim_end(), &doc[start..end])
        })
        .collect()
}

/// The text under the one markdown HEADING line outside a fenced block.
pub fn section<'a>(doc: &'a str, heading: &str) -> &'a str {
    let mut found = sections(doc)
        .into_iter()
        .filter(|(line, _)| *line == heading);
    match (found.next(), found.next()) {
        (Some((_, text)), None) => text,
        (None, _) => panic!("no {heading:?} section"),
        (Some(_), Some(_)) => panic!("more than one {heading:?} section"),
    }
}

/// The contents of each block whose opening line is FENCE, such as
/// "```toml\n". A longer fence, such as "````toml\n", is another kind.
pub fn blocks<'a>(doc: &'a str, fence: &str) -> Vec<&'a str> {
    parts(doc)
        .into_iter()
        .filter(|part| part.line == fence)
        .filter_map(|part| part.body)
        .collect()
}

/// The contents of the one block that FENCE opens in the HEADING section.
pub fn example<'a>(doc: &'a str, heading: &str, fence: &str) -> &'a str {
    match blocks(section(doc, heading), fence)[..] {
        [block] => block,
        ref found => panic!(
            "{heading:?} should have one {fence:?} block, not {}",
            found.len()
        ),
    }
}
