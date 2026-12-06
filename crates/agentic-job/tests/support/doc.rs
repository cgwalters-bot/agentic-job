//! Examples taken from the documentation by heading and fence, so that
//! tests run what readers copy.

// Each test binary uses its own part of this.
#![allow(dead_code)]

/// Each markdown heading line outside a fenced block, such as `## Bounds`,
/// with the text under it up to the next such heading.
pub fn sections(doc: &str) -> Vec<(&str, &str)> {
    let mut sections = Vec::new();
    let mut current = None;
    let mut fenced = false;
    let mut offset = 0;
    for line in doc.split_inclusive('\n') {
        if line.starts_with("```") {
            fenced = !fenced;
        } else if !fenced && line.starts_with('#') {
            if let Some((heading, start)) = current {
                sections.push((heading, &doc[start..offset]));
            }
            current = Some((line.trim_end(), offset + line.len()));
        }
        offset += line.len();
    }
    if let Some((heading, start)) = current {
        sections.push((heading, &doc[start..]));
    }
    sections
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

/// The contents of each block that FENCE, such as "```toml\n", opens.
pub fn blocks<'a>(doc: &'a str, fence: &str) -> Vec<&'a str> {
    doc.split(fence)
        .skip(1)
        .filter_map(|rest| rest.split("```").next())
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
