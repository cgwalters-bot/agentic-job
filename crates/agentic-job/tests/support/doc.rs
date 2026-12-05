//! Examples taken from the documentation by heading and fence, so that
//! tests run what readers copy.

// Each test binary uses its own part of this.
#![allow(dead_code)]

/// The text under the markdown HEADING line, such as `## Bounds`, up to
/// the next heading outside a fenced block.
pub fn section<'a>(doc: &'a str, heading: &str) -> &'a str {
    let start = doc
        .find(&format!("\n{heading}\n"))
        .unwrap_or_else(|| panic!("no {heading:?} section"))
        + heading.len()
        + 2;
    let rest = &doc[start..];
    let mut fenced = false;
    let mut offset = 0;
    for line in rest.split_inclusive('\n') {
        if line.starts_with("```") {
            fenced = !fenced;
        } else if !fenced && line.starts_with('#') {
            return &rest[..offset];
        }
        offset += line.len();
    }
    rest
}

/// The contents of each block that FENCE, such as "```toml\n", opens.
pub fn blocks<'a>(doc: &'a str, fence: &str) -> Vec<&'a str> {
    doc.split(fence)
        .skip(1)
        .filter_map(|rest| rest.split("```").next())
        .collect()
}
