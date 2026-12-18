//! Link an implementation to the caller's issue, without closing partial work.

use std::{ops::Range, path::PathBuf};

use anyhow::{Context, Result, ensure};
use html5gum::{DefaultEmitter, Token, Tokenizer};
use pulldown_cmark::{CodeBlockKind, Event, LinkType, Parser, Tag};
use regex::Regex;
use serde_json::Value;

use crate::{exit::Exit, files};

#[derive(Debug, clap::Args)]
pub struct Args {
    /// Checked agent_output.json, updated in place
    #[arg(long)]
    pub file: PathBuf,
    /// Repository containing the caller's issue
    #[arg(long)]
    pub item_repo: String,
    /// Repository receiving the pull request
    #[arg(long)]
    pub output_repo: String,
    /// Caller issue number
    #[arg(long, value_parser = clap::value_parser!(u64).range(1..))]
    pub issue: u64,
    /// Forge web URL, supplied only for a midstream destination by trusted policy
    #[arg(long)]
    pub midstream_server_url: Option<String>,
}

pub fn run(args: &Args) -> Result<Exit> {
    // The collector already bounds this document. Keep reads bounded here too.
    let bytes = files::read_regular(&args.file, 4 << 20)
        .with_context(|| format!("reading {}", args.file.display()))?;
    let mut output: Value = serde_json::from_slice(&bytes).context("parsing checked outputs")?;
    let items = output["items"]
        .as_array_mut()
        .context("outputs have no items array")?;
    let same = args.item_repo.eq_ignore_ascii_case(&args.output_repo);
    let reference = if same {
        format!("Closes #{}", args.issue)
    } else {
        format!("Refs {}#{}", args.item_repo, args.issue)
    };
    let midstream = args
        .midstream_server_url
        .as_deref()
        .map(|server| Midstream::new(server, &args.item_repo, args.issue, same))
        .transpose()?;
    for item in items {
        if item["type"] != "create_pull_request" {
            continue;
        }
        ensure!(
            item["body"].is_null() || item["body"].is_string(),
            "pull request body is not text"
        );
        let body = item["body"].as_str().unwrap_or("");
        item["body"] = if let Some(midstream) = &midstream {
            if midstream.footer.is_none() {
                eprintln!("::warning::no source issue in the receiving midstream repository; leaving the draft unlinked");
            }
            midstream.body(body)
        } else {
            reference_body(body, &reference, same, args.issue)
        }
        .into();
    }
    std::fs::write(&args.file, serde_json::to_vec(&output)?)
        .with_context(|| format!("writing {}", args.file.display()))?;
    Ok(Exit::Success)
}

fn reference_body(body: &str, reference: &str, same: bool, issue: u64) -> String {
    let mut fence: Option<(u8, usize)> = None;
    let mut comment = false;
    let mut found = false;
    for line in body
        .split('\n')
        .map(|line| line.strip_suffix('\r').unwrap_or(line))
    {
        if comment {
            if line.contains("-->") {
                comment = false;
            }
            continue;
        }
        let indent = line.bytes().take_while(|&b| b == b' ').count();
        let text = &line[indent..];
        if let Some((mark, count)) = fence {
            let closing = text.bytes().take_while(|&b| b == mark).count();
            if indent <= 3 && closing >= count && text[closing..].trim().is_empty() {
                fence = None;
            }
            continue;
        }
        if indent <= 3
            && let Some(mark @ (b'`' | b'~')) = text.bytes().next()
        {
            let count = text.bytes().take_while(|&b| b == mark).count();
            if count >= 3 {
                fence = Some((mark, count));
                continue;
            }
        }
        if let Some((_, after)) = line.split_once("<!--") {
            comment = !after.contains("-->");
            continue;
        }
        let partial = same
            && [format!("Refs #{issue}"), format!("Part of #{issue}")]
                .iter()
                .any(|marker| {
                    line.strip_prefix(marker).is_some_and(|rest| {
                        rest.is_empty() || rest.starts_with(char::is_whitespace)
                    })
                });
        found |= line == reference || partial;
    }
    if found {
        return body.to_owned();
    }
    // Close a truncated example so it cannot swallow the generated reference.
    let close = if let Some((mark, count)) = fence {
        format!("\n{}", char::from(mark).to_string().repeat(count))
    } else if comment {
        "\n-->".to_owned()
    } else {
        String::new()
    };
    format!("{body}{close}\n\n{reference}")
}

struct Midstream {
    footer: Option<String>,
    reference: Regex,
    url: String,
}

impl Midstream {
    fn new(server: &str, repo: &str, issue: u64, same: bool) -> Result<Self> {
        let url = format!("{}/{repo}/issues/{issue}", server.trim_end_matches('/'));
        let bare = if same {
            format!("#{issue}\\b|")
        } else {
            String::new()
        };
        // Match only the dispatched issue, not a sibling issue or a different repo.
        let reference = Regex::new(&format!(
            r"(?i)\b(close[sd]?|fix(?:e[sd])?|resolve[sd]?|part of|refs):?[ \t]+({bare}{}#{issue}\b|{}\b|<{}(?:[?#][^<>\s]*)?>)",
            regex::escape(repo),
            regex::escape(&url),
            regex::escape(&url),
        ))?;
        Ok(Self {
            footer: same.then(|| format!("Part of {url}")),
            reference,
            url,
        })
    }

    fn body(&self, body: &str) -> String {
        let mut edited = String::with_capacity(body.len());
        let prose = prose_ranges(body);
        let mut prose = prose.iter().peekable();
        let mut found = false;
        let mut lines = body.split_inclusive('\n').peekable();
        let mut separated = true;
        let mut offset = 0;
        while let Some(raw) = lines.next() {
            let line = raw.trim_end_matches(['\r', '\n']);
            let start = offset;
            offset += raw.len();
            let previous_blank = separated;
            separated = line.trim().is_empty();
            let text = line.trim();
            let text_start = start + line.len() - line.trim_start().len();
            while prose.peek().is_some_and(|span| span.end <= text_start) {
                prose.next();
            }
            if !text.is_empty()
                && prose.peek().is_some_and(|span| {
                    span.start <= text_start && span.end >= text_start + text.len()
                })
            {
                if self.footer.as_deref() == Some(line)
                    && !found
                    && previous_blank
                    && lines.peek().is_none_or(|next| next.trim().is_empty())
                {
                    edited.push_str(raw);
                    found = true;
                    continue;
                }
                if self.reference.captures(text).is_some_and(|captures| {
                    let (m, [_, target]) = captures.extract::<2>();
                    let target = target.trim_matches(['<', '>']);
                    // A URL with a query or fragment carries more than the issue number.
                    let detailed_url =
                        target.contains("://") && !target.eq_ignore_ascii_case(&self.url);
                    let end = m.len();
                    text.starts_with(m)
                        && !detailed_url
                        && matches!(&text[end..], "" | "." | "!" | "?")
                }) {
                    continue;
                }
            }
            let mut copied = start;
            while let Some(span) = prose.peek().filter(|span| span.start < start + line.len()) {
                let from = span.start.max(start);
                let to = span.end.min(start + line.len());
                edited.push_str(&body[copied..from]);
                self.rewrite_prose(&body[from..to], &mut edited);
                copied = to;
                if span.end > to {
                    break;
                }
                prose.next();
            }
            edited.push_str(&body[copied..offset]);
        }
        match &self.footer {
            Some(footer) if !found => append_footer(edited, footer),
            _ => edited,
        }
    }

    fn rewrite_prose(&self, prose: &str, edited: &mut String) {
        let mut copied = 0;
        for captures in self.reference.captures_iter(prose) {
            let (Some(reference), Some(keyword), Some(target)) =
                (captures.get(0), captures.get(1), captures.get(2))
            else {
                continue;
            };
            if matches!(
                keyword.as_str().to_ascii_lowercase().as_str(),
                "part of" | "refs"
            ) {
                continue;
            }
            // Keep the target, including any query or fragment. Don't match the
            // issue URL as a prefix of another path or a longer token.
            let tail = &prose[reference.end()..];
            if target.as_str().eq_ignore_ascii_case(&self.url) && !url_boundary(tail) {
                continue;
            }
            edited.push_str(&prose[copied..keyword.start()]);
            let upper = keyword.as_str().starts_with(char::is_uppercase);
            edited.push_str(
                match (upper, keyword.as_str().to_ascii_lowercase().bytes().last()) {
                    (true, Some(b's')) => "Addresses",
                    (false, Some(b's')) => "addresses",
                    (true, Some(b'd')) => "Addressed",
                    (false, Some(b'd')) => "addressed",
                    (true, _) => "Address",
                    (false, _) => "address",
                },
            );
            if !target.as_str().contains("://") {
                edited.push_str(&prose[keyword.end()..target.start()]);
                edited.push_str(if self.footer.is_some() {
                    &self.url
                } else {
                    "the source issue"
                });
                copied = target.end();
            } else {
                copied = keyword.end();
            }
        }
        edited.push_str(&prose[copied..]);
    }
}

fn url_boundary(tail: &str) -> bool {
    tail.is_empty()
        || tail.starts_with(|c: char| c.is_whitespace() || "#?,;:!)]".contains(c))
        || tail
            .strip_prefix('.')
            .is_some_and(|rest| rest.is_empty() || rest.starts_with(char::is_whitespace))
}

/// Use Markdown source offsets rather than rendering the body back to Markdown.
/// Code, quotes, comments and link destinations are not editable prose.
fn prose_ranges(body: &str) -> Vec<Range<usize>> {
    fn push(prose: &mut Vec<Range<usize>>, span: Range<usize>) {
        if let Some(last) = prose.last_mut().filter(|last| last.end == span.start) {
            last.end = span.end;
        } else {
            prose.push(span);
        }
    }
    let mut prose = Vec::new();
    let mut opaque_end = 0;
    for (event, span) in Parser::new(body).into_offset_iter() {
        if span.start < opaque_end {
            continue;
        }
        match event {
            Event::Text(_) => push(&mut prose, span),
            Event::Start(Tag::Link {
                link_type: LinkType::Autolink,
                ..
            }) => {
                opaque_end = span.end;
                push(&mut prose, span);
            }
            Event::Start(Tag::CodeBlock(_) | Tag::BlockQuote(_) | Tag::Image { .. }) => {
                opaque_end = span.end;
            }
            Event::Start(Tag::HtmlBlock) => {
                opaque_end = span.end;
                // CommonMark treats these blocks as raw HTML. Use token offsets
                // there too, so visible text isn't exempt and attributes aren't edited.
                for part in html_prose(&body[span.clone()]) {
                    push(&mut prose, span.start + part.start..span.start + part.end);
                }
            }
            _ => {}
        }
    }
    prose
}

fn html_prose(html: &str) -> impl Iterator<Item = Range<usize>> + '_ {
    let mut emitter = DefaultEmitter::<usize>::new_with_span();
    emitter.naively_switch_states(true);
    let mut opaque = Vec::new();
    Tokenizer::new_with_emitter(html, emitter).filter_map(move |token| {
        match token.ok()? {
            Token::StartTag(tag)
                if matches!(
                    &tag.name[..],
                    b"pre"
                        | b"code"
                        | b"blockquote"
                        | b"script"
                        | b"style"
                        | b"textarea"
                        | b"template"
                ) =>
            {
                opaque.push(tag.name)
            }
            Token::EndTag(tag) if opaque.last() == Some(&tag.name) => {
                opaque.pop();
            }
            Token::String(text)
                if opaque.is_empty() && html.get(text.span.start..text.span.end).is_some() =>
            {
                return Some(text.span.start..text.span.end);
            }
            _ => {}
        }
        None
    })
}

fn append_footer(mut body: String, footer: &str) -> String {
    let mut lines = body.rsplit('\n');
    let separator = if lines.next() != Some("") || body.is_empty() {
        "\n\n"
    } else if lines.next().is_some_and(|line| line.trim().is_empty()) {
        ""
    } else {
        "\n"
    };
    let start = body.len() + separator.len();
    body.push_str(separator);
    body.push_str(footer);
    let mut closing = None;
    for (event, span) in Parser::new(&body).into_offset_iter() {
        match event {
            Event::Start(Tag::Paragraph) if body[span.clone()].trim_end() == footer => return body,
            Event::Start(Tag::CodeBlock(CodeBlockKind::Fenced(_))) if span.end == body.len() => {
                let fence = &body[span.start..];
                closing = Some(
                    fence
                        .chars()
                        .take_while(|c| matches!(c, '`' | '~'))
                        .collect::<String>(),
                );
            }
            Event::Start(Tag::HtmlBlock)
                if span.end == body.len() && body[span].starts_with("<!--") =>
            {
                closing = Some("-->".to_owned());
            }
            _ => {}
        }
    }
    body.truncate(start - separator.len());
    if let Some(closing) = closing.filter(|s| !s.is_empty()) {
        // Close a truncated block so it cannot hide this or later footers.
        let newline = if body.ends_with('\n') { "" } else { "\n" };
        format!("{body}{newline}{closing}\n\n{footer}")
    } else {
        format!("{footer}\n\n{body}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn midstream_reference_is_unique_and_does_not_close() {
        let midstream = Midstream::new("https://forge.example", "owner/repo", 64, true).unwrap();
        let footer = "Part of https://forge.example/owner/repo/issues/64";
        for (body, expected) in [
            ("Done.".into(), format!("Done.\n\n{footer}")),
            ("Done.\n\nCloses #64".into(), format!("Done.\n\n{footer}")),
            (
                "Done.\n\nFixes https://forge.example/owner/repo/issues/64".into(),
                format!("Done.\n\n{footer}"),
            ),
            (
                format!("Done.\r\n\r\n{footer}\r\n"),
                format!("Done.\r\n\r\n{footer}\r\n"),
            ),
            (
                format!("Done.\n\n{footer}\n{footer}\nCloses #64"),
                format!("Done.\n\n{footer}"),
            ),
            (
                "  part of HTTPS://FORGE.EXAMPLE/OWNER/REPO/ISSUES/64.".into(),
                format!("\n\n{footer}"),
            ),
            (
                "Also resolves: OWNER/REPO#64 and fixes #640.".into(),
                format!(
                    "Also addresses: https://forge.example/owner/repo/issues/64 and fixes #640.\n\n{footer}"
                ),
            ),
            (
                "```text\nCloses #64\n```\n<!-- Fixes #64 -->".into(),
                format!("```text\nCloses #64\n```\n<!-- Fixes #64 -->\n\n{footer}"),
            ),
            (
                "<!-- Fixes #64 --> Closes #64.".into(),
                format!(
                    "<!-- Fixes #64 --> Addresses https://forge.example/owner/repo/issues/64.\n\n{footer}"
                ),
            ),
            (
                "Fixes <https://forge.example/owner/repo/issues/64#issuecomment-123>.".into(),
                format!(
                    "Addresses <https://forge.example/owner/repo/issues/64#issuecomment-123>.\n\n{footer}"
                ),
            ),
            (
                "Fixes https://forge.example/owner/repo/issues/64/another-path.".into(),
                format!(
                    "Fixes https://forge.example/owner/repo/issues/64/another-path.\n\n{footer}"
                ),
            ),
            (
                "The literal `<!--` appears here.\n\nCloses #64".into(),
                format!("The literal `<!--` appears here.\n\n{footer}"),
            ),
            (
                "```with`backtick\n\nCloses #64".into(),
                format!("```with`backtick\n\n{footer}"),
            ),
            (
                "~~~\nCloses #64".into(),
                format!("~~~\nCloses #64\n~~~\n\n{footer}"),
            ),
        ] {
            assert_eq!(midstream.body(&body), expected, "{body:?}");
            assert_eq!(midstream.body(&expected), expected, "idempotence: {body:?}");
        }
    }

    #[test]
    fn ordinary_references_are_unchanged() {
        for (body, reference, same, expected) in [
            ("Done.", "Closes #64", true, "Done.\n\nCloses #64"),
            (
                "Done.\r\n\r\nCloses #64\r\n",
                "Closes #64",
                true,
                "Done.\r\n\r\nCloses #64\r\n",
            ),
            (
                "Done.\n\nPart of #64",
                "Closes #64",
                true,
                "Done.\n\nPart of #64",
            ),
            (
                "Done.",
                "Refs owner/tracker#64",
                false,
                "Done.\n\nRefs owner/tracker#64",
            ),
        ] {
            assert_eq!(reference_body(body, reference, same, 64), expected);
        }
    }
}
