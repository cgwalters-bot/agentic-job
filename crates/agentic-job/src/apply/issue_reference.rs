//! Link an implementation to the caller's issue, without closing partial work.

use std::{collections::BTreeMap, path::PathBuf};

use anyhow::{Context, Result, ensure};
use pulldown_cmark::{Event, Options, Parser, Tag};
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
    source: Regex,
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
            r"(?i)^(close[sd]?|fix(?:e[sd])?|resolve[sd]?)(?:\s+|:\s*)(?:\*\*|__)?(?:{bare}{}#{issue}|{}|<{}>)(?:\*\*|__)?[.!]?$",
            regex::escape(repo),
            regex::escape(&url),
            regex::escape(&url),
        ))?;
        Ok(Self {
            footer: same.then(|| format!("Part of {url}")),
            reference,
            source: Regex::new(&format!(
                r"(?i)(?:{bare}{}#{issue}\b|{}\b)",
                regex::escape(repo),
                regex::escape(&url)
            ))?,
        })
    }

    fn body(&self, body: &str) -> String {
        let mut edited = String::new();
        let mut copied = 0;
        let mut skip = 0;
        let has_footer = |text: &str| {
            self.footer.as_ref().is_some_and(|footer| {
                text.lines().any(|line| {
                    let line = line.trim();
                    line.strip_suffix('.')
                        .unwrap_or(line)
                        .eq_ignore_ascii_case(footer)
                })
            })
        };
        let mut canonical = has_footer(body);
        let mut visible_footer = false;
        for (event, span) in Parser::new_ext(body, Options::ENABLE_MATH).into_offset_iter() {
            // A blank line ends a Markdown HTML block, not necessarily the
            // element. Leave subsequent directives to the author.
            if let Event::Html(html) | Event::InlineHtml(html) = &event
                && !html
                    .trim()
                    .strip_prefix("<!--")
                    .and_then(|s| s.split_once("-->"))
                    .is_some_and(|(_, rest)| rest.trim().is_empty())
            {
                break;
            }
            if span.start < skip {
                continue;
            }
            match event {
                Event::Start(
                    Tag::BlockQuote(_)
                    | Tag::List(_)
                    | Tag::CodeBlock(_)
                    | Tag::Link { .. }
                    | Tag::Image { .. },
                ) => skip = span.end,
                Event::Text(_) if has_footer(&body[span.clone()]) => visible_footer = true,
                Event::Start(Tag::Paragraph) => {
                    let paragraph = body[span.clone()].trim_end();
                    if let Some(caps) = self.reference.captures(paragraph) {
                        edited.push_str(&body[copied..span.start]);
                        let rest = &paragraph[caps[1].len()..];
                        // A full URL needs only a keyword change to become the footer.
                        if !canonical
                            && self.footer.as_ref().is_some_and(|footer| {
                                rest.strip_suffix('.')
                                    .unwrap_or(rest)
                                    .eq_ignore_ascii_case(&footer["Part of".len()..])
                            })
                        {
                            edited.push_str("Part of");
                            canonical = true;
                        } else {
                            edited.push_str("See");
                        }
                        copied = span.start + caps[1].len();
                    }
                }
                _ => {}
            }
        }
        edited.push_str(&body[copied..]);
        if has_footer(body) && !visible_footer {
            eprintln!(
                "::warning::source line in markup needs the author's attention; preserving the draft text"
            );
            return body.to_owned();
        }
        let with_footer = |text: String| match &self.footer {
            Some(footer) if !has_footer(&text) => append_footer(text, footer),
            _ => text,
        };
        let before = closing_targets(body);
        let candidate = with_footer(edited);
        let after = closing_targets(&candidate);
        let introduced = |after: &BTreeMap<String, usize>| {
            after
                .iter()
                .any(|(t, n)| before.get(t).copied().unwrap_or(0) < *n)
        };
        if introduced(&after)
            || after.keys().any(|t| {
                t.rsplit_once('#')
                    .or_else(|| t.rsplit_once("/issues/"))
                    .is_some_and(|(_, n)| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
            })
        {
            eprintln!(
                "::warning::closing reference needs the author's attention; preserving the draft text"
            );
            let original = with_footer(body.to_owned());
            if introduced(&closing_targets(&original))
                && let Some(footer) = &self.footer
            {
                return format!("{footer}\n\n{body}");
            }
            return original;
        }
        if self.source.find_iter(body).count() > usize::from(canonical) {
            eprintln!(
                "::warning::source references outside the footer need the author's attention before promotion"
            );
        }
        candidate
    }
}

/// Promotion scans whitespace-separated words, not rendered Markdown. Even a
/// newline can join a keyword to a target. Keep counts, since a second use of
/// a target is not justified by an existing one inside a code example.
fn closing_targets(body: &str) -> BTreeMap<String, usize> {
    let mut counts = BTreeMap::new();
    let mut words = body.split_whitespace().peekable();
    while let Some(word) = words.next() {
        let word = word.trim_start_matches(|c: char| !c.is_ascii_alphanumeric());
        let (verb, attached) = word.split_once(':').unwrap_or((word, ""));
        if matches!(
            verb.to_ascii_lowercase().as_str(),
            "close"
                | "closes"
                | "closed"
                | "fix"
                | "fixes"
                | "fixed"
                | "resolve"
                | "resolves"
                | "resolved"
        ) {
            let target = if attached.is_empty() {
                words.peek().copied().unwrap_or_default()
            } else {
                attached
            };
            let target = target
                .trim_end_matches([',', '.', ';', ':', ')', ']', '!', '?'])
                .to_ascii_lowercase();
            *counts.entry(target).or_default() += 1;
        }
    }
    counts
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
    let end = body.len();
    let start = end + separator.len();
    body.push_str(separator);
    body.push_str(footer);
    if Parser::new(&body)
        .into_offset_iter()
        .any(|(event, span)| matches!(event, Event::Start(Tag::Paragraph)) && span.start == start)
    {
        body
    } else {
        // A truncated example would swallow the footer. Don't edit the example.
        format!("{footer}\n\n{}", &body[..end])
    }
}
