//! The rules for a patch, read from its text.
//!
//! The patch is `git format-patch`'s output for one commit, made by `run`
//! with git running as the sandbox user in a checkout whose configuration
//! the agent controls. So all of it is untrusted, and it is later given
//! to `git am` on a machine that can write. Two readers of one text can
//! disagree about what it says: a patch in the commit message, a second
//! mail, an encoded body or a header only git understands would each be
//! applied by git and missed by a reader that looks for `diff --git`
//! lines alone. So the text is read as git reads it, line by line, and
//! must be exactly the shape `format-patch` writes. From the first file
//! on, every line has to be accounted for: a file's header, a hunk of the
//! length its header gives, or the signature. Before that is the commit
//! message, which is free text, so there the lines git would read as the
//! start of a patch or of a mail are refused.
//!
//! One thing the text cannot show. Where a patch does not apply as it
//! is, `git am --3way` looks for the file its `index` line names by
//! content, and with rename detection may apply the change to another
//! path than the one read here. So the paths are part of the verdict
//! ([`PatchReading::files`]), for the job that applies the patch to
//! compare with what changed, and that job should apply without rename
//! detection (`merge.renames=false`).

use std::collections::BTreeSet;
use std::sync::LazyLock;

use regex::Regex;

use crate::contract::{EXEMPTABLE_DOT_FOLDER, PatchRules, protecting_glob};

/// The header `run` adds, naming the commit the patch is against (gh-aw's
/// name for it).
pub const BASE_COMMIT_HEADER: &str = "X-GH-AW-Base-Commit";

/// Paths never touched: git's own files at any depth (`.git`,
/// `.gitmodules`, `.gitattributes`, ...), and CI, hook, editor and shell
/// configuration that the protection of top-level dot-folders does not
/// reach (nested ones, and files). `path_problem` excludes an exact
/// `.gitignore` filename from this match, but not its parent directory.
static PROTECTED_PATH_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"(^|/)\.git|(^|/)\.husky/|^\.pre-commit-config\.ya?ml$|^\.?lefthook\.ya?ml$",
        r"|^\.circleci/|^\.travis\.yml$|^\.tekton/|^\.packit\.ya?ml$|^\.envrc$",
        r"|^\.vscode/|(^|/)CODEOWNERS$",
    ))
    .expect("a valid pattern")
});

/// The repository owner's merge policy, which the review workflow reads
/// from the base (`agentic-job review task`). An agent able to change it could
/// give its own reviews merge authority, as one able to change CODEOWNERS
/// could drop the owner's review of a path; so, like CODEOWNERS, it is
/// refused whether or not the policy exempts `.github/`, and so is a
/// directory at its path, which would fail every review's policy job.
pub const MERGE_POLICY_PATH: &str = ".github/agentic-job/merge.toml";

/// The paths a change may touch: relative, of plain characters (no
/// spaces, quotes or control characters). `.` and `..` are refused apart.
static PLAIN_PATH_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^[A-Za-z0-9_.+@=,][A-Za-z0-9_.+@=,-]*(/[A-Za-z0-9_.+@=,][A-Za-z0-9_.+@=,-]*)*$")
        .expect("a valid pattern")
});

/// The first line of a mail as `format-patch` writes it.
static MAIL_START_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^From [0-9a-f]{40}([0-9a-f]{24})? Mon Sep 17 00:00:00 2001$")
        .expect("a valid pattern")
});

/// A line `git mailsplit` may start another mail at. Its own test
/// (`is_from_line`) wants `From `, a time and a year; this takes any
/// `From ` line with a digit either side of a colon, which is more.
static MAIL_SPLIT_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^From .*\d:\d").expect("a valid pattern"));

/// A reference a forge closes an issue for when a commit holding it is
/// merged: wider than the collector's `fixes #1`, with past tenses, a
/// colon, another repository's issue or an issue's URL.
static CLOSING_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(?:close[sd]?|fix(?:e[sd])?|resolve[sd]?):?\s+(?:(?:[\w.-]+/[\w.-]+)?#|https?://\S+/issues/)\d",
    )
    .expect("a valid pattern")
});

/// How many references that close an issue TEXT holds, code spans
/// included: a forge reads a commit message as plain text.
pub fn closing_references(text: &str) -> usize {
    CLOSING_RE.find_iter(text).count()
}

static HUNK_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^@@ -[0-9]+(?:,([0-9]+))? \+[0-9]+(?:,([0-9]+))? @@").expect("a valid pattern")
});

static FILE_MODE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(new file mode|deleted file mode|index [0-9a-f]+\.\.[0-9a-f]+) ([0-9]+)$")
        .expect("a valid pattern")
});

static INDEX_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^index [0-9a-f]+\.\.[0-9a-f]+$").expect("a valid pattern"));

/// How the lines of a file's header start that change its mode: git
/// reads the rest loosely (`apply.c`), so the start alone decides.
const MODE_CHANGES: &[&str] = &["old mode ", "new mode "];

/// The one mode change admitted, read in full: a regular file made
/// executable or not, which gives an agent nothing it could not already do
/// by editing a script that CI runs.
static MODE_CHANGE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^(old|new) mode (100644|100755)$").expect("a valid pattern"));

/// Those that say where a file came from. Patches are made without
/// renames, so none is expected.
const RENAMES: &[&str] = &[
    "rename from ",
    "rename to ",
    "rename old ",
    "rename new ",
    "copy from ",
    "copy to ",
    "similarity index ",
    "dissimilarity index ",
];

/// Those that carry a file's mode, which must then be read in full.
const FILE_MODES: &[&str] = &["new file mode ", "deleted file mode ", "index "];

const DIFF_HEADER: &str = "diff --git ";
const NEW_FILE: &str = "new file mode";
const DELETED_FILE: &str = "deleted file mode";
const PLAIN_MODE: &str = "100644";
const EXECUTABLE_MODE: &str = "100755";
const DEV_NULL: &str = "/dev/null";

/// The line format-patch puts before its signature, git's version.
const SIGNATURE: &str = "-- ";

/// The mail headers `format-patch` writes, and for the fixed ones their
/// value. Anything else is refused: a `Content-Transfer-Encoding` or a
/// multipart `Content-Type` makes git decode a body this reads as text.
const FREE_HEADERS: &[&str] = &["From", "Date", "Subject", BASE_COMMIT_HEADER];
const FIXED_HEADERS: &[(&str, &str)] = &[
    ("MIME-Version", "1.0"),
    ("Content-Type", "text/plain; charset=UTF-8"),
    ("Content-Transfer-Encoding", "8bit"),
];

/// How much of an offending line a message quotes.
const QUOTED_CHARS: usize = 120;

/// A malformed patch can trigger a diagnostic on every line. Keep only
/// a sample so it cannot exhaust the checker before it returns a refusal.
const MAX_PATCH_DIAGNOSTICS: usize = 16;

fn quoted(line: &str) -> String {
    format!("{:?}", line.chars().take(QUOTED_CHARS).collect::<String>())
}

/// Why a path may not be in a change, if it may not. `PROTECTED_PATH_RE`
/// takes `.github/` for git's own; only where the policy exempts that
/// folder is it left out, and every component inside it is still matched.
fn path_problem(path: &str, github_exempt: bool) -> Option<&'static str> {
    let dotted = path.split('/').any(|part| part == "." || part == "..");
    let inside = match path.strip_prefix(".github/") {
        Some(inside) if github_exempt => inside,
        _ => path,
    };
    // Keep the trailing slash so rules for protected directories still match.
    let fixed = inside
        .strip_suffix(".gitignore")
        .filter(|parent| parent.is_empty() || parent.ends_with('/'))
        .unwrap_or(inside);
    if !PLAIN_PATH_RE.is_match(path) || dotted {
        Some("not a plain relative path")
    } else if PROTECTED_PATH_RE.is_match(fixed)
        || path
            .strip_prefix(MERGE_POLICY_PATH)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
    {
        Some("protected path")
    } else {
        None
    }
}

/// Whether git could take `line`, outside a hunk, for the start of a
/// patch or of a mail: what `git mailsplit` starts a mail at, what
/// `git mailinfo` splits the message from the patch at, and what
/// `git apply` looks for. A `+++` line is not among them: git reads one
/// only right after a `---` line, which is.
fn reads_as_patch(line: &str) -> bool {
    starts_with_any(line, &["--- ", "---\t", "@@ -", "Index: ", "diff -"])
        || MAIL_SPLIT_RE.is_match(line)
}

fn starts_with_any(line: &str, starts: &[&str]) -> bool {
    starts.iter().any(|start| line.starts_with(start))
}

/// Where in the patch a line is.
#[derive(Debug)]
enum State {
    /// The mail's header fields, up to the first empty line. `folds` says
    /// whether the last field may continue on the next line.
    Mail { folds: bool },
    /// The commit message and the summary of changes.
    Message,
    /// The lines of one file before its hunks.
    File { path: String, stage: Stage },
    /// Inside a hunk that has this many lines of each side to come.
    Hunk { old: u32, new: u32 },
    /// After a complete hunk.
    AfterHunk,
    /// After an empty line that follows a file's change: another file, the
    /// signature or the end may follow.
    Between,
    /// After `-- `, which starts format-patch's signature: one line of it
    /// (`seen` once it was read), then nothing but empty lines.
    Signature { seen: bool },
    /// After a line that is a problem and is no part of anything: only
    /// further files are still looked for, to name them.
    Lost,
}

/// How far a file's header has got.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stage {
    /// The lines git adds: modes, index.
    Extended,
    /// After `---`: `+++` is next.
    Plus,
    /// After `+++`: a hunk is next.
    Hunks,
}

#[derive(Debug, Default)]
struct Reader {
    problems: Vec<String>,
    files: BTreeSet<String>,
    base_commit: Option<String>,
    /// Whether the policy exempts the top-level `.github/` folder.
    github_exempt: bool,
    /// What the header of the file being read said it does to the file,
    /// once it has stated a mode.
    change: Option<Change>,
    /// The `old mode` the header of the file being read gave, until its
    /// `new mode` follows.
    old_mode: Option<String>,
    /// The mail headers read so far, by name.
    headers: BTreeSet<String>,
    /// The `From:` header's value, unfolded, once read.
    from: Option<String>,
    /// Whether the line before was the `From:` header or a fold of it.
    in_from: bool,
    /// Whether a line of the commit message's body was read, and whether
    /// its first paragraph is over.
    body: (bool, bool),
    /// `None` when reading a patch outside an ordinary handback.
    commit_body: Option<String>,
    message_ended: bool,
}

/// The whitespace cleanup Git applies with `commit --cleanup=whitespace`:
/// trim trailing whitespace, discard outer blank lines and collapse runs of
/// blank lines. Do not change indentation within paragraphs.
fn canonical_prose(text: &str) -> String {
    let mut prose = String::new();
    let mut blank = false;
    for line in text.lines() {
        let line = line.trim_end_matches([' ', '\t', '\r', '\x0b', '\x0c']);
        if line.is_empty() {
            blank = true;
        } else {
            if !prose.is_empty() {
                prose.push('\n');
                if blank {
                    prose.push('\n');
                }
            }
            prose.push_str(line);
            blank = false;
        }
    }
    prose
}

/// The one-line `Key: value` syntax allowed for configured commit trailers.
pub fn is_commit_trailer(line: &str) -> bool {
    line.split_once(": ").is_some_and(|(key, value)| {
        !key.is_empty()
            && key.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
            && !value.trim().is_empty()
    }) && !line.chars().any(char::is_control)
}

/// Put before a line of a commit message that git or `check` would take for
/// the start of a patch or of a mail.
const MAIL_QUOTE: &str = "    ";

/// What starts a line that git reads as a subject in the body of a mail.
const IN_BODY_SUBJECT: &str = "[PATCH";

/// The headers of a mail that git reads from the start of its body as
/// well, and takes over the mail's own: who the commit is by, when, and
/// its subject.
const IN_BODY_HEADERS: [&str; 3] = ["from", "subject", "date"];

/// A line of the agent's that would read as somebody's sign-off of the
/// commit. Nobody signed off what an agent wrote.
const SIGN_OFF: &str = "signed-off-by:";

/// Whether LINE of the agent's text may not stand in a commit's message
/// as it is, because of what git makes of it when it reads the patch as
/// a mail (`git am`):
///
/// - the end of the message, the start of a change or the start of
///   another mail. `check` refuses most of these; a line of dashes it
///   cannot tell from the one `format-patch` ends the message with, and
///   git would drop the rest of the message there;
/// - a header in the body, or a `[PATCH]` line, which git takes over the
///   mail's own: the agent's text would choose the commit's author and
///   date, and a subject other than the title;
/// - a scissors line, above which git drops everything when told to
///   look for one;
/// - a sign-off.
fn needs_quoting(line: &str) -> bool {
    let starts_patch = ["---", "@@ -", "Index: ", "diff -"]
        .iter()
        .any(|start| line.starts_with(start));
    // What starts a mail: `From `, and further on a time.
    let starts_mail = line.starts_with("From ")
        && line
            .as_bytes()
            .windows(3)
            .any(|w| w[0].is_ascii_digit() && w[1] == b':' && w[2].is_ascii_digit());
    let lower = line.trim_start_matches('>').trim_start().to_lowercase();
    let header = IN_BODY_HEADERS.iter().any(|name| {
        lower
            .strip_prefix(name)
            .is_some_and(|rest| rest.trim_start().starts_with(':'))
    });
    let scissors = (line.contains(">8") || line.contains("8<"))
        && line.chars().all(|c| "-<>8 \u{2702}".contains(c));
    starts_patch
        || starts_mail
        || header
        || scissors
        || lower.starts_with(SIGN_OFF)
        || line.trim_start().starts_with(IN_BODY_SUBJECT)
}

/// LINE of an agent's commit body as `run` writes it into the mail: tabs
/// expanded, control characters blanked, trailing whitespace trimmed and
/// a line git would misread indented by [`MAIL_QUOTE`].
pub fn mail_safe_line(line: &str) -> String {
    let line: String = line
        .replace('\t', "    ")
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let line = line.trim_end();
    if needs_quoting(line) {
        format!("{MAIL_QUOTE}{line}")
    } else {
        line.to_owned()
    }
}

/// Reject report prose in a commit, without printing any of it. Compare both
/// the request as written and the description after publication drops a title
/// heading, each also in the form [`mail_safe_line`] gives a copy of it. With
/// trusted configuration, only strip exact copies of its trailer block.
/// Without it, retain the legacy check of a final trailer paragraph in mail
/// from a producer without a run config. Also reject more closing references
/// outside the trailer block than a description keeps.
pub fn commit_body_problem<'a>(
    body: &str,
    descriptions: impl IntoIterator<Item = (&'a str, &'a str)>,
    trailers: Option<&[String]>,
) -> Option<&'static str> {
    let prose = canonical_prose(body);
    let trailer_block = trailers.map(|lines| canonical_prose(&lines.join("\n")));
    let matches = |description: &str| {
        let mailed: Vec<String> = description.lines().map(mail_safe_line).collect();
        copies(&prose, description, trailer_block.as_deref())
            || copies(&prose, &mailed.join("\n"), trailer_block.as_deref())
    };
    if descriptions.into_iter().any(|(title, description)| {
        matches(description)
            || crate::apply::publish::without_title_heading(title, description)
                .is_ok_and(|published| matches(&published))
    }) {
        return Some("the commit body equals the pull request body");
    }
    use pulldown_cmark::{Event, Parser, Tag};
    if Parser::new(body.trim_matches(['\r', '\n']))
        .any(|event| matches!(event, Event::Start(Tag::Heading { .. })))
    {
        return Some("the commit body contains a Markdown heading");
    }
    // A forge closes issues named in a commit that reaches the default
    // branch: hold the commit to the cap the collector puts on the
    // description. `run` refuses any in the agent's own message.
    use crate::collect::sanitize::MAX_BOT_TRIGGER_REFERENCES;
    let authored = trailer_block
        .as_deref()
        .and_then(|block| strip_block(&prose, block))
        .unwrap_or(&prose);
    if closing_references(authored) > MAX_BOT_TRIGGER_REFERENCES {
        return Some(TOO_MANY_CLOSING_REFERENCES);
    }
    None
}

/// Why a new pull request's commit message is refused for the issues it
/// would close.
pub const TOO_MANY_CLOSING_REFERENCES: &str =
    "the commit message closes more issues than a pull request body may";

/// TEXT without one final copy of BLOCK.
fn strip_block<'a>(text: &'a str, block: &str) -> Option<&'a str> {
    if block.is_empty() {
        None
    } else if text == block {
        Some("")
    } else {
        text.strip_suffix(block)?.strip_suffix("\n\n")
    }
}

/// Whether canonical PROSE is DESCRIPTION followed only by trailers: with
/// trusted configuration, copies of its TRAILER_BLOCK; without, one final
/// paragraph of trailer lines.
///
/// The runner appends a configured block once, also to a message with no
/// body of its own, so that block is never authored prose: a description
/// equal to it is not copied by a subject-only message.
fn copies(prose: &str, description: &str, trailer_block: Option<&str>) -> bool {
    let description = canonical_prose(description);
    let description = description.trim();
    if description.is_empty() {
        return false;
    }
    let Some(block) = trailer_block else {
        if prose.trim() == description {
            return true;
        }
        return prose.rsplit_once("\n\n").is_some_and(|(before, tail)| {
            before.trim() == description && tail.lines().all(is_commit_trailer)
        });
    };
    let mut authored = strip_block(prose, block).unwrap_or(prose);
    // A description may end with the block as well.
    let bare = strip_block(description, block).filter(|bare| !bare.is_empty());
    let copied = |text: &str| text.trim() == description || bare == Some(text.trim());
    // An authored copy may itself end with further copies of the block.
    while !copied(authored) {
        match strip_block(authored, block) {
            Some(before) if !before.is_empty() => authored = before,
            _ => return false,
        }
    }
    true
}

/// The fields `git mailinfo` takes from the start of a message's body
/// over the mail's own (its `header[]`), as `From: x` or `subject:x`,
/// and a `[PATCH]` line, which it takes for the subject. It reads them
/// only at the start of a line, so `run` indents them.
fn in_body_header(line: &str) -> bool {
    line.starts_with("[PATCH")
        || line.split_once(':').is_some_and(|(name, _)| {
            ["From", "Subject", "Date"]
                .iter()
                .any(|header| name.trim_end().eq_ignore_ascii_case(header))
        })
}

/// The `From:` value `format-patch` writes for AUTHOR, `Name <address>`
/// as `policy::check_commit_author` admits it: the name quoted where it
/// holds a character RFC 822 sets apart (git's `is_rfc822_special`).
fn from_value(author: &str) -> String {
    let (name, address) = author.split_once(" <").unwrap_or((author, ""));
    if name.contains(['(', ')', '[', ']', '.']) {
        format!("\"{name}\" <{address}")
    } else {
        author.to_owned()
    }
}

/// What a file's header says the change does to the file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Change {
    Added,
    Deleted,
    Edited,
}

impl Reader {
    fn problem(&mut self, text: impl Into<String>) {
        if self.problems.len() < MAX_PATCH_DIAGNOSTICS {
            let text = text.into();
            if !self.problems.contains(&text) {
                self.problems.push(text);
            }
        }
    }

    fn mail(&mut self, line: &str, folds: bool) -> State {
        if line.is_empty() {
            return State::Message;
        }
        // A line that only JavaScript ends at these: gh-aw's handler would
        // find a header in the middle of what is one line here.
        if line.contains(['\u{2028}', '\u{2029}']) {
            self.problem(format!(
                "a line separator in the mail header {}",
                quoted(line)
            ));
        }
        if line.starts_with([' ', '\t']) {
            if !folds {
                self.problem(format!("unexpected mail header {}", quoted(line)));
            } else if self.in_from
                && let Some(from) = &mut self.from
            {
                from.push(' ');
                from.push_str(line.trim());
            }
            return State::Mail { folds };
        }
        self.in_from = false;
        // Without a colon git takes the headers to be over.
        let Some((name, value)) = line.split_once(':') else {
            self.problem(format!("unexpected mail header {}", quoted(line)));
            return State::Mail { folds: false };
        };
        let value = value.trim();
        let fixed = FIXED_HEADERS.iter().find(|(fixed, _)| *fixed == name);
        match fixed {
            Some((_, want)) if value.eq_ignore_ascii_case(want) => {}
            None if FREE_HEADERS.contains(&name) => {}
            _ => self.problem(format!("unexpected mail header {}", quoted(line))),
        }
        // `git am` takes the last of a header that is there twice, and
        // this reader, or one that reads the patch for a person, the first.
        if !self.headers.insert(name.to_owned()) {
            self.problem(format!("{name} twice"));
        }
        if name == BASE_COMMIT_HEADER {
            self.base_commit = Some(value.to_owned());
        }
        if name == "From" {
            self.from = Some(value.to_owned());
            self.in_from = true;
        }
        // git folds a subject, and an author's line where the address
        // takes it past 78 characters.
        State::Mail {
            folds: name == "Subject" || name == "From",
        }
    }

    /// A line of the commit message.
    fn message(&mut self, line: &str) -> State {
        if line == "---" {
            self.message_ended = true;
        }
        if !self.message_ended
            && let Some(body) = &mut self.commit_body
        {
            body.push_str(line);
            body.push('\n');
        }
        let (started, over) = &mut self.body;
        if line.is_empty() {
            // git skips empty lines before the body.
            *over |= *started;
        } else if line == "---" {
            // The end of the message, before the summary of changes.
            *over = true;
        } else if !*over {
            *started = true;
            if in_body_header(line) {
                self.problem(format!(
                    "a header at the start of the commit message, which git would take over the mail's: {}",
                    quoted(line)
                ));
            }
        }
        // `---` alone ends the message, as format-patch writes it.
        if reads_as_patch(line) {
            self.problem(format!(
                "a line of the commit message that git would read as a patch: {}",
                quoted(line)
            ));
        }
        State::Message
    }

    /// A `diff --git` line: the start of a file's change.
    fn file(&mut self, line: &str) -> State {
        let rest = line.strip_prefix(DIFF_HEADER).unwrap_or_default();
        // Patches are made without renames, so both sides name one path,
        // and a plain path has no space: the split is not ambiguous.
        let Some((old, new)) = rest.strip_prefix("a/").and_then(|r| r.split_once(" b/")) else {
            self.problem(format!("unparseable header: {}", quoted(line)));
            return State::Lost;
        };
        for path in [old, new] {
            if let Some(why) = path_problem(path, self.github_exempt) {
                self.problem(format!("{path:?}: {why}"));
            }
            self.files.insert(path.to_owned());
        }
        if old != new {
            self.problem(format!("a header naming two paths: {}", quoted(line)));
        }
        self.mode_change_over();
        self.change = None;
        State::File {
            path: new.to_owned(),
            stage: Stage::Extended,
        }
    }

    fn hunk(&mut self, line: &str) -> State {
        let count = |group: Option<regex::Match<'_>>| match group {
            // git leaves a count of one out.
            None => Some(1),
            Some(digits) => digits.as_str().parse::<u32>().ok(),
        };
        let counts = HUNK_RE
            .captures(line)
            .and_then(|found| Some((count(found.get(1))?, count(found.get(2))?)));
        match counts {
            Some((0, 0)) => State::AfterHunk,
            Some((old, new)) => State::Hunk { old, new },
            None => {
                self.problem(format!("a damaged hunk header: {}", quoted(line)));
                State::Lost
            }
        }
    }

    /// A line after a file's change that is no part of it. Nothing but
    /// another file, the signature or the end is expected there: git would
    /// skip what it cannot read, so whatever else is there is something
    /// only git could make sense of, and is refused unread.
    fn between(&mut self, line: &str) -> State {
        if line.starts_with(DIFF_HEADER) {
            self.file(line)
        } else if line.is_empty() {
            State::Between
        } else if line == SIGNATURE {
            State::Signature { seen: false }
        } else {
            self.problem(format!(
                "a line after a file's change that is no part of one: {}",
                quoted(line)
            ));
            State::Lost
        }
    }

    /// A line after one that was a problem already.
    fn lost(&mut self, line: &str) -> State {
        if line.starts_with(DIFF_HEADER) {
            self.file(line)
        } else {
            State::Lost
        }
    }

    /// A line of a file's header before `---`. Every line git reads as
    /// part of the header is either read in full here or a problem: a line
    /// taken for the header's end that git reads on from would hide what
    /// follows it.
    fn extended(&mut self, line: &str, path: String) -> State {
        if let Some(side) = line.strip_prefix("--- ") {
            // Only a file the header adds has no old side. Anything else
            // there is a second path, which git would act on.
            let old_side = match self.change {
                Some(Change::Added) => DEV_NULL.to_owned(),
                _ => format!("a/{path}"),
            };
            if side != old_side {
                self.problem(format!("{} under the header of {path:?}", quoted(line)));
            }
            self.mode_change_over();
            // Without a mode in the header git takes the one the file has,
            // which may be a link's or a submodule's. With one, git refuses
            // a file of another type, so the mode read here is the file's.
            if self.change.is_none() {
                self.problem(format!("a change to {path:?} that does not state its mode"));
            }
            return State::File {
                path,
                stage: Stage::Plus,
            };
        }
        if line.starts_with("GIT binary patch") || line.starts_with("Binary files ") {
            self.problem("a binary file");
            return State::Lost;
        }
        if let Some(found) = MODE_CHANGE_RE.captures(line) {
            self.mode_change(&found[1], &found[2], &path);
        } else if starts_with_any(line, MODE_CHANGES) {
            self.problem(format!(
                "mode change other than between {PLAIN_MODE} and {EXECUTABLE_MODE} ({line})"
            ));
        } else if starts_with_any(line, RENAMES) {
            self.problem(format!(
                "a rename or copy ({line}); patches are made without them"
            ));
        } else if let Some(found) = FILE_MODE_RE.captures(line) {
            // A file is regular, executable or not: never a link, a
            // submodule or anything else.
            let (what, mode) = (&found[1], &found[2]);
            let change = match what {
                NEW_FILE => Change::Added,
                DELETED_FILE => Change::Deleted,
                _ => Change::Edited,
            };
            if self.change.replace(change).is_some() || self.old_mode.is_some() {
                self.problem(format!("two modes in the header of {path:?}"));
            }
            if ![PLAIN_MODE, EXECUTABLE_MODE].contains(&mode) {
                let new = if what == NEW_FILE { "a new " } else { "" };
                self.problem(format!("{new}symlink, submodule or special file ({line})"));
            }
        } else if starts_with_any(line, FILE_MODES) {
            if !INDEX_RE.is_match(line) {
                self.problem(format!("a damaged header for {path:?}: {}", quoted(line)));
            }
        } else {
            // Nothing git reads as the header: it is over, as for an empty
            // file or a mode change, which have no more than this.
            self.mode_change_over();
            return self.between(line);
        }
        State::File {
            path,
            stage: Stage::Extended,
        }
    }

    /// An `old mode` or `new mode` line of a regular file's mode. git takes
    /// the mode a file has for the side a header leaves out, so both have
    /// to be there, in git's order, and differ.
    fn mode_change(&mut self, side: &str, mode: &str, path: &str) {
        if side == "old" {
            if self.change.is_some() || self.old_mode.replace(mode.to_owned()).is_some() {
                self.problem(format!("two modes in the header of {path:?}"));
            }
            return;
        }
        match self.old_mode.take() {
            Some(old) if old != mode && self.change.is_none() => {
                self.change = Some(Change::Edited);
            }
            _ => self.problem(format!(
                "a new mode in the header of {path:?} without a different old mode before it"
            )),
        }
    }

    /// Where a file's header is over: an `old mode` without its `new mode`
    /// is a problem.
    fn mode_change_over(&mut self) {
        if let Some(old) = self.old_mode.take() {
            self.problem(format!("old mode {old} without a new mode"));
        }
    }

    fn line(&mut self, state: State, line: &str) -> State {
        match state {
            State::Mail { folds } => self.mail(line, folds),
            State::Message if line.starts_with(DIFF_HEADER) => self.file(line),
            State::Message => self.message(line),
            State::File {
                path,
                stage: Stage::Extended,
            } => {
                if line.starts_with(DIFF_HEADER) {
                    self.file(line)
                } else {
                    self.extended(line, path)
                }
            }
            State::File {
                path,
                stage: Stage::Plus,
            } => match line.strip_prefix("+++ ") {
                Some(side) => {
                    let new_side = match self.change {
                        Some(Change::Deleted) => DEV_NULL.to_owned(),
                        _ => format!("b/{path}"),
                    };
                    if side != new_side {
                        self.problem(format!("{} under the header of {path:?}", quoted(line)));
                    }
                    State::File {
                        path,
                        stage: Stage::Hunks,
                    }
                }
                None => {
                    self.problem(format!("a damaged header for {path:?}: {}", quoted(line)));
                    self.lost(line)
                }
            },
            State::File {
                path,
                stage: Stage::Hunks,
            } => {
                if line.starts_with("@@ ") {
                    self.hunk(line)
                } else {
                    self.problem(format!("a header without a hunk for {path:?}"));
                    self.lost(line)
                }
            }
            State::Hunk { old, new } => {
                // An empty line is a context line that lost its space.
                let used = match line.bytes().next() {
                    Some(b'\\') => Some((0, 0)),
                    Some(b' ') | None => Some((1, 1)),
                    Some(b'-') => Some((1, 0)),
                    Some(b'+') => Some((0, 1)),
                    Some(_) => None,
                };
                let left = used.and_then(|(old_used, new_used)| {
                    Some((old.checked_sub(old_used)?, new.checked_sub(new_used)?))
                });
                match left {
                    Some((0, 0)) => State::AfterHunk,
                    Some((old, new)) => State::Hunk { old, new },
                    None => {
                        self.problem(format!("a damaged hunk at {}", quoted(line)));
                        self.lost(line)
                    }
                }
            }
            State::AfterHunk if line.starts_with("@@ ") => self.hunk(line),
            // "\ No newline at end of file" for the hunk's last line.
            State::AfterHunk if line.starts_with('\\') => State::AfterHunk,
            State::AfterHunk | State::Between => self.between(line),
            State::Signature { seen: false } if !line.is_empty() && !reads_as_patch(line) => {
                State::Signature { seen: true }
            }
            State::Signature { seen: true } if line.is_empty() => State::Signature { seen: true },
            State::Signature { .. } => {
                self.problem(format!("a line after the signature: {}", quoted(line)));
                State::Lost
            }
            State::Lost => self.lost(line),
        }
    }
}

/// The protected files among `paths`, by gh-aw's rule for
/// `create_pull_request` (`manifest_file_helpers.cjs`): a listed name at
/// any depth, and anything under a top-level directory whose name starts
/// with a dot.
fn protected<'p>(paths: &'p BTreeSet<String>, rules: &PatchRules<'_>) -> Vec<&'p str> {
    let listed = |path: &str| {
        let name = path.rsplit('/').next().unwrap_or(path);
        rules.protected_files.iter().any(|file| file == name)
    };
    let dot_folder = |path: &str| {
        rules.protect_top_level_dot_folders
            && path.split_once('/').is_some_and(|(top, _)| {
                top.len() > 1
                    && top.starts_with('.')
                    && !rules.unprotected_dot_folders.iter().any(|name| name == top)
            })
    };
    paths
        .iter()
        .map(String::as_str)
        .filter(|path| listed(path) || dot_folder(path))
        .take(MAX_PATCH_DIAGNOSTICS)
        .collect()
}

/// What reading a patch gave.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PatchReading {
    /// Why it may not be applied; empty if it may.
    pub problems: Vec<String>,
    /// The paths it names, sorted.
    pub files: Vec<String>,
}

/// Reads a patch against `base_commit` under `rules`.
pub fn read_patch(patch: &str, rules: &PatchRules<'_>, base_commit: &str) -> PatchReading {
    read(patch, rules, base_commit, None)
}

pub(super) fn read_proposal_patch(
    patch: &str,
    rules: &PatchRules<'_>,
    base_commit: &str,
    descriptions: [Option<(&str, &str)>; 2],
    trailers: Option<&[String]>,
) -> PatchReading {
    read(patch, rules, base_commit, Some((descriptions, trailers)))
}

type ProposalMessage<'a> = ([Option<(&'a str, &'a str)>; 2], Option<&'a [String]>);

fn read(
    patch: &str,
    rules: &PatchRules<'_>,
    base_commit: &str,
    proposal: Option<ProposalMessage<'_>>,
) -> PatchReading {
    let mut reader = Reader {
        commit_body: proposal.map(|_| String::new()),
        github_exempt: rules
            .unprotected_dot_folders
            .iter()
            .any(|name| name == EXEMPTABLE_DOT_FOLDER),
        ..Reader::default()
    };
    let mut lines = patch.strip_suffix('\n').unwrap_or(patch).split('\n');

    // Git ends a line at a newline only. A reader that also ends one at a
    // carriage return sees other lines than git does, so there is none
    // but before a newline.
    if patch
        .split('\n')
        .any(|line| line.trim_end_matches('\r').contains('\r'))
        || patch.ends_with('\r')
    {
        reader.problem("a carriage return inside a line");
    }
    // `git format-patch` ends every line with a newline, and `git am` calls
    // a last line without one corrupt. Refuse it here, not after check: a
    // shell's `$(git format-patch ...)` drops it, and so did a producer.
    if !patch.is_empty() && !patch.ends_with('\n') {
        reader.problem("the patch does not end with a newline, as git format-patch writes it");
    }
    match lines.next() {
        Some(first) if MAIL_START_RE.is_match(first) => {}
        first => reader.problem(format!(
            "not the output of git format-patch: it starts with {}",
            quoted(first.unwrap_or_default())
        )),
    }
    let end = lines.fold(State::Mail { folds: false }, |state, line| {
        reader.line(state, line)
    });
    reader.mode_change_over();
    match end {
        State::Hunk { .. } => reader.problem("the patch ends inside a hunk"),
        State::File {
            path,
            stage: Stage::Plus | Stage::Hunks,
        } => {
            reader.problem(format!("the patch ends inside the header of {path:?}"));
        }
        _ => {}
    }

    let Reader {
        mut problems,
        commit_body,
        files,
        base_commit: found,
        from,
        ..
    } = reader;
    if let (Some(body), Some((descriptions, trailers))) = (commit_body, proposal)
        && let Some(problem) =
            commit_body_problem(&body, descriptions.into_iter().flatten(), trailers)
    {
        problems.push(problem.to_owned());
    }
    if files.is_empty() {
        problems.push("the patch holds no change".to_owned());
    }
    if let Some(max) = rules.max_patch_files
        && files.len() as u64 > u64::from(max)
    {
        problems.push(format!(
            "the patch touches {} files, over {}",
            files.len(),
            max
        ));
    }
    if found.as_deref() != Some(base_commit) {
        problems.push(format!(
            "the patch's {BASE_COMMIT_HEADER} is not the base commit {base_commit}"
        ));
    }
    if let Some(author) = rules.commit_author
        && from.as_deref() != Some(from_value(author).as_str())
    {
        problems.push(format!(
            "the patch's author {} is not the policy's commit author {author:?}",
            quoted(from.as_deref().unwrap_or_default())
        ));
    }
    let protected = protected(&files, rules);
    if !protected.is_empty() {
        problems.push(format!("protected files: {}", protected.join(", ")));
    }
    for (path, glob) in files
        .iter()
        .filter_map(|path| protecting_glob(rules.protected_paths, path).map(|glob| (path, glob)))
        .take(MAX_PATCH_DIAGNOSTICS)
    {
        problems.push(format!("{path:?}: protected by the bounds' glob {glob:?}"));
    }

    PatchReading {
        problems,
        files: files.into_iter().collect(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::check::fixtures::policy;
    use crate::contract::PullRequest;

    const BASE: &str = "1111111111111111111111111111111111111111";

    #[test]
    fn compares_canonical_prose_before_a_complete_trailer_block() {
        let description = "Why it changes.\r\n\r\nDetails.\r\n";
        let prose = "\nWhy it changes. \n\t\n\nDetails.\t\n";
        let trailers = ["Generated-by: Example".into(), "Refs: issue".into()];
        for (tail, copied) in [
            ("", true),
            ("\nGenerated-by: Example\nRefs: issue\n", true),
            (
                "\nGenerated-by: Example\nRefs: issue\n\nGenerated-by: Example\nRefs: issue\n",
                true,
            ),
            ("\nRefs: issue\n", false),
            ("\nRationale: this is an authored paragraph\n", false),
            ("\nGenerated-by: Example\nMore prose.\n", false),
            ("\nNot a trailer: more prose.\n", false),
            ("\nEmpty: \n", false),
        ] {
            let body = format!("{prose}{tail}");
            assert_eq!(
                commit_body_problem(&body, [("", description)], Some(&trailers)).is_some(),
                copied,
                "{body:?}"
            );
            assert!(commit_body_problem(&body, [("", body.as_str())], Some(&trailers)).is_some());
        }
    }

    #[test]
    fn a_description_equal_to_the_trailer_block_is_not_authored() {
        let trailers = ["Refs: #123".into()];
        let description = "Refs: #123\n";
        for (body, copied) in [
            ("Refs: #123\n", false),
            ("Why.\n\nRefs: #123\n", false),
            ("Refs: #123\n\nRefs: #123\n", true),
        ] {
            assert_eq!(
                commit_body_problem(body, [("", description)], Some(&trailers)).is_some(),
                copied,
                "{body:?}"
            );
        }
    }

    #[test]
    fn counts_the_closing_references_a_forge_reads() {
        for (text, count) in [
            ("Fixes #1, closes #2 and resolves #3", 3),
            ("Fixed #1; Closed: #2\nRESOLVED\towner/repo#3", 3),
            ("fix https://example.com/owner/repo/issues/4", 1),
            ("prefix #1, fixture #2, fixes issue #3, see #4", 0),
            ("fixes https://example.com/owner/repo/pull/5", 0),
        ] {
            assert_eq!(closing_references(text), count, "{text:?}");
        }
    }

    #[test]
    fn caps_closing_references_outside_the_trailer_block() {
        let trailers = ["Refs: fixes #1".to_owned()];
        let refs = |n: usize, line: &str| line.repeat(n);
        for (body, refused) in [
            ("Why.\n".to_owned(), false),
            (format!("Why.\n\n{}", refs(10, "Fixes #2\n")), false),
            (format!("Why.\n\n{}", refs(11, "Fixes #2\n")), true),
            (format!("Why.\n\n{}", refs(11, "    resolves\t#2\n")), true),
            (
                format!("Why.\n\n{}\n{}", refs(10, "Fixes #2\n"), trailers[0]),
                false,
            ),
            (
                format!(
                    "Why.\n\n{}\n{}",
                    refs(10, "Fixes #2\n"),
                    refs(2, "Refs: fixes #1\n")
                ),
                true,
            ),
        ] {
            assert_eq!(
                commit_body_problem(&body, [], Some(&trailers))
                    == Some(TOO_MANY_CLOSING_REFERENCES),
                refused,
                "{body:?}"
            );
        }
    }

    #[test]
    fn compares_descriptions_as_the_mail_quotes_them() {
        let description = "Why.\n\n---\n\nFrom: someone\n\n\tCode.";
        let mailed: Vec<String> = description.lines().map(mail_safe_line).collect();
        let mailed = mailed.join("\n");
        assert_eq!(mailed, "Why.\n\n    ---\n\n    From: someone\n\n    Code.");
        assert!(commit_body_problem(&mailed, [("", description)], Some(&[])).is_some());
        // Indentation is not stripped: a deeper code line stays distinct.
        let code = "Why.\n\n    ---";
        assert!(commit_body_problem("Why.\n\n        ---", [("", code)], Some(&[])).is_none());
    }

    fn patch_problems(patch: &str, rules: &PullRequest, base_commit: &str) -> Vec<String> {
        read_patch(patch, &rules.rules(), base_commit).problems
    }

    /// The mail headers and message of a patch against `BASE`.
    fn head() -> String {
        format!(
            "From 2222222222222222222222222222222222222222 Mon Sep 17 00:00:00 2001\n\
             {BASE_COMMIT_HEADER}: {BASE}\n\
             From: agent <agent@localhost>\n\
             Date: Tue, 6 Oct 2026 21:02:35 -0400\n\
             Subject: [PATCH] Change things\n\
             \n\
             Why it changes.\n\
             ---\n \
             src/lib.rs | 2 +-\n \
             1 file changed, 1 insertion(+), 1 deletion(-)\n\
             \n"
        )
    }

    fn edit(path: &str) -> String {
        format!(
            "diff --git a/{path} b/{path}\nindex f328e4d..a83147c 100644\n\
             --- a/{path}\n+++ b/{path}\n@@ -1 +1 @@\n-fn main() {{}}\n+fn main() {{ 1 }}\n"
        )
    }

    fn add(path: &str, mode: &str) -> String {
        format!(
            "diff --git a/{path} b/{path}\nnew file mode {mode}\nindex 0000000..c600332\n\
             --- /dev/null\n+++ b/{path}\n@@ -0,0 +1 @@\n+x\n"
        )
    }

    fn remove(path: &str, mode: &str) -> String {
        format!(
            "diff --git a/{path} b/{path}\ndeleted file mode {mode}\nindex 1a24852..0000000\n\
             --- a/{path}\n+++ /dev/null\n@@ -1 +0,0 @@\n-x\n"
        )
    }

    /// A file made executable, with no other change.
    const MODE: &str = "diff --git a/run.sh b/run.sh\nold mode 100644\nnew mode 100755\n";

    fn problems(patch: &str) -> Vec<String> {
        let rules = policy().safe_outputs.create_pull_request.unwrap();
        patch_problems(patch, &rules, BASE)
    }

    #[test]
    fn malformed_patch_diagnostics_are_bounded() {
        use std::fmt::Write as _;

        let mut patch = String::new();
        for n in 0..(MAX_PATCH_DIAGNOSTICS * 10) {
            writeln!(patch, "unrecognized header {n}").unwrap();
        }
        let problems = problems(&patch);
        assert_eq!(problems.len(), MAX_PATCH_DIAGNOSTICS + 2);
        assert!(
            !problems
                .iter()
                .any(|p| p.contains("unrecognized header 159"))
        );
    }

    #[test]
    fn exact_dot_folder_exemption_preserves_fixed_refusals() {
        for enabled in [false, true] {
            let mut pr = policy().safe_outputs.create_pull_request.unwrap();
            if enabled {
                pr.unprotected_dot_folders.push(".github".into());
            }
            for (path, allowed) in [
                (".github/workflows/check.yml", enabled),
                (".github/actions/build/action.yml", enabled),
                (".github-other/check.yml", false),
                (".agents/config.json", false),
                (".github/CODEOWNERS", false),
                (".github/agentic-job/merge.toml", false),
                (".github/agentic-job/merge.toml/x", false),
                (".github/agentic-job/merge.toml.bak", enabled),
                (".github/agentic-job/allow.toml", enabled),
                (".github/.git/config", false),
                (".github/.gitignore", enabled),
                (".github/.husky/.gitignore", false),
                (".github/package.json", false),
                (".github/.husky/pre-commit", false),
            ] {
                assert_eq!(
                    patch_problems(&(head() + &edit(path)), &pr, BASE).is_empty(),
                    allowed,
                    "{enabled}: {path}"
                );
            }
        }
    }

    #[test]
    fn gitignore_is_only_exempt_as_a_filename() {
        for (path, allowed) in [
            (".gitignore", true),
            ("src/.gitignore", true),
            (".gitignore.bak", false),
            (".gitfoo.gitignore", false),
            (".gitignore/file", false),
            (".git/.gitignore", false),
            ("src/.gitmodules/.gitignore", false),
            (".gitmodules", false),
            ("src/.gitattributes", false),
            ("src/.husky/.gitignore", false),
            (".vscode/.gitignore", false),
            (".config/.gitignore", false),
        ] {
            let found = problems(&(head() + &add(path, PLAIN_MODE)));
            assert_eq!(found.is_empty(), allowed, "{path}: {found:?}");
        }
    }

    #[test]
    fn what_format_patch_writes_is_accepted() {
        let no_newline = "diff --git a/nonl b/nonl\nindex c1b0730..e25f181 100644\n\
            --- a/nonl\n+++ b/nonl\n@@ -1 +1 @@\n-x\n\\ No newline at end of file\n+y\n\
            \\ No newline at end of file\n";
        let empty = "diff --git a/empty.txt b/empty.txt\nnew file mode 100644\n\
            index 0000000..e69de29\n";
        let two_hunks = "diff --git a/a.rs b/a.rs\nindex f328e4d..a83147c 100644\n\
            --- a/a.rs\n+++ b/a.rs\n@@ -1,3 +1,4 @@ fn f()\n a\n+b\n\n c\n@@ -10,2 +11 @@\n-d\n e\n";
        // What a removed line that starts with "-- a/x" looks like, and an
        // added "++ b/x": content, since the hunk's counts say so.
        let dashes = "diff --git a/a.md b/a.md\nindex f328e4d..a83147c 100644\n\
            --- a/a.md\n+++ b/a.md\n@@ -1,2 +1,2 @@\n--- a/.github/x\n+++ b/.github/x\n \
            diff --git a/.github/y b/.github/y\n";
        let mime = head().replace(
            "\n\nWhy",
            "\nMIME-Version: 1.0\nContent-Type: text/plain; charset=UTF-8\n\
             Content-Transfer-Encoding: 8bit\n\nWhy",
        );
        let folded = head().replace(
            "Change things",
            "Change things, and go on\n for a second line",
        );
        let cases: &[(&str, String)] = &[
            (
                "a message with lines git reads only after others",
                head().replace("Why it", "+++ great\n@@ mention\nFrom the start.\nWhy it")
                    + &edit("a.rs"),
            ),
            (
                "a signature after an empty file",
                head() + empty + "-- \n2.52.0\n\n",
            ),
            ("empty lines at the end", head() + &edit("a.rs") + "\n\n"),
            ("an edit", head() + &edit("src/lib.rs")),
            (
                "several files",
                head() + &edit("src/lib.rs") + &add("src/new.rs", "100644") + empty,
            ),
            ("an empty file last", head() + empty),
            ("an empty file first", head() + empty + &edit("a.rs")),
            ("no newline at the end", head() + no_newline + &edit("a.rs")),
            ("two hunks and an empty context line", head() + two_hunks),
            (
                "an edit to an executable",
                head() + &edit("run.sh").replace("100644", "100755"),
            ),
            (
                "the deletion of an executable",
                head() + &remove("gone.sh", "100755"),
            ),
            ("a new executable", head() + &add("run.sh", "100755")),
            ("a file made executable", head() + MODE + &edit("a.rs")),
            ("a file made executable, last", head() + MODE),
            (
                "an executable made plain and edited",
                head()
                    + "diff --git a/run.sh b/run.sh\nold mode 100755\nnew mode 100644\n\
                       index f328e4d..a83147c\n--- a/run.sh\n+++ b/run.sh\n@@ -1 +1 @@\n-a\n+b\n",
            ),
            ("content that looks like headers", head() + dashes),
            // No README is protected, at any depth (#537).
            (
                "a README, at the top and nested",
                head() + &edit("README.md") + &add("tests/coccinelle/README.md", "100644"),
            ),
            ("a signature", head() + &edit("a.rs") + "-- \n2.52.0\n\n"),
            ("a message that is not ASCII", mime + &edit("a.rs")),
            ("a folded subject", folded + &edit("a.rs")),
            (
                "a crlf file",
                head() + &edit("a.rs").replace("{ 1 }\n", "{ 1 }\r\n"),
            ),
            (
                "a rule in the message",
                head().replace("Why it", "----\n\n- - -\n\nWhy it") + &edit("a.rs"),
            ),
            (
                "a message that starts a line with From",
                head().replace("Why it", "From now on it is so.\nWhy it") + &edit("a.rs"),
            ),
            // git reads headers only at the start of the body.
            (
                "a header-like line after the first paragraph",
                head().replace("Why it changes.", "Why.\n\nFrom: a <a@b.c>\nDate: now")
                    + &edit("a.rs"),
            ),
            (
                "a folded author",
                head().replace("From: agent", "From: \"github-actions[bot]\"\n") + &edit("a.rs"),
            ),
        ];
        for (name, patch) in cases {
            assert_eq!(problems(patch), Vec::<String>::new(), "{name}");
        }
    }

    #[test]
    fn what_is_refused() {
        let binary = "diff --git a/blob.bin b/blob.bin\nnew file mode 100644\n\
            index 0000000..1d27b5e\nGIT binary patch\nliteral 5\nMcmZQzWMT#Y01f~L\n\nliteral 0\n\
            HcmV?d00001\n\n";
        let rename = "diff --git a/a.rs b/a.rs\nsimilarity index 100%\nrename from a.rs\n\
            rename to b.rs\n";
        // A change with no `diff --git` line, which `git apply` takes all
        // the same: in the message, after the last file, and under the
        // header of another file.
        let bare = "--- a/.github/workflows/x.yml\n+++ b/.github/workflows/x.yml\n\
            @@ -0,0 +1 @@\n+on: push\n";
        // Another mail, as `git mailsplit` finds one: its start need not be
        // format-patch's, and git decodes its body, which then holds
        // anything at all.
        let encoded_mail = "From evil Thu Jan  1 00:00:00 2026\nFrom: x <x@localhost>\n\
            Subject: injected\nContent-Transfer-Encoding: base64\n\n\
            ZGlmZiAtLWdpdCBhLy5naXRodWIveCBiLy5naXRodWIveAo=\n";
        let other_file = edit("a.rs").replace("+++ b/a.rs", "+++ b/.github/workflows/x.yml");
        let many: String = (0..101)
            .map(|i| add(&format!("f/{i}.rs"), "100644"))
            .collect();
        let cases: &[(&str, String, &str)] = &[
            // `/dev/null` where the header did not say so is a path of its
            // own to git: it deletes one file and adds `dev/null`.
            (
                "an edit with no new side",
                head() + &edit("a.rs").replace("+++ b/a.rs", "+++ /dev/null"),
                "\"+++ /dev/null\" under the header of \"a.rs\"",
            ),
            (
                "an edit with no old side",
                head() + &edit("a.rs").replace("--- a/a.rs", "--- /dev/null"),
                "\"--- /dev/null\" under the header of \"a.rs\"",
            ),
            (
                "a new file with an old side",
                head() + &add("a.rs", "100644").replace("--- /dev/null", "--- a/a.rs"),
                "\"--- a/a.rs\" under the header of \"a.rs\"",
            ),
            (
                "a deletion with a new side",
                head() + &remove("a.rs", "100644").replace("+++ /dev/null", "+++ b/a.rs"),
                "\"+++ b/a.rs\" under the header of \"a.rs\"",
            ),
            (
                "two modes",
                head()
                    + &add("a.rs", "100644")
                        .replace("index 0000000..c600332", "index 0000000..c600332 100755"),
                "two modes in the header of \"a.rs\"",
            ),
            (
                "a line separator in a folded mail header",
                head().replace(
                    "Change things",
                    &format!("x\n y\u{2029}{BASE_COMMIT_HEADER}: {}", "e".repeat(40)),
                ) + &edit("a.rs"),
                "a line separator in the mail header",
            ),
            // git takes the mode a file has when the header states none:
            // this would edit a link, or move a submodule, unseen.
            (
                "an edit without a mode",
                head() + &edit("link").replace(" 100644\n", "\n"),
                "a change to \"link\" that does not state its mode",
            ),
            (
                "an edit without an index line",
                head() + &edit("link").replace("index f328e4d..a83147c 100644\n", ""),
                "that does not state its mode",
            ),
            (
                "a hunk as long as a count can be",
                head()
                    + &edit("a.rs").replace("-1 +1", "-1,4294967295 +1,4294967295")
                    + "diff --git a/.github/x b/.github/x\n",
                "protected files: .github/x",
            ),
            (
                "digits that are not ASCII in a hunk",
                head() + &edit("a.rs").replace("-1 +1", "-\u{661} +\u{661}"),
                "a damaged hunk header",
            ),
            (
                "a mail header without a colon",
                head().replace("\nDate:", "\nSubject\nDate:") + &edit("a.rs"),
                "unexpected mail header \"Subject\"",
            ),
            (
                "a line separator in a mail header",
                head().replace(
                    "Change things",
                    &format!("x\u{2028}{BASE_COMMIT_HEADER}: {}", "e".repeat(40)),
                ) + &edit("a.rs"),
                "a line separator in the mail header",
            ),
            (
                "more after the signature",
                head() + &edit("a.rs") + "-- \n2.52.0\n\nmore\n",
                "a line after the signature",
            ),
            (
                "anything after the last file",
                head() + &edit("a.rs") + "Content-Transfer-Encoding: base64\n",
                "that is no part of one",
            ),
            (
                "nothing",
                String::new(),
                "not the output of git format-patch",
            ),
            ("no change", head(), "holds no change"),
            (
                "not a patch",
                "rm -rf /\n".to_owned(),
                "not the output of git format-patch",
            ),
            (
                "a protected file",
                head() + &edit("CONTRIBUTING.md"),
                "protected files: CONTRIBUTING.md",
            ),
            (
                "a protected file below",
                head() + &edit("docs/CONTRIBUTING.md"),
                "protected files: docs/CONTRIBUTING.md",
            ),
            (
                "a manifest",
                head() + &add("package.json", "100644"),
                "protected files: package.json",
            ),
            (
                "CI",
                head() + &add(".github/workflows/x.yml", "100644"),
                "\".github/workflows/x.yml\": protected path",
            ),
            (
                "a top-level dot-folder",
                head() + &add(".cursor/rules", "100644"),
                "protected files: .cursor/rules",
            ),
            (
                "a nested git file",
                head() + &add("sub/.gitattributes", "100644"),
                "protected path",
            ),
            (
                "an editor's settings",
                head() + &add(".envrc", "100644"),
                "protected path",
            ),
            (
                "nested owners",
                head() + &add("docs/CODEOWNERS", "100644"),
                "protected path",
            ),
            (
                "a path with a space",
                head() + &add("a b.rs", "100644"),
                "\"a b.rs\": not a plain relative path",
            ),
            (
                "a path that climbs",
                head() + &add("a/../b.rs", "100644"),
                "not a plain relative path",
            ),
            (
                "an absolute path",
                head() + &edit("a.rs").replace("a/a.rs b/a.rs", "a//etc/x b//etc/x"),
                "not a plain relative path",
            ),
            (
                "a quoted path",
                head() + "diff --git \"a/\\303\\251\" \"b/\\303\\251\"\nnew file mode 100644\n",
                "unparseable header",
            ),
            (
                "two paths",
                head() + &edit("a.rs").replace("b/a.rs\nindex", "b/b.rs\nindex"),
                "naming two paths",
            ),
            (
                "a symlink",
                head() + &add("link", "120000"),
                "a new symlink, submodule or special file",
            ),
            (
                "a submodule",
                head() + &add("sub", "160000"),
                "a new symlink, submodule or special file",
            ),
            (
                "the deletion of a symlink",
                head() + &remove("link", "120000"),
                "symlink, submodule or special file",
            ),
            (
                "an edit to a symlink",
                head() + &edit("link").replace("100644", "120000"),
                "symlink, submodule or special file",
            ),
            (
                "a file made a symlink",
                head() + &MODE.replace("100755", "120000"),
                "mode change other than between 100644 and 100755 (new mode 120000)",
            ),
            (
                "a group-writable mode",
                head() + &MODE.replace("100755", "100664"),
                "mode change other than between 100644 and 100755 (new mode 100664)",
            ),
            ("a binary file", head() + binary, "a binary file"),
            (
                "a rename",
                head() + rename,
                "a rename or copy (rename from a.rs)",
            ),
            (
                "a mode change with a space after it",
                head() + &MODE.replace("100755\n", "100755 \n"),
                "mode change other than between 100644 and 100755 (new mode 100755 )",
            ),
            (
                "a mode change after a damaged line",
                head() + &MODE.replace("old mode", "index zz\nold mode 120000\nold mode"),
                "(old mode 120000)",
            ),
            // git takes the mode the file has for a side the header leaves
            // out, which may be a link's.
            (
                "a new mode alone",
                head() + &MODE.replace("old mode 100644\n", ""),
                "a new mode in the header of \"run.sh\" without a different old mode",
            ),
            (
                "an old mode alone",
                head() + &MODE.replace("new mode 100755\n", ""),
                "old mode 100644 without a new mode",
            ),
            (
                "an old mode alone before hunks",
                head()
                    + &edit("run.sh").replace(
                        "index f328e4d..a83147c 100644",
                        "old mode 100644\nindex f328e4d..a83147c",
                    ),
                "old mode 100644 without a new mode",
            ),
            (
                "a mode change in the wrong order",
                head() + "diff --git a/run.sh b/run.sh\nnew mode 100755\nold mode 100644\n",
                "without a different old mode",
            ),
            (
                "a mode change to the same mode",
                head() + &MODE.replace("100755", "100644"),
                "without a different old mode",
            ),
            (
                "a mode change and a mode",
                head() + MODE + "index f328e4d..a83147c 100755\n",
                "two modes in the header of \"run.sh\"",
            ),
            (
                "a new file with a mode change",
                head()
                    + &add("run.sh", "100644")
                        .replace("index", "old mode 100644\nnew mode 100755\nindex"),
                "two modes in the header of \"run.sh\"",
            ),
            (
                "a damaged index line",
                head() + &edit("a.rs").replace("f328e4d..a83147c", "zz"),
                "a damaged header for \"a.rs\"",
            ),
            (
                "a mode with a space after it",
                head() + &add("a.rs", "100755 "),
                "a damaged header for \"a.rs\"",
            ),
            (
                "a mode change after the names",
                head() + &edit("a.rs").replace("@@ -1", "old mode 100644\nnew mode 100755\n@@ -1"),
                "a header without a hunk",
            ),
            (
                "a hunk right under the header",
                head() + "diff --git a/a.rs b/a.rs\n@@ -1 +1 @@\n-a\n+b\n",
                "that is no part of one",
            ),
            (
                "too many files",
                head() + &many,
                "touches 101 files, over 100",
            ),
            (
                "another base",
                head().replace(BASE, &"0".repeat(40)) + &edit("a.rs"),
                "is not the base commit",
            ),
            (
                "no base",
                head().replace(BASE_COMMIT_HEADER, "X-Other") + &edit("a.rs"),
                "is not the base commit",
            ),
            (
                "two bases",
                head().replace("From: ", &format!("{BASE_COMMIT_HEADER}: {BASE}\nFrom: "))
                    + &edit("a.rs"),
                "twice",
            ),
            // `git am` takes the last of each, `check` and a reader the first.
            (
                "two authors",
                head().replace("Date: ", "From: x <x@example.org>\nDate: ") + &edit("a.rs"),
                "From twice",
            ),
            (
                "two dates",
                head().replace(
                    "Subject: ",
                    "Date: Thu, 1 Jan 2026 00:00:00 +0000\nSubject: ",
                ) + &edit("a.rs"),
                "Date twice",
            ),
            (
                "two subjects",
                head().replace("\n\nWhy", "\nSubject: [PATCH] Other\n\nWhy") + &edit("a.rs"),
                "Subject twice",
            ),
            // ... and an in-body header over the mail's own.
            (
                "an author in the body",
                head().replace("Why it", "From: x <x@example.org>\n\nWhy it") + &edit("a.rs"),
                "a header at the start of the commit message",
            ),
            (
                "a subject in the body, after empty lines",
                head().replace("\n\nWhy it", "\n\n\n\nsubject:Other\nWhy it") + &edit("a.rs"),
                "a header at the start of the commit message",
            ),
            (
                "a subject line in the body",
                head().replace("Why it", "[PATCH] Other\n\nWhy it") + &edit("a.rs"),
                "a header at the start of the commit message",
            ),
            (
                "a date in the first paragraph",
                head().replace("Why it changes.", "Why.\nDate : now") + &edit("a.rs"),
                "a header at the start of the commit message",
            ),
            (
                "a patch in the message",
                head().replace("Why it changes.\n", bare) + &edit("a.rs"),
                "git would read as a patch",
            ),
            (
                "a patch after the separator",
                head().replace(" src/lib.rs | 2 +-\n", bare) + &edit("a.rs"),
                "git would read as a patch",
            ),
            (
                "a patch after the last file",
                head() + &edit("a.rs") + bare,
                "that is no part of one",
            ),
            (
                "a patch after an empty file",
                head() + add("e", "100644").split("---").next().unwrap() + bare,
                "under the header of \"e\"",
            ),
            (
                "a hunk for another file",
                head() + &other_file,
                "under the header of \"a.rs\"",
            ),
            (
                "an old-style diff",
                head() + "Index: a.rs\n" + &edit("a.rs"),
                "git would read as a patch",
            ),
            (
                "a second mail",
                head() + &edit("a.rs") + &head() + &edit(".github/x"),
                "that is no part of one",
            ),
            (
                "a second mail with an encoded body",
                head() + &edit("a.rs") + encoded_mail,
                "that is no part of one",
            ),
            (
                "a second mail in the message",
                head().replace("Why it changes.\n", encoded_mail) + &edit("a.rs"),
                "git would read as a patch",
            ),
            (
                "an encoded body",
                head().replace("\n\nWhy", "\nContent-Transfer-Encoding: base64\n\nWhy")
                    + &edit("a.rs"),
                "unexpected mail header",
            ),
            (
                "a header in another case",
                head().replace("\n\nWhy", "\ncontent-transfer-encoding: base64\n\nWhy")
                    + &edit("a.rs"),
                "unexpected mail header",
            ),
            (
                "more than one part",
                head().replace(
                    "\n\nWhy",
                    "\nContent-Type: multipart/mixed; boundary=x\n\nWhy",
                ) + &edit("a.rs"),
                "unexpected mail header",
            ),
            (
                "a folded header that is not the subject",
                head().replace("\nSubject:", "\n base64\nSubject:") + &edit("a.rs"),
                "unexpected mail header",
            ),
            (
                "a hunk cut short",
                head() + edit("a.rs").trim_end_matches("+fn main() { 1 }\n"),
                "ends inside a hunk",
            ),
            (
                "a hunk with too little",
                head() + &edit("a.rs").replace("-1 +1", "-1,3 +1,3") + &edit("b.rs"),
                "a damaged hunk",
            ),
            (
                "a header cut short",
                head() + "diff --git a/a.rs b/a.rs\nindex 1..2 100644\n--- a/a.rs\n",
                "ends inside the header",
            ),
            (
                "a header without a hunk",
                head() + "diff --git a/a.rs b/a.rs\n--- a/a.rs\n+++ b/a.rs\n" + &edit("b.rs"),
                "a header without a hunk",
            ),
            (
                "a carriage return in a line",
                head() + &edit("a.rs").replace("{ 1 }", "{ 1\rdiff --git a/x b/x }"),
                "a carriage return inside a line",
            ),
            (
                "a last context line without its newline",
                head() + &edit("a.rs").replace("@@ -1 +1 @@", "@@ -1,2 +1,2 @@") + " last",
                "does not end with a newline",
            ),
        ];
        for (name, patch, want) in cases {
            let found = problems(patch);
            assert!(found.iter().any(|p| p.contains(want)), "{name}: {found:#?}");
        }
    }

    #[test]
    fn a_pinned_author_is_the_only_one_taken() {
        let bot = "github-actions[bot] <41898282+github-actions[bot]@users.noreply.github.com>";
        let from = |value: &str| head().replace("agent <agent@localhost>", value) + &edit("a.rs");
        let cases = [
            (
                "A Bot <bot@example.org>",
                from("A Bot <bot@example.org>"),
                true,
            ),
            (
                "A. Bot <bot@example.org>",
                from("\"A. Bot\" <bot@example.org>"),
                true,
            ),
            // As format-patch folds a line over 78 characters.
            (
                bot,
                from(
                    "\"github-actions[bot]\"\n <41898282+github-actions[bot]@users.noreply.github.com>",
                ),
                true,
            ),
            (
                "A Bot <bot@example.org>",
                from("Evil <bot@example.org>"),
                false,
            ),
            (
                "A Bot <bot@example.org>",
                from("A Bot <evil@example.org>"),
                false,
            ),
            (
                "A Bot <bot@example.org>",
                from("\"A Bot\" <bot@example.org>"),
                false,
            ),
            (
                "A Bot <bot@example.org>",
                from("=?UTF-8?q?A=20Bot?= <bot@example.org>"),
                false,
            ),
            (
                "A. Bot <bot@example.org>",
                from("A. Bot <bot@example.org>"),
                false,
            ),
            (
                "A Bot <bot@example.org>",
                head().replace("From: agent <agent@localhost>\n", "") + &edit("a.rs"),
                false,
            ),
        ];
        for (author, patch, ok) in cases {
            let pr = policy().safe_outputs.create_pull_request.unwrap();
            let rules = PatchRules {
                commit_author: Some(author),
                ..pr.rules()
            };
            let found = read_patch(&patch, &rules, BASE).problems;
            assert_eq!(found.is_empty(), ok, "{author} {patch}: {found:?}");
            if !ok {
                assert!(
                    found[0].contains("is not the policy's commit author"),
                    "{found:?}"
                );
            }
        }
        // Unpinned, any author is taken.
        assert_eq!(
            problems(&from("Evil <x@example.org>")),
            Vec::<String>::new()
        );
    }

    #[test]
    fn each_problem_is_reported_once() {
        let patch = head() + &add("a b.rs", "100644");
        let found = problems(&patch);
        assert_eq!(found, ["\"a b.rs\": not a plain relative path"]);
    }

    #[test]
    fn unprotected_names_and_folders_follow_the_policy() {
        let mut rules = policy().safe_outputs.create_pull_request.unwrap();
        rules
            .protected_files
            .retain(|name| name != "CONTRIBUTING.md");
        let patch =
            head() + &edit("CONTRIBUTING.md") + &edit("docs/CONTRIBUTING.md") + &edit("AGENTS.md");
        assert_eq!(
            patch_problems(&patch, &rules, BASE),
            ["protected files: AGENTS.md"]
        );
        rules.protected_files.push(".gitignore".into());
        assert_eq!(
            patch_problems(&(head() + &edit("src/.gitignore")), &rules, BASE),
            ["protected files: src/.gitignore"]
        );
    }

    #[test]
    fn bounds_globs_add_protected_paths() {
        let mut rules = policy().safe_outputs.create_pull_request.unwrap();
        rules.protected_paths = vec!["raw/**".into(), "*.lock".into()];
        for (patch, want) in [
            (
                head() + &edit("raw/.gitignore"),
                vec!["\"raw/.gitignore\": protected by the bounds' glob \"raw/**\""],
            ),
            (
                head() + &edit("raw/a.md"),
                vec!["\"raw/a.md\": protected by the bounds' glob \"raw/**\""],
            ),
            (
                head() + &add("raw/new/b.md", "100644") + &remove("Cargo.lock", "100644"),
                vec![
                    "\"Cargo.lock\": protected by the bounds' glob \"*.lock\"",
                    "\"raw/new/b.md\": protected by the bounds' glob \"raw/**\"",
                ],
            ),
            // On top of the fixed list, which still names its own.
            (
                head() + &edit("raw/package.json"),
                vec![
                    "protected files: raw/package.json",
                    "\"raw/package.json\": protected by the bounds' glob \"raw/**\"",
                ],
            ),
            (head() + &edit("wiki/raw/a.md") + &edit("Raw/a.md"), vec![]),
            (head() + &edit("src/a.lock"), vec![]),
        ] {
            assert_eq!(patch_problems(&patch, &rules, BASE), want, "{patch}");
        }
        // The same for a push, whose rules carry them too.
        let mut push = crate::check::fixtures::push_policy()
            .safe_outputs
            .push_to_pull_request_branch
            .unwrap();
        push.protected_paths = vec!["raw/**".into()];
        assert_eq!(
            read_patch(&(head() + &edit("raw/a.md")), &push.rules(), BASE).problems,
            ["\"raw/a.md\": protected by the bounds' glob \"raw/**\""]
        );
    }
}
