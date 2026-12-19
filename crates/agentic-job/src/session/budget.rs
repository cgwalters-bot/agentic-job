//! A run's limits and its budget: its wall time, the model requests its
//! caller counts for it, the subagent tasks it starts, and what the agent
//! says it has spent. An agent cancelled at a limit hands back nothing, so
//! it is told while it can still act: notices at `CONVERGE` and `FINISH`
//! percent of the most used limit, an interruption near it (`HAND_BACK`
//! percent of the time, `HAND_BACK_REQUESTS` before the last model
//! request) to write its outcome, and only then the stop. Spending is the
//! exception: the agent reports it after the fact, so an overrun stops the
//! session at once, unless the turn had already ended: then it is only a
//! warning.
//!
//! Where the configuration asks for them (`[session] nudges`), the agent
//! is also nudged on the clock, whatever else it has used: halfway
//! through the timeout to take stock and checkpoint, and at `WRAP_UP` of
//! it to finish and hand back (`timed`). They are sent as an update of
//! the run's item is (`steer`), so that an agent that takes no notices,
//! but is steered, has them too.
//!
//! This is the arithmetic and the words; the driver delivers them over ACP.

use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};

use crate::config;

/// One AIC is a hundredth of a dollar.
pub const AIC_PER_USD: f64 = 100.0;
const SECONDS_PER_MINUTE: u64 = 60;
/// `limits.foreground-minutes` when it is not set, or one less than the
/// run's timeout if that is shorter.
const DEFAULT_FOREGROUND_MINUTES: u64 = 40;

/// What stops a session. `harness.json` records it.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Limits {
    pub timeout_s: u64,
    /// In AIC, from the agent's `usage_update` cost.
    pub budget_aic: Option<f64>,
    /// Model requests, as the caller counts them (`Options::requests`):
    /// ACP doesn't report them, and a subagent's aren't in the session at all.
    #[serde(default)]
    pub max_requests: Option<u64>,
    /// Subagent tasks the agent may start (the digest's `tasks`).
    #[serde(default)]
    pub max_tasks: Option<usize>,
    /// Explicitly configured workers have a separate allowance. Unknown task
    /// targets stay in max-tasks, so a missing target cannot evade that cap.
    #[serde(default)]
    pub max_worker_tasks: Option<usize>,
    #[serde(default)]
    pub worker_subagents: Vec<String>,
    /// Identical tool calls in a row (the digest's `repeats`) after which
    /// the agent is told to change approach; one more has it hand back.
    #[serde(default)]
    pub max_repeats: Option<usize>,
    /// How long one shell command may run in the foreground, for the
    /// agents that stop it themselves (`agent::opencode_foreground_limit`);
    /// zero for none. The session never sees it.
    #[serde(skip)]
    pub foreground_s: u64,
}

impl Limits {
    /// The `[limits]` table of the configuration, checked.
    ///
    /// There is always a timeout: nothing else ends a session whose agent
    /// has stopped answering. And a run that nothing stops from spending
    /// is refused unless the configuration asks for one in so many words
    /// (`uncapped = true`): a table left out, or a misspelled one, must
    /// not quietly mean an unlimited run, which is what it meant in the
    /// old tree.
    pub fn from_config(limits: &config::Limits) -> Result<Self> {
        ensure!(
            limits.timeout_minutes > 0,
            "limits.timeout-minutes is not set: a run needs a timeout"
        );
        let timeout_s = limits
            .timeout_minutes
            .checked_mul(SECONDS_PER_MINUTE)
            .context("limits.timeout-minutes is out of range")?;
        let cap = |n: u64| (n > 0).then_some(n);
        let (budget, max_requests) = (cap(limits.budget), cap(limits.max_requests));
        match (budget.or(max_requests), limits.uncapped) {
            (None, false) => bail!(
                "limits sets neither max-requests nor budget, so nothing caps what the run \
                 spends: set one, or say `uncapped = true`"
            ),
            (Some(_), true) => {
                bail!("limits.uncapped is set together with max-requests or budget: remove one")
            }
            _ => {}
        }
        let max_tasks = cap(limits.max_tasks)
            .map(usize::try_from)
            .transpose()
            .context("limits.max-tasks is out of range")?;
        let max_repeats = cap(limits.max_repeats)
            .map(usize::try_from)
            .transpose()
            .ok()
            .flatten()
            .filter(|n| REPEATS.contains(n));
        ensure!(
            max_repeats.is_some() || limits.max_repeats == 0,
            "limits.max-repeats must be between {} and {}",
            REPEATS.start(),
            REPEATS.end()
        );
        let foreground_minutes = match limits.foreground_minutes {
            0 => DEFAULT_FOREGROUND_MINUTES.min(limits.timeout_minutes - 1),
            minutes => {
                ensure!(
                    minutes < limits.timeout_minutes,
                    "limits.foreground-minutes ({minutes}) must be less than limits.timeout-minutes \
                     ({}), so that the agent hears that a command was stopped while it can still act",
                    limits.timeout_minutes
                );
                minutes
            }
        };
        Ok(Self {
            timeout_s,
            // Exact below 2^53, far beyond any budget.
            budget_aic: budget.map(|n| n as f64),
            max_requests,
            max_tasks,
            max_worker_tasks: cap(limits.max_worker_tasks)
                .map(usize::try_from)
                .transpose()
                .context("limits.max-worker-tasks is out of range")?,
            worker_subagents: Vec::new(),
            max_repeats,
            // Below timeout_s, which did not overflow.
            foreground_s: foreground_minutes * SECONDS_PER_MINUTE,
        })
    }

    /// The stop for a session that has spent COST_USD, if that is over
    /// the budget.
    pub fn overspent(&self, cost_usd: f64) -> Option<Stop> {
        let budget = self.budget_aic?;
        let aic = cost_usd * AIC_PER_USD;
        (aic > budget).then(|| Stop::Budget(format!("over budget: spent {aic:.1} of {budget} AIC")))
    }
}

/// Percent of a limit at which the agent is told to converge.
pub const CONVERGE: u64 = 60;
/// Percent at which it is told to finish the smallest correct change.
pub const FINISH: u64 = 80;
/// Percent of the timeout at which its turn is interrupted to hand back.
pub const HAND_BACK: u64 = 95;
/// The model requests kept for handing back, of a cap that has four times
/// as many: the hand-back takes a few itself, and the caller's count lags
/// behind what subagents are doing by its polling interval.
pub const HAND_BACK_REQUESTS: u64 = 10;
/// What `limits.max-repeats` may be: one would take any call for a loop,
/// and the loops it is for (#1328) ran to hundreds of calls, each a model
/// request, so a larger one would let them spend the provider's rate
/// limit all the same.
pub const REPEATS: std::ops::RangeInclusive<usize> = 2..=100;
/// The notice levels, highest first.
const NOTICES: [u64; 2] = [FINISH, CONVERGE];
/// What every message of the session to the agent starts with, so that
/// the task brief can say what they are. The old tree's words: callers'
/// briefs name them.
pub const NOTICE_PREFIX: &str = "[bot-harness budget notice]";
/// The labels of the notices that aren't a percentage.
pub const LABEL_LAST_TASK: &str = "last task";
pub const LABEL_HAND_BACK: &str = "hand back";
pub const LABEL_REPEATED: &str = "repeated";
/// The label of the one prompt that reminds an agent which ended its
/// turn without the output its run requires (`session::OutputCheck`).
pub const LABEL_REMINDER: &str = "reminder";
/// The label of the prompt that restates the task after a compaction of
/// the agent's context (`session::Restate`), queued like a notice.
pub const LABEL_COMPACTION: &str = "compaction";
/// The label of the task's turn sent again after it stalled
/// (`AgentSpec::stall_timeout`).
pub const LABEL_STALLED: &str = "stalled";
/// The label of the task's turn sent again after the provider rate-limited
/// it (`AgentSpec::rate_limit_code`, or words that say so).
pub const LABEL_RATE_LIMITED: &str = "rate limited";
/// The label of the task's turn sent again after a model request failed
/// at the provider in another way a wait may clear (`provider::Class`).
pub const LABEL_PROVIDER_ERROR: &str = "provider error";
/// The label of the turn sent once the subagents that outlasted the
/// task's turn have finished (`digest::CHILD_UPDATE`).
pub const LABEL_SUBAGENTS: &str = "subagents done";
/// The labels of the session's prompts that start a turn of their own,
/// rather than being queued behind the running one.
pub const TURN_LABELS: [&str; 6] = [
    LABEL_HAND_BACK,
    LABEL_REMINDER,
    LABEL_STALLED,
    LABEL_RATE_LIMITED,
    LABEL_PROVIDER_ERROR,
    LABEL_SUBAGENTS,
];

/// Why the session was stopped.
#[derive(Debug, Clone, PartialEq)]
pub enum Stop {
    Timeout,
    NoRequests,
    CountLost(CountLoss),
    /// With what was used up, as the run's result says it.
    Budget(String),
}

/// Fixed diagnostics only: broker errors may contain credentials or addresses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum CountUnavailable {
    NoBroker,
    Transport,
    #[serde(rename = "http-5xx")]
    Http5xx,
    HttpOther,
    BadRecord,
    NoCount,
}

/// Why a trustworthy count is unavailable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CountLoss {
    Unavailable {
        reason: CountUnavailable,
        last_count_at: Option<chrono::DateTime<chrono::Utc>>,
    },
    /// The outage included a refusal of the run's token.
    Refused,
}

/// The last trustworthy count, or the cause published when it goes stale.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequestCount {
    Known(u64),
    Lost(CountLoss),
}

impl Default for RequestCount {
    fn default() -> Self {
        Self::Lost(CountLoss::Unavailable {
            reason: CountUnavailable::NoBroker,
            last_count_at: None,
        })
    }
}

impl From<Option<u64>> for RequestCount {
    fn from(count: Option<u64>) -> Self {
        count.map_or_else(Self::default, Self::Known)
    }
}

impl RequestCount {
    fn known(self) -> Option<u64> {
        match self {
            Self::Known(n) => Some(n),
            Self::Lost(_) => None,
        }
    }
}

/// What a run has used so far.
#[derive(Debug, Clone, Default)]
pub struct Usage {
    pub elapsed: Duration,
    pub requests: RequestCount,
    pub tasks: usize,
    pub worker_tasks: usize,
    pub repeats: Repeats,
}

/// The agent's latest run of identical tool calls: the same tool, input
/// and result, one after another.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct Repeats {
    /// Which run it is, counted from the session's start: a run that
    /// starts over is a new one, even with the same call.
    pub run: u64,
    /// How many calls it has.
    pub count: usize,
}

/// What the budget asks for, from one look at the usage.
#[derive(Debug, Clone, PartialEq)]
pub enum Signal {
    /// Tell the agent, without interrupting it.
    Notice { label: String, text: String },
    /// Interrupt its turn and have it hand back within `window`.
    HandBack {
        why: Stop,
        text: String,
        window: Duration,
    },
    /// The limit itself: end the session.
    Stop(Stop),
}

/// How much of one limit is used.
struct Share {
    percent: u64,
    /// Near enough to the limit to hand back.
    hand_back: bool,
    /// "45m of 1h15m", "90 of 150 model requests".
    used: String,
    stop: Stop,
}

/// "42m", "1h05m" or "12s".
fn human(d: Duration) -> String {
    match d.as_secs() {
        s if s >= 3600 => format!("{}h{:02}m", s / 3600, s % 3600 / 60),
        s if s >= 60 => format!("{}m", s / 60),
        s => format!("{s}s"),
    }
}

#[derive(Debug)]
pub struct Budget {
    limits: Limits,
    /// The highest notice level sent.
    noticed: u64,
    last_task_noticed: bool,
    /// The run of identical tool calls the agent was last told about, as
    /// it was then.
    repeats_noticed: Option<Repeats>,
    handing_back: bool,
}

impl Budget {
    pub fn new(limits: Limits) -> Self {
        Budget {
            limits,
            noticed: 0,
            last_task_noticed: false,
            repeats_noticed: None,
            handing_back: false,
        }
    }

    fn timeout(&self) -> Duration {
        Duration::from_secs(self.limits.timeout_s)
    }

    /// How long the agent gets to hand back: what is left of the timeout
    /// when it is interrupted for the time, and as much for another limit.
    pub fn hand_back_window(&self) -> Duration {
        self.timeout() * (100 - HAND_BACK) as u32 / 100
    }

    /// How much of each limit is used, for those that have a share: the
    /// model requests if something counts them, then the time.
    fn shares(&self, u: &Usage) -> Vec<Share> {
        let requests = self
            .limits
            .max_requests
            .zip(u.requests.known())
            .map(|(max, n)| {
                let used = format!("{n} of {max} model requests");
                Share {
                    percent: n.saturating_mul(100) / max.max(1),
                    hand_back: n.saturating_add(HAND_BACK_REQUESTS.min(max / 4)) >= max,
                    stop: Stop::Budget(format!("used {used}")),
                    used,
                }
            });
        let timeout = self.timeout();
        let percent = (u.elapsed.as_millis() * 100 / timeout.as_millis().max(1)) as u64;
        let time = Share {
            percent,
            hand_back: percent >= HAND_BACK,
            used: format!("{} of {}", human(u.elapsed), human(timeout)),
            stop: Stop::Timeout,
        };
        requests.into_iter().chain([time]).collect()
    }

    /// The next thing to do about USAGE, if anything: one signal a call,
    /// each sent once.
    pub fn check(&mut self, u: &Usage) -> Option<Signal> {
        // A missing count must not turn an explicitly requested spending
        // bound into an uncapped run. The producer tolerates short outages.
        if self.limits.max_requests.is_some()
            && let RequestCount::Lost(cause) = u.requests
        {
            return Some(Signal::Stop(Stop::CountLost(cause)));
        }
        let shares = self.shares(u);
        // The most used one; the time, if they are level.
        let top = shares.iter().max_by_key(|s| s.percent)?;
        if top.percent >= 100 {
            return Some(Signal::Stop(top.stop.clone()));
        }
        if self.handing_back {
            return None;
        }
        let window = self.hand_back_window();
        for (cap, used, label) in [
            (
                self.limits.max_tasks,
                u.tasks.saturating_sub(u.worker_tasks),
                "subagent tasks",
            ),
            (self.limits.max_worker_tasks, u.worker_tasks, "worker tasks"),
        ] {
            let Some(max) = cap.filter(|max| used > *max) else {
                continue;
            };
            self.handing_back = true;
            let used = format!("started more than {max} {label}");
            return Some(Signal::HandBack {
                text: hand_back_text(&used, window),
                why: Stop::Budget(used),
                window,
            });
        }
        if let Some(near) = shares.iter().find(|s| s.hand_back) {
            self.handing_back = true;
            return Some(Signal::HandBack {
                text: hand_back_text(&format!("used {}", near.used), window),
                why: near.stop.clone(),
                window,
            });
        }
        // An agent stuck repeating one call ends with nothing handed back,
        // having spent its requests on it (#1328): told once, it hands
        // back if it keeps making the call. The notice is queued behind
        // the model step already under way when the call finished, so the
        // call that step makes is let through. An agent that takes no
        // notices goes without, and hands back all the same.
        if let Some(max) = self.limits.max_repeats
            && u.repeats.count >= max
        {
            match self.repeats_noticed {
                Some(seen) if seen.run == u.repeats.run => {
                    if u.repeats.count > seen.count + 1 {
                        self.handing_back = true;
                        let used = format!("repeated one tool call {} times", u.repeats.count);
                        return Some(Signal::HandBack {
                            text: hand_back_text(&used, window),
                            why: Stop::Budget(used),
                            window,
                        });
                    }
                }
                _ => {
                    self.repeats_noticed = Some(u.repeats);
                    return Some(Signal::Notice {
                        label: LABEL_REPEATED.to_owned(),
                        text: repeated_text(u.repeats.count),
                    });
                }
            }
        }
        if let Some(level) = NOTICES.into_iter().find(|l| top.percent >= *l)
            && level > self.noticed
        {
            self.noticed = level;
            return Some(Signal::Notice {
                label: format!("{level}%"),
                text: notice_text(level, &top.used),
            });
        }
        let review_tasks = u.tasks.saturating_sub(u.worker_tasks);
        if self.limits.max_tasks == Some(review_tasks) && !self.last_task_noticed {
            self.last_task_noticed = true;
            return Some(Signal::Notice {
                label: LABEL_LAST_TASK.to_owned(),
                text: if self.limits.max_worker_tasks.is_some() {
                    format!(
                        "{NOTICE_PREFIX} This run has started {review_tasks} review/other subagent tasks, the most it may. Start no more of those; configured workers have their own allowance. {KEEP_WORKING}"
                    )
                } else {
                    last_task_text(review_tasks)
                },
            });
        }
        None
    }
}

/// A notice is queued behind the agent's turn, so it must not read as a
/// new task or ask for an answer.
const KEEP_WORKING: &str =
    "This is not a new task and needs no reply: keep working on the task you were given.";

fn notice_text(level: u64, used: &str) -> String {
    let advice = if level >= FINISH {
        "Stop exploring: finish the smallest correct change, run the cheapest verification that \
         covers it, write your outcome as your task brief says and stop."
    } else {
        "Converge: start no new line of investigation, and work towards a change you can hand \
         back."
    };
    format!(
        "{NOTICE_PREFIX} This run has used {level}% of its budget ({used}). {advice} Near the \
         limit you are interrupted to hand back, and at the limit the session ends. \
         {KEEP_WORKING}"
    )
}

fn last_task_text(tasks: usize) -> String {
    format!(
        "{NOTICE_PREFIX} This run has started {tasks} subagent tasks, the most it may: do the \
         rest of the work yourself. Starting another one interrupts the run to hand back. \
         {KEEP_WORKING}"
    )
}

fn repeated_text(count: usize) -> String {
    format!(
        "{NOTICE_PREFIX} You have made the same tool call, with the same input, {count} times in \
         a row, and it gave the same result each time: making it again will not change that. \
         Change your approach, or hand back what you have as your task brief says. If you go \
         on making the same call, the run is interrupted for you to hand back. {KEEP_WORKING}"
    )
}

/// The label of the nudge at half the timeout.
pub const LABEL_HALFWAY: &str = "halfway";
/// The label of the nudge at `WRAP_UP` of the timeout.
pub const LABEL_WRAP_UP: &str = "wrap up";
/// The share of the timeout at which the agent is told to wrap up: 50
/// minutes of an hour, which leaves it time to finish what it is on
/// before `HAND_BACK` interrupts it.
const WRAP_UP: (u32, u32) = (5, 6);

/// A nudge on the clock (`[session] nudges`): runs that ran into their
/// timeout, or lost their runner, lost work that a checkpoint would have
/// kept (tracker#1413, tracker#1425).
#[derive(Debug, Clone, PartialEq)]
pub struct Timed {
    /// How long into the run it is sent.
    pub at: Duration,
    pub label: &'static str,
    pub text: String,
}

/// The nudges of a run with TIMEOUT, in the order they are sent.
pub fn timed(timeout: Duration) -> [Timed; 2] {
    let wrap_up = timeout * WRAP_UP.0 / WRAP_UP.1;
    [
        Timed {
            at: timeout / 2,
            label: LABEL_HALFWAY,
            text: format!(
                "{NOTICE_PREFIX} Halfway: this run has used {} of its {}. Summarize your \
                 progress, checkpoint what works as your task brief says, and plan what is \
                 left. {KEEP_WORKING}",
                human(timeout / 2),
                human(timeout)
            ),
        },
        Timed {
            at: wrap_up,
            label: LABEL_WRAP_UP,
            text: format!(
                "{NOTICE_PREFIX} Wrap up: this run has {} left of its {}. Start nothing new: \
                 finish the change you are on, checkpoint it and hand back as your task brief \
                 says. {KEEP_WORKING}",
                human(timeout - wrap_up),
                human(timeout)
            ),
        },
    ]
}

pub fn hand_back_text(used: &str, window: Duration) -> String {
    format!(
        "{NOTICE_PREFIX} This run has {used}, so your work was interrupted. Hand back now: \
         start nothing new and run no more builds or tests. Leave the working tree as the \
         partial change you want collected, write your outcome as your task brief says (what \
         is done, what is not, how to continue, and why you stopped early, with the checkpoint \
         the brief describes if it describes one), then stop. The \
         session ends in {}; whatever isn't written by then is lost.",
        human(window)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn limits(max_requests: Option<u64>, max_tasks: Option<usize>) -> Limits {
        Limits {
            timeout_s: 1000,
            max_requests,
            max_tasks,
            ..Limits::default()
        }
    }

    fn configured(text: &str) -> Result<Limits> {
        Limits::from_config(&config::Config::parse(text)?.limits)
    }

    #[test]
    fn from_config() {
        let capped = |budget_aic, max_requests, max_tasks| Limits {
            timeout_s: 4500,
            budget_aic,
            max_requests,
            max_tasks,
            max_repeats: None,
            foreground_s: 2400,
            ..Limits::default()
        };
        let foreground = |timeout_s, foreground_s| Limits {
            timeout_s,
            foreground_s,
            ..capped(None, None, None)
        };
        let cases: &[(&str, Result<Limits, &str>)] = &[
            (
                "[limits]\ntimeout-minutes = 75\nmax-requests = 150",
                Ok(capped(None, Some(150), None)),
            ),
            (
                "[limits]\ntimeout-minutes = 75\nbudget = 500\nmax-tasks = 3",
                Ok(capped(Some(500.0), None, Some(3))),
            ),
            (
                "[limits]\ntimeout-minutes = 75\nuncapped = true",
                Ok(capped(None, None, None)),
            ),
            (
                "[limits]\ntimeout-minutes = 75\nuncapped = true\nmax-repeats = 5",
                Ok(Limits {
                    max_repeats: Some(5),
                    ..capped(None, None, None)
                }),
            ),
            (
                "[limits]\ntimeout-minutes = 75\nuncapped = true\nmax-repeats = 100",
                Ok(Limits {
                    max_repeats: Some(100),
                    ..capped(None, None, None)
                }),
            ),
            (
                "[limits]\ntimeout-minutes = 75\nuncapped = true\nmax-repeats = 1",
                Err("between 2 and 100"),
            ),
            (
                "[limits]\ntimeout-minutes = 75\nuncapped = true\nmax-repeats = 101",
                Err("between 2 and 100"),
            ),
            (
                "[limits]\ntimeout-minutes = 75\nuncapped = true\nmax-repeats = 18446744073709551615",
                Err("between 2 and 100"),
            ),
            (
                "[limits]\ntimeout-minutes = 75\nuncapped = true\nforeground-minutes = 74",
                Ok(foreground(4500, 4440)),
            ),
            (
                "[limits]\ntimeout-minutes = 30\nuncapped = true",
                Ok(foreground(1800, 1740)),
            ),
            (
                "[limits]\ntimeout-minutes = 1\nuncapped = true",
                Ok(foreground(60, 0)),
            ),
            (
                "[limits]\ntimeout-minutes = 75\nuncapped = true\nforeground-minutes = 75",
                Err("must be less than limits.timeout-minutes (75)"),
            ),
            // No table at all is not an unlimited run.
            ("", Err("needs a timeout")),
            ("[limits]\nmax-requests = 150", Err("needs a timeout")),
            ("[limits]\ntimeout-minutes = 75", Err("nothing caps")),
            (
                "[limits]\ntimeout-minutes = 75\nmax-tasks = 3",
                Err("nothing caps"),
            ),
            (
                "[limits]\ntimeout-minutes = 75\nbudget = 5\nuncapped = true",
                Err("remove one"),
            ),
            (
                "[limits]\ntimeout-minutes = 18446744073709551615\nbudget = 5",
                Err("out of range"),
            ),
        ];
        for (text, want) in cases {
            match (configured(text), want) {
                (Ok(got), Ok(want)) => assert_eq!(&got, want, "{text:?}"),
                (Err(err), Err(want)) => {
                    assert!(format!("{err:#}").contains(want), "{text:?}: {err:#}")
                }
                (got, want) => panic!("{text:?}: got {got:?}, want {want:?}"),
            }
        }
    }

    #[test]
    fn workers_do_not_spend_the_review_allowance() {
        for (reviews, workers, exceeded) in
            [(3, 10, false), (5, 0, true), (0, 13, true), (4, 12, false)]
        {
            let mut budget = Budget::new(Limits {
                max_worker_tasks: Some(12),
                ..limits(None, Some(4))
            });
            let used = Usage {
                worker_tasks: workers,
                ..usage(10, None, reviews + workers)
            };
            assert_eq!(
                matches!(budget.check(&used), Some(Signal::HandBack { .. })),
                exceeded,
                "{reviews} reviews, {workers} workers"
            );
        }
    }

    #[test]
    fn overspent() {
        let capped = Limits {
            budget_aic: Some(10.0),
            ..limits(None, None)
        };
        assert_eq!(capped.overspent(0.1), None);
        assert_eq!(
            capped.overspent(0.5),
            Some(Stop::Budget("over budget: spent 50.0 of 10 AIC".to_owned()))
        );
        assert_eq!(limits(None, None).overspent(1e9), None);
    }

    fn usage(secs: u64, requests: Option<u64>, tasks: usize) -> Usage {
        Usage {
            elapsed: Duration::from_secs(secs),
            requests: requests.into(),
            tasks,
            worker_tasks: 0,
            repeats: Repeats::default(),
        }
    }

    /// Ten seconds in, with COUNT calls in the agent's RUN of identical ones.
    fn repeated(run: u64, count: usize) -> Usage {
        Usage {
            repeats: Repeats { run, count },
            ..usage(10, None, 0)
        }
    }

    /// What a signal is, without its words.
    fn kind(s: Option<Signal>) -> String {
        match s {
            None => "-".to_owned(),
            Some(Signal::Notice { label, .. }) => label,
            Some(Signal::HandBack { why, .. }) => format!("hand back: {why:?}"),
            Some(Signal::Stop(why)) => format!("stop: {why:?}"),
        }
    }

    #[test]
    fn signals() {
        struct Case {
            name: &'static str,
            limits: Limits,
            /// Each usage in turn, and the signal it gives.
            steps: Vec<(Usage, &'static str)>,
        }
        let cases = [
            Case {
                name: "time",
                limits: limits(None, None),
                steps: vec![
                    (usage(599, None, 0), "-"),
                    (usage(600, None, 0), "60%"),
                    (usage(700, None, 0), "-"),
                    (usage(800, None, 0), "80%"),
                    (usage(949, None, 0), "-"),
                    (usage(950, None, 0), "hand back: Timeout"),
                    (usage(990, None, 0), "-"),
                    (usage(1000, None, 0), "stop: Timeout"),
                ],
            },
            Case {
                name: "the most used limit counts, and a skipped level isn't sent late",
                limits: limits(Some(100), None),
                steps: vec![
                    (usage(100, Some(59), 0), "-"),
                    (usage(100, Some(85), 0), "80%"),
                    (usage(650, Some(89), 0), "-"),
                    (
                        usage(650, Some(90), 0),
                        "hand back: Budget(\"used 90 of 100 model requests\")",
                    ),
                    (
                        usage(650, Some(100), 0),
                        "stop: Budget(\"used 100 of 100 model requests\")",
                    ),
                ],
            },
            Case {
                name: "a small cap keeps a quarter of it to hand back in",
                limits: limits(Some(8), None),
                steps: vec![
                    (usage(10, Some(5), 0), "60%"),
                    (
                        usage(10, Some(6), 0),
                        "hand back: Budget(\"used 6 of 8 model requests\")",
                    ),
                    (
                        usage(10, Some(8), 0),
                        "stop: Budget(\"used 8 of 8 model requests\")",
                    ),
                ],
            },
            Case {
                name: "the requests left count even when more of the time is used",
                limits: limits(Some(100), None),
                steps: vec![(
                    usage(940, Some(90), 0),
                    "hand back: Budget(\"used 90 of 100 model requests\")",
                )],
            },
            Case {
                name: "a request cap fails closed when accounting is unavailable",
                limits: limits(Some(100), None),
                steps: vec![(
                    usage(10, None, 0),
                    "stop: CountLost(Unavailable { reason: NoBroker, last_count_at: None })",
                )],
            },
            Case {
                name: "without a request cap accounting is optional",
                limits: limits(None, None),
                steps: vec![(usage(10, None, 0), "-")],
            },
            Case {
                name: "tasks",
                limits: limits(None, Some(2)),
                steps: vec![
                    (usage(10, None, 1), "-"),
                    (usage(10, None, 2), "last task"),
                    (usage(10, None, 2), "-"),
                    (
                        usage(10, None, 3),
                        "hand back: Budget(\"started more than 2 subagent tasks\")",
                    ),
                    (usage(10, None, 4), "-"),
                    (usage(1000, None, 4), "stop: Timeout"),
                ],
            },
            Case {
                name: "repeats are not counted unless asked for",
                limits: limits(None, None),
                steps: vec![(repeated(1, 500), "-")],
            },
            Case {
                name: "repeats past the one under way at the notice hand back",
                limits: Limits {
                    max_repeats: Some(3),
                    ..limits(None, None)
                },
                steps: vec![
                    (repeated(1, 2), "-"),
                    (repeated(1, 3), "repeated"),
                    (repeated(1, 3), "-"),
                    (repeated(1, 4), "-"),
                    (
                        repeated(1, 5),
                        "hand back: Budget(\"repeated one tool call 5 times\")",
                    ),
                    (repeated(1, 6), "-"),
                ],
            },
            Case {
                name: "a run seen first past the limit is still told first",
                limits: Limits {
                    max_repeats: Some(3),
                    ..limits(None, None)
                },
                steps: vec![
                    (repeated(1, 5), "repeated"),
                    (repeated(1, 6), "-"),
                    (
                        repeated(1, 7),
                        "hand back: Budget(\"repeated one tool call 7 times\")",
                    ),
                ],
            },
            Case {
                name: "another run of repeats is told about again",
                limits: Limits {
                    max_repeats: Some(3),
                    ..limits(None, None)
                },
                steps: vec![
                    (repeated(1, 3), "repeated"),
                    (repeated(2, 1), "-"),
                    (repeated(3, 3), "repeated"),
                    (
                        repeated(3, 5),
                        "hand back: Budget(\"repeated one tool call 5 times\")",
                    ),
                ],
            },
        ];
        for c in cases {
            let mut b = Budget::new(c.limits);
            for (i, (u, want)) in c.steps.iter().enumerate() {
                assert_eq!(kind(b.check(u)), *want, "{}: step {i}", c.name);
            }
        }
    }

    #[test]
    fn words() {
        let mut b = Budget::new(limits(Some(100), None));
        let Some(Signal::Notice { text, .. }) = b.check(&usage(60, Some(60), 0)) else {
            panic!("no notice");
        };
        assert!(text.starts_with(NOTICE_PREFIX), "{text}");
        assert!(text.contains("60% of its budget (60 of 100 model requests)"));
        let Some(Signal::HandBack { text, window, .. }) = b.check(&usage(960, Some(60), 0)) else {
            panic!("no hand-back");
        };
        assert!(text.contains("used 16m of 16m"), "{text}");
        assert_eq!(window, Duration::from_secs(50));
        assert!(text.contains("ends in 50s"), "{text}");
        let mut b = Budget::new(Limits {
            max_repeats: Some(5),
            ..limits(None, None)
        });
        let Some(Signal::Notice { text, .. }) = b.check(&repeated(1, 5)) else {
            panic!("no notice");
        };
        assert!(text.starts_with(NOTICE_PREFIX), "{text}");
        assert!(text.contains("5 times in a row"), "{text}");
    }

    /// The nudges' times follow the timeout, and say so.
    #[test]
    fn nudges() {
        for (minutes, halfway, wrap_up, words) in [
            (
                60,
                1800,
                3000,
                ["used 30m of its 1h00m", "has 10m left of its 1h00m"],
            ),
            (
                75,
                2250,
                3750,
                ["used 37m of its 1h15m", "has 12m left of its 1h15m"],
            ),
            (1, 30, 50, ["used 30s of its 1m", "has 10s left of its 1m"]),
        ] {
            let [first, second] = timed(Duration::from_secs(minutes * 60));
            assert_eq!(
                (first.label, first.at.as_secs()),
                (LABEL_HALFWAY, halfway),
                "{minutes}"
            );
            assert_eq!(
                (second.label, second.at.as_secs()),
                (LABEL_WRAP_UP, wrap_up),
                "{minutes}"
            );
            for (nudge, words) in [(first, words[0]), (second, words[1])] {
                assert!(nudge.text.starts_with(NOTICE_PREFIX), "{}", nudge.text);
                assert!(nudge.text.contains(words), "{}", nudge.text);
                // Each comes before the hand-back's interruption.
                assert!(nudge.at.as_secs() * 100 < minutes * 60 * HAND_BACK);
            }
        }
    }
}
