//! A run's cost at API list prices, from the token counts the inference
//! proxy metered and the vendored models.dev extract
//! (`models-dev/prices.json`, written by `just models-dev`).
//!
//! The agent's own figure is not used where this one exists: opencode
//! prices a model from its configuration's `cost`, which the run's
//! provider at the proxy has none of, so it reports nothing for a run
//! served by a subscription, and whatever an agent reports is its word.
//!
//! Prices are pinned to a models.dev commit and never fetched at run
//! time: a run's cost is then the same figure however often it is read,
//! and a change of price is a reviewed change. Only the base tier of each
//! model: the proxy counts a run's tokens, not each request's prompt size,
//! so long-prompt rates and cache-write premiums, which the proxy does not
//! count, are left out, and a figure is a lower bound for runs that use
//! them. A model not listed is unpriced, not free.

use std::collections::BTreeMap;

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};

const EXTRACT: &str = include_str!("models-dev/prices.json");
/// Prices are per this many tokens.
const PER_TOKENS: f64 = 1_000_000.0;
/// The length of a date suffix of a model's name (`-20251101`).
const DATE_DIGITS: usize = 8;

/// What `src/bin/models-dev.rs` writes; it writes nothing that
/// [`Prices::parse`] refuses.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Extract {
    pub source: String,
    pub commit: String,
    /// The commit's date, which summaries give as the prices' date.
    pub date: String,
    /// `PROVIDER/MODEL` to its rates.
    pub models: BTreeMap<String, Rates>,
}

/// USD per million tokens.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rates {
    pub input: f64,
    pub cached_input: f64,
    pub output: f64,
}

/// Token counts as the proxy's record has them: `input` without the
/// cached part, and `output` with any reasoning.
#[derive(Debug, Clone, Copy)]
pub struct Tokens {
    pub input: u64,
    pub cached: u64,
    pub output: u64,
}

impl Rates {
    pub fn cost(&self, tokens: Tokens) -> f64 {
        (tokens.input as f64 * self.input
            + tokens.cached as f64 * self.cached_input
            + tokens.output as f64 * self.output)
            / PER_TOKENS
    }
}

#[derive(Debug)]
pub struct Prices {
    /// The date of the models.dev commit the prices are from.
    pub date: String,
    rates: BTreeMap<String, Rates>,
}

impl Prices {
    pub fn builtin() -> Result<Self> {
        Self::parse(EXTRACT)
    }

    pub fn parse(text: &str) -> Result<Self> {
        let extract: Extract =
            serde_json::from_str(text).context("parsing the models.dev price extract")?;
        let mut rates = BTreeMap::<String, Rates>::new();
        for (name, rate) in extract.models {
            ensure!(
                [rate.input, rate.cached_input, rate.output]
                    .iter()
                    .all(|n| n.is_finite() && *n >= 0.0),
                "the price extract's {name:?} has a price that is not a number of dollars"
            );
            // A dated name and its alias (`claude-haiku-4-5-20251001`
            // and `claude-haiku-4-5`) are one model.
            let key = key(&name);
            if let Some(other) = rates.get(&key) {
                ensure!(
                    *other == rate,
                    "the price extract prices {name:?} and another name for it differently"
                );
            }
            rates.insert(key, rate);
        }
        Ok(Self {
            date: extract.date,
            rates,
        })
    }

    /// The rates of MODEL, if the extract has it.
    pub fn rates(&self, model: &str) -> Option<&Rates> {
        self.rates.get(&key(model))
    }
}

/// A model's name as the extract is looked up by: the part after the
/// provider (`praxis/`), without Claude Code's context suffix (`[1m]`)
/// or a date (Anthropic's `-20251101`, OpenAI's `-2025-08-07`), lower
/// case, dots as dashes (GitHub's `claude-sonnet-4.5`). Never a prefix:
/// `gpt-5` is not `gpt-5-mini`.
fn key(model: &str) -> String {
    let name = model.rsplit('/').next().unwrap_or(model);
    let name = name.split('[').next().unwrap_or(name);
    let name = name.to_ascii_lowercase().replace('.', "-");
    let parts: Vec<&str> = name.split('-').collect();
    let digits = |part: &str, n: usize| part.len() == n && part.bytes().all(|b| b.is_ascii_digit());
    let keep = match parts.as_slice() {
        [.., year, month, day] if digits(year, 4) && digits(month, 2) && digits(day, 2) => {
            parts.len() - 3
        }
        [.., date] if digits(date, DATE_DIGITS) => parts.len() - 1,
        _ => parts.len(),
    };
    parts[..keep].join("-")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn extract(models: &str) -> String {
        format!(r#"{{"source": "s", "commit": "c", "date": "2026-10-29", "models": {{{models}}}}}"#)
    }

    /// Name matching, on made-up rates.
    #[test]
    fn lookup() {
        let rate = r#"{"input": 1.0, "cached_input": 0.1, "output": 2.0}"#;
        let models = [
            "openai/gpt-5.5",
            "openai/gpt-5",
            "openai/gpt-5-mini",
            "anthropic/claude-sonnet-4-5",
            "anthropic/claude-opus-4-6",
        ]
        .map(|m| format!("{m:?}: {rate}"))
        .join(", ");
        let prices = Prices::parse(&extract(&models)).unwrap();
        assert_eq!(prices.date, "2026-10-29");
        let gpt = prices.rates("gpt-5.5");
        assert!(gpt.is_some());
        for (model, want) in [
            ("gpt-5.5", gpt),
            ("praxis/gpt-5.5", gpt),
            ("GPT-5-5", gpt),
            ("gpt-5.5-mini", None),
            ("gpt-5", prices.rates("openai/gpt-5")),
            ("claude-sonnet-4.5", prices.rates("claude-sonnet-4-5")),
            (
                "anthropic/claude-sonnet-4-5-20250929",
                prices.rates("claude-sonnet-4-5"),
            ),
            ("claude-opus-4-6[1m]", prices.rates("claude-opus-4-6")),
            ("gpt-5-2025-08-07", prices.rates("gpt-5")),
            ("gpt-5-mini-2025-08-07", prices.rates("gpt-5-mini")),
            ("gpt-5-08-07", None),
            ("opus", None),
            ("", None),
            ("devstral-2", None),
        ] {
            assert_eq!(prices.rates(model), want, "{model}");
        }
        assert_ne!(prices.rates("gpt-5"), None);
    }

    /// The models of the current pools, as runs report them, are in the
    /// vendored extract; one it lacks is unpriced.
    #[test]
    fn pool_models() {
        let prices = Prices::builtin().unwrap();
        for model in [
            "claude-opus-5-5",
            "claude-fable-5-1",
            "praxis/gpt-6.2-astra",
            "gpt-6-2-astra",
            "praxis/gpt-6.2-sol",
            "praxis/gpt-6.1-sol",
            "praxis/gpt-6-astra",
            "praxis/gpt-6-luna",
        ] {
            let rates = prices.rates(model);
            assert!(rates.is_some_and(|r| r.input > 0.0), "{model}: {rates:?}");
        }
        for model in ["gpt-6.1-sol-mini", "gpt-6", "devstral-2"] {
            assert_eq!(prices.rates(model), None, "{model}");
        }
    }

    #[test]
    fn cost() {
        let rates = Rates {
            input: 5.0,
            cached_input: 0.5,
            output: 30.0,
        };
        let tokens = Tokens {
            input: 1_000_000,
            cached: 2_000_000,
            output: 100_000,
        };
        // $5 + 2 × $0.50 + 0.1 × $30.
        assert!((rates.cost(tokens) - 9.0).abs() < 1e-9);
    }

    #[test]
    fn refused_extracts() {
        for (models, want) in [
            (
                r#""a/m-1": {"input": 1.0, "cached_input": 0.1, "output": 2.0},
                   "b/m.1": {"input": 1.0, "cached_input": 0.1, "output": 3.0}"#,
                "prices \"b/m.1\" and another name",
            ),
            (
                r#""a": {"input": -1.0, "cached_input": 0.1, "output": 2.0}"#,
                "not a number of dollars",
            ),
            (
                r#""a": {"input": 1.0, "output": 2.0}"#,
                "parsing the models.dev price extract",
            ),
        ] {
            let err = format!("{:#}", Prices::parse(&extract(models)).unwrap_err());
            assert!(err.contains(want), "{err}");
        }
        // The same rates under two names are one model.
        let same = r#""a/m-1": {"input": 1.0, "cached_input": 0.1, "output": 2.0},
                      "a/m-1-20250101": {"input": 1.0, "cached_input": 0.1, "output": 2.0}"#;
        assert!(Prices::parse(&extract(same)).is_ok());
    }
}
