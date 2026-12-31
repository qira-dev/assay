//! Strict three-valued verdict engine (`PASS` / `FAIL` / `INCONCLUSIVE`).

use crate::codes::ExitCode;
use serde::{Deserialize, Serialize};

/// Three-valued verification verdict. `Inconclusive` never silently coerces to `Pass`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Verdict {
    /// Deterministically proven against current commit and lock hash.
    Pass,
    /// Concrete violation or proven drift.
    Fail,
    /// Cannot be proven deterministically.
    Inconclusive,
}

impl Verdict {
    /// Aggregates two verdicts with strict precedence: `Fail > Inconclusive > Pass`.
    pub const fn combine(self, other: Self) -> Self {
        match (self, other) {
            (Self::Fail, _) | (_, Self::Fail) => Self::Fail,
            (Self::Inconclusive, _) | (_, Self::Inconclusive) => Self::Inconclusive,
            (Self::Pass, Self::Pass) => Self::Pass,
        }
    }

    /// Aggregates an iterator of verdicts. Empty input yields `Pass`.
    pub fn aggregate(iter: impl IntoIterator<Item = Self>) -> Self {
        iter.into_iter().fold(Self::Pass, Self::combine)
    }

    /// Maps this verdict to its locked process exit code.
    pub const fn to_exit_code(self) -> ExitCode {
        match self {
            Self::Pass => ExitCode::Pass,
            Self::Fail => ExitCode::Fail,
            Self::Inconclusive => ExitCode::Inconclusive,
        }
    }
}

/// Counts for a single proof partition (never blended with holdout counts).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProofCounts {
    /// Passing rules count.
    pub pass: usize,
    /// Failing rules count.
    pub fail: usize,
    /// Inconclusive rules count.
    pub inconclusive: usize,
}

impl ProofCounts {
    /// Records one rule verdict into this partition.
    pub fn record(&mut self, verdict: Verdict) {
        match verdict {
            Verdict::Pass => self.pass += 1,
            Verdict::Fail => self.fail += 1,
            Verdict::Inconclusive => self.inconclusive += 1,
        }
    }

    /// Returns total rules recorded in this partition.
    pub const fn total(&self) -> usize {
        self.pass + self.fail + self.inconclusive
    }
}

/// Separated visible vs holdout proof partitions (never blended into one percentage).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProofSplit {
    /// Publicly visible test/trace/artifact proof counts.
    pub visible: ProofCounts,
    /// Sealed holdout oracle proof counts.
    pub holdout: ProofCounts,
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn precedence_is_fail_then_inconclusive_then_pass() {
        assert_eq!(Verdict::Pass.combine(Verdict::Pass), Verdict::Pass);
        assert_eq!(
            Verdict::Pass.combine(Verdict::Inconclusive),
            Verdict::Inconclusive
        );
        assert_eq!(Verdict::Inconclusive.combine(Verdict::Fail), Verdict::Fail);
        assert_eq!(Verdict::Pass.combine(Verdict::Fail), Verdict::Fail);
    }

    #[test]
    fn exit_codes_match_contract() {
        assert_eq!(Verdict::Pass.to_exit_code(), ExitCode::Pass);
        assert_eq!(Verdict::Fail.to_exit_code(), ExitCode::Fail);
        assert_eq!(Verdict::Inconclusive.to_exit_code(), ExitCode::Inconclusive);
    }

    #[test]
    fn proof_split_keeps_visible_and_holdout_separate() {
        let mut split = ProofSplit::default();
        split.visible.record(Verdict::Pass);
        split.holdout.record(Verdict::Inconclusive);
        assert_eq!(split.visible.total(), 1);
        assert_eq!(split.holdout.total(), 1);
        assert_eq!(split.visible.pass, 1);
        assert_eq!(split.holdout.inconclusive, 1);
    }
}
