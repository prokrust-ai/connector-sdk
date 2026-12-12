use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use buffa_types::google::protobuf::Timestamp;
use connectrpc::ErrorCode;
use tokio::time::Instant;

use crate::wire::{Budget, Usage, UsageCertainty, UsageCounter};
use crate::{Failure, Result};

pub fn now() -> Timestamp {
    let elapsed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock after epoch");
    Timestamp {
        seconds: elapsed.as_secs() as i64,
        nanos: elapsed.subsec_nanos() as i32,
        ..Default::default()
    }
}

pub(crate) fn timestamp(value: &Timestamp) -> Result<SystemTime> {
    if !(0..1_000_000_000).contains(&value.nanos) || !(0..=253_402_300_799).contains(&value.seconds)
    {
        return Err(Failure::invalid(
            "INVALID_DEADLINE",
            "invalid UTC timestamp",
        ));
    }
    UNIX_EPOCH
        .checked_add(Duration::new(value.seconds as u64, value.nanos as u32))
        .ok_or_else(|| Failure::invalid("INVALID_DEADLINE", "invalid UTC timestamp"))
}

pub(crate) fn deadline() -> Failure {
    Failure::new(
        ErrorCode::DeadlineExceeded,
        "ATTEMPT_EXPIRED",
        "attempt deadline elapsed",
    )
}

fn reserve(counter: &mut u64, amount: u64, limit: Option<u64>) -> Result<()> {
    let Some(total) = counter
        .checked_add(amount)
        .filter(|total| limit.is_none_or(|limit| *total <= limit))
    else {
        return Err(Failure::new(
            ErrorCode::ResourceExhausted,
            "BUDGET_EXCEEDED",
            "next bounded operation exceeds its reserved budget",
        ));
    };
    *counter = total;
    Ok(())
}

#[derive(Default)]
struct Counters {
    source_bytes: u64,
    staged_bytes: u64,
    source_requests: u64,
    source_rows: Option<u64>,
    billed_bytes: Option<u64>,
}

/// Budget accounting for one invocation. Providers must meter every source
/// request and delivered payload, and finish any upstream work before return.
pub struct AttemptContext {
    pub(crate) deadline: Instant,
    budget: Budget,
    invocation: String,
    counters: Arc<Mutex<Counters>>,
}

impl AttemptContext {
    pub(crate) fn new(budget: Budget, deadline: Instant, invocation: String) -> Self {
        Self {
            budget,
            deadline,
            invocation,
            counters: Arc::new(Mutex::new(Counters::default())),
        }
    }

    /// An owned handle to the same counters, deadline and immutable budget.
    /// Native I/O adapters may share it for the lifetime of this invocation.
    /// Stop all adapter work before returning from the provider call.
    pub fn meter(&self) -> Self {
        Self {
            deadline: self.deadline,
            budget: self.budget.clone(),
            invocation: self.invocation.clone(),
            counters: Arc::clone(&self.counters),
        }
    }

    pub fn check(&self) -> Result<()> {
        if Instant::now() >= self.deadline {
            Err(deadline())
        } else {
            Ok(())
        }
    }

    pub fn budget(&self) -> &Budget {
        &self.budget
    }

    /// Check a known-size read without charging it before any bytes arrive.
    pub fn require_source_capacity(&self, bytes: u64) -> Result<()> {
        self.check()?;
        let mut used = self.counters.lock().expect("counter lock").source_bytes;
        reserve(&mut used, bytes, self.budget.max_source_bytes)
    }

    pub fn source_bytes(&self, bytes: u64) -> Result<()> {
        self.check()?;
        reserve(
            &mut self.counters.lock().expect("counter lock").source_bytes,
            bytes,
            self.budget.max_source_bytes,
        )
    }

    pub fn source_request(&self) -> Result<()> {
        self.check()?;
        reserve(
            &mut self.counters.lock().expect("counter lock").source_requests,
            1,
            self.budget.max_source_requests,
        )
    }

    pub fn source_rows(&self, rows: u64) -> Result<()> {
        self.check()?;
        let mut counters = self.counters.lock().expect("counter lock");
        reserve(
            counters.source_rows.get_or_insert(0),
            rows,
            self.budget.max_source_rows,
        )
    }

    pub fn billed_bytes(&self, bytes: u64) -> Result<()> {
        self.check()?;
        let mut counters = self.counters.lock().expect("counter lock");
        reserve(
            counters.billed_bytes.get_or_insert(0),
            bytes,
            self.budget.max_billed_bytes,
        )
    }

    pub(crate) fn stage_bytes(&self, bytes: u64) -> Result<()> {
        self.check()?;
        reserve(
            &mut self.counters.lock().expect("counter lock").staged_bytes,
            bytes,
            self.budget.max_staged_bytes,
        )
    }

    pub(crate) fn usage(&self, final_usage: bool) -> Usage {
        let counters = self.counters.lock().expect("counter lock");
        let counter = |value| UsageCounter {
            value,
            certainty: if final_usage {
                UsageCertainty::Exact
            } else {
                UsageCertainty::LowerBound
            }
            .into(),
            ..Default::default()
        };
        Usage {
            source_bytes: counter(counters.source_bytes).into(),
            staged_bytes: counter(counters.staged_bytes).into(),
            source_requests: counter(counters.source_requests).into(),
            source_rows: counters.source_rows.map(counter).into(),
            billed_bytes: counters.billed_bytes.map(counter).into(),
            r#final: final_usage,
            invocation_id: self.invocation.clone(),
            ..Default::default()
        }
    }
}
