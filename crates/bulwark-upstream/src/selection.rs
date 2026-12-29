//! chooses which upstream to ask.
//!
//! upstreams are compared by how long they take to answer real queries, since that includes the
//! recursion that a synthetic probe would never see. most queries go to the leader; once in a while
//! another upstream gets a short run of them instead, which keeps its estimate current. every query
//! is equally likely to be part of such a trial, so all estimates cover the same mix of names.

/// queries between the starts of two trials.
const TRIAL_INTERVAL: u32 = 500;

/// queries per trial. consecutive ones share a connection, so only the first pays for its setup.
const TRIAL_LEN: u32 = 10;

/// prevents connection churn between similarly fast upstreams.
const LEADER_STICKY_FRACTION: f64 = 0.15;
const LEADER_STICKY_FLOOR_MS: f64 = 5.0;

/// what selection knows about an upstream.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Standing {
	pub(crate) up: bool,
	/// whether it was ever sent a query.
	pub(crate) was_asked: bool,
	/// expected time to answer; `None` until it answered a query.
	pub(crate) latency_ms: Option<f64>,
}

/// an upstream being tried out in place of the leader.
#[derive(Debug, Clone, Copy)]
struct Trial {
	upstream: usize,
	queries_left: u32,
}

/// selection state carried between queries. upstreams are identified by index.
#[derive(Debug, Default)]
pub(crate) struct Selector {
	leader: Option<usize>,
	trial: Option<Trial>,
	since_trial: u32,
	/// where to look for the next upstream to try, so that they take turns.
	next_trial: usize,
}

/// upstreams that are up, fastest first. those without an estimate come last.
fn ranked(standings: &[Standing]) -> Vec<usize> {
	let latency = |i: usize| standings[i].latency_ms.unwrap_or(f64::INFINITY);
	let mut up: Vec<usize> = (0..standings.len()).filter(|&i| standings[i].up).collect();
	up.sort_by(|&a, &b| latency(a).total_cmp(&latency(b)));
	up
}

/// moves `upstream` to the front, if it is present.
fn prefer(order: Vec<usize>, upstream: usize) -> Vec<usize> {
	let (mut front, rest): (Vec<_>, Vec<_>) = order.into_iter().partition(|&i| i == upstream);
	front.extend(rest);
	front
}

impl Selector {
	/// returns the upstreams to ask for one query, in order. if all are down, returns just the one
	/// that used to be the fastest.
	pub(crate) fn next_order(&mut self, standings: &[Standing]) -> Vec<usize> {
		let mut order = ranked(standings);
		if order.is_empty() {
			let all_up: Vec<Standing> = standings
				.iter()
				.map(|s| Standing { up: true, ..*s })
				.collect();
			order = ranked(&all_up);
			order.truncate(1);
			return order;
		}
		if let Some(leader) = self.leader.filter(|l| holds_lead(standings, *l, order[0])) {
			order = prefer(order, leader);
		}
		self.leader = order.first().copied();
		match self.next_trial(standings, &order) {
			Some(upstream) => prefer(order, upstream),
			None => order,
		}
	}

	/// returns the upstream on trial for this query, if any.
	fn next_trial(&mut self, standings: &[Standing], order: &[usize]) -> Option<usize> {
		self.since_trial = self.since_trial.saturating_add(1);
		let ongoing = self
			.trial
			.filter(|t| t.queries_left > 0 && standings[t.upstream].up);
		let trial = match ongoing {
			Some(trial) => trial,
			None => {
				// once there is a leader to compare with, new upstreams need not wait.
				let has_estimate = standings[*order.first()?].latency_ms.is_some();
				let due = self.since_trial >= TRIAL_INTERVAL;
				let count = standings.len();
				let upstream = (0..count)
					.map(|i| (self.next_trial + i) % count)
					.find(|i| {
						let try_now = has_estimate && !standings[*i].was_asked;
						order[1..].contains(i) && (due || try_now)
					})?;
				self.next_trial = upstream + 1;
				self.since_trial = 0;
				Trial {
					upstream,
					queries_left: TRIAL_LEN,
				}
			}
		};
		self.trial = Some(Trial {
			queries_left: trial.queries_left - 1,
			..trial
		});
		Some(trial.upstream)
	}
}

/// whether the leader is not enough slower than the fastest upstream to be replaced.
fn holds_lead(standings: &[Standing], leader: usize, fastest: usize) -> bool {
	let Some(latency) = standings[leader]
		.latency_ms
		.filter(|_| standings[leader].up)
	else {
		return false;
	};
	let margin = (latency * LEADER_STICKY_FRACTION).max(LEADER_STICKY_FLOOR_MS);
	standings[fastest]
		.latency_ms
		.is_some_and(|fastest| latency - fastest <= margin)
}

#[cfg(test)]
mod tests {
	use super::*;

	fn up(latency_ms: f64) -> Standing {
		Standing {
			up: true,
			was_asked: true,
			latency_ms: Some(latency_ms),
		}
	}

	fn down(latency_ms: f64) -> Standing {
		Standing {
			up: false,
			..up(latency_ms)
		}
	}

	const NEW: Standing = Standing {
		up: true,
		was_asked: false,
		latency_ms: None,
	};

	#[test]
	fn fastest_leads_and_down_upstreams_are_skipped() {
		let mut s = Selector::default();
		assert_eq!(s.next_order(&[up(30.0), down(1.0), up(10.0)]), [2, 0]);
	}

	#[test]
	fn all_down_leaves_only_the_fastest() {
		let mut s = Selector::default();
		assert_eq!(s.next_order(&[down(30.0), down(10.0)]), [1]);
	}

	#[test]
	fn leader_is_kept_within_the_margin() {
		let mut s = Selector::default();
		assert_eq!(s.next_order(&[up(15.0), up(24.0)])[0], 0);
		assert_eq!(s.next_order(&[up(24.0), up(23.0)])[0], 0, "barely slower");
		assert_eq!(s.next_order(&[up(24.0), up(15.0)])[0], 1, "clearly slower");
		assert_eq!(s.next_order(&[up(14.0), up(15.0)])[0], 1, "the new leader");
		assert_eq!(s.next_order(&[up(14.0), down(15.0)])[0], 0, "went down");
		assert_eq!(
			s.next_order(&[up(18.0), up(15.0)])[0],
			0,
			"back, but no faster"
		);
	}

	#[test]
	fn runners_up_take_turns_on_trial() {
		let standings = [up(10.0), up(50.0), up(90.0)];
		let mut s = Selector::default();
		let firsts: Vec<usize> = (0..TRIAL_INTERVAL * 2 + TRIAL_LEN)
			.map(|_| s.next_order(&standings)[0])
			.collect();
		let count = |upstream| firsts.iter().filter(|&&f| f == upstream).count();
		assert_eq!(count(1), TRIAL_LEN as usize);
		assert_eq!(count(2), TRIAL_LEN as usize);

		let start = firsts.iter().position(|&f| f == 1).unwrap();
		let run = &firsts[start..start + TRIAL_LEN as usize];
		assert!(
			run.iter().all(|&f| f == 1),
			"a trial's queries are consecutive"
		);
	}

	#[test]
	fn new_upstreams_are_tried_at_once_with_the_leader_as_backup() {
		let mut s = Selector::default();
		assert_eq!(s.next_order(&[NEW, NEW]), [0, 1], "configuration order");
		assert_eq!(s.next_order(&[up(10.0), NEW]), [1, 0]);
	}

	#[test]
	fn upstreams_that_never_answer_usefully_wait_their_turn() {
		let refusing = Standing {
			was_asked: true,
			..NEW
		};
		let mut s = Selector::default();
		assert_eq!(s.next_order(&[up(10.0), refusing]), [0, 1]);
	}

	#[test]
	fn trials_end_when_the_upstream_goes_down() {
		let mut s = Selector::default();
		assert_eq!(s.next_order(&[up(10.0), NEW])[0], 1);
		assert_eq!(s.next_order(&[up(10.0), down(50.0)]), [0]);
	}

	#[test]
	fn a_lone_upstream_is_never_on_trial() {
		let mut s = Selector::default();
		for _ in 0..TRIAL_INTERVAL * 2 {
			assert_eq!(s.next_order(&[NEW]), [0]);
		}
		assert!(s.next_order(&[]).is_empty());
	}
}
