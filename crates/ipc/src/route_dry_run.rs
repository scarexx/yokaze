//! NET-05 dry-run. No route, session, network or IPC action can be applied here.

use super::probe::{Observation, ProbeEvidence, Ticket};

const MAX_ROUTES: usize = 16;
const WINDOW_MS: u64 = 5_000;
const MAX_AGE_MS: u64 = 2_500;
const MAX_GAP_MS: u64 = 1_000;
const COOLDOWN_MS: u64 = 20_000;
const WINDOWS: u8 = 3;
const MAX_CHALLENGER_LOSS_BP: u32 = 300; // 3.00%

type Path = u64;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Family {
    V4,
    V6,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Plan {
    // Opaque comparison identifiers assigned by a future trusted producer;
    // never service hostnames, profile content, or packet addresses.
    peer: u64,
    traffic_shape: u64,
    family: Family,
    udp_probes: u16,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Context {
    incumbent: Path,
    policy_generation: u64,
    selection_generation: u64,
    selected_at_ms: u64,
    plan: Plan,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Window {
    id: u64,
    start_ms: u64,
    end_ms: u64,
}

#[derive(Clone, Copy)]
struct Permit {
    path: Path,
    ticket: Ticket,
}

#[derive(Clone, Copy)]
struct Sample {
    path: Path,
    plan: Plan,
    window: Window,
    evidence: ProbeEvidence,
    sent: u16,
    received_unique: u16,
    // p95 round trip and p95 absolute successive RTT change on delivered IDs.
    // The receiver must separately prove unique counts with a sequence peer.
    rtt_p95_us: u32,
    jitter_p95_us: u32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Quality {
    loss_bp: u32,
    rtt_p95_us: u32,
    jitter_p95_us: u32,
}

#[derive(Debug, Eq, PartialEq)]
enum Hold {
    InvalidWindow,
    StaleContext,
    OldOrDuplicateWindow,
    MissingReference,
    NoBetterPath,
    WaitingForWindows(u8),
    Cooldown,
}

#[derive(Debug, Eq, PartialEq)]
enum Decision {
    Keep(Hold),
    /// A dry-run recommendation for a later human-reviewed decision. No
    /// network method or policy object is passed to this module.
    Suggest {
        challenger: Path,
        previous: Quality,
        proposed: Quality,
    },
}

#[derive(Default)]
struct DryRun {
    context: Option<Context>,
    last: Option<Window>,
    streak: Option<(Path, u8)>,
}

impl DryRun {
    fn evaluate(
        &mut self,
        context: Context,
        now_ms: u64,
        window: Window,
        permitted: &[Permit],
        samples: &[Sample],
    ) -> Decision {
        if self.context.is_some_and(|previous| {
            context.policy_generation < previous.policy_generation
                || context.selection_generation < previous.selection_generation
                || context.selected_at_ms < previous.selected_at_ms
        }) {
            return Decision::Keep(Hold::StaleContext);
        }
        if self.context != Some(context) {
            self.context = Some(context);
            self.last = None;
            self.streak = None;
        }
        if self.last.is_some_and(|last| window.id <= last.id) {
            return Decision::Keep(Hold::OldOrDuplicateWindow);
        }
        if window.start_ms < context.selected_at_ms
            || window.end_ms.checked_sub(window.start_ms) != Some(WINDOW_MS)
            || !matches!(now_ms.checked_sub(window.end_ms), Some(age) if age <= MAX_AGE_MS)
            || !(200..=2000).contains(&context.plan.udp_probes)
            || permitted.len() > MAX_ROUTES
            || samples.len() > MAX_ROUTES
        {
            self.streak = None;
            return Decision::Keep(Hold::InvalidWindow);
        }
        if let Some(last) = self.last {
            let contiguous = window.id.checked_sub(last.id) == Some(1)
                && matches!(window.start_ms.checked_sub(last.end_ms), Some(gap) if gap <= MAX_GAP_MS);
            if !contiguous {
                self.streak = None;
            }
            if window.start_ms < last.end_ms {
                return Decision::Keep(Hold::InvalidWindow);
            }
        }
        self.last = Some(window);

        let stats = |path| comparable(path, context, window, permitted, samples);
        let Some(previous) = stats(context.incumbent) else {
            self.streak = None;
            return Decision::Keep(Hold::MissingReference);
        };
        let best = permitted
            .iter()
            .filter(|permit| permit.path != context.incumbent)
            .filter_map(|permit| stats(permit.path).map(|quality| (permit.path, quality)))
            .filter(|(_, candidate)| beats(previous, *candidate))
            .min_by_key(|(path, quality)| {
                (
                    quality.loss_bp,
                    quality.rtt_p95_us,
                    quality.jitter_p95_us,
                    *path,
                )
            });
        let Some((challenger, proposed)) = best else {
            self.streak = None;
            return Decision::Keep(Hold::NoBetterPath);
        };
        let count = self
            .streak
            .filter(|(path, _)| *path == challenger)
            .map_or(1, |(_, count)| count.saturating_add(1).min(WINDOWS));
        self.streak = Some((challenger, count));
        if count < WINDOWS {
            return Decision::Keep(Hold::WaitingForWindows(count));
        }
        if now_ms - context.selected_at_ms < COOLDOWN_MS {
            return Decision::Keep(Hold::Cooldown);
        }
        Decision::Suggest {
            challenger,
            previous,
            proposed,
        }
    }
}

fn comparable(
    path: Path,
    context: Context,
    window: Window,
    permitted: &[Permit],
    samples: &[Sample],
) -> Option<Quality> {
    let mut matches = permitted.iter().filter(|permit| permit.path == path);
    let permit = matches.next()?;
    if matches.next().is_some() {
        return None;
    }
    let mut matches = samples.iter().filter(|sample| sample.path == path);
    let sample = matches.next()?;
    if matches.next().is_some()
        || permit.ticket.request != window.id
        || permit.ticket.policy_generation != context.policy_generation
        || permit.ticket.selection_generation != context.selection_generation
        || sample.window != window
        || sample.plan != context.plan
        || sample.sent != context.plan.udp_probes
        || sample.received_unique > sample.sent
        || sample.received_unique < 100
        || !(1..=5_000_000).contains(&sample.rtt_p95_us)
        || sample.jitter_p95_us > 5_000_000
    {
        return None;
    }

    let checks = sample
        .evidence
        .current_selected_policy(Some(permit.ticket))?;
    let family = match context.plan.family {
        Family::V4 => checks.ipv4,
        Family::V6 => checks.ipv6,
    };
    let confirmed = |report| matches!(report, Observation::Confirmed { .. });
    if !confirmed(checks.dns) || !confirmed(family) || !confirmed(checks.udp) {
        return None;
    }

    Some(Quality {
        // Round upward, so an imprecise ratio cannot make a path look better.
        loss_bp: (u32::from(sample.sent - sample.received_unique) * 10_000)
            .div_ceil(u32::from(sample.sent)),
        rtt_p95_us: sample.rtt_p95_us,
        jitter_p95_us: sample.jitter_p95_us,
    })
}

fn beats(current: Quality, candidate: Quality) -> bool {
    if candidate.loss_bp > current.loss_bp
        || candidate.loss_bp > MAX_CHALLENGER_LOSS_BP
        || candidate.rtt_p95_us > current.rtt_p95_us
        || candidate.jitter_p95_us > current.jitter_p95_us
    {
        return false;
    }
    let meaningful_rtt_gain = (current.rtt_p95_us * 15).div_ceil(100).max(8_000);
    current.loss_bp - candidate.loss_bp >= 50
        || current.rtt_p95_us - candidate.rtt_p95_us >= meaningful_rtt_gain
        || current.jitter_p95_us - candidate.jitter_p95_us >= 3_000
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::probe::{NotCheckedReason, TransportChecks};

    const CURRENT: Path = 1;
    const NEXT: Path = 2;
    const OTHER: Path = 3;
    const CHECKS: TransportChecks = TransportChecks {
        dns: Observation::Confirmed {
            round_trip_us: 1000,
        },
        ipv4: Observation::Confirmed {
            round_trip_us: 1200,
        },
        ipv6: Observation::Confirmed {
            round_trip_us: 1300,
        },
        udp: Observation::Confirmed {
            round_trip_us: 4800,
        },
    };

    fn context() -> Context {
        Context {
            incumbent: CURRENT,
            policy_generation: 100,
            selection_generation: 200,
            selected_at_ms: 0,
            plan: Plan {
                peer: 30,
                traffic_shape: 50,
                family: Family::V4,
                udp_probes: 200,
            },
        }
    }
    fn window(seq: u64) -> Window {
        let start_ms = seq * WINDOW_MS + 40_000;
        Window {
            id: seq,
            start_ms,
            end_ms: start_ms + WINDOW_MS,
        }
    }
    fn path(
        ctx: Context,
        window: Window,
        node: Path,
        rtt: u32,
        jitter: u32,
        lost: u16,
    ) -> (Permit, Sample) {
        let ticket = Ticket {
            request: window.id,
            session: node * 7,
            policy_generation: ctx.policy_generation,
            selection_generation: ctx.selection_generation,
        };
        (
            Permit { path: node, ticket },
            Sample {
                path: node,
                plan: ctx.plan,
                window,
                evidence: ProbeEvidence::SelectedPolicy {
                    ticket,
                    checks: CHECKS,
                },
                sent: ctx.plan.udp_probes,
                received_unique: ctx.plan.udp_probes - lost,
                rtt_p95_us: rtt,
                jitter_p95_us: jitter,
            },
        )
    }
    fn call(policy: &mut DryRun, ctx: Context, w: Window, data: &[(Permit, Sample)]) -> Decision {
        let (auth, metrics): (Vec<_>, Vec<_>) = data.iter().copied().unzip();
        policy.evaluate(ctx, w.end_ms + 7, w, &auth, &metrics)
    }
    fn pair(ctx: Context, w: Window) -> [(Permit, Sample); 2] {
        [
            path(ctx, w, CURRENT, 50_000, 20_000, 3),
            path(ctx, w, NEXT, 30_000, 10_000, 1),
        ]
    }

    #[test]
    fn two_fast_windows_do_not_switch_but_persistent_comparable_gain_suggests() {
        let ctx = context();
        let mut policy = DryRun::default();
        for seq in 1..=3 {
            let w = window(seq);
            let result = call(&mut policy, ctx, w, &pair(ctx, w));
            match seq {
                1..=2 => assert_eq!(result, Decision::Keep(Hold::WaitingForWindows(seq as u8))),
                _ => assert_eq!(
                    result,
                    Decision::Suggest {
                        challenger: NEXT,
                        previous: Quality {
                            loss_bp: 150,
                            rtt_p95_us: 50_000,
                            jitter_p95_us: 20_000
                        },
                        proposed: Quality {
                            loss_bp: 50,
                            rtt_p95_us: 30_000,
                            jitter_p95_us: 10_000
                        },
                    }
                ),
            }
        }
    }

    #[test]
    fn one_spike_and_changed_challenger_cannot_accumulate_votes() {
        let ctx = context();
        let mut policy = DryRun::default();
        let w = window(1);
        assert_eq!(
            call(&mut policy, ctx, w, &pair(ctx, w)),
            Decision::Keep(Hold::WaitingForWindows(1))
        );
        let w = window(2);
        let mut p = pair(ctx, w);
        p[0].1.rtt_p95_us = 29_000;
        assert_eq!(
            call(&mut policy, ctx, w, &p),
            Decision::Keep(Hold::NoBetterPath)
        );
        for (seq, node) in [(3, NEXT), (4, OTHER), (5, NEXT), (6, OTHER)] {
            let w = window(seq);
            let p = [
                path(ctx, w, CURRENT, 50_000, 20_000, 3),
                path(ctx, w, node, 30_000, 10_000, 1),
            ];
            assert_eq!(
                call(&mut policy, ctx, w, &p),
                Decision::Keep(Hold::WaitingForWindows(1))
            );
        }
    }

    #[test]
    fn deadline_replay_overlap_gap_and_new_route_generation_are_not_streak_credit() {
        let ctx = context();
        let mut policy = DryRun::default();
        let w = window(1);
        assert_eq!(
            call(&mut policy, ctx, w, &pair(ctx, w)),
            Decision::Keep(Hold::WaitingForWindows(1))
        );
        assert_eq!(
            call(&mut policy, ctx, w, &pair(ctx, w)),
            Decision::Keep(Hold::OldOrDuplicateWindow)
        );
        let w = window(2);
        assert_eq!(
            call(&mut policy, ctx, w, &pair(ctx, w)),
            Decision::Keep(Hold::WaitingForWindows(2))
        );
        let w = Window {
            id: 3,
            start_ms: w.end_ms - 1,
            end_ms: w.end_ms + WINDOW_MS - 1,
        };
        assert_eq!(
            call(&mut policy, ctx, w, &pair(ctx, w)),
            Decision::Keep(Hold::InvalidWindow)
        );
        let w = window(4);
        let (auth, rows): (Vec<_>, Vec<_>) = pair(ctx, w).into_iter().unzip();
        assert_eq!(
            policy.evaluate(ctx, w.end_ms + MAX_AGE_MS + 1, w, &auth, &rows),
            Decision::Keep(Hold::InvalidWindow)
        );
        assert_eq!(
            policy.evaluate(ctx, w.end_ms - 1, w, &auth, &rows),
            Decision::Keep(Hold::InvalidWindow)
        );
        assert_eq!(
            call(&mut policy, ctx, w, &pair(ctx, w)),
            Decision::Keep(Hold::WaitingForWindows(1))
        );
        let w = window(5);
        let changed = Context {
            selection_generation: ctx.selection_generation + 1,
            ..ctx
        };
        assert_eq!(
            call(&mut policy, changed, w, &pair(changed, w)),
            Decision::Keep(Hold::WaitingForWindows(1))
        );
    }

    #[test]
    fn permission_scope_counters_and_path_metadata_are_independent_checks() {
        let ctx = context();
        let w = window(1);
        let p = pair(ctx, w);
        let original = p[1].1;
        let ticket = p[1].0.ticket;
        let stale = Ticket {
            session: ticket.session + 1,
            ..ticket
        };
        for sample in [
            Sample {
                plan: Plan {
                    peer: 999,
                    ..ctx.plan
                },
                ..original
            },
            Sample {
                plan: Plan {
                    family: Family::V6,
                    ..ctx.plan
                },
                ..original
            },
            Sample {
                plan: Plan {
                    traffic_shape: 999,
                    ..ctx.plan
                },
                ..original
            },
            Sample {
                window: window(0),
                ..original
            },
            Sample {
                evidence: ProbeEvidence::NodeHttp { http: CHECKS.ipv4 },
                ..original
            },
            Sample {
                evidence: ProbeEvidence::LocalFixture { checks: CHECKS },
                ..original
            },
            Sample {
                evidence: ProbeEvidence::NotChecked {
                    reason: NotCheckedReason::NoApprovedPeer,
                },
                ..original
            },
            Sample {
                evidence: ProbeEvidence::SelectedPolicy {
                    ticket: stale,
                    checks: CHECKS,
                },
                ..original
            },
            Sample {
                evidence: ProbeEvidence::SelectedPolicy {
                    ticket,
                    checks: TransportChecks {
                        udp: Observation::TimedOut,
                        ..CHECKS
                    },
                },
                ..original
            },
            Sample {
                evidence: ProbeEvidence::SelectedPolicy {
                    ticket,
                    checks: TransportChecks {
                        dns: Observation::NotChecked,
                        ..CHECKS
                    },
                },
                ..original
            },
            Sample {
                sent: original.sent - 1,
                ..original
            },
            Sample {
                received_unique: original.sent + 1,
                ..original
            },
            Sample {
                received_unique: 99,
                ..original
            },
            Sample {
                rtt_p95_us: 0,
                ..original
            },
            Sample {
                jitter_p95_us: u32::MAX,
                ..original
            },
        ] {
            assert_eq!(
                call(&mut DryRun::default(), ctx, w, &[p[0], (p[1].0, sample)]),
                Decision::Keep(Hold::NoBetterPath)
            );
        }
        let (_, other) = p[1];
        assert_eq!(
            DryRun::default().evaluate(ctx, w.end_ms, w, &[p[0].0], &[p[0].1, other]),
            Decision::Keep(Hold::NoBetterPath),
        );
        assert_eq!(
            call(&mut DryRun::default(), ctx, w, &[p[0], p[1], p[1]]),
            Decision::Keep(Hold::NoBetterPath)
        );
        let changed = Permit {
            ticket: Ticket {
                request: 0,
                ..p[1].0.ticket
            },
            ..p[1].0
        };
        assert_eq!(
            call(&mut DryRun::default(), ctx, w, &[p[0], (changed, p[1].1)]),
            Decision::Keep(Hold::NoBetterPath)
        );
    }

    #[test]
    fn ipv6_requires_its_own_success_and_missing_incumbent_never_triggers_failover() {
        let ctx = Context {
            plan: Plan {
                family: Family::V6,
                ..context().plan
            },
            ..context()
        };
        let w = window(1);
        let mut p = pair(ctx, w);
        let ticket = p[1].0.ticket;
        p[1].1.evidence = ProbeEvidence::SelectedPolicy {
            ticket,
            checks: TransportChecks {
                ipv6: Observation::AddressFamilyUnavailable,
                ..CHECKS
            },
        };
        assert_eq!(
            call(&mut DryRun::default(), ctx, w, &p),
            Decision::Keep(Hold::NoBetterPath)
        );
        assert_eq!(
            call(&mut DryRun::default(), ctx, w, &p[1..]),
            Decision::Keep(Hold::MissingReference)
        );
        p[0].1.evidence = ProbeEvidence::NotChecked {
            reason: NotCheckedReason::ServiceUnavailable,
        };
        assert_eq!(
            call(&mut DryRun::default(), ctx, w, &p),
            Decision::Keep(Hold::MissingReference)
        );
    }

    #[test]
    fn better_rtt_cannot_buy_more_loss_or_jitter_and_tiny_noise_does_not_win() {
        let ctx = context();
        let w = window(1);
        for competitor in [
            path(ctx, w, NEXT, 20_000, 10_000, 4),
            path(ctx, w, NEXT, 20_000, 20_001, 2),
            path(ctx, w, NEXT, 47_000, 18_999, 3),
        ] {
            let current = path(ctx, w, CURRENT, 50_000, 20_000, 3);
            assert_eq!(
                call(&mut DryRun::default(), ctx, w, &[current, competitor]),
                Decision::Keep(Hold::NoBetterPath)
            );
        }
        // Both are lossy enough that a faster p95 of survivors is not actionable.
        let p = [
            path(ctx, w, CURRENT, 50_000, 20_000, 20),
            path(ctx, w, NEXT, 20_000, 10_000, 7),
        ];
        assert_eq!(
            call(&mut DryRun::default(), ctx, w, &p),
            Decision::Keep(Hold::NoBetterPath)
        );
    }

    #[test]
    fn stale_context_cannot_erase_or_join_new_generation_votes() {
        let old = context();
        let current = Context {
            policy_generation: old.policy_generation + 1,
            ..old
        };
        let mut policy = DryRun::default();
        for (seq, selected, expected) in [
            (1, current, Decision::Keep(Hold::WaitingForWindows(1))),
            (2, old, Decision::Keep(Hold::StaleContext)),
            (2, current, Decision::Keep(Hold::WaitingForWindows(2))),
        ] {
            let w = window(seq);
            assert_eq!(call(&mut policy, selected, w, &pair(selected, w)), expected);
        }
        let w = window(5);
        assert_eq!(
            call(&mut policy, current, w, &pair(current, w)),
            Decision::Keep(Hold::WaitingForWindows(1))
        );
    }

    #[test]
    fn cooldown_and_deterministic_ties_are_separate_from_streak() {
        let ctx = context();
        let mut policy = DryRun::default();
        for n in 0..4 {
            let w = Window {
                id: n + 1,
                start_ms: n * WINDOW_MS,
                end_ms: (n + 1) * WINDOW_MS,
            };
            let p = [
                path(ctx, w, CURRENT, 50_000, 20_000, 3),
                path(ctx, w, OTHER, 30_000, 10_000, 1),
                path(ctx, w, NEXT, 30_000, 10_000, 1),
            ];
            let decision = call(&mut policy, ctx, w, &p);
            match n {
                0..=1 => assert_eq!(
                    decision,
                    Decision::Keep(Hold::WaitingForWindows((n + 1) as u8))
                ),
                2 => assert_eq!(decision, Decision::Keep(Hold::Cooldown)),
                _ => assert!(matches!(
                    decision,
                    Decision::Suggest {
                        challenger: NEXT,
                        ..
                    }
                )),
            }
        }
    }
}
