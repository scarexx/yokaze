//! NET-02 evidence contract. No request, external target or service action is
//! enabled by defining this type. The old ProbeGroups command is only node HTTP.

use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
pub enum Observation {
    #[default]
    NotChecked,
    Confirmed {
        round_trip_us: u64,
    },
    TimedOut,
    Cancelled,
    TargetUnavailable,
    AddressFamilyUnavailable,
    UnexpectedReply,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TransportChecks {
    pub dns: Observation,
    pub ipv4: Observation,
    pub ipv6: Observation,
    pub udp: Observation,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum NotCheckedReason {
    NotRequested,
    ServiceUnavailable,
    LegacyService,
    NoApprovedPeer,
}

/// All coordinates must still match at publication time. An implementation
/// must invalidate the policy generation on a change of selected node or route.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Ticket {
    pub request: u64,
    pub session: u64,
    pub policy_generation: u64,
    pub selection_generation: u64,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "scope", rename_all = "snake_case", deny_unknown_fields)]
pub enum ProbeEvidence {
    NotChecked {
        reason: NotCheckedReason,
    },
    /// A request scoped to a single node via a configured HTTP target.
    NodeHttp {
        http: Observation,
    },
    /// The family and protocol were exercised against a test peer on this PC.
    LocalFixture {
        checks: TransportChecks,
    },
    /// Reserved for future evidence through the requested live policy, not telemetry
    /// inferred from the node list, tunnel status, or a local fixture.
    SelectedPolicy {
        ticket: Ticket,
        checks: TransportChecks,
    },
}

impl Default for ProbeEvidence {
    fn default() -> Self {
        Self::NotChecked {
            reason: NotCheckedReason::NotRequested,
        }
    }
}

impl ProbeEvidence {
    /// Never promotes a node measurement, localhost run or stale result to a
    /// selected-policy result. A future producer must also prove the route.
    pub fn current_selected_policy(&self, current: Option<Ticket>) -> Option<&TransportChecks> {
        match self {
            Self::SelectedPolicy { ticket, checks } if current == Some(*ticket) => Some(checks),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CURRENT: Ticket = Ticket {
        request: 8,
        session: 9,
        policy_generation: 10,
        selection_generation: 11,
    };
    const PASS: Observation = Observation::Confirmed {
        round_trip_us: 1200,
    };
    const CHECKS: TransportChecks = TransportChecks {
        dns: PASS,
        ipv4: PASS,
        ipv6: Observation::AddressFamilyUnavailable,
        udp: Observation::NotChecked,
    };

    #[test]
    fn exact_current_ticket_and_scope_only() {
        let selected = ProbeEvidence::SelectedPolicy {
            ticket: CURRENT,
            checks: CHECKS,
        };
        assert_eq!(
            selected.current_selected_policy(Some(CURRENT)),
            Some(&CHECKS)
        );
        for different in [
            Ticket {
                request: 7,
                ..CURRENT
            },
            Ticket {
                session: 8,
                ..CURRENT
            },
            Ticket {
                policy_generation: 9,
                ..CURRENT
            },
            Ticket {
                selection_generation: 10,
                ..CURRENT
            },
        ] {
            assert_eq!(selected.current_selected_policy(Some(different)), None);
        }
        assert_eq!(selected.current_selected_policy(None), None);
        assert_eq!(
            ProbeEvidence::NodeHttp { http: PASS }.current_selected_policy(Some(CURRENT)),
            None
        );
        assert_eq!(
            ProbeEvidence::LocalFixture { checks: CHECKS }.current_selected_policy(Some(CURRENT)),
            None
        );
    }

    #[test]
    fn absent_service_legacy_or_peer_remain_explicitly_unverified() {
        assert_eq!(
            ProbeEvidence::default(),
            ProbeEvidence::NotChecked {
                reason: NotCheckedReason::NotRequested
            },
        );
        for reason in [
            NotCheckedReason::ServiceUnavailable,
            NotCheckedReason::LegacyService,
            NotCheckedReason::NoApprovedPeer,
        ] {
            let evidence = ProbeEvidence::NotChecked { reason };
            let encoded = serde_json::to_string(&evidence).unwrap();
            assert_eq!(
                serde_json::from_str::<ProbeEvidence>(&encoded).unwrap(),
                evidence
            );
            assert_eq!(evidence.current_selected_policy(Some(CURRENT)), None);
        }
    }

    #[test]
    fn wire_shape_keeps_node_and_transport_results_disjoint() {
        let node = ProbeEvidence::NodeHttp { http: PASS };
        let data = serde_json::to_value(node).unwrap();
        assert_eq!(
            data,
            serde_json::json!({
                "scope": "node_http",
                "http": {"status": "confirmed", "round_trip_us": 1200},
            })
        );
        let local = ProbeEvidence::LocalFixture { checks: CHECKS };
        let encoded = serde_json::to_value(local).unwrap();
        assert_eq!(encoded["scope"], "local_fixture");
        assert_eq!(encoded["checks"]["udp"]["status"], "not_checked");
        assert_eq!(
            serde_json::from_value::<ProbeEvidence>(encoded).unwrap(),
            local
        );
        let mismatch = serde_json::json!({
            "scope": "node_http",
            "http": {"status": "confirmed", "round_trip_us": 1},
            "checks": {},
        });
        assert!(serde_json::from_value::<ProbeEvidence>(mismatch).is_err());
        assert_eq!(
            serde_json::to_value(crate::Control::ProbeGroups).unwrap(),
            serde_json::json!({"action": "probe_groups"}),
        );
        assert!(
            serde_json::from_str::<crate::Control>(r#"{"action":"check_connection"}"#).is_err()
        );
    }
}
