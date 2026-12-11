use std::{
    collections::VecDeque,
    sync::{
        Mutex,
        atomic::{AtomicU64, Ordering},
    },
};

use tokio::sync::watch;
use vpn_ipc::FlowEvent;

const HISTORY: usize = 256;
const SNAPSHOT_ROWS: usize = 8;

pub struct FlowJournal {
    next: AtomicU64,
    rows: Mutex<VecDeque<(String, FlowEvent)>>,
    changed: watch::Sender<u64>,
}

impl Default for FlowJournal {
    fn default() -> Self {
        Self {
            next: AtomicU64::new(1),
            rows: Mutex::new(VecDeque::new()),
            changed: watch::channel(0).0,
        }
    }
}

impl FlowJournal {
    pub fn next_id(&self) -> u64 {
        self.next.fetch_add(1, Ordering::Relaxed)
    }

    pub fn publish(&self, sid: Option<&str>, event: &FlowEvent) {
        let Some(sid) = sid else { return };
        let mut event = event.clone();
        for value in [
            &mut event.route.target,
            &mut event.route.node,
            &mut event.route.group,
            &mut event.route.provider,
            &mut event.process,
            &mut event.domain,
        ]
        .into_iter()
        .flatten()
        {
            value.truncate(value.floor_char_boundary(256));
        }
        let mut rows = self.rows.lock().expect("flow journal lock");
        if let Some(position) = rows.iter().position(|(_, row)| row.id == event.id) {
            rows.remove(position);
        }
        rows.push_front((sid.into(), event));
        rows.truncate(HISTORY);
        drop(rows);
        self.changed
            .send_modify(|sequence| *sequence = sequence.wrapping_add(1));
    }

    pub fn subscribe(&self) -> watch::Receiver<u64> {
        self.changed.subscribe()
    }

    pub fn for_user(&self, sid: Option<&str>) -> Vec<FlowEvent> {
        let Some(sid) = sid else { return Vec::new() };
        self.rows
            .lock()
            .expect("flow journal lock")
            .iter()
            .filter(|(owner, _)| owner == sid)
            .take(SNAPSHOT_ROWS)
            .map(|(_, row)| row.clone())
            .collect()
    }
}
