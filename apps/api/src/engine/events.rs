//! Typed scan events, persisted to a Redis/Valkey stream per scan so the SSE
//! endpoint can replay history to late subscribers and then follow live.

use redis::aio::ConnectionManager;
use redis::streams::{StreamReadOptions, StreamReadReply};
use redis::AsyncCommands;
use serde::Serialize;
use uuid::Uuid;

const STREAM_TTL_SECS: i64 = 24 * 3600;
const STREAM_MAXLEN: usize = 5000;

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ScanEvent {
    ScanStarted {
        scan_id: Uuid,
        checks: u8,
        ts: String,
    },
    CheckStarted {
        check_number: i16,
        check_key: &'static str,
        message: &'static str,
        ts: String,
    },
    TelemetryLog {
        check_key: &'static str,
        line: String,
        ts: String,
    },
    CheckCompleted {
        check_number: i16,
        check_key: &'static str,
        status: &'static str,
        severity: &'static str,
        finding_id: Option<Uuid>,
        finding_count: usize,
        running_score: i32,
        ts: String,
    },
    ScanCompleted {
        score: i32,
        grade: &'static str,
        launch_blocked: bool,
        critical_count: u32,
        high_count: u32,
        duration_ms: u64,
    },
    ScanFailed {
        error: &'static str,
        ts: String,
    },
}

pub fn now_ts() -> String {
    time::OffsetDateTime::now_utc()
        .replace_nanosecond(0)
        .unwrap_or_else(|_| time::OffsetDateTime::now_utc())
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_default()
}

pub fn stream_key(scan_id: Uuid) -> String {
    format!("sg:scan:{scan_id}:events")
}

#[derive(Clone)]
pub struct EventSink {
    conn: ConnectionManager,
    key: String,
}

impl EventSink {
    pub fn new(conn: ConnectionManager, scan_id: Uuid) -> Self {
        Self {
            conn,
            key: stream_key(scan_id),
        }
    }

    /// Best effort: telemetry must never fail a scan.
    pub async fn emit(&self, ev: &ScanEvent) {
        let Ok(json) = serde_json::to_string(ev) else {
            return;
        };
        let mut c = self.conn.clone();
        let res: redis::RedisResult<()> = redis::pipe()
            .cmd("XADD")
            .arg(&self.key)
            .arg("MAXLEN")
            .arg("~")
            .arg(STREAM_MAXLEN)
            .arg("*")
            .arg("e")
            .arg(json)
            .ignore()
            .expire(&self.key, STREAM_TTL_SECS)
            .ignore()
            .query_async(&mut c)
            .await;
        if let Err(e) = res {
            tracing::warn!(error = %e, "failed to publish scan event");
        }
    }
}

/// Reads up to 200 events after `last_id` ("0" = from the beginning).
/// Never blocks: the shared multiplexed connection must stay responsive, so
/// callers poll. Returns (id, json) pairs.
pub async fn read_after(
    conn: &mut ConnectionManager,
    scan_id: Uuid,
    last_id: &str,
) -> redis::RedisResult<Vec<(String, String)>> {
    let opts = StreamReadOptions::default().count(200);
    let reply: Option<StreamReadReply> = conn
        .xread_options(&[stream_key(scan_id)], &[last_id], &opts)
        .await?;
    let mut out = Vec::new();
    for key in reply.map(|r| r.keys).unwrap_or_default() {
        for id in key.ids {
            if let Some(redis::Value::BulkString(bytes)) = id.map.get("e") {
                out.push((id.id.clone(), String::from_utf8_lossy(bytes).into_owned()));
            }
        }
    }
    Ok(out)
}

/// A Redis stream id as sent back in `Last-Event-ID` (`<ms>-<seq>`).
pub fn valid_stream_id(s: &str) -> bool {
    let mut it = s.splitn(2, '-');
    let ok = |p: Option<&str>| {
        p.is_some_and(|p| !p.is_empty() && p.len() <= 20 && p.bytes().all(|b| b.is_ascii_digit()))
    };
    ok(it.next()) && ok(it.next())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn events_serialize_with_type_tags() {
        let e = ScanEvent::CheckCompleted {
            check_number: 5,
            check_key: "access_control",
            status: "fail",
            severity: "critical",
            finding_id: None,
            finding_count: 2,
            running_score: 60,
            ts: now_ts(),
        };
        let v: serde_json::Value =
            serde_json::from_str(&serde_json::to_string(&e).unwrap()).unwrap();
        assert_eq!(v["type"], "check_completed");
        assert_eq!(v["running_score"], 60);
        assert!(now_ts().ends_with('Z'));
    }

    #[test]
    fn last_event_id_is_strict() {
        assert!(valid_stream_id("1700000000000-0"));
        for bad in [
            "",
            "0",
            "1-",
            "-1",
            "1-2-3",
            "a-1",
            "$",
            "1700000000000-0\r\nx",
        ] {
            assert!(!valid_stream_id(bad), "{bad}");
        }
    }
}
