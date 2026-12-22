use serde::{Deserialize, Serialize};
use std::path::Path;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct QmpGreeting {
    #[serde(rename = "QMP")]
    pub qmp: serde_json::Value,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct QmpReturn {
    #[serde(rename = "return")]
    pub ret: serde_json::Value,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct QmpError {
    pub error: QmpErrorBody,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct QmpErrorBody {
    pub class: String,
    pub desc: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct QmpEvent {
    pub event: String,
    #[serde(default)]
    pub data: serde_json::Value,
}

#[derive(Clone, Debug, PartialEq)]
pub enum QmpMessage {
    Greeting(QmpGreeting),
    Return(serde_json::Value),
    Error(QmpErrorBody),
    Event(QmpEvent),
}

pub fn parse_qmp_line(line: &str) -> Result<QmpMessage, String> {
    let val: serde_json::Value =
        serde_json::from_str(line.trim()).map_err(|e| format!("invalid QMP json: {e}"))?;
    if val.get("QMP").is_some() {
        let g: QmpGreeting = serde_json::from_value(val).map_err(|e| e.to_string())?;
        return Ok(QmpMessage::Greeting(g));
    }
    if let Some(ret) = val.get("return") {
        return Ok(QmpMessage::Return(ret.clone()));
    }
    if val.get("error").is_some() {
        let e: QmpError = serde_json::from_value(val).map_err(|e| e.to_string())?;
        return Ok(QmpMessage::Error(e.error));
    }
    if val.get("event").is_some() {
        let ev: QmpEvent = serde_json::from_value(val).map_err(|e| e.to_string())?;
        return Ok(QmpMessage::Event(ev));
    }
    Err(format!("unrecognized QMP message: {line}"))
}

pub struct QmpClient {
    reader: BufReader<tokio::net::unix::OwnedReadHalf>,
    writer: tokio::net::unix::OwnedWriteHalf,
}

impl QmpClient {
    pub async fn connect(path: &Path) -> Result<Self, String> {
        let stream = UnixStream::connect(path)
            .await
            .map_err(|e| format!("connect qmp {}: {e}", path.display()))?;
        let (r, w) = stream.into_split();
        let mut client = Self {
            reader: BufReader::new(r),
            writer: w,
        };
        // Read QMP greeting
        let msg = client.read_message().await?;
        match msg {
            QmpMessage::Greeting(_) => {}
            other => return Err(format!("expected QMP greeting, got {other:?}")),
        }
        // Negotiate capabilities
        client.execute("qmp_capabilities", None).await?;
        Ok(client)
    }

    async fn read_message(&mut self) -> Result<QmpMessage, String> {
        let mut line = String::new();
        let n = self
            .reader
            .read_line(&mut line)
            .await
            .map_err(|e| format!("qmp read: {e}"))?;
        if n == 0 {
            return Err("qmp socket closed".into());
        }
        parse_qmp_line(&line)
    }

    pub async fn execute(
        &mut self,
        command: &str,
        arguments: Option<serde_json::Value>,
    ) -> Result<serde_json::Value, String> {
        let mut req = serde_json::json!({ "execute": command });
        if let Some(args) = arguments {
            req["arguments"] = args;
        }
        let mut bytes = serde_json::to_vec(&req).map_err(|e| e.to_string())?;
        bytes.push(b'\n');
        self.writer
            .write_all(&bytes)
            .await
            .map_err(|e| format!("qmp write: {e}"))?;
        self.writer
            .flush()
            .await
            .map_err(|e| format!("qmp flush: {e}"))?;

        loop {
            match self.read_message().await? {
                QmpMessage::Return(v) => return Ok(v),
                QmpMessage::Error(e) => return Err(format!("qmp error {}: {}", e.class, e.desc)),
                QmpMessage::Event(_) => continue,
                QmpMessage::Greeting(_) => return Err("unexpected QMP greeting".into()),
            }
        }
    }

    pub async fn query_status(&mut self) -> Result<String, String> {
        let ret = self.execute("query-status", None).await?;
        Ok(ret
            .get("status")
            .and_then(|v| v.as_str())
            .unwrap_or("unknown")
            .to_string())
    }

    pub async fn stop(&mut self) -> Result<(), String> {
        self.execute("stop", None).await.map(|_| ())
    }

    pub async fn cont(&mut self) -> Result<(), String> {
        self.execute("cont", None).await.map(|_| ())
    }

    pub async fn system_powerdown(&mut self) -> Result<(), String> {
        self.execute("system_powerdown", None).await.map(|_| ())
    }

    pub async fn quit(&mut self) -> Result<(), String> {
        self.execute("quit", None).await.map(|_| ())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_qmp_messages() {
        let g = parse_qmp_line(
            r#"{"QMP": {"version": {"qemu": {"major": 8, "minor": 2}}, "capabilities": []}}"#,
        )
        .unwrap();
        assert!(matches!(g, QmpMessage::Greeting(_)));

        let r = parse_qmp_line(r#"{"return": {"running": true, "status": "running"}}"#).unwrap();
        match r {
            QmpMessage::Return(v) => assert_eq!(v["status"], "running"),
            other => panic!("unexpected {other:?}"),
        }

        let e = parse_qmp_line(
            r#"{"error": {"class": "GenericError", "desc": "not found"}}"#,
        )
        .unwrap();
        match e {
            QmpMessage::Error(err) => {
                assert_eq!(err.class, "GenericError");
                assert_eq!(err.desc, "not found");
            }
            other => panic!("unexpected {other:?}"),
        }

        let ev = parse_qmp_line(r#"{"event": "STOP", "data": {}}"#).unwrap();
        assert!(matches!(ev, QmpMessage::Event(QmpEvent { event, .. }) if event == "STOP"));
    }
}
