use super::{idp, within, Demux, Podman, DEADLINE};
use anyhow::{anyhow, Result};
use http_body_util::BodyExt;
use hyper::Method;
use rand::Rng;
use serde_json::{json, Value};
use std::time::Duration;

#[derive(Debug, Clone, Default)]
pub struct ExecOut {
    pub exit_code: Option<i64>,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub truncated: bool,
    pub timed_out: bool,
}

const NO_SH: &str = "exec requires /bin/sh in the container";

/// `sh -c` wrapper ($0 = nonce, "$@" = argv). It removes its own pid file (no extra exec round trip per call); the
/// subshell keeps `exec` semantics. The outer sh sends its own stderr to /dev/null (dash/bash print "Terminated" when the
/// child dies of a signal); the command gets the original stderr back via fd 3, which is closed again in the command.
pub(crate) const WRAPPER: &str = "f=/tmp/.ctnode-$0.pid; echo $$ >$f; exec 3>&2 2>/dev/null; (exec \"$@\" 2>&3 3>&-); c=$?; rm -f $f; exit $c";

pub(crate) fn nonce() -> String {
    let mut b = [0u8; 8];
    rand::rng().fill_bytes(&mut b);
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// POSIX sh (busybox/dash safe): wait up to 2s for the pid file (the wrapper may not have
/// written it yet), collect the pid and all its descendants via /proc/*/stat, SIGKILL them
/// (twice, to catch children forked meanwhile), then remove the file.
///
/// Orphans that reparented to PID 1 (`(cmd &)`) escape the ppid walk, so every process
/// carrying the exec's marker env `CTNODE_EXEC=<nonce>` (inherited by all descendants) is
/// killed too. This replaces the setsid/sid idea: busybox setsid has no `-w` and forks,
/// which would lose the exit code; the env marker works on any image with /proc, tr, grep.
pub(crate) fn kill_script(pidf: &str, nonce: &str) -> String {
    format!(
        r#"f={pidf}; i=0
while [ ! -s "$f" ] && [ $i -lt 20 ]; do sleep 0.1 2>/dev/null || sleep 1; i=$((i+1)); done
p=$(cat "$f" 2>/dev/null)
for round in 1 2; do
  all=$p; new=$p
  while [ -n "$new" ]; do
    nxt=
    for s in /proc/[0-9]*/stat; do
      read l <"$s" 2>/dev/null || continue
      pid=${{s#/proc/}}; pid=${{pid%/stat}}
      set -- ${{l##*) }}
      for q in $new; do [ "$2" = "$q" ] && nxt="$nxt $pid"; done
    done
    all="$all $nxt"; new=$nxt
  done
  for e in /proc/[0-9]*/environ; do
    pid=${{e#/proc/}}; pid=${{pid%/environ}}
    [ "$pid" = "$$" ] && continue
    tr '\0' '\n' <"$e" 2>/dev/null | grep -q '^CTNODE_EXEC={nonce}$' && all="$all $pid"
  done
  kill -KILL $all 2>/dev/null
done
rm -f "$f""#
    )
}

fn map_no_sh(e: anyhow::Error) -> anyhow::Error {
    let m = format!("{e:#}");
    if m.contains("/bin/sh") && (m.contains("no such file") || m.contains("not found")) {
        anyhow!(NO_SH)
    } else {
        e
    }
}

impl Podman {
    async fn exec_create(
        &self,
        id: &str,
        cmd: &[String],
        workdir: Option<&str>,
        env: &[(String, String)],
    ) -> Result<String> {
        let mut spec = json!({"Cmd": cmd, "AttachStdout": true, "AttachStderr": true, "AttachStdin": false, "Tty": false});
        if let Some(w) = workdir {
            spec["WorkingDir"] = json!(w);
        }
        if !env.is_empty() {
            spec["Env"] = json!(env
                .iter()
                .map(|(k, v)| format!("{k}={v}"))
                .collect::<Vec<_>>());
        }
        let v = self
            .json(
                Method::POST,
                &format!("/containers/{}/exec", idp(id)?),
                Some(&spec),
            )
            .await?;
        v["Id"]
            .as_str()
            .map(str::to_string)
            .ok_or_else(|| anyhow!("exec create: no Id"))
    }

    /// Starts the session and reads the multiplexed stream, storing at most `max`
    /// bytes per stream and discarding the rest.
    async fn exec_stream(&self, eid: &str, max: usize, out: &mut ExecOut) -> Result<()> {
        let r = self
            .send(
                Method::POST,
                &format!("/exec/{}/start", idp(eid)?),
                Some("application/json"),
                serde_json::to_vec(&json!({"Detach": false, "Tty": false}))?,
                &[],
            )
            .await?;
        let mut body = r.into_body();
        let mut dm = Demux::default();
        while let Some(f) = body.frame().await {
            if let Ok(d) = f?.into_data() {
                dm.feed(&d, |k, p| {
                    let (buf, trunc) = if k == 2 {
                        (&mut out.stderr, &mut out.truncated)
                    } else {
                        (&mut out.stdout, &mut out.truncated)
                    };
                    let room = max.saturating_sub(buf.len());
                    if p.len() > room {
                        *trunc = true;
                    }
                    buf.extend_from_slice(&p[..p.len().min(room)]);
                });
            }
        }
        Ok(())
    }

    pub(crate) async fn exec_code(&self, eid: &str) -> Result<Option<i64>> {
        let v: Value = self
            .json(Method::GET, &format!("/exec/{}/json", idp(eid)?), None)
            .await?;
        if v["Running"].as_bool() == Some(true) {
            return Ok(None);
        }
        Ok(v["ExitCode"].as_i64())
    }

    /// Small internal command (kill / rm): bounded time and output, errors ignored by callers.
    async fn exec_quick(&self, id: &str, cmd: &[String]) -> Result<()> {
        let eid = self.exec_create(id, cmd, None, &[]).await?;
        let mut o = ExecOut::default();
        within(Duration::from_secs(5), self.exec_stream(&eid, 4096, &mut o)).await
    }

    pub(crate) async fn sh_quick(&self, id: &str, script: String) -> Result<()> {
        self.exec_quick(id, &["/bin/sh".into(), "-c".into(), script])
            .await
    }

    /// Runs argv inside the container. libpod cannot kill an exec session, so the
    /// command is wrapped to record its pid; on timeout a second exec kills it.
    pub async fn exec(
        &self,
        id: &str,
        argv: &[String],
        workdir: Option<&str>,
        env: &[(String, String)],
        timeout: Duration,
        max_out: usize,
    ) -> Result<ExecOut> {
        if argv.is_empty() {
            return Err(anyhow!("exec: empty argv"));
        }
        // Phases are bounded separately: create (DEADLINE per request), the user timeout
        // (starts after create), exit code (DEADLINE) and cleanup (own 20s deadline, outside
        // the user budget, so a slow create can never skip the kill).
        let n = nonce();
        let mut env = env.to_vec();
        env.push(("CTNODE_EXEC".into(), n.clone()));
        let env = &env[..];
        let mut cmd: Vec<String> = vec!["/bin/sh".into(), "-c".into(), WRAPPER.into(), n.clone()];
        cmd.extend_from_slice(argv);
        let eid = self
            .exec_create(id, &cmd, workdir, env)
            .await
            .map_err(map_no_sh)?;
        let mut out = ExecOut::default();
        let res = tokio::time::timeout(timeout, self.exec_stream(&eid, max_out, &mut out)).await;
        let pidf = format!("/tmp/.ctnode-{n}.pid");
        let mut failed = None;
        match res {
            Ok(Err(e)) => failed = Some(e),
            Ok(Ok(())) => {
                out.exit_code = within(DEADLINE, self.exec_code(&eid)).await.unwrap_or(None)
            }
            Err(_) => out.timed_out = true,
        }
        let timed_out = out.timed_out;
        // normal end: the wrapper already removed its pid file; only a timeout/failed start needs the cleanup exec
        if timed_out || failed.is_some() {
            let _ = within(Duration::from_secs(20), async {
                if timed_out {
                    let _ = self.sh_quick(id, kill_script(&pidf, &n)).await;
                }
                self.sh_quick(id, format!("rm -f {pidf}")).await
            })
            .await;
        }
        // only a failure to start the exec may mean "no /bin/sh"; a normal exit never does
        match failed {
            Some(e) => Err(map_no_sh(e)),
            None => Ok(out),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::WRAPPER;
    use std::process::Command;

    /// Runs the real wrapper under `sh` (dash on most hosts) and `bash` when present: (exit code, stderr).
    fn run(shell: &str, nonce: &str, cmd: &str) -> (Option<i32>, String) {
        let o = Command::new(shell)
            .args(["-c", WRAPPER, nonce, "sh", "-c", cmd])
            .output()
            .expect("spawn");
        (
            o.status.code(),
            String::from_utf8_lossy(&o.stderr).into_owned(),
        )
    }

    fn shells() -> Vec<&'static str> {
        let mut v = vec!["/bin/sh"];
        if std::path::Path::new("/bin/bash").exists() {
            v.push("/bin/bash");
        }
        v
    }

    #[test]
    fn signal_death_prints_nothing_and_exits_143() {
        for s in shells() {
            let (c, e) = run(s, "t-sig", "kill -TERM $$");
            assert_eq!((c, e.as_str()), (Some(143), ""), "{s}");
        }
    }

    #[test]
    fn command_stderr_and_exit_code_pass_through() {
        for s in shells() {
            let (c, e) = run(s, "t-err", "echo ee >&2; exit 3");
            assert_eq!((c, e.as_str()), (Some(3), "ee\n"), "{s}");
        }
    }

    #[test]
    fn fd3_is_not_open_in_the_command_and_pid_file_is_removed() {
        for s in shells() {
            let n = format!("t-fd-{}", s.len());
            let (c, e) = run(s, &n, "[ ! -e /proc/self/fd/3 ]");
            assert_eq!(
                (c, e.as_str()),
                (Some(0), ""),
                "{s}: fd 3 leaked into the command"
            );
            assert!(
                !std::path::Path::new(&format!("/tmp/.ctnode-{n}.pid")).exists(),
                "{s}: pid file left"
            );
        }
    }
}
