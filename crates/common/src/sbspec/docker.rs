//! Docker run / compose parser (Task T3, SH design 5.2). Pure: `docker run ...` -> `SpecV1`,
//! compose YAML -> `Vec<SpecV1>`. Forbidden or unsupported flags are `layer=spec` errors; nothing is
//! dropped silently (compose: unknown harmless keys are returned as warnings).
// reason: LayerError is the public structured-error type (spec-v1 contract); boxing it would change every public signature.
#![allow(clippy::result_large_err)]
use super::{Layer, LayerError, Port, Publish, Resources, SpecV1, Version, VolumeRef};
use serde_yaml_ng::Value;
use std::collections::BTreeMap;

type ReadFile<'a> = Option<&'a dyn Fn(&str) -> Result<String, String>>;

fn err(field: &str, asked: &str, reason: &str, hint: &str) -> LayerError {
    LayerError {
        error: "rejected".into(),
        layer: Layer::Spec,
        field: field.into(),
        asked: asked.into(),
        limit: "docker subset (SH 5.2)".into(),
        reason: reason.into(),
        hint: hint.into(),
    }
}

fn forbidden(field: &str, asked: &str) -> LayerError {
    err(
        field,
        asked,
        "forbidden",
        "weakens isolation; only the machine owner can relax this via policy, not the spec",
    )
}

fn unsupported(field: &str, asked: &str, hint: &str) -> LayerError {
    err(field, asked, "unsupported", hint)
}

/// Shell-like split: whitespace, '..' and ".." quoting, backslash escapes, `\<newline>` continuation.
pub fn split_args(s: &str) -> Result<Vec<String>, LayerError> {
    let mut out = vec![];
    let mut cur = String::new();
    let mut in_tok = false;
    let mut it = s.chars().peekable();
    while let Some(c) = it.next() {
        match c {
            '\'' => {
                in_tok = true;
                loop {
                    match it.next() {
                        Some('\'') => break,
                        Some(ch) => cur.push(ch),
                        None => {
                            return Err(err("cmd", s, "spec.parse", "unterminated single quote"))
                        }
                    }
                }
            }
            '"' => {
                in_tok = true;
                loop {
                    match it.next() {
                        Some('"') => break,
                        Some('\\') => match it.next() {
                            Some(n @ ('"' | '\\' | '$' | '`')) => cur.push(n),
                            Some('\n') => {}
                            Some('\r') if it.peek() == Some(&'\n') => {
                                it.next();
                            }
                            Some(n) => {
                                cur.push('\\');
                                cur.push(n)
                            }
                            None => {
                                return Err(err(
                                    "cmd",
                                    s,
                                    "spec.parse",
                                    "unterminated double quote",
                                ))
                            }
                        },
                        Some(ch) => cur.push(ch),
                        None => {
                            return Err(err("cmd", s, "spec.parse", "unterminated double quote"))
                        }
                    }
                }
            }
            '\\' => match it.next() {
                Some('\n') => {}
                Some('\r') if it.peek() == Some(&'\n') => {
                    it.next();
                }
                Some(n) => {
                    in_tok = true;
                    cur.push(n)
                }
                None => return Err(err("cmd", s, "spec.parse", "trailing backslash")),
            },
            c if c.is_whitespace() => {
                if in_tok {
                    out.push(std::mem::take(&mut cur));
                    in_tok = false;
                }
            }
            c => {
                in_tok = true;
                cur.push(c)
            }
        }
    }
    if in_tok {
        out.push(cur);
    }
    Ok(out)
}

fn parse_port(field: &str, s: &str) -> Result<Port, LayerError> {
    let (body, proto) = match s.split_once('/') {
        Some((b, p)) => (b, p),
        None => (s, "tcp"),
    };
    if proto != "tcp" {
        return Err(unsupported(
            field,
            s,
            "only tcp ports are supported (spec Port has no protocol)",
        ));
    }
    let cont = body.rsplit(':').next().unwrap_or("");
    cont.parse::<u16>()
        .ok()
        .filter(|p| *p != 0)
        .map(|container| Port {
            container,
            publish: Publish::Local,
        })
        .ok_or_else(|| {
            unsupported(
                field,
                s,
                "expected [host:]container[/tcp] with a single numeric port (no ranges)",
            )
        })
}

fn parse_volume(field: &str, s: &str) -> Result<VolumeRef, LayerError> {
    let parts: Vec<&str> = s.split(':').collect();
    let src = parts[0];
    if src == "/" || src.starts_with('/') || src.starts_with('.') || src.starts_with('~') {
        let why = if src == "/" {
            "mounting the host root"
        } else {
            "bind mounts need policy"
        };
        return Err(err(
            field,
            s,
            "forbidden",
            &format!("{why}; use a named volume `name:/path`"),
        ));
    }
    let name_ok = src
        .as_bytes()
        .first()
        .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        && src.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'.' | b'-')
        })
        && !src.contains("..");
    if !name_ok {
        return Err(err(
            field,
            s,
            "forbidden",
            "volume name must match [a-z0-9][a-z0-9_.-]* (no `/`, `..`, `$`, `~`)",
        ));
    }
    match parts.as_slice() {
        [name, mount] | [name, mount, "rw"] if mount.starts_with('/') && !name.is_empty() => {
            Ok(VolumeRef {
                name: (*name).into(),
                mount: (*mount).into(),
            })
        }
        [_, _, opt] => Err(unsupported(
            field,
            s,
            &format!("volume option `{opt}` not supported (spec volumes have no mode)"),
        )),
        _ => Err(unsupported(field, s, "expected `name:/absolute/path`")),
    }
}

fn parse_memory(field: &str, s: &str) -> Result<String, LayerError> {
    let bad = || {
        unsupported(
            field,
            s,
            "expected a number with optional b|k|m|g suffix, e.g. 512m",
        )
    };
    let l = s.to_ascii_lowercase();
    let l = l.strip_suffix('b').filter(|x| !x.is_empty()).unwrap_or(&l);
    let (num, unit) = match l.chars().last() {
        Some('k') => (&l[..l.len() - 1], "KiB"),
        Some('m') => (&l[..l.len() - 1], "MiB"),
        Some('g') => (&l[..l.len() - 1], "GiB"),
        _ => (l, "B"),
    };
    if num.is_empty() || num.parse::<u64>().ok().filter(|n| *n > 0).is_none() {
        return Err(bad());
    }
    Ok(format!("{num}{unit}"))
}

fn parse_cpus(field: &str, s: &str) -> Result<f64, LayerError> {
    s.parse::<f64>()
        .ok()
        .filter(|c| c.is_finite() && *c > 0.0)
        .ok_or_else(|| unsupported(field, s, "expected a positive number, e.g. 0.5"))
}

fn valid_name(field: &str, n: &str) -> Result<(), LayerError> {
    if (1..=40).contains(&n.len())
        && n.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        Ok(())
    } else {
        Err(err(
            field,
            n,
            "spec.name",
            "name must match [a-z0-9-]{1,40}",
        ))
    }
}

fn parse_env_kv(field: &str, kv: &str) -> Result<(String, String), LayerError> {
    match kv.split_once('=') {
        Some((k, v)) if !k.is_empty() => Ok((k.into(), v.into())),
        _ => Err(unsupported(
            field,
            kv,
            "use K=V; bare `-e K` would leak a host variable",
        )),
    }
}

fn parse_env_file(
    field: &str,
    content: &str,
    env: &mut BTreeMap<String, String>,
) -> Result<(), LayerError> {
    if content.len() > ENV_FILE_MAX {
        return Err(err(
            field,
            "env file",
            "spec.parse",
            "env file larger than 64 KiB",
        ));
    }
    for (i, line) in content.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        // asked carries only the line number: file content may be secret
        let (k, v) = match line.split_once('=') {
            Some((k, v)) if !k.is_empty() => (k, v),
            _ => {
                return Err(unsupported(
                    field,
                    &format!("line {}", i + 1),
                    "use K=V; bare keys would leak a host variable",
                ))
            }
        };
        env.insert(k.into(), v.into());
    }
    Ok(())
}

const ENV_FILE_MAX: usize = 64 * 1024;

const FORBIDDEN: &[&str] = &[
    "privileged",
    "cap-add",
    "device",
    "security-opt",
    "userns",
    "ipc",
    "uts",
    "cgroupns",
    "cgroup-parent",
    "volumes-from",
    "sysctl",
    "add-host",
    "mount",
    "pid",
    "network",
    "net",
    "runtime",
    "device-cgroup-rule",
];
const BOOL_LONG: &[&str] = &["detach", "rm", "interactive", "tty", "init"];
const VAL_LONG: &[&str] = &[
    "name",
    "env",
    "env-file",
    "publish",
    "volume",
    "cpus",
    "memory",
    "workdir",
    "entrypoint",
];

/// `docker run ...` -> `SpecV1`. Pure: no disk access, so `--env-file` is unsupported here.
pub fn parse_run(cmd: &str) -> Result<SpecV1, LayerError> {
    run_inner(cmd, None)
}

/// Same, with a caller-provided env-file reader (local CLI only; content capped at 64 KiB).
pub fn parse_run_with(
    cmd: &str,
    read_file: &dyn Fn(&str) -> Result<String, String>,
) -> Result<SpecV1, LayerError> {
    run_inner(cmd, Some(read_file))
}

fn run_inner(cmd: &str, read_file: ReadFile<'_>) -> Result<SpecV1, LayerError> {
    let mut args = split_args(cmd)?.into_iter();
    let mut first = args.next();
    if first.as_deref() == Some("docker") {
        first = args.next();
        if first.as_deref() == Some("container") {
            first = args.next();
        }
    }
    if first.as_deref() != Some("run") {
        return Err(err("cmd", cmd, "spec.parse", "expected `docker run ...`"));
    }
    let mut args = args.peekable();
    let (mut name, mut entrypoint, mut image) = (None, None, None);
    let mut env = BTreeMap::new();
    let (mut ports, mut volumes) = (vec![], vec![]);
    let mut res = Resources::default();
    let mut rest: Vec<String> = vec![];

    while let Some(a) = args.next() {
        if a == "--" {
            image = args.next();
            break;
        }
        if !a.starts_with('-') || a == "-" {
            image = Some(a);
            break;
        }
        // (flag name as shown, canonical long name, inline value)
        let mut items: Vec<(String, String, Option<String>)> = vec![];
        if let Some(long) = a.strip_prefix("--") {
            let (n, v) = match long.split_once('=') {
                Some((n, v)) => (n, Some(v.to_string())),
                None => (long, None),
            };
            items.push((format!("--{n}"), n.into(), v));
        } else {
            let chars: Vec<char> = a[1..].chars().collect();
            for (i, c) in chars.iter().enumerate() {
                let long = match c {
                    'd' => "detach",
                    'i' => "interactive",
                    't' => "tty",
                    'e' => "env",
                    'p' => "publish",
                    'v' => "volume",
                    'm' => "memory",
                    'w' => "workdir",
                    other => {
                        return Err(unsupported(
                            &format!("-{other}"),
                            &a,
                            "flag not in the supported docker subset",
                        ))
                    }
                };
                if BOOL_LONG.contains(&long) {
                    items.push((format!("-{c}"), long.into(), None));
                } else {
                    let tail: String = chars[i + 1..].iter().collect();
                    items.push((
                        format!("-{c}"),
                        long.into(),
                        (!tail.is_empty()).then_some(tail),
                    ));
                    break;
                }
            }
        }
        for (shown, long, inline) in items {
            if FORBIDDEN.contains(&long.as_str()) {
                let val = inline
                    .clone()
                    .or_else(|| args.peek().cloned())
                    .unwrap_or_default();
                match long.as_str() {
                    "network" | "net" | "pid" if val != "host" && !shown.is_empty() => {
                        return Err(unsupported(
                            &shown,
                            &val,
                            "only the default isolated network/pid namespace is supported",
                        ))
                    }
                    _ => return Err(forbidden(&shown, &val)),
                }
            }
            if BOOL_LONG.contains(&long.as_str()) {
                if inline.is_some() {
                    return Err(unsupported(&shown, &a, "boolean flag takes no value"));
                }
                continue;
            }
            if !VAL_LONG.contains(&long.as_str()) {
                return Err(unsupported(
                    &shown,
                    &a,
                    "flag not in the supported docker subset",
                ));
            }
            let v = match inline {
                Some(v) => v,
                None => args
                    .next()
                    .ok_or_else(|| err(&shown, &a, "spec.parse", "missing value"))?,
            };
            match long.as_str() {
                "name" => {
                    valid_name(&shown, &v)?;
                    name = Some(v)
                }
                "env" => {
                    let (k, val) = parse_env_kv(&shown, &v)?;
                    env.insert(k, val);
                }
                "env-file" => {
                    let rf = read_file.ok_or_else(|| {
                        unsupported(
                            &shown,
                            &v,
                            "--env-file needs local CLI reader; pass -e K=V instead",
                        )
                    })?;
                    let c = rf(&v).map_err(|e| err(&shown, &v, "spec.parse", &e))?;
                    parse_env_file(&shown, &c, &mut env)?;
                }
                "publish" => ports.push(parse_port(&shown, &v)?),
                "volume" => volumes.push(parse_volume(&shown, &v)?),
                "cpus" => res.cpus = Some(parse_cpus(&shown, &v)?),
                "memory" => res.memory = Some(parse_memory(&shown, &v)?),
                "workdir" => {
                    // shortcut: rejected on purpose; SpecV1.dir means the host project dir, not the container cwd.
                    return Err(unsupported(&shown, &v, "spec v1 has no workdir; set it in the image or wrap cmd in `sh -c 'cd ..'`"));
                }
                "entrypoint" if v.is_empty() => {
                    return Err(unsupported(
                        &shown,
                        &v,
                        "clearing the image entrypoint is not supported",
                    ))
                }
                "entrypoint" => entrypoint = Some(v),
                _ => unreachable!(),
            }
        }
    }
    let image = image.ok_or_else(|| err("image", cmd, "spec.parse", "missing image"))?;
    rest.extend(args);
    let mut argv = vec![];
    if let Some(e) = entrypoint {
        argv.push(e); // Docker: entrypoint is one program path, never word-split
    }
    argv.extend(rest);
    Ok(SpecV1 {
        version: Version::V1,
        name,
        profile: None,
        image: Some(image),
        dir: None,
        cmd: (!argv.is_empty()).then_some(argv),
        env,
        secrets: vec![],
        ports,
        resources: (res != Resources::default()).then_some(res),
        volumes,
        egress: None,
    })
}

/// Compose -> one spec per service (warnings dropped).
pub fn parse_compose(yaml: &str) -> Result<Vec<SpecV1>, LayerError> {
    parse_compose_warn(yaml).map(|(s, _)| s)
}

const C_FORBIDDEN: &[&str] = &[
    "privileged",
    "cap_add",
    "devices",
    "security_opt",
    "pid",
    "network_mode",
    "ipc",
    "userns_mode",
    "uts",
    "cgroup_parent",
    "volumes_from",
    "sysctls",
    "runtime",
    "extra_hosts",
    "device_cgroup_rules",
    "cgroup",
];
const C_UNSUPPORTED: &[&str] = &[
    "build",
    "depends_on",
    "networks",
    "working_dir",
    "user",
    "env_file",
    "entrypoint",
];
const C_HANDLED: &[&str] = &[
    "image",
    "command",
    "environment",
    "ports",
    "volumes",
    "deploy",
    "container_name",
];

fn scalar(v: &Value) -> Option<String> {
    match v {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

fn seq<'a>(field: &str, v: &'a Value) -> Result<&'a Vec<Value>, LayerError> {
    v.as_sequence()
        .ok_or_else(|| err(field, "", "spec.parse", "expected a list"))
}

/// Compose -> specs plus warnings for harmless keys that were ignored.
pub fn parse_compose_warn(yaml: &str) -> Result<(Vec<SpecV1>, Vec<String>), LayerError> {
    let doc: Value =
        serde_yaml_ng::from_str(yaml).map_err(|e| err("", "", "spec.parse", &e.to_string()))?;
    let services = doc
        .get("services")
        .and_then(Value::as_mapping)
        .filter(|m| !m.is_empty())
        .ok_or_else(|| {
            err(
                "services",
                "",
                "spec.parse",
                "compose needs a non-empty `services` map",
            )
        })?;
    let mut warns = vec![];
    if let Some(m) = doc.as_mapping() {
        for k in m.keys().filter_map(Value::as_str) {
            if !["services", "version", "name", "volumes"].contains(&k) {
                warns.push(format!("ignored top-level key `{k}`"));
            }
        }
    }
    if let Some(vm) = doc.get("volumes").and_then(Value::as_mapping) {
        for (vk, vv) in vm {
            if vv.get("driver_opts").is_some() {
                return Err(forbidden(
                    &format!("volumes.{}.driver_opts", scalar(vk).unwrap_or_default()),
                    "driver_opts",
                ));
            }
        }
    }
    let mut out = vec![];
    for (sk, sv) in services {
        let sname = scalar(sk).unwrap_or_default();
        let f = |k: &str| format!("services.{sname}.{k}");
        valid_name(&format!("services.{sname}"), &sname)?;
        let m = sv.as_mapping().ok_or_else(|| {
            err(
                &format!("services.{sname}"),
                "",
                "spec.parse",
                "service must be a map",
            )
        })?;
        for (k, v) in m {
            let k = k.as_str().unwrap_or("");
            let danger = match k {
                "privileged" => v.as_bool() != Some(false),
                "pid" => !v.is_null() && scalar(v).as_deref() != Some(""),
                "network_mode" => scalar(v).as_deref() != Some("bridge"),
                _ => C_FORBIDDEN.contains(&k),
            };
            if danger {
                return Err(forbidden(&f(k), &scalar(v).unwrap_or_default()));
            }
            if C_UNSUPPORTED.contains(&k) {
                return Err(unsupported(
                    &f(k),
                    "",
                    "not part of the supported compose subset (SH 5.2)",
                ));
            }
            // harmless-but-ignored (e.g. `privileged: false`, empty `pid`) still surfaces as a warning
            if !C_HANDLED.contains(&k) {
                warns.push(format!("ignored `{}`", f(k)));
            }
        }
        let image = sv
            .get("image")
            .and_then(scalar)
            .ok_or_else(|| err(&f("image"), "", "spec.parse", "service needs `image`"))?;
        let name = match sv.get("container_name").and_then(scalar) {
            Some(n) => {
                valid_name(&f("container_name"), &n)?;
                n
            }
            None => sname.clone(),
        };
        let cmd = match sv.get("command") {
            None | Some(Value::Null) => None,
            Some(Value::String(s)) => Some(split_args(s)?),
            Some(v) => Some(
                seq(&f("command"), v)?
                    .iter()
                    .map(|x| {
                        scalar(x).ok_or_else(|| {
                            err(
                                &f("command"),
                                "",
                                "spec.parse",
                                "command items must be scalars",
                            )
                        })
                    })
                    .collect::<Result<_, _>>()?,
            ),
        };
        let mut env = BTreeMap::new();
        match sv.get("environment") {
            None | Some(Value::Null) => {}
            Some(Value::Mapping(em)) => {
                for (k, v) in em {
                    let k = scalar(k).unwrap_or_default();
                    let v = scalar(v).ok_or_else(|| {
                        unsupported(
                            &f("environment"),
                            &k,
                            "use K: value; empty values would leak host variables",
                        )
                    })?;
                    env.insert(k, v);
                }
            }
            Some(v) => {
                for x in seq(&f("environment"), v)? {
                    let (k, val) = parse_env_kv(&f("environment"), &scalar(x).unwrap_or_default())?;
                    env.insert(k, val);
                }
            }
        }
        let mut ports = vec![];
        if let Some(v) = sv.get("ports") {
            for p in seq(&f("ports"), v)? {
                ports.push(match p {
                    Value::Mapping(_) => {
                        let proto = p
                            .get("protocol")
                            .and_then(scalar)
                            .unwrap_or_else(|| "tcp".into());
                        let t = p.get("target").and_then(scalar).unwrap_or_default();
                        parse_port(&f("ports"), &format!("{t}/{proto}"))?
                    }
                    _ => parse_port(&f("ports"), &scalar(p).unwrap_or_default())?,
                });
            }
        }
        let mut volumes = vec![];
        if let Some(v) = sv.get("volumes") {
            for p in seq(&f("volumes"), v)? {
                volumes.push(match p {
                    Value::Mapping(_) => {
                        let ty = p
                            .get("type")
                            .and_then(scalar)
                            .unwrap_or_else(|| "volume".into());
                        let src = p.get("source").and_then(scalar).unwrap_or_default();
                        let tgt = p.get("target").and_then(scalar).unwrap_or_default();
                        if ty != "volume" {
                            return Err(forbidden(&f("volumes"), &format!("type={ty}")));
                        }
                        if p.get("read_only")
                            .is_some_and(|r| scalar(r).as_deref() != Some("false"))
                        {
                            return Err(unsupported(
                                &f("volumes"),
                                "read_only",
                                "spec volumes have no mode",
                            ));
                        }
                        parse_volume(&f("volumes"), &format!("{src}:{tgt}"))?
                    }
                    _ => parse_volume(&f("volumes"), &scalar(p).unwrap_or_default())?,
                });
            }
        }
        let lim = sv
            .get("deploy")
            .and_then(|d| d.get("resources"))
            .and_then(|r| r.get("limits"));
        let mut res = Resources::default();
        if let Some(l) = lim {
            if let Some(c) = l.get("cpus").and_then(scalar) {
                res.cpus = Some(parse_cpus(&f("deploy.resources.limits.cpus"), &c)?);
            }
            if let Some(mm) = l.get("memory").and_then(scalar) {
                res.memory = Some(parse_memory(&f("deploy.resources.limits.memory"), &mm)?);
            }
        }
        out.push(SpecV1 {
            version: Version::V1,
            name: Some(name),
            profile: None,
            image: Some(image),
            dir: None,
            cmd,
            env,
            secrets: vec![],
            ports,
            resources: (res != Resources::default()).then_some(res),
            volumes,
            egress: None,
        });
    }
    Ok((out, warns))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(c: &str) -> SpecV1 {
        parse_run_with(c, &|_| Err("no files".into())).unwrap()
    }
    fn bad(c: &str) -> LayerError {
        parse_run_with(c, &|_| Err("no files".into())).unwrap_err()
    }

    #[test]
    fn docker_minimal_image() {
        let s = run("docker run nginx");
        assert_eq!(s.image.as_deref(), Some("nginx"));
        assert_eq!(s.cmd, None);
        assert_eq!(s.version, Version::V1);
    }

    #[test]
    fn docker_without_docker_prefix_and_container_form() {
        assert_eq!(run("run alpine").image.as_deref(), Some("alpine"));
        assert_eq!(
            run("docker container run alpine").image.as_deref(),
            Some("alpine")
        );
    }

    #[test]
    fn docker_not_run_is_error() {
        assert_eq!(bad("docker ps").reason, "spec.parse");
    }

    #[test]
    fn docker_detach_rm_it_ignored() {
        let s = run("docker run -d --rm -it --name web nginx");
        assert_eq!(s.name.as_deref(), Some("web"));
        let s = run("docker run -dit nginx");
        assert_eq!(s.image.as_deref(), Some("nginx"));
    }

    #[test]
    fn docker_flag_equals_vs_space() {
        let a = run("docker run --name=a --memory=512m nginx");
        let b = run("docker run --name a --memory 512m nginx");
        assert_eq!(a, b);
        assert_eq!(a.resources.unwrap().memory.as_deref(), Some("512MiB"));
    }

    #[test]
    fn docker_env_repeated_later_wins() {
        let s = run("docker run -e A=1 -e B=2 --env A=3 -eC=4 nginx");
        assert_eq!(s.env.get("A").unwrap(), "3");
        assert_eq!(s.env.get("B").unwrap(), "2");
        assert_eq!(s.env.get("C").unwrap(), "4");
    }

    #[test]
    fn docker_env_value_with_equals_and_quotes() {
        let s = run(r#"docker run -e "URL=http://x?a=b c" -e 'Q=it"s' nginx"#);
        assert_eq!(s.env.get("URL").unwrap(), "http://x?a=b c");
        assert_eq!(s.env.get("Q").unwrap(), "it\"s");
    }

    #[test]
    fn docker_env_bare_key_rejected() {
        let e = bad("docker run -e HOME nginx");
        assert_eq!(e.field, "-e");
        assert_eq!(e.reason, "unsupported");
    }

    #[test]
    fn docker_env_file_becomes_env() {
        let s = parse_run_with("docker run --env-file x.env nginx", &|p| {
            assert_eq!(p, "x.env");
            Ok("# c\nA=1\n\nB=two=2\n".into())
        })
        .unwrap();
        assert_eq!(s.env.get("A").unwrap(), "1");
        assert_eq!(s.env.get("B").unwrap(), "two=2");
        assert!(s.secrets.is_empty());
    }

    #[test]
    fn docker_ports_forms() {
        let s = run("docker run -p 8080:80 -p 127.0.0.1:9090:90 -p 3000 -p 81:81/tcp nginx");
        let cs: Vec<u16> = s.ports.iter().map(|p| p.container).collect();
        assert_eq!(cs, vec![80, 90, 3000, 81]);
        assert!(s.ports.iter().all(|p| p.publish == Publish::Local));
    }

    #[test]
    fn docker_port_udp_and_range_rejected() {
        let e = bad("docker run -p 8080:80/udp nginx");
        assert_eq!((e.field.as_str(), e.reason.as_str()), ("-p", "unsupported"));
        assert_eq!(bad("docker run -p 8000:80-90 nginx").reason, "unsupported");
        assert_eq!(bad("docker run -p abc nginx").reason, "unsupported");
    }

    #[test]
    fn docker_named_volume_ok() {
        let s = run("docker run -v data:/var/lib/x nginx");
        assert_eq!(
            s.volumes,
            vec![VolumeRef {
                name: "data".into(),
                mount: "/var/lib/x".into()
            }]
        );
    }

    #[test]
    fn docker_volume_root_bind_forbidden() {
        let e = bad("docker run -v /:/host nginx");
        assert_eq!(
            (e.field.as_str(), e.reason.as_str(), e.layer),
            ("-v", "forbidden", Layer::Spec)
        );
        assert_eq!(
            bad("docker run --volume=/etc:/e:ro nginx").reason,
            "forbidden"
        );
        assert_eq!(bad("docker run -v ./d:/d nginx").reason, "forbidden");
    }

    #[test]
    fn docker_volume_ro_option_rejected_not_dropped() {
        assert_eq!(bad("docker run -v data:/d:ro nginx").reason, "unsupported");
    }

    #[test]
    fn docker_resources() {
        let r = run("docker run --cpus 1.5 -m 2g nginx").resources.unwrap();
        assert_eq!(r.cpus, Some(1.5));
        assert_eq!(r.memory.as_deref(), Some("2GiB"));
        assert_eq!(bad("docker run --cpus=zero nginx").field, "--cpus");
        assert_eq!(bad("docker run -m lots nginx").field, "-m");
    }

    #[test]
    fn docker_forbidden_flags_table() {
        for (cmd, field) in [
            ("docker run --privileged nginx", "--privileged"),
            ("docker run --cap-add=SYS_ADMIN nginx", "--cap-add"),
            ("docker run --cap-add SYS_ADMIN nginx", "--cap-add"),
            ("docker run --pid=host nginx", "--pid"),
            ("docker run --pid host nginx", "--pid"),
            ("docker run --network=host nginx", "--network"),
            ("docker run --net host nginx", "--net"),
            ("docker run --device /dev/kvm nginx", "--device"),
            (
                "docker run --security-opt seccomp=unconfined nginx",
                "--security-opt",
            ),
            ("docker run --userns=host nginx", "--userns"),
        ] {
            let e = bad(cmd);
            assert_eq!(e.field, field, "{cmd}");
            assert_eq!(e.reason, "forbidden", "{cmd}");
            assert_eq!(e.layer, Layer::Spec);
            assert_eq!(e.error, "rejected");
            assert!(!e.hint.is_empty());
        }
    }

    #[test]
    fn docker_network_non_host_is_unsupported_not_forbidden() {
        let e = bad("docker run --network=mynet nginx");
        assert_eq!(
            (e.field.as_str(), e.reason.as_str()),
            ("--network", "unsupported")
        );
    }

    #[test]
    fn docker_unsupported_flags_error_not_dropped() {
        assert_eq!(bad("docker run -u root nginx").field, "-u");
        assert_eq!(bad("docker run --restart=always nginx").field, "--restart");
        assert_eq!(bad("docker run -w /app nginx").field, "-w");
    }

    #[test]
    fn docker_cmd_after_image_keeps_flags() {
        let s = run("docker run nginx -c /etc/x.conf --privileged");
        assert_eq!(s.cmd.unwrap(), vec!["-c", "/etc/x.conf", "--privileged"]);
    }

    #[test]
    fn docker_cmd_quoting_and_line_continuation() {
        let s =
            run("docker run -d \\\n  -p 80:80 \\\n  alpine sh -c 'echo \"hi there\" && sleep 1'");
        assert_eq!(
            s.cmd.unwrap(),
            vec!["sh", "-c", "echo \"hi there\" && sleep 1"]
        );
    }

    #[test]
    fn docker_entrypoint_prepended() {
        let s = run("docker run --entrypoint /bin/sh alpine -c id");
        assert_eq!(s.cmd.unwrap(), vec!["/bin/sh", "-c", "id"]);
    }

    #[test]
    fn docker_double_dash_ends_options() {
        assert_eq!(run("docker run -- nginx").image.as_deref(), Some("nginx"));
    }

    #[test]
    fn docker_missing_image_and_unterminated_quote() {
        assert_eq!(bad("docker run -d").field, "image");
        assert_eq!(bad("docker run -e 'A=1 nginx").reason, "spec.parse");
        assert_eq!(bad("docker run -e").reason, "spec.parse");
    }

    #[test]
    fn docker_bad_name_rejected() {
        assert_eq!(bad("docker run --name Bad_Name nginx").reason, "spec.name");
    }

    #[test]
    fn docker_result_round_trips_through_parse_spec() {
        let s = run("docker run -p 80:80 -e A=1 --name w nginx");
        let y = serde_yaml_ng::to_string(&s).unwrap();
        assert_eq!(crate::sbspec::parse_spec(&y).unwrap(), s);
    }

    #[test]
    fn docker_compose_multi_service() {
        let y = r#"
services:
  web:
    image: nginx
    command: ["nginx", "-g", "daemon off;"]
    environment:
      A: "1"
      B: 2
    ports: ["8080:80", 9000]
    volumes: ["data:/data"]
    deploy:
      resources:
        limits: {cpus: "0.5", memory: 256M}
  worker:
    image: alpine
    command: sh -c 'sleep 5'
    environment: ["X=y=z"]
    ports:
      - {target: 53, published: 5353, protocol: tcp}
"#;
        let v = parse_compose(y).unwrap();
        assert_eq!(v.len(), 2);
        let w = &v[0];
        assert_eq!(w.name.as_deref(), Some("web"));
        assert_eq!(w.env.get("B").unwrap(), "2");
        assert_eq!(
            w.ports.iter().map(|p| p.container).collect::<Vec<_>>(),
            vec![80, 9000]
        );
        assert_eq!(
            w.resources.as_ref().unwrap().memory.as_deref(),
            Some("256MiB")
        );
        assert_eq!(w.resources.as_ref().unwrap().cpus, Some(0.5));
        assert_eq!(w.volumes.len(), 1);
        let k = &v[1];
        assert_eq!(k.cmd.as_ref().unwrap(), &vec!["sh", "-c", "sleep 5"]);
        assert_eq!(k.env.get("X").unwrap(), "y=z");
        assert_eq!(k.ports[0].container, 53);
    }

    #[test]
    fn docker_compose_forbidden_keys() {
        for (k, line) in [
            ("privileged", "privileged: true"),
            ("cap_add", "cap_add: [SYS_ADMIN]"),
            ("devices", "devices: ['/dev/kvm']"),
            ("security_opt", "security_opt: ['seccomp=unconfined']"),
            ("pid", "pid: host"),
            ("network_mode", "network_mode: host"),
        ] {
            let y = format!("services:\n  a:\n    image: x\n    {line}\n");
            let e = parse_compose(&y).unwrap_err();
            assert_eq!(e.field, format!("services.a.{k}"));
            assert_eq!(e.reason, "forbidden");
            assert_eq!(e.layer, Layer::Spec);
        }
        // privileged: false is not a loosening
        assert!(parse_compose("services:\n  a:\n    image: x\n    privileged: false\n").is_ok());
    }

    #[test]
    fn docker_compose_bind_volume_forbidden() {
        let e =
            parse_compose("services:\n  a:\n    image: x\n    volumes: ['/:/host']\n").unwrap_err();
        assert_eq!(
            (e.field.as_str(), e.reason.as_str()),
            ("services.a.volumes", "forbidden")
        );
        let e = parse_compose("services:\n  a:\n    image: x\n    volumes:\n      - {type: bind, source: /etc, target: /e}\n").unwrap_err();
        assert_eq!(e.reason, "forbidden");
    }

    #[test]
    fn docker_compose_unsupported_and_warnings() {
        let e = parse_compose("services:\n  a:\n    image: x\n    depends_on: [b]\n").unwrap_err();
        assert_eq!(e.field, "services.a.depends_on");
        assert_eq!(
            parse_compose("services:\n  a:\n    build: .\n")
                .unwrap_err()
                .field,
            "services.a.build"
        );
        let (_, w) = parse_compose_warn(
            "services:\n  a:\n    image: x\n    restart: always\n    labels: {a: b}\n",
        )
        .unwrap();
        assert_eq!(w.len(), 2);
    }

    #[test]
    fn docker_compose_structural_errors() {
        assert_eq!(
            parse_compose("version: '3'\n").unwrap_err().field,
            "services"
        );
        assert_eq!(
            parse_compose("services:\n  a:\n    command: x\n")
                .unwrap_err()
                .field,
            "services.a.image"
        );
        assert_eq!(
            parse_compose("services:\n  A_b:\n    image: x\n")
                .unwrap_err()
                .reason,
            "spec.name"
        );
        assert_eq!(
            parse_compose("services:\n  a:\n    image: x\n    environment:\n      K:\n")
                .unwrap_err()
                .reason,
            "unsupported"
        );
    }

    #[test]
    fn docker_review_round_fixes() {
        // compose pid: any non-empty value is forbidden
        for v in ["host", "service:x", "container:x"] {
            let e = parse_compose(&format!("services:\n  a:\n    image: x\n    pid: {v}\n"))
                .unwrap_err();
            assert_eq!(
                (e.field.as_str(), e.reason.as_str()),
                ("services.a.pid", "forbidden"),
                "{v}"
            );
        }
        // compose runtime / extra_hosts / device_cgroup_rules / cgroup: error
        for line in [
            "runtime: runc",
            "extra_hosts: ['a:1.1.1.1']",
            "device_cgroup_rules: ['c 1:3 mr']",
            "cgroup: host",
        ] {
            let e =
                parse_compose(&format!("services:\n  a:\n    image: x\n    {line}\n")).unwrap_err();
            assert_eq!(e.reason, "forbidden", "{line}");
        }
        // parse_run never reads disk
        let e = parse_run("docker run --env-file /etc/passwd nginx").unwrap_err();
        assert_eq!(e.reason, "unsupported");
        assert!(e.hint.contains("needs local CLI reader"));
        // env-file errors never echo file content; size is capped
        let e = parse_run_with("docker run --env-file x nginx", &|_| {
            Ok("SECRETVALUE\n".into())
        })
        .unwrap_err();
        assert!(
            !e.asked.contains("SECRETVALUE") && e.asked.contains("line 1"),
            "{}",
            e.asked
        );
        let big = "A=1\n".repeat(20_000);
        assert!(parse_run_with("docker run --env-file x nginx", &|_| Ok(big.clone())).is_err());
        // volume names
        for v in [
            "a/b:/d", "..:/d", "$HOME:/d", "~x:/d", "A:/d", "-x:/d", ":/d",
        ] {
            assert!(
                parse_run_with(&format!("docker run -v {v} nginx"), &|_| Err(String::new()))
                    .is_err(),
                "{v}"
            );
        }
        assert!(parse_compose("services:\n  a:\n    image: x\n    volumes: ['a/b:/d']\n").is_err());
        assert!(
            parse_run_with("docker run -v my_vol.1-x:/d nginx", &|_| Err(String::new())).is_ok()
        );
        // memory zero
        assert!(parse_run("docker run -m 0 nginx").is_err());
        assert!(parse_run("docker run -m 0B nginx").is_err());
        // CRLF continuation
        assert_eq!(split_args("a \\\r\n b").unwrap(), vec!["a", "b"]);
        // top-level volumes driver_opts, long-form read_only
        let y = "services:\n  a:\n    image: x\nvolumes:\n  v:\n    driver_opts: {type: nfs}\n";
        assert!(parse_compose(y).is_err());
        let y = "services:\n  a:\n    image: x\n    volumes:\n      - {type: volume, source: v, target: /d, read_only: true}\n";
        assert!(parse_compose(y).is_err());
        // entrypoint: one element as in Docker; empty unsupported
        assert_eq!(
            run("docker run --entrypoint 'a b' alpine x").cmd.unwrap(),
            vec!["a b", "x"]
        );
        assert_eq!(
            bad("docker run --entrypoint '' alpine").reason,
            "unsupported"
        );
    }
}
