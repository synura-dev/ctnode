use crate::recipe::{NodeRecipe, GVISOR_RUNTIME};
use serde_json::{json, Value};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SelectedRuntime {
    pub name: String,
    /// Value for libpod `oci_runtime`: an ext runtime's verified 0500 copy path (never the ext-dir original); `None` = podman default (host tests).
    pub oci: Option<String>,
    pub level: ctcommon::isolation::IsolationLevel,
}

impl SelectedRuntime {
    /// Below gVisor: the container gets `ct.unsafe=<name>` and an audit line.
    pub fn is_unsafe(&self) -> bool {
        self.level < ctcommon::isolation::IsolationLevel::Gvisor
    }
}

/// Runtime for a create: first of `runtime_prefs` that is (a) a registry runtime verified >= `min_isolation`, or (b) `ct-runsc` while
/// `gvisor_ready`. Host tests (`allow_crun_for_tests`) use the recipe's `oci_runtime`; owner `allow_unsafe=["crun"]` is the last resort.
/// Nothing fits -> `isolation_below_floor` (fail closed).
pub fn select_runtime(r: &NodeRecipe) -> Result<SelectedRuntime, String> {
    use ctcommon::isolation::IsolationLevel as L;
    if r.allow_crun_for_tests {
        return Ok(SelectedRuntime {
            name: r.oci_runtime.clone().unwrap_or_else(|| "crun".into()),
            oci: r.oci_runtime.clone(),
            level: L::None,
        });
    }
    for p in &r.runtime_prefs {
        // shortcut: a runtime with args cannot be passed by path alone (podman takes no args for an absolute --runtime), so it is never picked
        if r.ext_runtimes
            .iter()
            .any(|x| &x.name == p && !x.args.is_empty())
        {
            tracing::warn!("runtime skipped: {p} (args not supported yet)");
        }
        if let Some(x) = r
            .ext_runtimes
            .iter()
            .find(|x| &x.name == p && x.args.is_empty() && x.verified >= r.min_isolation)
        {
            return Ok(SelectedRuntime {
                name: x.name.clone(),
                oci: Some(x.path.to_string_lossy().into_owned()),
                level: x.verified,
            });
        }
        if p == GVISOR_RUNTIME && r.gvisor_ready && L::Gvisor >= r.min_isolation {
            return Ok(SelectedRuntime {
                name: GVISOR_RUNTIME.into(),
                oci: Some(GVISOR_RUNTIME.into()),
                level: L::Gvisor,
            });
        }
    }
    // only the literal "crun": the recipe's oci_runtime never picks the binary here
    if r.allow_unsafe_crun {
        return Ok(SelectedRuntime {
            name: "crun".into(),
            oci: Some("crun".into()),
            level: L::None,
        });
    }
    Err("isolation_below_floor".into())
}

/// Label `ct.unsafe=<runtime>` on a spec whose runtime isolates below gVisor. Returns true when the label was set.
pub fn mark_unsafe(cs: &mut Value, sel: &SelectedRuntime) -> bool {
    if sel.is_unsafe() {
        cs["labels"]["ct.unsafe"] = json!(sel.name);
    }
    sel.is_unsafe()
}

/// Runtimes a start/restart may run under right now (fail closed: empty = nothing may start). Unlike `select_runtime`
/// this is a set, not the single create-time choice: an existing container is judged against the policy at start time.
pub fn allowed_runtimes(r: &NodeRecipe) -> Vec<String> {
    use ctcommon::isolation::IsolationLevel as L;
    let mut v = Vec::new();
    if r.gvisor_ready && L::Gvisor >= r.min_isolation {
        v.push(GVISOR_RUNTIME.to_string());
    }
    for x in r
        .ext_runtimes
        .iter()
        .filter(|x| x.args.is_empty() && x.verified >= r.min_isolation)
    {
        v.push(x.path.to_string_lossy().into_owned());
    }
    if r.allow_unsafe_crun {
        v.push("crun".into());
    }
    if r.allow_crun_for_tests {
        if let Some(o) = &r.oci_runtime {
            v.push(o.clone());
        }
    }
    v
}

/// Podman runtime value of the selected runtime (None when nothing is selected or the host default applies).
pub fn tenant_runtime(r: &NodeRecipe) -> Option<String> {
    select_runtime(r).ok().and_then(|s| s.oci)
}

