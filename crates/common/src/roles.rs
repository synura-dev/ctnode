//! Node role and capacity tier capability tags carried in `Hello.features`.
use std::fmt;
use std::str::FromStr;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NodeRole {
    Compute,
    Storage,
    Edge,
}

impl NodeRole {
    pub const fn all() -> [NodeRole; 3] {
        [Self::Compute, Self::Storage, Self::Edge]
    }

    pub const fn feature_tag(self) -> &'static str {
        match self {
            Self::Compute => "role:compute",
            Self::Storage => "role:storage",
            Self::Edge => "role:edge",
        }
    }
}

impl fmt::Display for NodeRole {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Compute => "compute",
            Self::Storage => "storage",
            Self::Edge => "edge",
        })
    }
}

impl FromStr for NodeRole {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "compute" => Ok(Self::Compute),
            "storage" => Ok(Self::Storage),
            "edge" => Ok(Self::Edge),
            _ => Err(format!(
                "invalid node role '{s}' (expected compute, storage, or edge)"
            )),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum NodeTier {
    #[default]
    Burst,
    Dedicated,
}

impl NodeTier {
    pub const fn feature_tag(self) -> &'static str {
        match self {
            Self::Burst => "tier:burst",
            Self::Dedicated => "tier:dedicated",
        }
    }
}

impl fmt::Display for NodeTier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Burst => "burst",
            Self::Dedicated => "dedicated",
        })
    }
}

impl FromStr for NodeTier {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "burst" => Ok(Self::Burst),
            "dedicated" => Ok(Self::Dedicated),
            _ => Err(format!(
                "invalid node tier '{s}' (expected burst or dedicated)"
            )),
        }
    }
}

/// Parses `role:*` tags from `Hello.features` (deduped).
/// If no `role:*` tag is present at all (legacy/standalone node), returns all roles.
/// If any `role:*` tag is present but none are recognized, returns empty (fail-closed).
pub fn roles_from_features(features: &[String]) -> Vec<NodeRole> {
    let mut saw_role_tag = false;
    let mut out = Vec::new();
    for f in features {
        if let Some(rest) = f.strip_prefix("role:") {
            saw_role_tag = true;
            if let Ok(r) = rest.parse::<NodeRole>() {
                if !out.contains(&r) {
                    out.push(r);
                }
            }
        }
    }
    if !saw_role_tag {
        NodeRole::all().to_vec()
    } else {
        out
    }
}

pub fn has_role(features: &[String], role: NodeRole) -> bool {
    roles_from_features(features).contains(&role)
}

/// Parses `tier:*` from `Hello.features`. Defaults to `NodeTier::Burst`.
pub fn tier_from_features(features: &[String]) -> NodeTier {
    if features
        .iter()
        .any(|f| f == NodeTier::Dedicated.feature_tag())
    {
        NodeTier::Dedicated
    } else {
        NodeTier::Burst
    }
}

/// Builds normalized `role:*` + `tier:*` capability tags (empty `roles` expands to all roles).
pub fn capability_tags(roles: &[NodeRole], tier: NodeTier) -> Vec<String> {
    let all = NodeRole::all();
    let src = if roles.is_empty() {
        all.as_slice()
    } else {
        roles
    };
    let mut tags = Vec::with_capacity(src.len() + 1);
    for &r in src {
        let tag = r.feature_tag().to_string();
        if !tags.contains(&tag) {
            tags.push(tag);
        }
    }
    tags.push(tier.feature_tag().to_string());
    tags
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_and_display_role_and_tier() {
        for r in NodeRole::all() {
            assert_eq!(r.to_string().parse::<NodeRole>().unwrap(), r);
        }
        assert!("unknown".parse::<NodeRole>().is_err());

        for t in [NodeTier::Burst, NodeTier::Dedicated] {
            assert_eq!(t.to_string().parse::<NodeTier>().unwrap(), t);
        }
        assert!("spot".parse::<NodeTier>().is_err());
    }

    #[test]
    fn roles_from_features_explicit_dedup_and_legacy_fallback() {
        let legacy: Vec<String> = vec!["gvisor".into(), "pty1".into()];
        assert_eq!(roles_from_features(&legacy), NodeRole::all().to_vec());
        assert!(has_role(&legacy, NodeRole::Compute));
        assert!(has_role(&legacy, NodeRole::Storage));
        assert!(has_role(&legacy, NodeRole::Edge));

        let storage_only: Vec<String> = vec![
            "gvisor".into(),
            "role:storage".into(),
            "role:storage".into(),
            "role:bogus".into(),
        ];
        assert_eq!(roles_from_features(&storage_only), vec![NodeRole::Storage]);
        assert!(has_role(&storage_only, NodeRole::Storage));
        assert!(!has_role(&storage_only, NodeRole::Compute));

        let unknown_role: Vec<String> = vec!["gvisor".into(), "role:wasm".into()];
        assert!(roles_from_features(&unknown_role).is_empty());
        assert!(!has_role(&unknown_role, NodeRole::Compute));
    }

    #[test]
    fn tier_from_features_defaults_to_burst() {
        assert_eq!(tier_from_features(&[]), NodeTier::Burst);
        assert_eq!(tier_from_features(&["tier:burst".into()]), NodeTier::Burst);
        assert_eq!(
            tier_from_features(&["gvisor".into(), "tier:dedicated".into()]),
            NodeTier::Dedicated
        );
    }

    #[test]
    fn capability_tags_empty_defaults_to_all_and_dedups() {
        assert_eq!(
            capability_tags(&[], NodeTier::Burst),
            vec!["role:compute", "role:storage", "role:edge", "tier:burst"]
        );
        assert_eq!(
            capability_tags(
                &[NodeRole::Compute, NodeRole::Compute, NodeRole::Edge],
                NodeTier::Dedicated
            ),
            vec!["role:compute", "role:edge", "tier:dedicated"]
        );
    }
}
