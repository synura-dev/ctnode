//! Renders (text only, never applied) the nft table for Direct-egress plans.
use super::ipfilter::{self, V4_RANGES, V6_RANGES};
use std::net::IpAddr;

/// `sandbox_subnets` = (network, prefix) of sandbox networks that get Direct egress.
/// `forward` drops private/reserved destinations, host public IPs and `blocked_ports`;
/// `input` drops everything from those subnets to the node itself (established/related allowed).
pub fn render(blocked_ports: &[u16], host_public: &[IpAddr], sandbox_subnets: &[(IpAddr, u8)]) -> String {
    let mut o = String::from("table inet ctnode {\n  chain forward {\n    type filter hook forward priority 0; policy accept;\n");
    for (net, len) in sandbox_subnets {
        let (fam, set) = if net.is_ipv4() { ("ip", V4_RANGES) } else { ("ip6", V6_RANGES) };
        let src = format!("{fam} saddr {net}/{len}");
        o += &format!("    {src} {fam} daddr {{ {} }} drop\n", set.join(", "));
        let hp: Vec<String> = host_public
            .iter()
            .filter(|h| h.is_ipv4() == net.is_ipv4() && !ipfilter::is_blocked(**h, &[]))
            .map(|h| h.to_string())
            .collect();
        if !hp.is_empty() {
            o += &format!("    {src} {fam} daddr {{ {} }} drop\n", hp.join(", "));
        }
        if !blocked_ports.is_empty() {
            let ps: Vec<String> = blocked_ports.iter().map(|p| p.to_string()).collect();
            o += &format!("    {src} tcp dport {{ {} }} drop\n", ps.join(", "));
        }
    }
    o += "  }\n  chain input {\n    type filter hook input priority 0; policy accept;\n    ct state established,related accept\n";
    for (net, len) in sandbox_subnets {
        let fam = if net.is_ipv4() { "ip" } else { "ip6" };
        o += &format!("    {fam} saddr {net}/{len} drop\n");
    }
    o + "  }\n}\n"
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nft_render_snapshot() {
        let s = render(
            &[25, 465, 587],
            &["198.0.2.9".parse().unwrap(), "2606:4700::9".parse().unwrap()],
            &[("10.89.7.0".parse().unwrap(), 24), ("fd00:7::".parse().unwrap(), 64)],
        );
        let v4 = V4_RANGES.join(", ");
        let v6 = V6_RANGES.join(", ");
        let want = format!(
            "table inet ctnode {{
  chain forward {{
    type filter hook forward priority 0; policy accept;
    ip saddr 10.89.7.0/24 ip daddr {{ {v4} }} drop
    ip saddr 10.89.7.0/24 ip daddr {{ 198.0.2.9 }} drop
    ip saddr 10.89.7.0/24 tcp dport {{ 25, 465, 587 }} drop
    ip6 saddr fd00:7::/64 ip6 daddr {{ {v6} }} drop
    ip6 saddr fd00:7::/64 ip6 daddr {{ 2606:4700::9 }} drop
    ip6 saddr fd00:7::/64 tcp dport {{ 25, 465, 587 }} drop
  }}
  chain input {{
    type filter hook input priority 0; policy accept;
    ct state established,related accept
    ip saddr 10.89.7.0/24 drop
    ip6 saddr fd00:7::/64 drop
  }}
}}
"
        );
        assert_eq!(s, want);
        assert!(s.contains("64:ff9b::/96") && s.contains("2002::/16") && s.contains("2001::/32"));
    }
}
