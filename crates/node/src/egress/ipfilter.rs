//! Destination IP filter: true = must not be reached by a sandbox.
//! One range table shared with the nft renderer.
use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    sync::LazyLock,
};

pub const V4_RANGES: &[&str] = &[
    "0.0.0.0/8",
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.0.0.0/24",
    "192.0.2.0/24",
    "192.88.99.0/24",
    "192.168.0.0/16",
    "198.18.0.0/15",
    "198.51.100.0/24",
    "203.0.113.0/24",
    "224.0.0.0/4",
    "240.0.0.0/4",
];
/// `::ffff:0:0/96` (v4-mapped) is handled by normalising to v4 first; it is still listed for nft.
pub const V6_RANGES: &[&str] = &[
    "::/96",
    "::ffff:0:0/96",
    "::ffff:0:0:0/96",
    "64:ff9b::/96",
    "64:ff9b:1::/48",
    "2001::/32",
    "2002::/16",
    "fc00::/7",
    "fe80::/10",
    "ff00::/8",
];

static T4: LazyLock<Vec<(u32, u32)>> = LazyLock::new(|| {
    V4_RANGES
        .iter()
        .map(|c| {
            let (a, l) = c.split_once('/').unwrap();
            let l: u32 = l.parse().unwrap();
            (
                u32::from(a.parse::<Ipv4Addr>().unwrap()),
                u32::MAX.checked_shl(32 - l).unwrap_or(0),
            )
        })
        .collect()
});
static T6: LazyLock<Vec<(u128, u128)>> = LazyLock::new(|| {
    V6_RANGES
        .iter()
        .filter(|c| **c != "::ffff:0:0/96") // mapped: judged by the embedded v4
        .map(|c| {
            let (a, l) = c.split_once('/').unwrap();
            let l: u32 = l.parse().unwrap();
            (
                u128::from(a.parse::<Ipv6Addr>().unwrap()),
                u128::MAX.checked_shl(128 - l).unwrap_or(0),
            )
        })
        .collect()
});

pub fn is_blocked(ip: IpAddr, host_public: &[IpAddr]) -> bool {
    let norm = |i: IpAddr| match i {
        IpAddr::V6(v) => v.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(i),
        _ => i,
    };
    let ip = norm(ip);
    if host_public.iter().any(|h| norm(*h) == ip) {
        return true;
    }
    match ip {
        IpAddr::V4(a) => {
            let a = u32::from(a);
            T4.iter().any(|(n, m)| a & m == *n)
        }
        IpAddr::V6(a) => {
            let a = u128::from(a);
            T6.iter().any(|(n, m)| a & m == *n)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn b(s: &str) -> bool {
        is_blocked(s.parse().unwrap(), &["203.0.113.9".parse().unwrap()])
    }

    #[test]
    fn blocked_ranges_table() {
        for blocked in [
            "0.0.0.0",
            "0.255.255.255",
            "10.0.0.0",
            "10.255.255.255",
            "100.64.0.0",
            "100.127.255.255",
            "127.0.0.1",
            "127.255.255.255",
            "169.254.0.0",
            "169.254.169.254",
            "172.16.0.0",
            "172.31.255.255",
            "192.0.0.1",
            "192.0.2.1",
            "192.88.99.1",
            "192.168.0.1",
            "192.168.255.255",
            "198.18.0.0",
            "198.19.255.255",
            "198.51.100.7",
            "203.0.113.200",
            "224.0.0.1",
            "239.255.255.255",
            "240.0.0.1",
            "255.255.255.255",
            "::",
            "::1",
            "::ffff:127.0.0.1",
            "::ffff:10.1.2.3",
            "::ffff:169.254.169.254",
            "64:ff9b::7f00:1",
            "64:ff9b::a00:1",
            "64:ff9b::808:808",
            "64:ff9b:1::1",
            "2001::1",
            "2001:0:4136:e378:8000:63bf:3fff:fdd2",
            "::ffff:0:1:2",
            "fc00::1",
            "fd12:3456::1",
            "fe80::1",
            "febf::1",
            "ff02::1",
            "2002:7f00:1::1",
            "2002:808:808::1",
            "203.0.113.9",
            "::ffff:203.0.113.9",
        ] {
            assert!(b(blocked), "{blocked} should be blocked");
        }
        for ok in [
            "1.1.1.1",
            "8.8.8.8",
            "9.255.255.255",
            "11.0.0.0",
            "100.63.255.255",
            "100.128.0.0",
            "126.255.255.255",
            "128.0.0.1",
            "169.253.255.255",
            "169.255.0.0",
            "172.15.255.255",
            "172.32.0.0",
            "192.0.1.1",
            "192.88.98.1",
            "192.167.255.255",
            "192.169.0.0",
            "198.17.255.255",
            "198.20.0.0",
            "198.51.101.1",
            "223.255.255.255",
            "2606:4700::1111",
            "::ffff:8.8.8.8",
            "fbff::1",
            "fec0::1",
            "2001:1::1",
        ] {
            assert!(!b(ok), "{ok} should be allowed");
        }
    }

    #[test]
    fn mapped_v4_blocked() {
        assert!(b("::ffff:192.168.1.1"));
        assert!(is_blocked(
            "::ffff:1.2.3.4".parse().unwrap(),
            &["1.2.3.4".parse().unwrap()]
        ));
    }
}
