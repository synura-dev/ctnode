# Security policy

ctnode is a sandbox runtime, so isolation bugs matter. Please do not open
public issues for vulnerabilities.

## Reporting

- Open a private security advisory on this repository on GitHub (Security tab,
  "Report a vulnerability"). This is the only reporting channel.

Include the version or commit, steps to reproduce, and the impact.

## What to expect

- We confirm receipt within 3 working days.
- We give a first assessment within 10 working days.
- We aim to fix confirmed issues within 90 days and will credit you in the
  advisory unless you prefer not to be named.

Pre-alpha: only the latest commit on `main` is supported.

## Ports the node does not own

The node opens `proxy_port` and the package cache port to sandbox subnets in nft table `inet ctnode`.
A port is opened only after the node bound it: at start the rules are applied without it first, and a
controlled stop (SIGTERM, SIGINT) takes it back before the daemon exits. A daemon that dies suddenly
(crash, SIGKILL, OOM kill) leaves the accept rules in place: until the next start,
any local process that binds those ports receives the traffic of running Allowlist sandboxes. The next
start closes them as soon as it brings the network up. Stop those sandboxes, or delete the table
(`nft delete table inet ctnode`), if the node is not coming back.
