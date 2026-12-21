# Performance tuning

## When to use this

Small transfers work, but high-throughput links slow down or show sporadic loss—or you want to understand why a path keeps switching from direct to relayed. Tune kernel and node parameters based on measured evidence.

## Prerequisites

- Administrator / root to change kernel settings. Most Linux tuning is a global `sysctl` parameter and must be set in the init network namespace (the host).
- Basic networking works and no firewall is blocking traffic; you know the current path and NAT type (see [Diagnostics & tuning](../02-core-features/optimize-and-doctor.md)).
- Record current values and a baseline throughput before changing anything, then compare one change at a time.

## Step 1: Raise the UDP receive buffer (essential for high throughput)

The default kernel UDP receive buffer is often 212992 bytes; one scheduling stall at high packet rates can overflow it. Real measurements raised the limit to 8 MiB and let the node request a larger `SO_RCVBUF`:

```bash
# Global parameter, root, host init netns only
sudo sysctl -w net.core.rmem_max=8388608
# Persist via /etc/sysctl.d/ or /etc/sysctl.conf for your distro
echo 'net.core.rmem_max=8388608' | sudo tee /etc/sysctl.d/99-mobihop-rcvbuf.conf

# Ask the node for a larger receive buffer (clamped to the 8 MiB limit)
MH_UDP_RCVBUF=4194304 mobihop up --config mobihop.toml
```

Check for remaining overflows:

```bash
netstat -su | grep -i rcvbuf    # or nstat -az UdpRcvbufErrors
```

If `RcvbufErrors` keeps growing, recheck the buffer value and CPU scheduling. If it stays at zero and throughput improves, keep the setting. The repository recorded `RcvbufErrors` dropping from 954 to 0 and single-stream throughput improving about 9%.

## Step 2: Batched receive (Linux)

Linux nodes enable `recvmmsg` batching by default (`DEFAULT_BATCH=16`). Leave it on unless you are explicitly measuring; if you change it, record a baseline.

## Step 3: Path selection and NAT

- Path score = `RTT + loss×500ms + relay penalty (15ms)` with hysteresis and cooldown. Switching reasons appear in `mobihop paths`.
- NAT4 (symmetric) cannot hole-punch against another symmetric NAT; configure a usable relay. Do not mistake this for slow encryption.
- Tune downgrade/fallback thresholds under Transport policy, then watch RTT, loss, and `paths` to avoid flapping.
- With public IPv6 and upstream inbound allowed, put the peer's IPv6 address in a seed to bypass NAT; otherwise rely on a relay.

## Step 4: MTU and fragmentation

The default MTU is 1380 to avoid fragmentation from common tunnel encapsulation. If small packets work but large ones stall across networks, run Doctor under Diagnostics & tuning and adjust MTU. Change one value at a time and verify from both ends with `ping -M do -s <size>` (or the platform equivalent).

## Expected result and verification

- `UdpRcvbufErrors` stops growing; throughput beats the baseline with lower loss.
- `mobihop paths` no longer flaps without cause; direct/relay ratio matches the network conditions.
- Large-packet and normal `ping` tests pass, and settings survive a service restart (persisted sysctl; inject the env var in your service definition).

## Troubleshooting and security notes

- **Changing `rmem_max` only inside a container / netns has no effect**: set it in the host init netns. Containers share the host kernel parameter but are limited by permissions.
- **Do not blindly disable batching or maximize buffers**: memory use and latency jitter increase. Follow the metrics.
- **Windows**: defaults and buffering differ. Check NIC drivers, power management, and firewall first.
- Measure throughput with your own network and adjust MTU, buffer, and relay settings accordingly.

---

**Previous:** [Docker & NAS](docker-and-nas.md) · **Back:** [Docs home](../README.md) · **Next:** [Security & ACL](../05-security-and-reference/security-and-acl.md)