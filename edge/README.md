# MobiHop Edge

The Cloudflare Workers + Durable Objects blind relay implementation lives in
[`cf-worker-relay/`](cf-worker-relay/README.md). See that guide for architecture,
local tests, Wrangler configuration, and deployment.

Protocol identifiers keep the MobiHop naming: 32-byte frame magic `0x4D`,
Noise IKpsk2, log prefix `[mh-edge]`, and the WSS route `/mesh/<hash>?peer_id=`.
