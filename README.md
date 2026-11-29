# GitHub-hosted witness connectivity experiment

This repository tests whether a local Paper Presence Rust prover can complete MPC-TLS with an independently hosted witness, using a temporary Cloudflare transport. The fixed fixture sends a GET for the model list at Google's Gemini API host. It consumes no inference tokens and reads no provider credentials, papers or VS Code workspace. The purpose field identifies every resulting receipt as a transport probe.

## Measured result

A macOS arm64 prover connected to the Ubuntu 24.04 GitHub-hosted witness through Cloudflare. Google returned HTTP 403 to the key-free model-list request. The prover verified both complete commitments (166 bytes sent, 1,011 bytes received) and the fresh witness signature. Client connection and MPC together took 4.7 seconds in this one sample. The job took 121 seconds, including 92 seconds for a cold Rust build. Both runner and tunnel terminated. The default extension and its trust policies were untouched. [Completed Actions run](https://github.com/nkunievsky/paper-presence-witness-probe/actions/runs/46226023117) · [Saved public evidence](evidence/46226023117/)

Both readiness and receipt bundles verified from disk with a fresh GitHub CLI configuration and outbound HTTP(S) routed to an unavailable loopback proxy. The certificate recorded signer revision `fa90aaa40cede809681a432a58d2bcb20462b9b7`, caller revision `768f3382a74ba1d8da133edd4958776f86f111d1`, runner class `github-hosted`, repository ID `1476262285`, and run `46226023117`, attempt 1. Four negative controls failed verification as expected: a changed received commitment, another workflow revision, the dispatch workflow used as signer, and a readiness bundle paired with the receipt. [Offline check results](evidence/46226023117/offline-checks.json)

To recheck the included evidence on a disconnected machine with Python, cryptography, GitHub CLI and an independently obtained trust root:

```sh
python3 verify_saved.py evidence/46226023117 --run 46226023117 --root /trusted/trusted_root.jsonl
```

## Data flow

```mermaid
sequenceDiagram
    participant L as Local prover
    participant G as GitHub Actions and Sigstore
    participant W as Hosted Rust witness
    participant C as Cloudflare relay
    participant P as Google API
    L->>G: Dispatch with one ephemeral client public key
    G->>W: Start approved workflow on hosted Ubuntu
    W->>C: Outbound Quick Tunnel to a loopback listener
    W->>G: Attest ready.json with TLS certificate, witness key and run identity
    G-->>L: Public endpoint and attestation bundle
    L->>L: Verify signer path, signer SHA, hosted runner, run and client identity
    L->>C: Connect over WebSocket
    C->>W: Relay opaque inner TLS 1.3 stream
    L->>W: Authenticate inside pinned TLS using client challenge signature
    L->>P: Request over MPC-TLS jointly established with W
    P-->>L: Credential-free HTTP response
    W->>G: Attest receipt generated from private MPC session
    G-->>L: Signed commitments and GitHub attestation bundle
    L->>L: Open both commitments and verify witness signature
```

The runner builds the same Rust source and Cargo lockfile as the extension. The Python harness supplies a connected TCP file descriptor on each side. A signed readiness record bootstraps the TLS connection independently of Cloudflare and binds the fresh Ed25519 witness key. The client verifies a server certificate through a trust store containing just the attested certificate. The runner authenticates the client with a separate, fresh Ed25519 key. Cloudflare can observe connection timing, endpoints and traffic volume and can interrupt the connection.

The native witness independently computes the server identity, complete sent/received SHA-256 commitments and lengths. The workflow signs a fixed local output path. It never accepts an artifact, a digest, a shell command, a destination host or an executable from the caller. The probe's outer JSON associates the signed session with the exact readiness file and run attempt. No private key, blinder or HTTP body is uploaded. The fixture's HTTP status in expected.json is a client observation. The public witness receipt itself makes no assertion about the HTTP status or continuity.

## Reproduce the live integration test

Requirements are a repository writer's GitHub login for dispatch, GitHub CLI with the signer-digest and deny-self-hosted-runners flags, Python 3.11+ with cryptography, cloudflared, and the Paper Presence native transport for the local OS. Use an installed transport or build from transport/Cargo.lock with Cargo. The experiment was designed for a Unix socket-file-descriptor interface. Source and workflow revisions are pinned separately. This workflow deliberately accepts dispatches only in the dedicated experiment repository.

```sh
umask 077
work=$(mktemp -d)
pub=$(python3 probe.py key "$work/client.key")
gh attestation trusted-root > "$work/trusted_root.jsonl"
gh workflow run dispatch.yml -R nkunievsky/paper-presence-witness-probe -f client_key="$pub"
# Set RUN_ID to the numeric ID after /runs/ in the dispatch URL.
python3 run_client.py --run "$RUN_ID" --key "$work/client.key" \
  --root "$work/trusted_root.jsonl" --output "$work/evidence" \
  --binary /path/to/paper-presence-tls --cloudflared /path/to/cloudflared
```

The address is discovered via the immutable ready artifact during execution. The client verifies its bundle before connecting. The tunnel stops after the single authorized session or on timeout. Standard public runner minutes are free. Ready and receipt workflow artifacts have short retention. Preserve their bundles for long-term verification. [GitHub billing](https://docs.github.com/en/actions/concepts/billing-and-usage) · [Immediate artifact availability](https://github.com/actions/toolkit/blob/main/packages/artifact/README.md)

## Offline reader verification

Obtain the trust roots separately on a trusted connected machine with `gh attestation trusted-root`. Obtain the approved workflow digest from your own verification policy. Keep both independent of the applicant. Save the two JSON subjects and two Sigstore bundles with the certificate. For this probe, the signer workflow revision is `fa90aaa40cede809681a432a58d2bcb20462b9b7`.

```sh
repo=nkunievsky/paper-presence-witness-probe
signer="$repo/.github/workflows/witness.yml"
approved=fa90aaa40cede809681a432a58d2bcb20462b9b7
for name in ready receipt; do
  gh attestation verify "$name.json" --bundle "$name.sigstore.json" \
    --custom-trusted-root /trusted/trusted_root.jsonl --repo "$repo" \
    --signer-workflow "$signer" --signer-digest "$approved" \
    --deny-self-hosted-runners || exit 1
done
python3 /path/to/probe.py check --ready ready.json --receipt receipt.json --expected expected.json
```

The two GitHub checks authenticate the exact artifact bytes, the reusable workflow identity and revision, and the hosted execution class. The final command verifies the witness signature, the readiness digest and the session linkage against the prover's observed commitments. A verifier of a real certificate would compare these values to its Noir proof's public inputs and independently enforce the provider, model, prompt and response policy. This fixture does not issue a research certificate. Hardware attestation, the semantic merit of an LLM judgment and completeness of an author's disclosed attempts are separate claims. [GitHub CLI policy flags](https://cli.github.com/manual/gh_attestation_verify) · [Offline verification](https://docs.github.com/en/actions/how-tos/secure-your-work/use-artifact-attestations/verify-attestations-offline)

## Deployment constraints

| Choice | Production implications |
|---|---|
| Quick Tunnel | Free and accountless for development. There is no uptime guarantee, hostnames change, the limit is 200 concurrent requests, and SSE is unsupported. This experiment uses TCP over WebSocket. That limit counts connections/requests, not manuscript pages or bytes. [Quick Tunnels](https://developers.cloudflare.com/tunnel/get-started/quick-tunnels/) · [Cloudflare TCP protocol](https://developers.cloudflare.com/cloudflare-one/networks/connectors/cloudflare-tunnel/routing-to-tunnel/protocols/) |
| Named Cloudflare Tunnel | Cloudflare's documented production route. A free plan is available. Public-hostname deployment requires a Cloudflare account, domain and connector credentials. Domain registration may cost money. Multiple runners need deliberate routing so a client reaches its designated witness. Preserve independent end-to-end peer authentication. [Tunnel setup](https://developers.cloudflare.com/tunnel/get-started/) · [Cloudflare plans](https://developers.cloudflare.com/cloudflare-one/setup/) |
| WebRTC data channel with ICE and managed TURN fallback | A reliable ordered data channel could carry the same native byte stream. Bind the DTLS endpoints to the authenticated rendezvous. Direct connections can avoid relay charges. Cloudflare lists free STUN and a shared monthly 1,000 GB TURN/SFU egress allowance, then USD 0.05/GB. TURN needs protected credential issuance and metering. This alternative has not been benchmarked here. [TURN FAQ](https://developers.cloudflare.com/realtime/turn/faq/) · [Pricing](https://developers.cloudflare.com/realtime/sfu/platform/pricing/) |

GitHub allows repository-related software testing. Its product terms restrict unrelated hosted jobs and disproportionate infrastructure use, and specifically call out serverless applications. A short interoperability test and an on-demand witness backend for third-party authors have different policy implications. Obtain explicit GitHub confirmation or choose production-authorized compute before offering the latter. Independently attesting on different compute would require a trust anchor for execution on that platform. Changing the tunnel alone cannot supply one. Cloudflare describes Quick Tunnels as development infrastructure. Its general terms also permit termination of free services and prohibit technical abuse. [GitHub Actions terms](https://docs.github.com/en/site-policy/github-terms/github-terms-for-additional-products-and-features#actions) · [Cloudflare Quick Tunnels](https://developers.cloudflare.com/tunnel/get-started/quick-tunnels/) · [Cloudflare service terms](https://www.cloudflare.com/terms/)

General researchers cannot dispatch into this repository merely because it is public. A product using researcher-owned caller repositories would need a reusable witness workflow that can accept such callers securely, fixed implementation checkout, policy for permitted caller identities and run attempts, and a way to commit an edition before an evaluation to prevent selective retries. Standard native GitHub artifact attestations on a free plan require a public repository. Public attestation metadata reveals that a run occurred. The private request and response remain covered by the two blinded commitments. The transport currently admits 65,536 request bytes and 16,384 response bytes, including framing. This short test measures neither the cost nor feasibility of two large manuscripts. [Workflow dispatch](https://docs.github.com/en/actions/how-tos/manage-workflow-runs/manually-run-a-workflow) · [Artifact attestation availability](https://docs.github.com/en/actions/how-tos/secure-your-work/use-artifact-attestations/use-artifact-attestations)
