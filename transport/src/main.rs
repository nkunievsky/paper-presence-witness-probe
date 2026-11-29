//! Two endpoints of one TLSNotary MPC-TLS session. The witness receives only
//! the authenticated server name, lengths and two complete transcript hashes.
use anyhow::{Result, ensure, bail, Context};
use futures::io::{AsyncReadExt, AsyncWriteExt};
use serde_json::{json, Value};
use std::{env, future::IntoFuture, io::Read, os::fd::FromRawFd};
use tlsn::{Session, config::{prover::ProverConfig, verifier::VerifierConfig, tls::TlsClientConfig,
    tls_commit::mpc::MpcTlsConfig, prove::ProveConfig}, connection::ServerName, hash::HashAlgId,
    transcript::{Direction, TranscriptCommitConfig, TranscriptCommitment, TranscriptCommitmentKind, TranscriptSecret, ContentType},
    verifier::VerifierCommitStart, webpki::RootCertStore};
use tokio::{net::TcpStream, time::{timeout, Duration}};
use tokio_util::compat::TokioAsyncReadCompatExt;

const MAX_SENT: usize = 65536;
const MAX_RECV: usize = 16384;

#[tokio::main]
async fn main() -> Result<()> {
    let args: Vec<_> = env::args().collect();
    ensure!(args.len() == 4, "usage: paper-presence-tls prove|witness socket-fd official-host");
    let host = &args[3];
    ensure!(matches!(host.as_str(), "api.openai.com" | "api.anthropic.com" | "generativelanguage.googleapis.com"), "unsupported provider");
    let fd: i32 = args[2].parse()?;
    ensure!(fd >= 3);
    // The parent explicitly inherits a connected TCP socket for this process.
    let socket = unsafe { std::net::TcpStream::from_raw_fd(fd) };
    socket.set_nonblocking(true)?;
    socket.set_nodelay(true)?;
    let socket = TcpStream::from_std(socket)?;
    let result = timeout(Duration::from_secs(300), session(&args[1], socket, host)).await??;
    println!("{}", serde_json::to_string(&result)?);
    Ok(())
}

async fn session(mode: &str, socket: TcpStream, host: &str) -> Result<Value> {
    let (driver, mut handle) = Session::new(socket.compat()).split();
    let driver = tokio::spawn(driver);
    let result = if mode == "prove" {
        let mut wire = Vec::new();
        std::io::stdin().take(MAX_SENT as u64 + 1).read_to_end(&mut wire)?;
        ensure!(!wire.is_empty() && wire.len() <= MAX_SENT, "request exceeds pilot capacity");
        let prover = handle.new_prover(ProverConfig::builder().build()?)?
            .commit(MpcTlsConfig::builder().max_sent_data(wire.len()).max_recv_data(MAX_RECV).build()?).await?;
        let remote = TcpStream::connect((host, 443)).await?;
        remote.set_nodelay(true)?;
        let (mut tls, prover) = prover.connect(TlsClientConfig::builder()
            .server_name(ServerName::Dns(host.to_owned().try_into()?))
            .root_store(RootCertStore::mozilla()).build()?, remote.compat())?;
        let task = tokio::spawn(prover.into_future());
        tls.write_all(&wire).await?;
        tls.flush().await?;
        let mut response = Vec::new();
        (&mut tls).take(MAX_RECV as u64 + 1).read_to_end(&mut response).await?;
        ensure!(!response.is_empty() && response.len() <= MAX_RECV);
        drop(tls);
        let mut prover = task.await??;
        let transcript = prover.transcript();
        ensure!(transcript.sent() == wire && transcript.received() == response);
        let mut commits = TranscriptCommitConfig::builder(transcript);
        commits.default_kind(TranscriptCommitmentKind::Hash { alg: HashAlgId::SHA256 });
        commits.commit_sent(0..wire.len())?.commit_recv(0..response.len())?;
        let mut config = ProveConfig::builder(transcript);
        config.server_identity().transcript_commit(commits.build()?);
        let out = prover.prove(&config.build()?).await?;
        let mut secrets = json!({});
        for secret in out.transcript_secrets {
            if let TranscriptSecret::Hash(h) = secret {
                secrets[if h.direction == Direction::Sent {"sent"} else {"received"}] = json!(hex::encode(h.blinder.as_bytes()));
            }
        }
        prover.close().await?;
        json!({"response": hex::encode(response), "blinders": secrets})
    } else if mode == "witness" {
        let verifier = handle.new_verifier(VerifierConfig::builder().root_store(RootCertStore::mozilla()).build()?)?;
        let VerifierCommitStart::Mpc(v) = verifier.commit().await? else { bail!("MPC-TLS required"); };
        ensure!(v.config().max_sent_data() <= MAX_SENT && v.config().max_recv_data() <= MAX_RECV);
        let v = v.accept().await?.run().await?.verify().await?;
        ensure!(v.request().server_identity() && v.request().reveal().is_none(), "only blinded transcripts accepted");
        let (out, v) = v.accept().await?;
        let ServerName::Dns(name) = out.server_name.context("missing authenticated DNS name")?;
        ensure!(name.as_str() == host);
        let tls = v.tls_transcript();
        let length = |records: &[tlsn::transcript::Record]| records.iter()
            .filter(|r| r.typ == ContentType::ApplicationData).map(|r| r.ciphertext.len()).sum::<usize>();
        let (sent, received) = (length(tls.sent()), length(tls.recv()));
        ensure!(sent > 0 && received > 0 && out.transcript_commitments.len() == 2);
        let mut result = json!({"host": host,"sent_bytes": sent,"received_bytes": received});
        for commitment in out.transcript_commitments {
            let TranscriptCommitment::Hash(h) = commitment else { bail!("unsupported commitment") };
            let (key, n) = if h.direction == Direction::Sent { ("sent", sent) } else { ("received", received) };
            ensure!(h.hash.alg == HashAlgId::SHA256 && h.idx == (0..n) && result.get(key).is_none(), "incomplete transcript");
            result[key] = json!(hex::encode(h.hash.value.as_bytes()));
        }
        ensure!(result.get("sent").is_some() && result.get("received").is_some());
        v.close().await?;
        result
    } else { bail!("unknown mode") };
    handle.close();
    driver.await??;
    Ok(result)
}
