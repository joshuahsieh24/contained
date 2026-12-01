use std::path::PathBuf;
use std::sync::Arc;

use anyhow::{Context, Result, bail};
use contained_broker::audit::{AuditLog, Redactor};
use contained_broker::config::Config;
use contained_broker::credential::Credentials;
use contained_broker::intercept::Interceptor;
use contained_broker::policy::Allowlist;
use contained_broker::proxy::{Broker, TcpDialer, bind};
use contained_broker::tls::Tls;

const DEFAULT_CONFIG: &str = "/etc/broker/broker.toml";
const USAGE: &str = "usage: broker [--config PATH]   (default: /etc/broker/broker.toml)";

fn config_path() -> Result<PathBuf> {
    let mut args = std::env::args().skip(1);
    match (args.next().as_deref(), args.next(), args.next()) {
        (None, _, _) => Ok(PathBuf::from(DEFAULT_CONFIG)),
        (Some("--config"), Some(path), None) => Ok(PathBuf::from(path)),
        _ => bail!(USAGE),
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .init();

    let path = config_path()?;
    let config = Config::load(&path)?;
    // Secrets come from the environment, never the config file, and are read once, here.
    let credentials = Credentials::resolve(&config.credentials, |var| std::env::var(var).ok())?;
    let redactor = Redactor::new(credentials.secrets().map(str::to_owned));
    let audit = AuditLog::open(&config.audit_log, redactor)
        .with_context(|| format!("cannot open audit log {}", config.audit_log.display()))?;
    tracing::info!(
        mode = ?config.mode,
        rules = config.allow.len(),
        credentials = config.credentials.len(),
        "configuration loaded"
    );

    let listener = bind(config.listen)
        .await
        .with_context(|| format!("cannot listen on {}", config.listen))?;
    let mut broker = Broker::new(Allowlist::new(config.allow), audit, TcpDialer);
    if let Some(files) = &config.tls {
        let tls = Tls::load(files).context("cannot set up TLS for intercept mode")?;
        broker = broker.with_interceptor(Interceptor::new(tls, credentials));
    }
    let broker = Arc::new(broker);

    tokio::select! {
        served = broker.serve(listener) => served.context("listener failed"),
        signal = tokio::signal::ctrl_c() => {
            signal.context("cannot wait for shutdown signal")?;
            tracing::info!("shutting down");
            Ok(())
        }
    }
}
