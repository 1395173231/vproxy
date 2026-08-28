mod auto;
mod context;
mod handle;
mod http;
mod io;
mod masque;
mod runtime;
mod socks;

use std::{
    future::Future,
    io::{self as std_io, IsTerminal},
    net::SocketAddr,
    num::NonZeroUsize,
    pin::Pin,
    sync::Arc,
    time::Duration,
};

use tokio::{
    net::{TcpListener, TcpStream},
    task::JoinSet,
    time::timeout,
};
use tracing_subscriber::{EnvFilter, FmtSubscriber};

use self::{
    auto::AutoDetectServer, context::Context, handle::Handle, http::HttpServer,
    masque::MasqueServer, runtime::Runtime, socks::Socks5Server,
};
use crate::{
    AuthMode, BootArgs, Proxy, Result,
    connect::Connector,
    sticky::{Limits, StickyAllocator, StickyAuth},
};

const CONNECTION_DRAIN_TIMEOUT: Duration = Duration::from_secs(5);

/// A started proxy server, erased so both listeners can be joined uniformly.
type ServerFuture = Pin<Box<dyn Future<Output = std_io::Result<()>> + Send>>;
// A bounded default that accommodates common QUIC packets without reserving a
// maximum-sized UDP datagram for every active relay.
const MAX_UDP_RELAY_PAYLOAD_SIZE: usize = 1_500;

fn is_oversized_datagram_error(error: &std_io::Error) -> bool {
    let Some(code) = error.raw_os_error() else {
        return false;
    };
    #[cfg(windows)]
    {
        code == 10040
    }
    #[cfg(unix)]
    {
        code == libc::EMSGSIZE
    }
    #[cfg(not(any(unix, windows)))]
    {
        false
    }
}

/// Trait for connection acceptors that handle incoming TCP streams.
pub trait Acceptor {
    /// Accepts and processes an incoming connection.
    async fn accept(self, conn: (TcpStream, SocketAddr), handle: Handle);
}

/// Common interface for starting proxy servers.
pub trait Server {
    /// Starts accepting connections and runs until graceful shutdown begins.
    async fn start(self, handle: Handle) -> std::io::Result<()>;

    /// Accepts incoming TCP connections with retry on temporary failures.
    #[inline]
    async fn incoming(listener: &mut TcpListener) -> (TcpStream, SocketAddr) {
        loop {
            match listener.accept().await {
                Ok(conn) => return conn,
                Err(error) => {
                    tracing::trace!("Failed to accept connection: {error}");
                    tokio::time::sleep(Duration::from_millis(50)).await
                }
            }
        }
    }
}

async fn drain_connections(connections: &mut JoinSet<()>, protocol: &str) {
    if timeout(CONNECTION_DRAIN_TIMEOUT, async {
        while let Some(result) = connections.join_next().await {
            log_connection_result(result, protocol);
        }
    })
    .await
    .is_err()
    {
        tracing::debug!("{protocol} connection drain timed out");
        connections.abort_all();
        while let Some(result) = connections.join_next().await {
            log_connection_result(result, protocol);
        }
    }
}

fn log_connection_result(result: std::result::Result<(), tokio::task::JoinError>, protocol: &str) {
    if let Err(error) = result
        && !error.is_cancelled()
    {
        tracing::debug!("{protocol} connection task failed: {error}");
    }
}

/// Runs the selected proxy server.
pub fn run(args: BootArgs) -> Result<()> {
    let filter = EnvFilter::from_default_env()
        .add_directive(args.log.into())
        .add_directive("netlink_proto=error".parse()?);

    tracing::subscriber::set_global_default(
        FmtSubscriber::builder()
            .with_max_level(args.log)
            .with_env_filter(filter)
            .with_ansi(std_io::stderr().is_terminal())
            .finish(),
    )?;

    let workers = match args.workers {
        Some(workers) => NonZeroUsize::new(workers).ok_or_else(|| {
            std_io::Error::new(
                std_io::ErrorKind::InvalidInput,
                "worker count must be non-zero",
            )
        })?,
        None => std::thread::available_parallelism()?,
    };

    Runtime::new(workers).block_on(move |handle| async move {
        #[cfg(target_os = "linux")]
        if let Some(cidr) = &args.cidr {
            crate::route::sysctl_ipv6_no_local_bind(cidr);
            crate::route::sysctl_ipv6_all_enable_ipv6(cidr);
            crate::route::sysctl_route_add_cidr(cidr).await;
        }

        tracing::info!(
            version = env!("CARGO_PKG_VERSION"),
            os = std::env::consts::OS,
            arch = std::env::consts::ARCH,
            threads = workers.get(),
            concurrent_limit = args.concurrent,
            connect_timeout = %format_args!("{} (s)", args.connect_timeout),
            "starting vproxy on {}",
            args.bind,
        );

        let bind = args.bind;
        let concurrent = args.concurrent;
        let connect_timeout = args.connect_timeout;
        let connector = Connector::new(
            args.cidr,
            args.cidr_range,
            args.fallback.clone(),
            args.connect_timeout,
            #[cfg(any(target_os = "android", target_os = "fuchsia", target_os = "linux"))]
            args.tcp_user_timeout,
            args.reuseaddr,
        );

        // Built before any listener so a misconfigured sticky port fails at
        // startup rather than on its first request.
        let sticky = sticky_runtime(&args, &connector)?;

        let context = {
            let connector = connector.clone();
            move |auth: AuthMode| Context {
                auth,
                bind,
                concurrent,
                connect_timeout,
                connector,
                sticky: None,
            }
        };

        let primary: ServerFuture = match args.proxy {
            Proxy::Http { auth } => Box::pin(HttpServer::new(context(auth))?.start(handle.clone())),
            Proxy::Https {
                auth,
                tls_cert,
                tls_key,
            } => Box::pin(
                HttpServer::new(context(auth))?
                    .with_https(tls_cert, tls_key)?
                    .start(handle.clone()),
            ),
            Proxy::Socks5 { auth } => {
                Box::pin(Socks5Server::new(context(auth))?.start(handle.clone()))
            }
            Proxy::Quic {
                auth,
                tls_cert,
                tls_key,
            } => {
                Box::pin(MasqueServer::new(context(auth), tls_cert, tls_key)?.start(handle.clone()))
            }
            Proxy::Auto {
                auth,
                tls_cert,
                tls_key,
            } => Box::pin(
                AutoDetectServer::new(context(auth), tls_cert, tls_key)?.start(handle.clone()),
            ),
        };

        serve(primary, sticky, handle).await.map_err(Into::into)
    })
}

/// Builds the sticky listener when `--sticky-bind` is set.
///
/// The sticky port authenticates against one shared secret and derives
/// outbound addresses, so it needs a CIDR block to draw from and a port of its
/// own.
fn sticky_runtime(args: &BootArgs, connector: &Connector) -> Result<Option<AutoDetectServer>> {
    let Some(sticky_bind) = args.sticky_bind else {
        return Ok(None);
    };

    let invalid =
        |message: &str| std_io::Error::new(std_io::ErrorKind::InvalidInput, message.to_owned());

    // Clap enforces that --sticky-secret accompanies --sticky-bind.
    let secret = args
        .sticky_secret
        .clone()
        .ok_or_else(|| invalid("--sticky-bind requires --sticky-secret"))?;
    if secret.is_empty() {
        return Err(invalid("--sticky-secret must not be empty").into());
    }
    // Basic credentials are split on their last ':', so a secret containing one
    // would silently take part of itself to be the username. Refuse it here
    // instead of failing every request with an opaque 403.
    if secret.contains(':') {
        return Err(invalid("--sticky-secret must not contain ':'").into());
    }

    // Without a block there is exactly one source address, so nothing to pin.
    let cidr = args
        .cidr
        .ok_or_else(|| invalid("--sticky-bind requires --cidr"))?;

    if sticky_bind == args.bind {
        return Err(invalid("--sticky-bind must differ from --bind").into());
    }

    let limits = Limits {
        default_lifetime: args.sticky_lifetime,
        max_ips: args.sticky_max_ips,
    };

    let allocator = Arc::new(StickyAllocator::new(cidr, limits, args.sticky_seed));
    let context = Context {
        auth: AuthMode {
            username: None,
            password: None,
        },
        bind: sticky_bind,
        concurrent: args.concurrent,
        connect_timeout: args.connect_timeout,
        connector: connector.clone(),
        sticky: Some(Arc::new(StickyAuth::new(secret, Arc::clone(&allocator)))),
    };

    let server = AutoDetectServer::new(
        context,
        args.sticky_tls_cert.clone(),
        args.sticky_tls_key.clone(),
    )?;

    tracing::info!(
        %cidr,
        max_ips = limits.max_ips,
        "sticky lease port enabled on {sticky_bind}",
    );

    Ok(Some(server))
}

/// Runs the primary listener, plus the sticky listener when set.
///
/// Sticky leases are pure derivations, so unlike the primary listener there is
/// nothing to sweep, flush, or shut down: the sticky server joins and ends.
async fn serve(
    primary: ServerFuture,
    sticky: Option<AutoDetectServer>,
    handle: Handle,
) -> std_io::Result<()> {
    let Some(sticky) = sticky else {
        return primary.await;
    };

    // `join!` rather than `try_join!`, so both listeners drain their connections
    // even if the other has already returned.
    let (primary, sticky) = tokio::join!(primary, sticky.start(handle));

    primary.and(sticky)
}
