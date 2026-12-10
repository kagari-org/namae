use anyhow::{Context, Result, bail};
use arc_swap::ArcSwap;
use std::{
    collections::{HashMap, HashSet},
    fs,
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::{
    signal::unix::{SignalKind, signal},
    sync::{RwLock, mpsc},
    task::JoinHandle,
};
use tracing::{error, info, warn};

use crate::{
    config::{LoadedConfig, Proto},
    control::{self, ControlState},
    dns::DnsService,
    gossip::{self, GossipHandle},
    metrics::{self, Metrics, MetricsState},
    netlink::{self, NetlinkEvent},
    store::Store,
};

pub async fn run(config_path: PathBuf, config_dir: PathBuf, ctl_path: PathBuf) -> Result<()> {
    fs::create_dir_all(&config_dir)
        .with_context(|| format!("creating {}", config_dir.display()))?;
    let loaded = Arc::new(
        LoadedConfig::load(&config_path, &config_dir)
            .with_context(|| format!("loading {}", config_path.display()))?,
    );
    let node_id = loaded.node_id();
    let started = Instant::now();
    let metrics = Arc::new(Metrics::default());
    let session = rand::random();
    let snapshot = netlink::snapshot(loaded.raw.proto, loaded.raw.port).await?;
    let interfaces = Arc::new(RwLock::new(snapshot.interfaces.clone()));
    let store = Arc::new(RwLock::new(Store::new(
        loaded.zone.clone(),
        node_id,
        session,
    )));

    {
        let mut store = store.write().await;
        store.set_local_records(
            &loaded.records,
            &snapshot.interfaces,
            loaded.raw.default_ttl,
        )?;
    }

    let dns = Arc::new(DnsService::new(
        loaded.zone.clone(),
        &*store.read().await,
        loaded.raw.negative_ttl,
        metrics.clone(),
    )?);
    let config = Arc::new(ArcSwap::from(loaded.clone()));
    let route_peers = Arc::new(RwLock::new(
        snapshot
            .peers
            .iter()
            .map(|peer| peer.addr)
            .collect::<HashSet<SocketAddr>>(),
    ));
    let initial_peer_count = snapshot.peers.len();
    let gossip = gossip::start(store.clone(), loaded.clone(), snapshot.peers).await?;
    let seeds = Arc::new(RwLock::new(
        loaded
            .raw
            .seeds
            .iter()
            .copied()
            .collect::<HashSet<SocketAddr>>(),
    ));
    for seed in &loaded.raw.seeds {
        gossip.add_peer(*seed);
    }

    let mut dns_task = {
        let dns = dns.clone();
        let listen = loaded.dns_listen().to_vec();
        tokio::spawn(async move { dns.serve(&listen).await })
    };

    let (reload_tx, mut reload_rx) = mpsc::channel(8);
    let control_task = {
        let state = ControlState {
            store: store.clone(),
            gossip: gossip.clone(),
            reload_tx,
            started,
        };
        let path = ctl_path.clone();
        tokio::spawn(async move { control::serve(&path, state).await })
    };

    let mut metrics_task = if loaded.raw.metrics_listen.is_empty() {
        None
    } else {
        let state = MetricsState::new(metrics.clone(), store.clone(), gossip.clone(), started);
        let listen = loaded.raw.metrics_listen.clone();
        Some(tokio::spawn(
            async move { metrics::serve(&listen, state).await },
        ))
    };

    let (monitor_task, netlink_rx) =
        netlink::monitor(loaded.raw.proto, loaded.raw.port).context("starting netlink monitor")?;
    let runtime = Runtime {
        store: store.clone(),
        interfaces: interfaces.clone(),
        config: config.clone(),
        dns: dns.clone(),
        gossip: gossip.clone(),
        seeds: seeds.clone(),
        route_peers: route_peers.clone(),
        metrics: metrics.clone(),
        proto: loaded.raw.proto,
        port: loaded.raw.port,
    };
    let mut netlink_task = {
        let runtime = runtime.clone();
        tokio::spawn(async move {
            netlink_supervisor(runtime, monitor_task, netlink_rx).await;
        })
    };

    let mut change_rx = gossip::subscribe_changes(&gossip);
    let dns_changes = {
        let store = store.clone();
        let dns = dns.clone();
        tokio::spawn(async move {
            while change_rx.recv().await.is_ok() {
                let store = store.read().await;
                if let Err(error) = dns.update(&store) {
                    error!("updating DNS catalog: {error:?}");
                }
            }
        })
    };

    let mut sighup = signal(SignalKind::hangup()).context("SIGHUP")?;
    let mut sigterm = signal(SignalKind::terminate()).context("SIGTERM")?;
    let ctrl_c = tokio::signal::ctrl_c();
    tokio::pin!(ctrl_c);

    info!(
        "namae {} node={:X} zone={} dns={:?} metrics={:?} port={} peers={}",
        env!("CARGO_PKG_VERSION"),
        node_id,
        loaded.zone,
        loaded.dns_listen(),
        loaded.raw.metrics_listen,
        loaded.raw.port,
        initial_peer_count
    );

    let result = loop {
        tokio::select! {
            _ = sighup.recv() => {
                if let Err(error) = reload(&config_path, &config_dir, &runtime).await {
                    warn!("reload failed: {error:#}");
                }
            }
            Some(result_tx) = reload_rx.recv() => {
                let result = reload(&config_path, &config_dir, &runtime).await;
                if let Err(error) = &result {
                    warn!("reload failed: {error:#}");
                }
                let _ = result_tx.send(result);
            }
            _ = sigterm.recv() => {
                info!("SIGTERM received");
                break Ok(());
            }
            _ = &mut ctrl_c => {
                info!("SIGINT received");
                break Ok(());
            }
            result = &mut netlink_task => {
                match result {
                    Ok(()) => break Err(anyhow::anyhow!("netlink supervisor stopped")),
                    Err(error) => break Err(anyhow::anyhow!("netlink supervisor task: {error}")),
                }
            }
            result = &mut dns_task => {
                match result {
                    Ok(Ok(())) => break Err(anyhow::anyhow!("DNS server stopped")),
                    Ok(Err(error)) => break Err(error.context("DNS server")),
                    Err(error) => break Err(anyhow::anyhow!("DNS task: {error}")),
                }
            }
            result = async {
                match metrics_task.as_mut() {
                    Some(task) => task.await,
                    None => std::future::pending().await,
                }
            } => {
                match result {
                    Ok(Ok(())) => break Err(anyhow::anyhow!("metrics server stopped")),
                    Ok(Err(error)) => break Err(error.context("metrics server")),
                    Err(error) => break Err(anyhow::anyhow!("metrics task: {error}")),
                }
            }
        }
    };

    netlink_task.abort();
    dns_changes.abort();
    control_task.abort();
    if let Some(task) = &metrics_task {
        task.abort();
    }
    result
}

async fn reload(config_path: &Path, config_dir: &Path, shared: &Runtime) -> Result<()> {
    let result = reload_inner(config_path, config_dir, shared).await;
    shared.metrics.record_reload(result.is_ok());
    result
}

async fn reload_inner(config_path: &Path, config_dir: &Path, shared: &Runtime) -> Result<()> {
    let new = LoadedConfig::load(config_path, config_dir)?;
    let old = shared.config.load();
    if new.zone != old.zone {
        bail!("changing zone requires a restart");
    }
    if new.raw.port != old.raw.port {
        warn!("changing port requires a restart; keeping {}", old.raw.port);
    }
    if new.raw.dns_listen != old.raw.dns_listen {
        warn!("changing dns_listen requires a restart");
    }
    if new.raw.metrics_listen != old.raw.metrics_listen {
        warn!("changing metrics_listen requires a restart");
    }
    if let Some(id) = new.raw.id
        && id != old.node_id()
    {
        bail!("changing id requires a restart");
    }
    let secret_changed = new.secret != old.secret;
    let new_secret = new.secret.clone();
    let new_seeds = new
        .raw
        .seeds
        .iter()
        .copied()
        .collect::<HashSet<SocketAddr>>();
    drop(old);
    shared.config.store(Arc::new(new));
    if secret_changed {
        shared.gossip.set_secret(new_secret).await;
    }
    apply_seeds(
        &shared.gossip,
        &shared.seeds,
        &shared.route_peers,
        new_seeds,
    )
    .await;
    refresh_local(
        &shared.store,
        &shared.config,
        &shared.interfaces,
        &shared.dns,
        &shared.gossip,
    )
    .await
}

async fn apply_seeds(
    gossip: &GossipHandle,
    seeds: &Arc<RwLock<HashSet<SocketAddr>>>,
    route_peers: &Arc<RwLock<HashSet<SocketAddr>>>,
    new_seeds: HashSet<SocketAddr>,
) {
    let (removed, added) = {
        let current = seeds.read().await;
        let removed = current.difference(&new_seeds).copied().collect::<Vec<_>>();
        let added = new_seeds.difference(&current).copied().collect::<Vec<_>>();
        (removed, added)
    };
    let routed = route_peers
        .read()
        .await
        .iter()
        .copied()
        .collect::<HashSet<_>>();
    let mut current = seeds.write().await;
    for seed in removed {
        if !routed.contains(&seed) {
            gossip.remove_peer(seed);
        }
        current.remove(&seed);
    }
    for seed in added {
        gossip.add_peer(seed);
        current.insert(seed);
    }
}

async fn refresh_local(
    store: &Arc<RwLock<Store>>,
    config: &Arc<ArcSwap<LoadedConfig>>,
    interfaces: &Arc<RwLock<HashMap<String, Vec<IpAddr>>>>,
    dns: &Arc<DnsService>,
    gossip: &GossipHandle,
) -> Result<()> {
    let (records, default_ttl) = {
        let config = config.load();
        (config.records.clone(), config.raw.default_ttl)
    };
    let diff = {
        let interfaces = interfaces.read().await;
        let mut store = store.write().await;
        store.set_local_records(&records, &interfaces, default_ttl)?
    };
    {
        let store = store.read().await;
        dns.update(&store)?;
    }
    if !diff.is_empty() {
        gossip.publish(diff).await?;
    }
    Ok(())
}

async fn is_local(interfaces: &Arc<RwLock<HashMap<String, Vec<IpAddr>>>>, ip: IpAddr) -> bool {
    interfaces
        .read()
        .await
        .values()
        .flatten()
        .any(|address| *address == ip)
}

const INTERFACE_RESYNC_INTERVAL: Duration = Duration::from_secs(30);
const NETLINK_REOPEN_INITIAL_DELAY: Duration = Duration::from_secs(1);
const NETLINK_REOPEN_MAX_DELAY: Duration = Duration::from_secs(30);

#[derive(Clone)]
struct Runtime {
    store: Arc<RwLock<Store>>,
    interfaces: Arc<RwLock<HashMap<String, Vec<IpAddr>>>>,
    config: Arc<ArcSwap<LoadedConfig>>,
    dns: Arc<DnsService>,
    gossip: GossipHandle,
    seeds: Arc<RwLock<HashSet<SocketAddr>>>,
    route_peers: Arc<RwLock<HashSet<SocketAddr>>>,
    metrics: Arc<Metrics>,
    proto: Proto,
    port: u16,
}

async fn netlink_supervisor(
    shared: Runtime,
    mut monitor_task: JoinHandle<Result<()>>,
    mut rx: mpsc::Receiver<NetlinkEvent>,
) {
    loop {
        netlink_loop(&shared, &mut rx).await;

        let reason = match monitor_task.await {
            Ok(Ok(())) => "netlink monitor stopped".to_string(),
            Ok(Err(error)) => format!("netlink monitor stopped: {error:#}"),
            Err(error) => format!("netlink monitor task stopped: {error}"),
        };
        warn!("{reason}; re-establishing netlink monitor");
        tokio::time::sleep(NETLINK_REOPEN_INITIAL_DELAY).await;

        let mut delay = NETLINK_REOPEN_INITIAL_DELAY;
        (monitor_task, rx) = loop {
            match netlink::monitor(shared.proto, shared.port) {
                Ok(pair) => break pair,
                Err(error) => {
                    warn!("reopening netlink monitor: {error:#}; retrying in {delay:?}");
                    tokio::time::sleep(delay).await;
                    delay = (delay * 2).min(NETLINK_REOPEN_MAX_DELAY);
                }
            }
        };

        if let Err(error) = resync_after_restart(&shared).await {
            warn!("resyncing after netlink monitor restart: {error:#}");
        }
    }
}

async fn netlink_loop(shared: &Runtime, rx: &mut mpsc::Receiver<NetlinkEvent>) {
    let mut resync = tokio::time::interval(INTERFACE_RESYNC_INTERVAL);
    resync.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    resync.tick().await;
    loop {
        tokio::select! {
            event = rx.recv() => {
                let Some(event) = event else { break };
                match event {
                    NetlinkEvent::PeerUp(peer) => {
                        if !is_local(&shared.interfaces, peer.addr.ip()).await {
                            shared.gossip.add_peer(peer.addr);
                            shared.route_peers.write().await.insert(peer.addr);
                        }
                    }
                    NetlinkEvent::PeerDown(peer) => {
                        if !shared.seeds.read().await.contains(&peer.addr) {
                            shared.gossip.remove_peer(peer.addr);
                        }
                        shared.route_peers.write().await.remove(&peer.addr);
                    }
                    NetlinkEvent::AddrUp { interface, addr } => {
                        {
                            let mut interfaces = shared.interfaces.write().await;
                            let values = interfaces.entry(interface).or_default();
                            if !values.contains(&addr) {
                                values.push(addr);
                                values.sort();
                            }
                        }
                        if let Err(error) = refresh_local(
                            &shared.store,
                            &shared.config,
                            &shared.interfaces,
                            &shared.dns,
                            &shared.gossip,
                        )
                        .await
                        {
                            warn!("refreshing interface records: {error:#}");
                        }
                    }
                    NetlinkEvent::AddrDown { interface, addr } => {
                        {
                            let mut interfaces = shared.interfaces.write().await;
                            if let Some(values) = interfaces.get_mut(&interface) {
                                values.retain(|value| *value != addr);
                                if values.is_empty() {
                                    interfaces.remove(&interface);
                                }
                            }
                        }
                        if let Err(error) = refresh_local(
                            &shared.store,
                            &shared.config,
                            &shared.interfaces,
                            &shared.dns,
                            &shared.gossip,
                        )
                        .await
                        {
                            warn!("refreshing interface records: {error:#}");
                        }
                    }
                }
            }
            _ = resync.tick() => {
                resync_interfaces(shared).await;
            }
        }
    }
}

async fn resync_interfaces(shared: &Runtime) {
    let fresh = match netlink::interface_addresses().await {
        Ok(fresh) => fresh,
        Err(error) => {
            warn!("enumerating interface addresses: {error:#}");
            return;
        }
    };
    let changed = {
        let mut current = shared.interfaces.write().await;
        if *current == fresh {
            false
        } else {
            *current = fresh;
            true
        }
    };
    if changed
        && let Err(error) = refresh_local(
            &shared.store,
            &shared.config,
            &shared.interfaces,
            &shared.dns,
            &shared.gossip,
        )
        .await
    {
        warn!("refreshing interface records: {error:#}");
    }
}

async fn resync_after_restart(shared: &Runtime) -> Result<()> {
    let snapshot = netlink::snapshot(shared.proto, shared.port).await?;
    let interfaces_changed = {
        let mut current = shared.interfaces.write().await;
        if *current == snapshot.interfaces {
            false
        } else {
            *current = snapshot.interfaces.clone();
            true
        }
    };
    if interfaces_changed {
        refresh_local(
            &shared.store,
            &shared.config,
            &shared.interfaces,
            &shared.dns,
            &shared.gossip,
        )
        .await?;
    }

    let fresh: HashSet<SocketAddr> = snapshot.peers.iter().map(|peer| peer.addr).collect();
    let seeds = shared.seeds.read().await.clone();
    let mut route_peers = shared.route_peers.write().await;
    for addr in route_peers.difference(&fresh).copied().collect::<Vec<_>>() {
        if !seeds.contains(&addr) {
            shared.gossip.remove_peer(addr);
        }
        route_peers.remove(&addr);
    }
    for peer in &snapshot.peers {
        if route_peers.insert(peer.addr) {
            shared.gossip.add_peer(peer.addr);
        }
    }
    Ok(())
}
