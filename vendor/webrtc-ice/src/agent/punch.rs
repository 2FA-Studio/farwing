//! UU's enhanced hole-punching coordinator, not a generic ICE algorithm.
//! 208496/20D23A/20E04E select a plan; 9891C/98DB8 promote private Ports.
mod actor;

use std::collections::{BTreeMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex as StdMutex, Weak};
use std::time::Duration;

use tokio::sync::{mpsc, Mutex};
use util::{vnet::net::Net, Conn};

use super::agent_gather::GatherCandidatesInternalParams;
use super::agent_internal::AgentInternal;
use super::allocator::AllocationSession;
use super::gather_owner::GatherOwner;
use super::local_port::{LocalCandidate, LocalPort, PORT_GATHERING};
use super::network_catalog::NetworkCatalog;
use super::shared_socket::SharedUdpSocket;
use crate::candidate::{
    candidate_base::{remote_description_copy, CandidateBaseConfig},
    candidate_host::CandidateHostConfig,
    Candidate, CandidatePair, CandidateType,
};
use crate::url::SchemeType;
use crate::util::{uu_candidate_priority, uu_network_cost};

pub(super) const REQUEST: [u8; 4] = [0x05, 0x84, 0x95, 0x04];
pub(super) const RESPONSE: [u8; 4] = [0xfe, 0x73, 0xa4, 0xc6];

struct Allocation {
    generation: u32,
    session: Weak<AllocationSession>,
    agent: Weak<AgentInternal>,
    owner: Weak<GatherOwner>,
    catalog: Arc<Mutex<NetworkCatalog>>,
    net: Arc<Net>,
    stun_servers: usize,
    first_response: AtomicBool,
}

#[derive(Clone)]
struct Target {
    base: Arc<LocalPort>,
    hint: LocalCandidate,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct BaseAddress {
    ip: Option<IpAddr>,
    name: String,
    port: u16,
}
impl BaseAddress {
    fn of(candidate: &dyn Candidate) -> Self {
        let related = candidate.related_address();
        let address = related
            .as_ref()
            .map_or("", |address| address.address.as_str());
        let ip = address.parse().ok();
        Self {
            ip,
            name: if ip.is_some() {
                String::new()
            } else {
                address.into()
            },
            port: related.map_or(0, |address| address.port),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
enum NatKind {
    None = 0,
    Cone = 1,
    Linear = 2,
    Random = 3,
    Unknown = 4,
}

#[derive(Clone)]
struct Group {
    candidates: Vec<LocalCandidate>,
    kind: NatKind,
    step: u16,
}

impl Group {
    fn classify(mut candidates: Vec<LocalCandidate>, server_count: usize) -> Self {
        let mut step = 0;
        let kind = match candidates.len() {
            0 => NatKind::None,
            1 if server_count >= 2 => NatKind::Cone,
            1 if server_count == 0 => NatKind::Unknown,
            1 | 2 => NatKind::Random,
            _ => {
                candidates.sort_by_key(|candidate| candidate.port());
                step = candidates[1].port() - candidates[0].port();
                if candidates
                    .windows(2)
                    .all(|pair| pair[1].port() - pair[0].port() == step)
                {
                    NatKind::Linear
                } else {
                    step = 0;
                    NatKind::Random
                }
            }
        };
        Self {
            candidates,
            kind,
            step,
        }
    }
    fn last(&self) -> &LocalCandidate {
        self.candidates.last().expect("nonempty NAT group")
    }
    fn ips(&self) -> Vec<IpAddr> {
        self.candidates
            .iter()
            .map(|candidate| candidate.addr().ip())
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .collect()
    }
}

fn pair_score(local: &Group, remote: &Group) -> u32 {
    use NatKind::*;
    let cost = 100
        * (u32::from(local.candidates[0].network_cost())
            + u32::from(remote.candidates[0].network_cost()));
    cost + match (local.kind, remote.kind) {
        (Cone, Linear) | (Linear, Cone) => 10,
        (Cone, Random) | (Random, Cone) => 20,
        (Cone, Cone) => 30,
        (Linear, Linear) => 40,
        (Linear, Random) | (Random, Linear) => 50,
        (Random, Random) => 60,
        (None, _) | (_, None) => 70,
        _ => return 90,
    }
}

#[derive(Clone)]
struct Plan {
    base: Arc<LocalPort>,
    local_bind: Option<IpAddr>,
    remote: Group,
    local_kind: NatKind,
    controlling: bool,
}

#[derive(Default)]
pub(super) struct Coordinator {
    latest: StdMutex<Option<Arc<Allocation>>>,
    target: StdMutex<Option<Target>>,
    actor: StdMutex<Option<mpsc::UnboundedSender<actor::Command>>>,
    running: AtomicBool,
}

impl Coordinator {
    pub fn register(
        self: &Arc<Self>,
        params: &GatherCandidatesInternalParams,
        session: &Arc<AllocationSession>,
    ) {
        let allocation = Arc::new(Allocation {
            generation: session.generation,
            session: Arc::downgrade(session),
            agent: Arc::downgrade(&params.agent_internal),
            owner: Arc::downgrade(&params.owner),
            catalog: params.network_catalog.clone(),
            net: params.net.clone(),
            stun_servers: params
                .urls
                .iter()
                .filter(|url| url.scheme == SchemeType::Stun)
                .map(|url| (&url.host, url.port))
                .collect::<HashSet<_>>()
                .len(),
            first_response: AtomicBool::new(false),
        });
        *self.latest.lock().expect("punch allocation poisoned") = Some(allocation.clone());
        let weak = Arc::downgrade(self);
        params.owner.spawn(async move {
            let started = tokio::time::Instant::now();
            let Some(agent) = allocation.agent.upgrade() else {
                return;
            };
            let Some(credentials) = agent
                .credentials_for_generation(allocation.generation)
                .await
            else {
                return;
            };
            let staged = agent.staged_punch;
            let mut ready_at = started;
            if staged {
                let role_deadline = started + Duration::from_secs(15);
                while !agent.ice_role_assigned.load(Ordering::Acquire) {
                    if tokio::time::Instant::now() >= role_deadline
                        || !allocation.is_current(&agent)
                    {
                        return;
                    }
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
                ready_at = tokio::time::Instant::now();
            }
            drop(agent);
            let stages: &[u64] = if staged { &[1500, 5000] } else { &[5000] };
            for &stage_ms in stages {
                tokio::time::sleep_until(ready_at + Duration::from_millis(stage_ms)).await;
                let Some(coordinator) = weak.upgrade() else {
                    return;
                };
                if coordinator.analyze(&allocation, &credentials, stage_ms).await {
                    return;
                }
            }
        });
    }

    pub(super) fn note_response(&self, local: &dyn Candidate, remote: &dyn Candidate) {
        let latest = self.latest.lock().expect("punch allocation poisoned");
        let Some(allocation) = latest.as_ref() else {
            return;
        };
        if allocation.generation == local.generation()
            && !allocation.first_response.swap(true, Ordering::Relaxed)
        {
            log::info!("ICE first validated response generation={} local={} remote={}",
                allocation.generation, local.candidate_type(), remote.candidate_type());
        }
    }

    async fn analyze(
        self: &Arc<Self>,
        allocation: &Arc<Allocation>,
        snapshot: &crate::candidate::IceCredentials,
        stage_ms: u64,
    ) -> bool {
        let Some(agent) = allocation.agent.upgrade() else {
            return true;
        };
        let _serial = agent.controller_serial.lock().await;
        if !allocation.is_current(&agent) {
            return true;
        }
        {
            let current = agent.ufrag_pwd.lock().await;
            if current.local_ufrag != snapshot.username || current.local_pwd != snapshot.password {
                return true;
            }
        }
        // Native role starts as unspecified (20391E +524=2). Do not classify
        // a pre-start Agent as controlled merely because its bool is false.
        if !agent.ice_role_assigned.load(Ordering::Acquire) {
            return false;
        }
        let mut local = BTreeMap::<BaseAddress, Vec<LocalCandidate>>::new();
        let mut ports = BTreeMap::<BaseAddress, Arc<LocalPort>>::new();
        for port in agent.local_ports.lock().await.iter() {
            if !port.ready.load(Ordering::Acquire)
                || port.pruned.load(Ordering::Acquire)
                || port.closed.is_cancelled()
            {
                continue;
            }
            for candidate in port.aliases.lock().expect("port aliases poisoned").iter() {
                if candidate.candidate_type() == CandidateType::ServerReflexive
                    && candidate.network_type().is_udp()
                    && candidate.generation() == allocation.generation
                {
                    let key = BaseAddress::of(&**candidate);
                    local
                        .entry(key.clone())
                        .or_default()
                        .push(candidate.clone());
                    ports.insert(key, port.clone());
                }
            }
        }
        let mut remote = BTreeMap::<BaseAddress, Vec<LocalCandidate>>::new();
        for candidate in agent.remote_candidates.lock().await.values().flatten() {
            if candidate.candidate_type() == CandidateType::ServerReflexive
                && candidate.network_type().is_udp()
                && candidate.generation() == allocation.generation
            {
                remote
                    .entry(BaseAddress::of(&**candidate))
                    .or_default()
                    .push(candidate.clone());
            }
        }
        let local = local
            .into_iter()
            .map(|(key, values)| (key, Group::classify(values, allocation.stun_servers)))
            .collect::<Vec<_>>();
        let remote = remote
            .into_iter()
            .map(|(key, values)| (key, Group::classify(values, allocation.stun_servers)))
            .collect::<Vec<_>>();
        let controlling = agent.is_controlling.load(Ordering::Acquire);
        let mut choices = Vec::new();
        // 20E04E normalizes the controlling side to the outer loop, then uses
        // stable score ordering, so both peers agree on equal-cost groups.
        if controlling {
            for (key, l) in &local {
                for (_, r) in &remote {
                    choices.push((pair_score(l, r), key, l, r));
                }
            }
        } else {
            for (_, r) in &remote {
                for (key, l) in &local {
                    choices.push((pair_score(r, l), key, l, r));
                }
            }
        }
        choices.sort_by_key(|choice| choice.0);
        let Some((score, key, l, r)) = choices.first() else {
            log::info!(
                "UU NAT candidates pending stage_ms={stage_ms} local_groups={} remote_groups={}",
                local.len(), remote.len()
            );
            return false;
        };
        let direct = agent.agent_conn.get_selected_pair().is_some_and(|pair| {
            pair.local_candidate().candidate_type() != CandidateType::Relay
                && pair.remote.candidate_type() != CandidateType::Relay
        });
        log::info!(
            "UU NAT groups: stage_ms={stage_ms} local={:?}/{} remote={:?}/{} score={} direct={direct}",
            l.kind,
            l.candidates.len(),
            r.kind,
            r.candidates.len(),
            score
        );
        if direct || self.running.load(Ordering::Acquire) {
            return true;
        }
        if stage_ms < 5000 && r.candidates.len() < 2 && r.kind == NatKind::Random {
            return false;
        }
        let Some(base) = ports.get(*key).cloned() else {
            return false;
        };
        base.set_idle_timeout(Duration::from_millis(1_728_000_000)); // 20E9DC/113386
        *self.target.lock().expect("punch target poisoned") = Some(Target {
            base: base.clone(),
            hint: r.last().clone(),
        });
        let plan = Plan {
            base,
            local_bind: key.ip,
            remote: (**r).clone(),
            local_kind: l.kind,
            controlling,
        };
        let Some(owner) = allocation.owner.upgrade() else {
            return true;
        };
        let sender = {
            let mut actor = self.actor.lock().expect("punch actor poisoned");
            actor
                .get_or_insert_with(|| {
                    let (sender, receiver) = mpsc::unbounded_channel();
                    let coordinator = Arc::downgrade(self);
                    owner.spawn(async move {
                        actor::Actor::new(coordinator, receiver).run().await;
                    });
                    sender
                })
                .clone()
        };
        self.running.store(true, Ordering::Release);
        let _ = sender.send(actor::Command::Start(plan));
        log::info!("UU enhanced probe started stage_ms={stage_ms} generation={}", allocation.generation);
        true
    }

    pub fn stop_if_direct(&self, agent: &AgentInternal) {
        let direct = agent.agent_conn.get_selected_pair().is_some_and(|pair| {
            pair.local_candidate().candidate_type() != CandidateType::Relay
                && pair.remote.candidate_type() != CandidateType::Relay
        });
        if direct && self.running.swap(false, Ordering::AcqRel) {
            if let Some(actor) = self.actor.lock().expect("punch actor poisoned").as_ref() {
                let _ = actor.send(actor::Command::Direct);
            }
        }
    }

    pub fn clear(&self) {
        self.actor.lock().expect("punch actor poisoned").take();
        self.target.lock().expect("punch target poisoned").take();
        self.latest
            .lock()
            .expect("punch allocation poisoned")
            .take();
        self.running.store(false, Ordering::Release);
    }

    /// Caller holds controller_serial, just like Port's synchronous callback.
    pub async fn on_request(&self, agent: &AgentInternal, peer: SocketAddr) {
        let target = self.target.lock().expect("punch target poisoned").clone();
        if let Some(target) = target {
            Self::attach(agent, &target.base, &target.hint, peer).await;
        }
    }

    async fn attach(
        agent: &AgentInternal,
        port: &Arc<LocalPort>,
        hint: &LocalCandidate,
        peer: SocketAddr,
    ) {
        if port.closed.is_cancelled() || !port.ready.load(Ordering::Acquire) {
            return;
        }
        let mut predicted = remote_description_copy(&**hint);
        predicted.id = crate::rand::generate_cand_id();
        predicted.address = peer.ip().to_string();
        predicted.port = peer.port();
        if predicted.set_ip(&peer.ip()).is_err() {
            return;
        }
        // 209606 directly adds only this Connection; no remembered candidate,
        // candidate broadcast, or extra immediate-sort request.
        agent
            .add_pair(port.canonical.clone(), Arc::new(predicted))
            .await;
    }

    fn promote(self: &Arc<Self>, local_port: u16, peer: SocketAddr) {
        let Some(allocation) = self
            .latest
            .lock()
            .expect("punch allocation poisoned")
            .clone()
        else {
            return;
        };
        let Some(owner) = allocation.owner.upgrade() else {
            return;
        };
        let weak = Arc::downgrade(self);
        owner.spawn(async move {
            let Some(coordinator) = weak.upgrade() else {
                return;
            };
            // 21291A/2127F0 use the latest session and current template when
            // the network-thread callback runs, not the old probe's epoch.
            let Some(allocation) = coordinator
                .latest
                .lock()
                .expect("punch allocation poisoned")
                .clone()
            else {
                return;
            };
            let Some(target) = coordinator
                .target
                .lock()
                .expect("punch target poisoned")
                .clone()
            else {
                return;
            };
            let Some(session) = allocation.session.upgrade() else {
                return;
            };
            let key = target.base.canonical.network_key();
            if !session.has_punch_network(&key).await {
                return;
            }
            let Some(interface) = allocation.catalog.lock().await.network(&key) else {
                return;
            };
            let Some(agent) = allocation.agent.upgrade() else {
                return;
            };
            let Some(owner) = allocation.owner.upgrade() else {
                return;
            };
            let result = async {
                let raw = allocation
                    .net
                    .bind(SocketAddr::new(interface.ip, local_port))
                    .await?;
                let socket = SharedUdpSocket::new(raw)?;
                let transport: Arc<dyn Conn + Send + Sync> = socket.clone();
                owner.socket(&transport);
                let address = socket.local_addr()?;
                let candidate: LocalCandidate = Arc::new(
                    CandidateHostConfig {
                        base_config: CandidateBaseConfig {
                            network: "udp".into(),
                            address: address.ip().to_string(),
                            port: address.port(),
                            component: 1,
                            priority: uu_candidate_priority(
                                126,
                                interface.network_preference,
                                address.ip(),
                                0,
                            ),
                            conn: Some(transport),
                            network_key: key.clone(),
                            network_id: interface.network_id,
                            network_cost: Some(uu_network_cost(interface.adapter_type)),
                            adapter_type: interface.adapter_type,
                            generation: allocation.generation,
                            ..Default::default()
                        },
                        ..Default::default()
                    }
                    .new_candidate_host()?,
                );
                let port = agent
                    .register_local_port(candidate, false, CandidatePair::now_nanos())
                    .await?;
                session.attach_punch_port(&key, &port).await;
                {
                    let _serial = agent.controller_serial.lock().await;
                    if port.gathering.load(Ordering::Acquire) == PORT_GATHERING
                        && !port.closed.is_cancelled()
                    {
                        port.ready.store(true, Ordering::Release); // 98DB8: no KeepAliveUntilPruned, fan-out or SDP.
                        Self::attach(&agent, &port, &target.hint, peer).await;
                    }
                    port.complete(false);
                }
                socket.start_reader(
                    &agent,
                    &port,
                    Arc::new(turn::client::transaction::TransactionManager::new(
                        port.closed.child_token(),
                    )),
                )?;
                if port.ready.load(Ordering::Acquire) {
                    log::info!("UU punch promoted private UDP Port: {address} -> {peer}");
                } else {
                    log::debug!(
                        "UU punch Port was not activated after generation change: {address}"
                    );
                }
                Ok::<_, crate::Error>(())
            }
            .await;
            if let Err(error) = result {
                log::warn!("UU punch Port promotion failed: {error}");
            }
        });
    }
}

impl Allocation {
    fn is_current(&self, agent: &AgentInternal) -> bool {
        self.generation == agent.active_credential_generation.load(Ordering::Acquire)
            && !agent.agent_conn.done.load(Ordering::Acquire)
    }
}
