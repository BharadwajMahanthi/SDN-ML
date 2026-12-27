//! A host owns its stack, neighbour cache and Ethernet queues. No OS adapter.
use anyhow::{Result, ensure};
use std::collections::VecDeque;

use smoltcp::{
    iface::{Config, Interface, SocketSet},
    phy::{self, Device, DeviceCapabilities, Medium},
    time::Instant,
    wire::{EthernetAddress, IpAddress, IpCidr, Ipv4Address},
};

pub struct Host {
    pub interface: Interface,
    pub ip: IpAddress,
    pub sockets: SocketSet<'static>,
    pub port: Port,
}

impl Host {
    pub fn new(id: u8) -> Self {
        let mac = EthernetAddress([0x02, 0, 0, 0, 0, id]);
        let ip = IpAddress::Ipv4(Ipv4Address::new(10, 0, 0, id));
        let mut config = Config::new(mac.into());
        // Reproducible sequence numbers inside the isolated experiment.
        config.random_seed = id.into();
        let mut port = Port::default();
        let mut interface = Interface::new(config, &mut port, Instant::ZERO);
        interface.update_ip_addrs(|ips| ips.push(IpCidr::new(ip, 24)).unwrap());
        Self {
            interface,
            ip,
            sockets: SocketSet::new(vec![]),
            port,
        }
    }

    pub fn configure(&mut self, cidr: &str) -> Result<()> {
        let network = validated_cidr(cidr)?;
        self.ip = network.address();
        self.interface.update_ip_addrs(|ips| ips[0] = network);
        Ok(())
    }

    pub fn poll(&mut self, ms: i64) {
        if self.port.incoming.is_empty() && self.sockets.iter().next().is_none() {
            return;
        }
        self.interface
            .poll(Instant::from_millis(ms), &mut self.port, &mut self.sockets);
    }
}

#[derive(Default)]
pub struct Port {
    pub incoming: VecDeque<Vec<u8>>,
    pub outgoing: Vec<Vec<u8>>,
}

impl Device for Port {
    type RxToken<'a> = Received;
    type TxToken<'a> = Sender<'a>;

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ethernet;
        caps.max_transmission_unit = 1514; // 1500-byte IP MTU plus Ethernet header.
        caps
    }

    fn receive(&mut self, _: Instant) -> Option<(Received, Sender<'_>)> {
        Some((
            Received(self.incoming.pop_front()?),
            Sender(&mut self.outgoing),
        ))
    }

    fn transmit(&mut self, _: Instant) -> Option<Sender<'_>> {
        Some(Sender(&mut self.outgoing))
    }
}

pub struct Received(Vec<u8>);
impl phy::RxToken for Received {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(&self.0)
    }
}

pub struct Sender<'a>(&'a mut Vec<Vec<u8>>);
impl phy::TxToken for Sender<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let mut packet = vec![0; len];
        let result = f(&mut packet);
        self.0.push(packet);
        result
    }
}

pub fn validated_cidr(cidr: &str) -> Result<IpCidr> {
    let network: IpCidr = cidr
        .parse()
        .map_err(|_| anyhow::anyhow!("invalid IPv4 prefix"))?;
    let IpAddress::Ipv4(address) = network.address();
    let prefix = network.prefix_len();
    ensure!(
        !address.is_unspecified()
            && !address.is_multicast()
            && !address.is_broadcast()
            && !address.is_loopback()
            && prefix > 0,
        "expected a unicast IPv4 host"
    );
    if prefix < 31 {
        let host_mask = u32::MAX >> prefix;
        let part = u32::from(address) & host_mask;
        ensure!(
            part != 0 && part != host_mask,
            "network and broadcast addresses cannot be assigned"
        );
    }
    Ok(network)
}
