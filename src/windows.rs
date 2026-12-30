use std::{
	env, io,
	net::{IpAddr, Ipv4Addr},
};

use windows_sys::Win32::{
	Foundation::{ERROR_FILE_NOT_FOUND, ERROR_NOT_FOUND, ERROR_OBJECT_ALREADY_EXISTS, NO_ERROR},
	NetworkManagement::IpHelper::{
		CreateIpForwardEntry2, DeleteIpForwardEntry2, GetBestRoute, InitializeIpForwardEntry,
		IP_ADDRESS_PREFIX, MIB_IPFORWARDROW, MIB_IPFORWARD_ROW2, MIB_IPROUTE_TYPE_DIRECT,
	},
	Networking::WinSock::{
		AF_INET, IN_ADDR, IN_ADDR_0, MIB_IPPROTO_NETMGMT, SOCKADDR_IN, SOCKADDR_INET,
	},
};

mod elevation;
pub use elevation::elevate_if_needed;

pub(crate) fn wintun_path() -> io::Result<String> {
	let path = env::current_exe()?.with_file_name("wintun.dll");
	if !path.is_file() {
		let arch = if cfg!(target_arch = "aarch64") {
			"arm64"
		} else if cfg!(target_arch = "x86_64") {
			"amd64"
		} else {
			"x86"
		};
		return Err(io::Error::new(
			io::ErrorKind::NotFound,
			format!("Missing {}. Copy bin/{arch}/wintun.dll from the official Wintun ZIP at https://www.wintun.net/ beside this executable.", path.display()),
		));
	}
	path.into_os_string()
		.into_string()
		.map_err(|_| io::Error::other("Wintun DLL path is not valid Unicode"))
}

fn ipv4_socket(ip: Ipv4Addr) -> SOCKADDR_INET {
	SOCKADDR_INET {
		Ipv4: SOCKADDR_IN {
			sin_family: AF_INET,
			sin_addr: IN_ADDR {
				S_un: IN_ADDR_0 {
					S_addr: u32::from_ne_bytes(ip.octets()),
				},
			},
			..Default::default()
		},
	}
}

fn route(index: u32, prefix: Ipv4Addr, length: u8, next_hop: Ipv4Addr) -> MIB_IPFORWARD_ROW2 {
	let mut row = MIB_IPFORWARD_ROW2::default();
	// Initialize the lifetimes and other route metadata before filling in its key.
	unsafe { InitializeIpForwardEntry(&mut row) };
	row.InterfaceIndex = index;
	row.DestinationPrefix = IP_ADDRESS_PREFIX {
		Prefix: ipv4_socket(prefix),
		PrefixLength: length,
	};
	row.NextHop = ipv4_socket(next_hop);
	row.Metric = 0;
	row.Protocol = MIB_IPPROTO_NETMGMT;
	row
}

pub(crate) fn peer_route(peer: IpAddr) -> io::Result<Option<MIB_IPFORWARD_ROW2>> {
	let IpAddr::V4(peer) = peer.to_canonical() else {
		return Ok(None);
	};
	if peer.is_loopback() {
		return Ok(None);
	}

	let mut best = MIB_IPFORWARDROW::default();
	// The legacy IPv4 API selects the best route without having to specify an interface.
	let status = unsafe { GetBestRoute(u32::from_ne_bytes(peer.octets()), 0, &mut best) };
	if status != NO_ERROR {
		return Err(io::Error::other(format!(
			"Could not find the existing route to Wisp peer {peer}: {}",
			io::Error::from_raw_os_error(status as i32)
		)));
	}
	if best.dwForwardMask == u32::MAX {
		return Ok(None); // An existing host route already beats the split default routes.
	}
	let next_hop = if unsafe { best.Anonymous1.ForwardType } == MIB_IPROUTE_TYPE_DIRECT {
		Ipv4Addr::UNSPECIFIED
	} else {
		Ipv4Addr::from(best.dwForwardNextHop.to_ne_bytes())
	};
	Ok(Some(route(best.dwForwardIfIndex, peer, 32, next_hop)))
}

#[derive(Default)]
pub(crate) struct Routes(Vec<MIB_IPFORWARD_ROW2>);

impl Routes {
	pub(crate) fn install(index: u32, peer: Option<MIB_IPFORWARD_ROW2>) -> io::Result<Self> {
		let mut routes = Self::default();
		// Add the peer exception first so Wisp traffic keeps using the original interface.
		if let Some(row) = peer {
			routes.add(row, true)?;
		}
		for prefix in [Ipv4Addr::UNSPECIFIED, Ipv4Addr::new(128, 0, 0, 0)] {
			routes.add(route(index, prefix, 1, Ipv4Addr::UNSPECIFIED), false)?;
		}
		Ok(routes)
	}

	fn add(&mut self, row: MIB_IPFORWARD_ROW2, allow_existing: bool) -> io::Result<()> {
		match unsafe { CreateIpForwardEntry2(&row) } {
			NO_ERROR => self.0.push(row),
			ERROR_OBJECT_ALREADY_EXISTS if allow_existing => (),
			code => {
				return Err(io::Error::other(format!(
					"Could not add a Windows route: {}",
					io::Error::from_raw_os_error(code as i32)
				)))
			}
		}
		Ok(())
	}
}

impl Drop for Routes {
	fn drop(&mut self) {
		for row in self.0.iter().rev() {
			let status = unsafe { DeleteIpForwardEntry2(row) };
			if !matches!(status, NO_ERROR | ERROR_NOT_FOUND | ERROR_FILE_NOT_FOUND) {
				log::warn!(
					"Could not remove a Windows route: {}",
					io::Error::from_raw_os_error(status as i32)
				);
			}
		}
	}
}
