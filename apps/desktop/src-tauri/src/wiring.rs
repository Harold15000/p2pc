// SPDX-License-Identifier: Apache-2.0

//! How the app's parts get their hub and their node: one client over the app's device connection (`p2pc/device/1`,
//! §6.3), shared by first run, the controls, the template delivery and the uninstaller, and one node over `p2pc-wsl`
//! for the controls and the status poll. The window's transport ([`crate::bridge`]) runs over the same connection.
//!
//! The connection needs the device key (`%LOCALAPPDATA%\P2PC\device.key`, DPAPI-protected, §5) and the hub's
//! address (`setup.json`). A PC without them, a build for another OS, or a connection whose runtime cannot start
//! gets a client that answers `not_available`: nothing in the app then claims to have reached a hub.
//!
//! The Tauri glue (feature `app`) only calls these: what it installs is built, and type-checked, here.

use std::sync::Arc;

use p2pc_wsl::Layout;
use p2pc_wsl::runner::{SystemRunner, ThreadPause};

use crate::device::link::LinkOptions;
use crate::device::{DeviceLink, HubClient, HubTransport, NoTransport, StoredSource};
use crate::keystore::{DEVICE_KEY_FILE, DeviceKeyStore, FileKeyStore, Protector};
use crate::node::control::{HubSide, WslNode};
use crate::setup::hub::{HubApi, HubError};
use crate::setup::record::RecordFile;
use crate::update::templates::HubTemplates;

/// The app's client of its hub.
pub type AppHub = HubClient<Arc<dyn HubTransport>, ThreadPause>;

/// This PC's node: the controls of §8.4, and what the status poll reads.
pub type AppNode = WslNode<SystemRunner, ThreadPause>;

/// The app's client of its hub, for the P2PC folder at `layout` (`None` where there is none).
pub fn hub_client(layout: Option<&Layout>) -> Arc<AppHub> {
    hub_client_over(device_link(layout))
}

/// The app's client of its hub over `link`, the connection that the window's transport (`bridge`) shares; without
/// one, a client that answers `not_available`.
pub fn hub_client_over(link: Option<Arc<DeviceLink>>) -> Arc<AppHub> {
    Arc::new(HubClient::new(transport_over(link), ThreadPause))
}

/// The app's device connection for the P2PC folder at `layout`, with the DPAPI-protected key (§5).
#[cfg(windows)]
pub fn device_link(layout: Option<&Layout>) -> Option<Arc<DeviceLink>> {
    layout.and_then(|layout| protected_link(layout, crate::keystore::Dpapi))
}

/// No device key store on this OS: no connection.
#[cfg(not(windows))]
pub fn device_link(_: Option<&Layout>) -> Option<Arc<DeviceLink>> {
    None
}

/// The client as first run takes it.
pub fn first_run_hub(hub: &Arc<AppHub>) -> Arc<dyn HubApi> {
    hub.clone()
}

/// This PC's node, over the real `wsl.exe`, `schtasks.exe` and PowerShell. Its hub side is the app's client: "Stop
/// sharing this PC" cancels this node's jobs through it, and a stop of the node closes its connection.
pub fn node(layout: Option<Layout>, hub: &Arc<AppHub>) -> Arc<AppNode> {
    let hub_side: Arc<dyn HubSide> = hub.clone();
    Arc::new(WslNode::new(SystemRunner, ThreadPause, layout, hub_side))
}

/// The hub requests' side of a device connection; without one, a transport that answers `not_available`.
fn transport_over(link: Option<Arc<DeviceLink>>) -> Arc<dyn HubTransport> {
    match link {
        Some(link) => link,
        None => Arc::new(NoTransport),
    }
}

/// The device connection for the P2PC folder at `layout`, with the device key in its `device.key`, protected by
/// `protector` (DPAPI on Windows).
pub fn protected_link<P>(layout: &Layout, protector: P) -> Option<Arc<DeviceLink>>
where
    P: Protector + Send + Sync + 'static,
{
    stored_link(
        layout,
        FileKeyStore::new(layout.root().join(DEVICE_KEY_FILE), protector),
    )
}

/// The device connection for the P2PC folder at `layout`, with the device key in `store`. Nothing is read, bound or
/// dialled before the first request. `None` when the connection's runtime cannot start: the app then works without a
/// hub connection, and says so.
pub fn stored_link<S>(layout: &Layout, store: S) -> Option<Arc<DeviceLink>>
where
    S: DeviceKeyStore + Send + Sync + 'static,
{
    let source = StoredSource::new(RecordFile::in_dir(layout.root()), store);
    DeviceLink::new(Box::new(source), LinkOptions::default())
        .ok()
        .map(Arc::new)
}

/// The hub requests' side of [`protected_link`].
pub fn protected_transport<P>(layout: &Layout, protector: P) -> Arc<dyn HubTransport>
where
    P: Protector + Send + Sync + 'static,
{
    transport_over(protected_link(layout, protector))
}

/// The hub requests' side of [`stored_link`].
pub fn link_transport<S>(layout: &Layout, store: S) -> Arc<dyn HubTransport>
where
    S: DeviceKeyStore + Send + Sync + 'static,
{
    transport_over(stored_link(layout, store))
}

/// What the hub serves, for the template bundle's delivery (§14.1): the version of `GET /v1/templates`, "none
/// served", or "the hub did not say" when it could not be asked.
pub fn hub_templates(served: Result<Option<u64>, HubError>) -> HubTemplates {
    match served {
        Ok(Some(version)) => HubTemplates::Serving(version),
        Ok(None) => HubTemplates::NoneServed,
        Err(_) => HubTemplates::Unknown,
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU32, Ordering};

    use std::sync::Mutex;

    use p2pc_wsl::runner::Pause;

    use super::*;
    use crate::core::{Core, NodeControl};
    use crate::device::{HubRequest, Method};
    use crate::keystore::{DeviceKey, KeyError, ProtectError};
    use crate::node::monitor::{Monitor, Probe};
    use crate::setup::record::{HubRecord, SetupRecord};
    use crate::state::Machine;
    use crate::uninstall::HubNodes;

    /// A key store without a key, which counts how often it is asked.
    #[derive(Clone, Default)]
    struct EmptyStore(Arc<AtomicU32>);

    impl DeviceKeyStore for EmptyStore {
        fn load(&self) -> Result<Option<DeviceKey>, KeyError> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Ok(None)
        }

        fn store_new(&self, _: &DeviceKey) -> Result<(), KeyError> {
            Err(KeyError::AlreadyExists)
        }
    }

    /// A protector that seals a key and then cannot open it again (the file of another Windows user), and counts
    /// how often it is asked to.
    #[derive(Clone, Default)]
    struct Locked(Arc<AtomicU32>);

    impl Protector for Locked {
        fn protect(&self, plain: &[u8]) -> Result<Vec<u8>, ProtectError> {
            Ok(plain.iter().rev().copied().collect())
        }

        fn unprotect(&self, _: &[u8]) -> Result<zeroize::Zeroizing<Vec<u8>>, ProtectError> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Err(ProtectError::Os(5))
        }
    }

    /// `setup.json` with a hub at an address nothing listens on.
    fn record_a_hub(layout: &Layout) {
        let hub = p2pc_device::DeviceKey::from_bytes(&[9; 32]).node_id();
        let address = p2pc_proto::auth::ServerAddress::new(hub.to_string(), Vec::new())
            .encode()
            .expect("an address");
        RecordFile::in_dir(layout.root())
            .save(&SetupRecord {
                hub: Some(HubRecord {
                    server_address: Some(address),
                    ..HubRecord::default()
                }),
                ..SetupRecord::default()
            })
            .expect("saved");
    }

    fn probe() -> HubRequest {
        HubRequest {
            method: Method::Get,
            path: "/v1/templates".to_owned(),
            body: None,
            timeout: std::time::Duration::from_millis(300),
            limit: 1024,
        }
    }

    #[test]
    fn a_pc_without_a_p2pc_folder_has_no_hub_to_talk_to() {
        let hub = hub_client(None);
        assert_eq!(hub.served_bundle(), Err(HubError::NotAvailable));
        assert_eq!(hub.set_hub_name("My cloud"), Err(HubError::NotAvailable));
        // Nothing to close, and closing is safe.
        hub.close();
    }

    #[test]
    fn the_one_client_serves_first_run_the_controls_and_the_uninstaller() {
        let hub = hub_client(None);
        // First run's hub API.
        let api = first_run_hub(&hub);
        assert_eq!(api.devices().map(|d| d.len()), Err(HubError::NotAvailable));
        // The uninstaller's step 1 (§8.7).
        let nodes: &dyn HubNodes = hub.as_ref();
        assert!(nodes.node_ids().is_err());
        // The controls' hub side.
        let side: Arc<dyn HubSide> = hub.clone();
        assert_eq!(side.cancel_jobs_on("node_1"), Err(HubError::NotAvailable));
    }

    #[test]
    fn the_window_s_transport_and_the_hub_client_share_one_connection() {
        // No P2PC folder: no connection, and a client that answers `not_available`.
        assert!(device_link(None).is_none());
        assert_eq!(hub_client_over(None).served_bundle(), Err(HubError::NotAvailable));

        let dir = tempfile::tempdir().expect("a temp dir");
        let layout = Layout::new(dir.path());
        std::fs::create_dir_all(layout.root()).expect("the P2PC dir");
        let link = stored_link(&layout, EmptyStore::default()).expect("the connection's runtime");
        let hub = hub_client_over(Some(Arc::clone(&link)));
        // The client holds this connection, not a second one: the window's transport gets the other handle.
        assert_eq!(Arc::strong_count(&link), 2);
        let _bridge = crate::bridge::Bridge::new(Some(Arc::clone(&link)));
        assert_eq!(Arc::strong_count(&link), 3);
        hub.close();
    }

    #[test]
    fn the_app_s_node_is_what_the_controls_run_on_and_the_poll_reads() {
        fn installed<T: NodeControl + Probe + Send + Sync + 'static>(_: &Arc<T>) {}
        let hub = hub_client(None);
        let node = node(None, &hub);
        installed(&node);
        // During first run the poll looks at nothing, so no program runs here.
        let core = Mutex::new(Core::new(Machine::new()));
        let mut monitor = Monitor::new(None);
        assert!(!monitor.tick(&core, node.as_ref(), ThreadPause.now()));
        assert!(!core.lock().expect("lock").busy());
    }

    #[test]
    fn the_link_takes_the_hub_from_setup_json_and_the_key_from_the_store() {
        let dir = tempfile::tempdir().expect("a temp dir");
        let layout = Layout::new(dir.path());
        std::fs::create_dir_all(layout.root()).expect("the P2PC dir");
        let store = EmptyStore::default();
        let transport = link_transport(&layout, store.clone());
        // First run has not made a cloud: no hub is named, so the key is not even asked for.
        assert_eq!(transport.send(&probe()).map(|a| a.status), Err(HubError::NotAvailable));
        assert_eq!(store.0.load(Ordering::SeqCst), 0);

        // A cloud exists: the next request reads the hub's address from the record, then asks for the key. There is
        // none, so nothing is bound or dialled, and no key is made up.
        record_a_hub(&layout);
        assert_eq!(transport.send(&probe()).map(|a| a.status), Err(HubError::NotAvailable));
        assert_eq!(store.0.load(Ordering::SeqCst), 1);
        transport.close();
    }

    #[test]
    fn the_device_key_is_the_protected_file_of_the_p2pc_folder_and_is_never_replaced() {
        let dir = tempfile::tempdir().expect("a temp dir");
        let layout = Layout::new(dir.path());
        std::fs::create_dir_all(layout.root()).expect("the P2PC dir");
        record_a_hub(&layout);
        // First run stored the key; this user's protector cannot open it (the file was copied from another user).
        let key_file = layout.root().join(DEVICE_KEY_FILE);
        let locked = Locked::default();
        FileKeyStore::new(&key_file, locked.clone())
            .store_new(&DeviceKey::from_bytes([7; 32]))
            .expect("stored");
        let before = std::fs::read(&key_file).expect("the key file");

        let transport = protected_transport(&layout, locked.clone());
        // The key is read from `device.key` through the protector. It cannot be read: the hub is not available, and
        // the file is left as it is (a key that cannot be read is never a reason to make a new one).
        assert_eq!(transport.send(&probe()).map(|a| a.status), Err(HubError::NotAvailable));
        assert_eq!(locked.0.load(Ordering::SeqCst), 1);
        assert_eq!(std::fs::read(&key_file).expect("the key file"), before);
        transport.close();
    }

    #[test]
    fn what_the_hub_serves_decides_the_template_delivery() {
        assert_eq!(hub_templates(Ok(Some(7))), HubTemplates::Serving(7));
        assert_eq!(hub_templates(Ok(None)), HubTemplates::NoneServed);
        // A hub that could not be asked did not say: the delivery then leaves its templates alone (§14.1).
        for error in [
            HubError::NotAvailable,
            HubError::Unreachable,
            HubError::Refused(500),
            HubError::NotPaired,
            HubError::BadAnswer,
        ] {
            assert_eq!(hub_templates(Err(error)), HubTemplates::Unknown, "{error:?}");
        }
    }
}
