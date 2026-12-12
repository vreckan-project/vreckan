//! Copyright (c) 2026 Antitux Networks LLC. SPDX-License-Identifier: MPL-2.0
//! Tier 5: real Docker integration tests.
//!
//! Ports `tests/test_docker_launch`. Every other tier uses the
//! `fake_provider` test hook so the suite stays hermetic and fast. This tier
//! does the opposite: it lets the *real* provider launch and stop actual
//! containers on the local Docker daemon, exercising the full
//! launch -> ready -> stop lifecycle over the compose network (the same bridge
//! network the API container sits on, so the API can reach the launched
//! container's IP directly).
//!
//! The probe app is backed by `python:3.12-slim` running a catch-all HTTP
//! server, so both the launch readiness probe (SUBFOLDER path + Basic auth)
//! and the session status endpoint (root path, no auth) get a 200. The app
//! declares no GPU support, so no device passthrough is attempted and the
//! tests run on any host.
//!
//! These tests are skipped (not failed) when no Docker daemon is reachable,
//! so the suite remains runnable on machines without Docker.

mod common;

use common::{build_state, SecureClient, TempDir};
use http::StatusCode;
use serde_json::json;
use std::sync::{Arc, Mutex};
use vreckan_catalog::catalog;
use vreckan_core::shared::InstalledApp;

const APP_ID: &str = "app-docker-probe";

/// Catch-all HTTP server: 200 for any path/method, silent. Satisfies both the
/// launch readiness probe and the session status endpoint.
const CATCH_ALL: &str = r#"from http.server import BaseHTTPRequestHandler, HTTPServer
class H(BaseHTTPRequestHandler):
    def _ok(self):
        self.send_response(200)
        self.send_header('Content-Type', 'text/plain')
        self.end_headers()
        self.wfile.write(b'ok')
    do_GET = do_POST = do_PUT = do_DELETE = _ok
    def log_message(self, *a): pass
HTTPServer(('0.0.0.0', 8080), H).serve_forever()
"#;

/// Is a Docker daemon reachable? Mirrors the module-level
/// `_DOCKER_AVAILABLE = bool(docker.from_env().ping())`.
async fn docker_available() -> bool {
    match bollard::Docker::connect_with_local_defaults() {
        Ok(c) => c.ping().await.is_ok(),
        Err(_) => false,
    }
}

/// Register a no-GPU probe app backed by `python:3.12-slim`. Mirrors
/// `_seed_probe_app`.
async fn seed_probe_app(sc: &SecureClient) -> String {
    let app: InstalledApp = serde_json::from_value(json!({
        "id": APP_ID,
        "name": "Docker Probe",
        "logo": "x",
        "url": "x",
        "source": "Test Store",
        "source_app_id": APP_ID,
        "provider": "docker",
        // home_directories=false -> cleanroom/ephemeral: no home-dir dependency
        "home_directories": false,
        "users": ["*"],
        "groups": [],
        "app_template": "Default",
        "provider_config": {
            "image": "python:3.12-slim",
            "port": 8080,
            "nvidia_support": false,
            "dri3_support": false,
            "type": "docker",
            "url_support": false,
            "open_support": false,
            "extensions": [],
            "docker_overrides": { "command": ["python", "-c", CATCH_ALL] },
        },
    }))
    .unwrap();
    let id = app.id.clone();
    sc.state.installed_apps.write().await.insert(id.clone(), app);
    id
}

/// Safety net: stop+remove any container a test launched but didn't stop.
/// Mirrors `_force_cleanup`. A failed launch (504) already self-cleans inside
/// the provider, so this only matters when a test fails *after* a successful
/// launch.
async fn force_cleanup(client: &bollard::Docker, instance_ids: &[String]) {
    for cid in instance_ids {
        if cid.is_empty() {
            continue;
        }
        if let Ok(ci) = client.inspect_container(cid, None).await {
            let running = ci
                .state
                .as_ref()
                .and_then(|s| s.running)
                .unwrap_or(false);
            if running {
                let _ = client
                    .stop_container(
                        cid,
                        Some(bollard::query_parameters::StopContainerOptions {
                            signal: None,
                            t: Some(2),
                        }),
                    )
                    .await;
            }
            let _ = client.remove_container(cid, None).await;
        }
    }
}

/// Restore the real Docker client for the duration of a test. In the Rust
/// port the real provider is used by default (no fake is installed), so this
/// only needs to re-run the self-container inspection now that the real
/// client is reachable, so launched containers land on the same network as
/// the test container (and are therefore reachable by the readiness probe).
/// Mirrors the `real_docker` fixture.
async fn real_docker(sc: &SecureClient) {
    catalog::inspect_self_container(&sc.state).await;
}

/// Launch a real container, confirm it is running + ready, then stop it.
#[tokio::test]
async fn test_launch_stop_lifecycle() {
    if !docker_available().await {
        eprintln!("skipping: Docker daemon not reachable");
        return;
    }
    let _root = TempDir::new();
    let mut sc = SecureClient::new(build_state(_root.path()).await);
    let resp = sc.login("admin", "admin1234").await;
    assert_eq!(resp.status, StatusCode::OK, "login failed: {:?}", resp.body);
    sc.handshake().await;
    let app_id = seed_probe_app(&sc).await;
    real_docker(&sc).await;

    let client = bollard::Docker::connect_with_local_defaults().unwrap();
    let launched: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let launched2 = launched.clone();
    let result: Result<(), String> = async {
        let (status, body) = sc
            .call("POST", "/api/launch/simple", Some(&json!({ "application_id": app_id })))
            .await;
        assert_eq!(status, StatusCode::OK, "{:?}", body);
        let body = body.unwrap();
        let session_id = body["session_id"].as_str().unwrap().to_string();
        assert!(body["session_url"]
            .as_str()
            .unwrap()
            .starts_with(&format!("/api/apps/session/{session_id}/")));

        // The session is recorded in the in-memory DB.
        let session = sc.state.sessions.read().await.get(&session_id).cloned().unwrap();
        assert_eq!(session["username"], "admin");
        assert_eq!(session["provider_app_id"], app_id);
        let instance_id = session["instance_id"].as_str().unwrap().to_string();
        launched2.lock().unwrap().push(instance_id.clone());

        // A real container is running on the daemon.
        let container = client.inspect_container(&instance_id, None).await.unwrap();
        assert!(container
            .state
            .as_ref()
            .and_then(|s| s.running)
            .unwrap_or(false));

        // The env layering reached the real container.
        let env = container
            .config
            .as_ref()
            .and_then(|c| c.env.as_ref())
            .cloned()
            .unwrap_or_default();
        assert!(env
            .iter()
            .any(|e| e.starts_with(&format!("SUBFOLDER=/api/apps/session/{session_id}/"))));

        // ANT-654: the launch response returns before the app is confirmed
        // ready, so poll the status endpoint until the background readiness
        // task flips the session to ready.
        let status_body = loop {
            let (s, b) = sc
                .call("GET", &format!("/api/sessions/{session_id}/status"), None)
                .await;
            assert_eq!(s, StatusCode::OK);
            let b = b.unwrap();
            if b["ready"] == true {
                break b;
            }
            assert!(
                b["launch_failed"] != true,
                "background start failed: {:?}",
                b
            );
            tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        };
        assert_eq!(status_body["ready"], true);

        // Stop: 204 and the session is gone from the live list immediately.
        // F4-followup (ANT-471): the client sends an E2EE-encrypted empty body
        // (`body: {}` in secureFetch); the stop route's gate requires it.
        let (status3, _) = sc
            .call("DELETE", &format!("/api/sessions/{session_id}"), Some(&json!({})))
            .await;
        assert_eq!(status3, StatusCode::NO_CONTENT);
        assert!(!sc.state.sessions.read().await.contains_key(&session_id));
        // ANT-654: container teardown (stop + remove) runs in the background,
        // so poll until the daemon has removed it.
        for _ in 0..60 {
            if client.inspect_container(&instance_id, None).await.is_err() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        }
        assert!(client.inspect_container(&instance_id, None).await.is_err());
        Ok(())
    }.await;
    let ids = launched.lock().unwrap().clone();
    if let Err(e) = result {
        force_cleanup(&client, &ids).await;
        panic!("{e}");
    }
    force_cleanup(&client, &ids).await;
}

/// A no-GPU app must launch without any /dev device passthrough.
#[tokio::test]
async fn test_no_gpu_app_gets_no_device_passthrough() {
    if !docker_available().await {
        eprintln!("skipping: Docker daemon not reachable");
        return;
    }
    let _root = TempDir::new();
    let mut sc = SecureClient::new(build_state(_root.path()).await);
    let resp = sc.login("admin", "admin1234").await;
    assert_eq!(resp.status, StatusCode::OK, "login failed: {:?}", resp.body);
    sc.handshake().await;
    let app_id = seed_probe_app(&sc).await;
    real_docker(&sc).await;

    let client = bollard::Docker::connect_with_local_defaults().unwrap();
    let launched: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let launched2 = launched.clone();
    let result: Result<(), String> = async {
        let (status, body) = sc
            .call("POST", "/api/launch/simple", Some(&json!({ "application_id": app_id })))
            .await;
        assert_eq!(status, StatusCode::OK, "{:?}", body);
        let session_id = body.unwrap()["session_id"].as_str().unwrap().to_string();
        let instance_id = sc
            .state
            .sessions
            .read()
            .await
            .get(&session_id)
            .cloned()
            .unwrap()["instance_id"]
            .as_str()
            .unwrap()
            .to_string();
        launched2.lock().unwrap().push(instance_id.clone());

        let container = client.inspect_container(&instance_id, None).await.unwrap();
        let devices = container
            .host_config
            .as_ref()
            .and_then(|h| h.devices.as_ref())
            .cloned()
            .unwrap_or_default();
        assert!(devices.is_empty(), "unexpected device passthrough: {devices:?}");
        let env = container
            .config
            .as_ref()
            .and_then(|c| c.env.as_ref())
            .cloned()
            .unwrap_or_default();
        assert!(!env.iter().any(|e| e.starts_with("DRI_NODE=")));
        Ok(())
    }.await;
    let ids = launched.lock().unwrap().clone();
    if let Err(e) = result {
        force_cleanup(&client, &ids).await;
        panic!("{e}");
    }
    force_cleanup(&client, &ids).await;
}

/// Ephemeral (cleanroom) session containers must carry the `no` restart
/// policy (not the legacy `unless-stopped`, which made a leaked container
/// immortal across daemon restarts) and must be removed when the session is
/// stopped (ANT-378, criterion 1).
#[tokio::test]
async fn test_ephemeral_session_container_policy_and_stop_removal() {
    if !docker_available().await {
        eprintln!("skipping: Docker daemon not reachable");
        return;
    }
    let _root = TempDir::new();
    let mut sc = SecureClient::new(build_state(_root.path()).await);
    let resp = sc.login("admin", "admin1234").await;
    assert_eq!(resp.status, StatusCode::OK, "login failed: {:?}", resp.body);
    sc.handshake().await;
    let app_id = seed_probe_app(&sc).await;
    real_docker(&sc).await;

    let client = bollard::Docker::connect_with_local_defaults().unwrap();
    let launched: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let launched2 = launched.clone();
    let result: Result<(), String> = async {
        let (status, body) = sc
            .call("POST", "/api/launch/simple", Some(&json!({ "application_id": app_id })))
            .await;
        assert_eq!(status, StatusCode::OK, "{:?}", body);
        let session_id = body.unwrap()["session_id"].as_str().unwrap().to_string();
        let session = sc.state.sessions.read().await.get(&session_id).cloned().unwrap();
        // The probe app is cleanroom (home_directories=false) -> ephemeral.
        assert_eq!(session["ephemeral"], true, "cleanroom launch must be marked ephemeral");
        let instance_id = session["instance_id"].as_str().unwrap().to_string();
        launched2.lock().unwrap().push(instance_id.clone());

        // docker inspect -> RestartPolicy.Name must be "no".
        let container = client.inspect_container(&instance_id, None).await.unwrap();
        let policy = container
            .host_config
            .as_ref()
            .and_then(|h| h.restart_policy.as_ref())
            .and_then(|r| r.name.as_ref().map(|n| n.to_string()))
            .unwrap_or_else(|| "<missing>".to_string());
        assert_eq!(policy, "no", "ephemeral session container must use restart policy 'no'");

        // Session stop must remove the container (docker ps -a shows no
        // leftover). F4-followup (ANT-471): the stop route's gate requires the
        // client's E2EE-encrypted empty body.
        let (status2, _) = sc
            .call("DELETE", &format!("/api/sessions/{session_id}"), Some(&json!({})))
            .await;
        assert_eq!(status2, StatusCode::NO_CONTENT);
        // ANT-654: container teardown (stop + remove) runs in the background,
        // so poll until the daemon has removed it.
        for _ in 0..60 {
            if client.inspect_container(&instance_id, None).await.is_err() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        }
        assert!(
            client.inspect_container(&instance_id, None).await.is_err(),
            "ephemeral container must be removed on session stop"
        );
        Ok(())
    }.await;
    let ids = launched.lock().unwrap().clone();
    if let Err(e) = result {
        force_cleanup(&client, &ids).await;
        panic!("{e}");
    }
    force_cleanup(&client, &ids).await;
}

/// `reap_ephemeral_sessions` (the graceful-shutdown hook and the startup
/// sweep) stops + removes ephemeral session containers but keeps the session
/// rows, so a user can recreate the session from its persisted launch kwargs
/// (ANT-378, criterion 2).
#[tokio::test]
async fn test_reap_ephemeral_sessions_stops_containers_and_keeps_rows() {
    if !docker_available().await {
        eprintln!("skipping: Docker daemon not reachable");
        return;
    }
    let _root = TempDir::new();
    let mut sc = SecureClient::new(build_state(_root.path()).await);
    let resp = sc.login("admin", "admin1234").await;
    assert_eq!(resp.status, StatusCode::OK, "login failed: {:?}", resp.body);
    sc.handshake().await;
    let app_id = seed_probe_app(&sc).await;
    real_docker(&sc).await;

    let client = bollard::Docker::connect_with_local_defaults().unwrap();
    let launched: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let launched2 = launched.clone();
    let result: Result<(), String> = async {
        let (status, body) = sc
            .call("POST", "/api/launch/simple", Some(&json!({ "application_id": app_id })))
            .await;
        assert_eq!(status, StatusCode::OK, "{:?}", body);
        let session_id = body.unwrap()["session_id"].as_str().unwrap().to_string();
        let instance_id = sc
            .state
            .sessions
            .read()
            .await
            .get(&session_id)
            .cloned()
            .unwrap()["instance_id"]
            .as_str()
            .unwrap()
            .to_string();
        launched2.lock().unwrap().push(instance_id.clone());

        // Simulate the graceful-shutdown hook.
        vreckan_catalog::catalog::reap_ephemeral_sessions(&sc.state).await;
        assert!(
            client.inspect_container(&instance_id, None).await.is_err(),
            "reap must remove the ephemeral container"
        );
        assert!(
            sc.state.sessions.read().await.contains_key(&session_id),
            "reap keeps the session row so it can be recreated"
        );
        Ok(())
    }.await;
    let ids = launched.lock().unwrap().clone();
    if let Err(e) = result {
        force_cleanup(&client, &ids).await;
        panic!("{e}");
    }
    force_cleanup(&client, &ids).await;
}

/// ANT-1728: an ephemeral (cleanroom) session must leave no host-data-root
/// residue after stop. The nested shared-files bind destination
/// (`{container_config}/Desktop/files`) used to be auto-created root:root by
/// the container runtime *inside* the ephemeral home bind, so the
/// unprivileged server could not remove it on stop and
/// `vreckan_ephemeral/<uuid>/Desktop/files` survived every session. The fix
/// pre-creates the skeleton server-side before launch; this test verifies
/// both halves: the skeleton exists while the session runs, and the whole
/// staging tree (home + shared) is reclaimed after stop.
#[tokio::test]
async fn test_ephemeral_stop_leaves_no_host_residue() {
    if !docker_available().await {
        eprintln!("skipping: Docker daemon not reachable");
        return;
    }
    let _root = TempDir::new();
    let mut sc = SecureClient::new(build_state(_root.path()).await);
    let resp = sc.login("admin", "admin1234").await;
    assert_eq!(resp.status, StatusCode::OK, "login failed: {:?}", resp.body);
    sc.handshake().await;
    let app_id = seed_probe_app(&sc).await;
    real_docker(&sc).await;

    let client = bollard::Docker::connect_with_local_defaults().unwrap();
    let launched: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let launched2 = launched.clone();
    let result: Result<(), String> = async {
        let (status, body) = sc
            .call("POST", "/api/launch/simple", Some(&json!({ "application_id": app_id })))
            .await;
        assert_eq!(status, StatusCode::OK, "{:?}", body);
        let session_id = body.unwrap()["session_id"].as_str().unwrap().to_string();
        let session = sc.state.sessions.read().await.get(&session_id).cloned().unwrap();
        // The probe app is cleanroom (home_directories=false) -> ephemeral.
        assert_eq!(session["ephemeral"], true, "cleanroom launch must be marked ephemeral");
        let instance_id = session["instance_id"].as_str().unwrap().to_string();
        launched2.lock().unwrap().push(instance_id.clone());
        let hmp = session["host_mount_path"].as_str().unwrap().to_string();
        let sfp = session["shared_files_path"].as_str().unwrap().to_string();

        // The nested bind destination must be pre-created server-side
        // (server-owned) before the container starts — that is what keeps
        // the runtime from auto-creating it root:root inside the home bind.
        let skeleton = std::path::Path::new(&hmp).join("Desktop").join("files");
        assert!(
            skeleton.is_dir(),
            "ephemeral home must carry a pre-created Desktop/files skeleton: {}",
            skeleton.display()
        );

        let (status2, _) = sc
            .call("DELETE", &format!("/api/sessions/{session_id}"), Some(&json!({})))
            .await;
        assert_eq!(status2, StatusCode::NO_CONTENT);
        // ANT-654: container teardown + ephemeral directory cleanup run in
        // the background, so poll until both are done.
        for _ in 0..60 {
            let container_gone = client.inspect_container(&instance_id, None).await.is_err();
            let storage_gone =
                !std::path::Path::new(&hmp).exists() && !std::path::Path::new(&sfp).exists();
            if container_gone && storage_gone {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        }
        assert!(
            client.inspect_container(&instance_id, None).await.is_err(),
            "ephemeral container must be removed on session stop"
        );
        assert!(
            !std::path::Path::new(&hmp).exists(),
            "session stop must reclaim the whole ephemeral home tree, but {} still exists (ANT-1728 residue)",
            hmp
        );
        assert!(
            !std::path::Path::new(&sfp).exists(),
            "session stop must reclaim the ephemeral shared-files directory, but {} still exists",
            sfp
        );
        Ok(())
    }.await;
    let ids = launched.lock().unwrap().clone();
    if let Err(e) = result {
        force_cleanup(&client, &ids).await;
        panic!("{e}");
    }
    force_cleanup(&client, &ids).await;
}
