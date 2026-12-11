//! Copyright (c) 2026 Antitux Networks LLC. SPDX-License-Identifier: MPL-2.0
//! The application catalog: installed-app models, load/save, GPU detection,
//! per-app access control, and the launch + session routes.
//!
//! Ports the catalog/launch portions of `server/api` (`INSTALLED_APPS`,
//! `APP_STORES`, `APP_TEMPLATES`, `TEMPLATE_SCHEMA`, `AVAILABLE_GPUS`,
//! `_launch_common`, `_stop_session`, `_user_can_access_app`, ...) and the thin
//! HTTP endpoints in `server/routers/encrypted` and `server/routers/session`.
//! The Docker-API layer lives in `docker_provider.rs`.

use std::collections::HashMap;

use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use base64::Engine;
use bollard::Docker;
use sea_orm::{ActiveValue, EntityTrait, TransactionTrait};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tracing::{debug, error, info, warn};

use crate::docker_provider::{DockerProvider, LaunchResult, VolumeSpec};
use vreckan_auth::auth;
// Re-exported from core after the ANT-812 split: these helpers moved there
// to break the central-cluster cycles, but the public
// `vreckan::catalog::{random_token,random_uuid,save_sessions,load_sessions}`
// paths (the `vreckan` facade, `main.rs`, the test suite) must keep
// resolving.
use vreckan_acme::e2ee;
use vreckan_auth::user_manager;
use vreckan_core::entities;
use vreckan_core::settings::Settings;
pub use vreckan_core::shared::{random_token, random_uuid};
use vreckan_core::state::AppState;
pub use vreckan_core::state::{load_sessions, save_sessions};
use vreckan_sessions::session_shares;
// Re-exported so the pre-split paths (`catalog::InstalledApp`, ...) keep
// resolving from other crates (ANT-770).
use vreckan_core::shared::GpuInfo;
pub use vreckan_core::shared::{
    default_true, is_safe_path_segment, AppStore, AvailableAppProviderConfig, EnvVar, InstalledApp,
    InstalledAppProviderConfig, SelkiesProbe,
};

// ---------------------------------------------------------------------------
// Models
// ---------------------------------------------------------------------------

/// The public (E2EE) view of an app, returned by `POST /api/applications`.
/// Mirrors `models.Application`. `type` is the store-config app type
/// (`app` | `browser` | `desktop`); data only, no behavioral branching.
#[derive(Clone, Debug, Serialize)]
pub struct Application {
    pub id: String,
    pub name: String,
    pub logo: String,
    pub r#type: String,
    pub home_directories: bool,
    pub nvidia_support: bool,
    pub dri3_support: bool,
    pub url_support: bool,
    pub extensions: Vec<String>,
    pub is_meta_app: bool,
    #[serde(
        default,
        rename = "selkiesVersion",
        skip_serializing_if = "Option::is_none"
    )]
    pub selkies_version: Option<String>,
}

/// The response to a launch request. Mirrors `models.LaunchResponse`.
#[derive(Clone, Debug, Serialize)]
pub struct LaunchResponse {
    pub session_url: String,
    pub session_id: String,
}

/// A readiness-probe result for a running session. Mirrors
/// `models.SessionStatusResponse`.
#[derive(Clone, Debug, Serialize)]
pub struct SessionStatusResponse {
    pub ready: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// A session as listed for the current user. Mirrors `models.ActiveSessionInfo`.
///
/// Since ANT-440 the list is no longer restricted to the caller's own
/// sessions: every running session is returned so a user can Join one.
/// `session_url` is populated only for the caller's own sessions (it carries
/// their own token); `null` for others', who enter through a Join-minted
/// participant token instead.
#[derive(Clone, Debug, Serialize)]
pub struct ActiveSessionInfo {
    pub session_id: String,
    pub app_id: String,
    pub app_name: String,
    pub app_logo: String,
    pub created_at: f64,
    pub session_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub launch_context: Option<Value>,
    pub is_collaboration: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    pub out_of_date: bool,
    /// Whether the app inside the session is confirmed ready (ANT-654):
    /// `false` while the background launch task is still waiting, `true`
    /// once the readiness gate passes (and for pre-ANT-654 sessions, which
    /// always launched synchronously to readiness).
    pub ready: bool,
    /// The background launch task failed (ANT-654): the start error is in
    /// `launch_error`.
    #[serde(skip_serializing_if = "is_false")]
    pub launch_failed: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub launch_error: Option<String>,
    /// The session's WireGuard tunnel is stale or torn down (ANT-1645): the
    /// app is still serving, but the BYOVPN promise is not — surfaced like
    /// the other health flags (`ready`, `out_of_date`) so clients and
    /// operators see the degradation instead of a silently-"ready" session.
    #[serde(skip_serializing_if = "is_false")]
    pub vpn_stale: bool,
    /// The operator-facing degradation/recovery detail (ANT-1645). Gated
    /// behind `reveal_context` like `launch_error` (F3/ANT-468): the text
    /// carries `wg` output and endpoint state, which is the session owner's
    /// information, not every viewer's.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vpn_stale_detail: Option<String>,
    /// The session's owner (ANT-440): surfaced on other users' sessions so
    /// the list can show whose session it is.
    pub username: String,
    /// True when this session belongs to the caller.
    pub is_mine: bool,
    /// True when the caller can Join this session: the owner's express
    /// grant (ANT-472) — a non-revoked, non-expired named share link that
    /// names the caller, or a persisted participant entry. The caller's
    /// own sessions keep the app-access check; room sessions are never
    /// joinable from this list (their own invite flow).
    pub joinable: bool,
    /// The usernames currently holding a join grant on this session
    /// (ANT-467): set for the caller's own sessions so the list UI can
    /// badge who is in without an extra round trip; empty otherwise
    /// (other users' participants are not the caller's concern).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub participants: Vec<String>,
}

/// `true` when the value is `false` (for `serde(skip_serializing_if)` on the
/// session list's `launch_failed` flag, ANT-654).
fn is_false(v: &bool) -> bool {
    !v
}

/// The response to a session recreate. Mirrors `models.SessionRecreateResponse`.
#[derive(Clone, Debug, Serialize)]
pub struct SessionRecreateResponse {
    pub session_id: String,
    pub session_url: String,
}

/// A GPU device detected on the host (re-exported for the admin status route).
pub type GpuInfoPublic = GpuInfo;

// ---------------------------------------------------------------------------
// Load / save (installed apps + app stores)
// ---------------------------------------------------------------------------

/// Load installed applications from the database into `state.installed_apps`.
/// Mirrors `load_app_configs` (the installed-apps half).
///
/// A SELECT failure is an error, not a warning (audit finding 2): a failed
/// load must leave `state.installed_apps` untouched so a later full-replace
/// save cannot rewrite the table from an empty/stale map. Malformed rows are
/// still skipped with a warning — a data-level issue, not a failed load.
pub async fn load_installed_apps(state: &AppState) -> Result<(), sea_orm::DbErr> {
    if let Some(e) = state.db.fail_reads_error() {
        return Err(e);
    }
    let rows = entities::installed_app::Entity::find()
        .all(&state.db.conn)
        .await?;
    let mut apps = HashMap::new();
    for row in rows {
        match serde_json::from_value::<InstalledApp>(row.data) {
            Ok(app) => {
                // ANT-1061 (#83/#86/#87/#89): legacy non-conforming id. New
                // installs are rejected at `install_app`, but a pre-existing
                // row can still carry one. We quarantine (keep) rather than
                // drop: every icon sink is containment-guarded, so a bad id is
                // inert, and the admin can still see and delete the app. The
                // warning is logged loudly so ops notices the legacy data.
                if !is_safe_path_segment(&app.id) {
                    warn!(
                        "Quarantining installed app '{}' with a non-conforming id (allowed: ASCII letters, digits, '_', '-'). Kept for admin visibility; its icon access is containment-guarded and new installs reject this id.",
                        app.id
                    );
                }
                apps.insert(app.id.clone(), app);
            }
            Err(e) => warn!("Skipping malformed installed app row '{}': {e}", row.id),
        }
    }
    let count = apps.len();
    *state.installed_apps.write().await = apps;
    info!("Loaded {count} installed application(s) from the database.");
    Ok(())
}

/// Sync the in-memory installed-app set to the database (full replace).
/// Mirrors `save_installed_apps`.
///
/// The delete-all + re-insert runs inside a single transaction (audit
/// finding 1): any failed statement rolls the whole rewrite back, so a
/// mid-save outage can never leave the table partially emptied, and the
/// error is surfaced to the caller instead of warn-and-continue. The
/// `fail_writes` test hook fires at commit time, so a test-armed save proves
/// the rollback rather than short-circuiting before any statement runs.
pub async fn save_installed_apps(state: &AppState) -> Result<(), sea_orm::DbErr> {
    let apps = state.installed_apps.read().await.clone();
    let txn = state.db.conn.begin().await?;
    // Delete all existing rows, then re-insert the current set.
    let all = entities::installed_app::Entity::find().all(&txn).await?;
    for row in all {
        let am = entities::installed_app::ActiveModel {
            id: ActiveValue::Set(row.id),
            data: ActiveValue::NotSet,
        };
        entities::installed_app::Entity::delete(am)
            .exec(&txn)
            .await?;
    }
    for app in apps.values() {
        let data = match serde_json::to_value(app) {
            Ok(v) => v,
            Err(e) => {
                warn!("Failed to serialize installed app: {e}");
                continue;
            }
        };
        let am = entities::installed_app::ActiveModel {
            id: ActiveValue::Set(app.id.clone()),
            data: ActiveValue::Set(data),
        };
        entities::installed_app::Entity::insert(am)
            .exec(&txn)
            .await?;
    }
    if state
        .db
        .fail_writes
        .load(std::sync::atomic::Ordering::Relaxed)
    {
        let _ = txn.rollback().await;
        return Err(vreckan_core::db::Db::simulated_write_failure());
    }
    txn.commit().await?;
    info!(
        "Saved {} installed application(s) to the database.",
        apps.len()
    );
    Ok(())
}

/// Load the configured app stores from the database into `state.app_stores`.
/// On first run (no rows) the default SealSkin Apps store is seeded; on the
/// first run after the v0.8.6 rename, the legacy "Vreckan Apps" row is
/// migrated to "SealSkin Apps" (ANT-492). Mirrors `load_app_configs` (the
/// app-stores half).
///
/// A SELECT failure is an error, not a warning (audit finding 2): a failed
/// load must leave `state.app_stores` untouched so a later full-replace save
/// cannot rewrite the table from an empty/stale list. The first-run default
/// seed stays best-effort (a failed seed insert is warn-logged; the in-memory
/// default persists until the next save), and the ANT-492 rename migration
/// keeps its existing best-effort shape.
pub async fn load_app_stores(state: &AppState) -> Result<(), sea_orm::DbErr> {
    if let Some(e) = state.db.fail_reads_error() {
        return Err(e);
    }
    let rows = entities::app_store::Entity::find()
        .all(&state.db.conn)
        .await?;
    if rows.is_empty() {
        let default = AppStore {
            name: "SealSkin Apps".to_string(),
            url: state.settings.app_resource_path.clone(),
        };
        let am = entities::app_store::ActiveModel {
            name: ActiveValue::Set(default.name.clone()),
            url: ActiveValue::Set(default.url.clone()),
        };
        if let Err(e) = entities::app_store::Entity::insert(am)
            .exec(&state.db.conn)
            .await
        {
            warn!("Failed to seed default app store: {e}");
        }
        *state.app_stores.write().await = vec![default];
        info!("Seeded the default SealSkin Apps store.");
        return Ok(());
    }
    let mut rows = rows;
    migrate_vreckan_apps_to_sealskin_apps(state, &mut rows).await;
    let stores: Vec<AppStore> = rows
        .into_iter()
        .map(|r| AppStore {
            name: r.name,
            url: r.url,
        })
        .collect();
    let count = stores.len();
    *state.app_stores.write().await = stores;
    info!("Loaded {count} app store(s) from the database.");
    Ok(())
}

/// v0.8.6 startup migration (ANT-492): rename the seeded "Vreckan Apps"
/// store to "SealSkin Apps", carrying the rename into the cached catalog
/// file and the installed apps recorded against the store.
///
/// Idempotent: it runs only while a "Vreckan Apps" row exists and no
/// "SealSkin Apps" row does, so a second (or later) start is a no-op. Store
/// names are unique per deployment (`POST /api/admin/apps/stores` rejects
/// duplicates), so a "Vreckan Apps" row can only ever be the seeded default
/// — even on hosts with a custom `VRECKAN_APP_RESOURCE_PATH`.
///
/// `rows` is the store listing just read from the database; it is updated
/// in place so the caller loads the post-migration state.
async fn migrate_vreckan_apps_to_sealskin_apps(
    state: &AppState,
    rows: &mut [entities::app_store::Model],
) {
    const OLD: &str = "Vreckan Apps";
    const NEW: &str = "SealSkin Apps";
    let has_old = rows.iter().any(|r| r.name == OLD);
    let has_new = rows.iter().any(|r| r.name == NEW);
    if !has_old || has_new {
        return;
    }
    let conn = &state.db.conn;
    let old_url = match rows.iter().find(|r| r.name == OLD) {
        Some(r) => r.url.clone(),
        None => return,
    };
    // 1) Rename the store row (insert-new + delete-old, the same shape as
    //    `save_app_stores`'s full-replace; the name is the primary key).
    let am = entities::app_store::ActiveModel {
        name: ActiveValue::Set(NEW.to_string()),
        url: ActiveValue::Set(old_url),
    };
    if let Err(e) = entities::app_store::Entity::insert(am).exec(conn).await {
        warn!("App store migration: failed to insert renamed store: {e}");
        return;
    }
    let del = entities::app_store::ActiveModel {
        name: ActiveValue::Set(OLD.to_string()),
        url: ActiveValue::NotSet,
    };
    if let Err(e) = entities::app_store::Entity::delete(del).exec(conn).await {
        warn!("App store migration: failed to delete old store row: {e}");
        return;
    }
    // 2) Rename the cached catalog file so the renamed store is served from
    //    its existing cache instead of being refetched from scratch.
    let cache_dir = &state.settings.app_store_cache_path;
    let old_file = format!("{cache_dir}/{OLD}.yml");
    let new_file = format!("{cache_dir}/{NEW}.yml");
    if std::path::Path::new(&old_file).exists() {
        if std::path::Path::new(&new_file).exists() {
            // Both files exist: the new-name file wins; drop the stale one.
            let _ = std::fs::remove_file(&old_file);
        } else if let Err(e) = std::fs::rename(&old_file, &new_file) {
            warn!("App store migration: failed to rename cache file: {e}");
        }
    }
    // 3) Backfill `installed_app.source` so the installed-apps table keeps
    //    pointing at the renamed store.
    let mut backfilled = 0;
    if let Ok(app_rows) = entities::installed_app::Entity::find().all(conn).await {
        for row in app_rows {
            if row.data.get("source").and_then(|v| v.as_str()) != Some(OLD) {
                continue;
            }
            let mut data = row.data;
            data["source"] = serde_json::Value::String(NEW.to_string());
            let am = entities::installed_app::ActiveModel {
                id: ActiveValue::Set(row.id),
                data: ActiveValue::Set(data),
            };
            if entities::installed_app::Entity::update(am)
                .exec(conn)
                .await
                .is_ok()
            {
                backfilled += 1;
            } else {
                warn!("App store migration: failed to backfill installed app source");
            }
        }
    }
    // 4) Drop the orphaned `app_settings` override row for the session port:
    //    the setting is gone in v0.8.6, so a value left behind would ride
    //    along in every backup dump as dead data (the delete is a no-op when
    //    the row is absent).
    let orphan = entities::app_setting::ActiveModel {
        key: ActiveValue::Set("VRECKAN_SESSION_PORT".to_string()),
        value: ActiveValue::NotSet,
    };
    let _ = entities::app_setting::Entity::delete(orphan)
        .exec(conn)
        .await;
    // Keep the in-memory installed-app set consistent regardless of load
    // order (main.rs loads the installed apps before the stores; the test
    // harness loads the stores first).
    {
        let mut apps = state.installed_apps.write().await;
        for app in apps.values_mut() {
            if app.source == OLD {
                app.source = NEW.to_string();
            }
        }
    }
    // Reflect the rename in the caller's in-memory listing.
    if let Some(pos) = rows.iter().position(|r| r.name == OLD) {
        rows[pos].name = NEW.to_string();
    }
    info!(
        "Migrated the default app store '{OLD}' to '{NEW}' (v0.8.6, ANT-492); backfilled the source of {backfilled} installed app(s)."
    );
}

/// Sync the in-memory app-store list to the database (full replace). Mirrors
/// `save_app_stores`.
///
/// The delete-all + re-insert runs inside a single transaction (audit
/// finding 1): any failed statement rolls the whole rewrite back, so a
/// mid-save outage can never leave the table partially emptied, and the
/// error is surfaced to the caller instead of warn-and-continue. The
/// `fail_writes` test hook fires at commit time, so a test-armed save proves
/// the rollback rather than short-circuiting before any statement runs.
pub async fn save_app_stores(state: &AppState) -> Result<(), sea_orm::DbErr> {
    let stores = state.app_stores.read().await.clone();
    let txn = state.db.conn.begin().await?;
    let all = entities::app_store::Entity::find().all(&txn).await?;
    for row in all {
        let am = entities::app_store::ActiveModel {
            name: ActiveValue::Set(row.name),
            url: ActiveValue::NotSet,
        };
        entities::app_store::Entity::delete(am).exec(&txn).await?;
    }
    for store in stores.iter() {
        let am = entities::app_store::ActiveModel {
            name: ActiveValue::Set(store.name.clone()),
            url: ActiveValue::Set(store.url.clone()),
        };
        entities::app_store::Entity::insert(am).exec(&txn).await?;
    }
    if state
        .db
        .fail_writes
        .load(std::sync::atomic::Ordering::Relaxed)
    {
        let _ = txn.rollback().await;
        return Err(vreckan_core::db::Db::simulated_write_failure());
    }
    txn.commit().await?;
    info!("Saved {} app store(s) to the database.", stores.len());
    Ok(())
}

// ---------------------------------------------------------------------------
// Post-restore session reconcile (audit finding 4)
// ---------------------------------------------------------------------------

/// Read the `sessions` table into a local map without touching
/// `state.sessions` (the post-restore reconcile compares the two stores and
/// needs both at once; `load_sessions` replaces the map and can't be used).
async fn read_sessions_table(
    db: &vreckan_core::db::Db,
) -> Result<HashMap<String, Value>, sea_orm::DbErr> {
    let rows = entities::session_record::Entity::find()
        .all(&db.conn)
        .await?;
    Ok(rows.into_iter().map(|r| (r.session_id, r.data)).collect())
}

/// Whether a session's containers are *verified dead*: the session has at
/// least one container-registry entry and every one of them reports
/// `state.running == false` from a successful `inspect_container`.
///
/// Everything else is "no liveness signal" and returns `false` — a running
/// container, an inspect error (daemon down, container already removed), an
/// unbuildable provider, or a missing registry. A no-signal session keeps its
/// in-memory entry and is left to the existing status probes: a dead
/// container's row is exactly what relaunch/recreate replay.
async fn session_verified_dead(session_data: &Value) -> bool {
    let Some(registry) = session_data
        .get("container_registry")
        .and_then(Value::as_object)
    else {
        return false;
    };
    let mut any_entry = false;
    for (_app_id, container_info) in registry.iter() {
        let Some(instance_id) = container_info.get("instance_id").and_then(Value::as_str) else {
            continue;
        };
        any_entry = true;
        let provider = match container_info.get("app_config") {
            Some(cfg) => DockerProvider::new(cfg.clone()),
            None => DockerProvider::new(serde_json::json!({})),
        };
        let Ok(provider) = provider else {
            return false;
        };
        match provider.running_state(instance_id).await {
            Some(running) if !running => {}
            _ => return false,
        }
    }
    any_entry
}

/// Reconcile the in-memory session map with the restored `sessions` table and
/// persist the result (audit finding 4).
///
/// A restore rewrites the `sessions` table but deliberately leaves the
/// in-memory map alone so connected users keep their sessions — which means
/// the two stores can disagree until a session event happens to trigger
/// `save_sessions`. A process restart in that window would load the
/// backup's stale rows: dead sessions come back and live ones vanish. So the
/// restore itself merges the two stores:
///
/// - **in both:** the in-memory entry is kept while it is live or has no
///   liveness signal ([`session_verified_dead`]); a verified-dead session
///   yields to the restored row.
/// - **restored only:** resurrected (that is what the restore is for).
/// - **live only:** kept and left to the existing status probes.
///
/// The merged map replaces `state.sessions` and is persisted with the
/// transactional full-replace save.
pub async fn reconcile_sessions_after_restore(state: &AppState) -> Result<(), sea_orm::DbErr> {
    let live = state.sessions.read().await.clone();
    let restored = read_sessions_table(&state.db).await?;

    let mut merged = HashMap::new();
    let mut yielded = 0usize;
    for (id, live_data) in live.iter() {
        match restored.get(id) {
            Some(restored_data) if session_verified_dead(live_data).await => {
                // Verified-dead in-memory session: the backup's row is the
                // fresher record of it.
                merged.insert(id.clone(), restored_data.clone());
                yielded += 1;
            }
            _ => {
                // Live, or no liveness signal (daemon down, container gone,
                // no registry): the in-memory entry is authoritative.
                merged.insert(id.clone(), live_data.clone());
            }
        }
    }
    let mut resurrected = 0usize;
    for (id, restored_data) in restored.iter() {
        if !live.contains_key(id) {
            merged.insert(id.clone(), restored_data.clone());
            resurrected += 1;
        }
    }
    *state.sessions.write().await = merged;
    save_sessions(state).await?;
    info!(
        "Post-restore session reconcile: {} session(s) in memory, {} in the \
         restored table, {} verified-dead yielded to the backup, {} resurrected.",
        live.len(),
        restored.len(),
        yielded,
        resurrected
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// App templates + template schema
// ---------------------------------------------------------------------------

/// Parse a YAML file into a `serde_json::Value` (None on error).
fn yaml_file_to_json(path: &str) -> Option<Value> {
    let text = std::fs::read_to_string(path).ok()?;
    let yaml_val: serde_yaml::Value = serde_yaml::from_str(&text).ok()?;
    serde_json::to_value(yaml_val).ok()
}

/// Tag a template value with its provenance (`"default"` for built-in /
/// seeded templates, `"custom"` for user-created ones). The marker is exposed
/// by `GET /api/admin/apps/templates` so clients can hide the template
/// dropdown when no custom templates exist (ANT-655).
pub fn template_with_provenance(mut data: Value, provenance: &str) -> Value {
    if let Some(obj) = data.as_object_mut() {
        obj.insert(
            "provenance".to_string(),
            Value::String(provenance.to_string()),
        );
    }
    data
}

/// Load application templates into `state.app_templates`.
///
/// Built-in templates ship as YAML files under `default_app_templates_path`;
/// user-defined templates live in the database and override built-ins by name.
/// If no templates exist, a blank "Default" template is seeded. Every entry
/// is tagged with its provenance (`"default"` vs `"custom"`): a DB row that
/// overrides a built-in of the same name is `custom`, except for the seeded
/// blank "Default" row, which stays `default`. Mirrors
/// `load_app_templates`.
pub async fn load_app_templates(state: &AppState) {
    let mut templates: HashMap<String, Value> = HashMap::new();

    // Built-in templates from disk.
    let dir = &state.settings.default_app_templates_path;
    if let Ok(entries) = std::fs::read_dir(dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            let is_yaml = path
                .extension()
                .and_then(|e| e.to_str())
                .map(|e| e == "yml" || e == "yaml")
                .unwrap_or(false);
            if !is_yaml {
                continue;
            }
            if let Some(data) = yaml_file_to_json(path.to_str().unwrap_or("")) {
                if let Some(name) = data.get("name").and_then(|v| v.as_str()).map(String::from) {
                    templates.insert(name, template_with_provenance(data, "default"));
                }
            }
        }
    }

    // User-defined templates from the database (override built-ins by name).
    if let Ok(rows) = entities::app_template::Entity::find()
        .all(&state.db.conn)
        .await
    {
        for row in rows {
            let settings = row.settings.clone();
            // A DB row overriding a built-in of the same name is a custom
            // override. The lone exception is the blank "Default" row seeded
            // on a fresh install (name "Default", empty settings): it must
            // keep reading as `default` on later startups.
            let overrides_builtin = templates.contains_key(&row.name);
            let is_seeded_default = !overrides_builtin
                && row.name == "Default"
                && matches!(&settings, Value::Object(o) if o.is_empty());
            let value = serde_json::json!({ "name": row.name, "settings": settings });
            templates.insert(
                row.name,
                template_with_provenance(
                    value,
                    if is_seeded_default {
                        "default"
                    } else {
                        "custom"
                    },
                ),
            );
        }
    }

    // Seed a blank "Default" template if none exist.
    if templates.is_empty() {
        let default = serde_json::json!({ "name": "Default", "settings": {} });
        let am = entities::app_template::ActiveModel {
            name: ActiveValue::Set("Default".to_string()),
            settings: ActiveValue::Set(serde_json::json!({})),
        };
        if let Err(e) = entities::app_template::Entity::insert(am)
            .exec(&state.db.conn)
            .await
        {
            warn!("Failed to seed default template: {e}");
        }
        templates.insert(
            "Default".to_string(),
            template_with_provenance(default, "default"),
        );
    }

    let count = templates.len();
    *state.app_templates.write().await = templates;
    info!("Loaded {count} application template(s).");
}

/// Load the bundled template-schema YAML baseline (the image baseline).
///
/// Returns `Err` instead of an empty vec when the file is missing or
/// unparseable (ANT-914): an empty baseline would silently produce an
/// empty schema. Callers decide whether that is fatal (the startup load)
/// or a degraded mode (the save path).
pub fn load_template_schema_yaml(settings: &Settings) -> Result<Vec<Value>, String> {
    let path = &settings.template_schema_path;
    match yaml_file_to_json(path) {
        Some(v) => Ok(v
            .get("settings")
            .and_then(|s| s.as_array())
            .cloned()
            .unwrap_or_default()),
        None => Err(format!(
            "could not load the template schema YAML at {path} \
             (set VRECKAN_TEMPLATE_SCHEMA_PATH); the editor baseline is unavailable"
        )),
    }
}

/// Load the template schema (and the global default GPU) from the database
/// into `state.template_schema` / `state.global_default_gpu`. If the table is
/// empty it is seeded from the bundled YAML baseline. Mirrors
/// `_init_template_schema` + `_load_template_schema`.
///
/// Returns `Err` on any failure (baseline load, row load, seed insert,
/// post-seed reload) instead of silently leaving `state.template_schema`
/// at its `AppState::new` initial value (ANT-914). The `warn!` calls stay
/// for production log visibility, but callers must not rely on them: test
/// binaries run without a logging subscriber, so only the returned error
/// makes a failure loud there.
pub async fn load_template_schema(state: &AppState) -> Result<(), String> {
    let conn = &state.db.conn;
    let yaml_settings = match load_template_schema_yaml(&state.settings) {
        Ok(settings) => settings,
        Err(e) => {
            warn!("{e}");
            return Err(e);
        }
    };
    let yaml_names: std::collections::HashSet<String> = yaml_settings
        .iter()
        .filter_map(|s| s.get("name").and_then(|v| v.as_str()).map(String::from))
        .collect();

    let mut rows = match entities::template_schema_setting::Entity::find()
        .all(conn)
        .await
    {
        Ok(rows) => rows,
        Err(e) => {
            warn!("Failed to load template schema: {e}");
            return Err(format!("failed to load template schema rows: {e}"));
        }
    };

    // Seed from the YAML baseline if the table is empty.
    if rows.is_empty() {
        let mut seed_failures: Vec<String> = Vec::new();
        for (i, ys) in yaml_settings.iter().enumerate() {
            let name = match ys.get("name").and_then(|v| v.as_str()) {
                Some(n) => n.to_string(),
                None => continue,
            };
            let am = entities::template_schema_setting::ActiveModel {
                name: ActiveValue::Set(name.clone()),
                sort_order: ActiveValue::Set(i as i32),
                label: ActiveValue::Set(
                    ys.get("label")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string(),
                ),
                description: ActiveValue::Set(
                    ys.get("description")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string(),
                ),
                category: ActiveValue::Set(
                    ys.get("category")
                        .and_then(|v| v.as_str())
                        .unwrap_or("general")
                        .to_string(),
                ),
                type_: ActiveValue::Set(
                    ys.get("type")
                        .and_then(|v| v.as_str())
                        .unwrap_or("text")
                        .to_string(),
                ),
                default: ActiveValue::Set(
                    ys.get("default")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string(),
                ),
                current: ActiveValue::Set(None),
                docker: ActiveValue::Set(
                    ys.get("docker").and_then(|v| v.as_bool()).unwrap_or(false),
                ),
                options: ActiveValue::Set(
                    ys.get("options").cloned().unwrap_or(serde_json::json!([])),
                ),
            };
            if let Err(e) = entities::template_schema_setting::Entity::insert(am)
                .exec(conn)
                .await
            {
                warn!("Failed to seed template schema row '{name}': {e}");
                seed_failures.push(name);
            }
        }
        rows = match entities::template_schema_setting::Entity::find()
            .all(conn)
            .await
        {
            Ok(rows) => rows,
            Err(e) => {
                warn!("Failed to reload template schema: {e}");
                return Err(format!(
                    "failed to reload template schema after seeding: {e}"
                ));
            }
        };
        if !seed_failures.is_empty() {
            // The reloaded rows are a partial baseline, not the full
            // schema: fail loud instead of serving what a transient lock
            // dropped (ANT-914).
            return Err(format!(
                "failed to seed {} of {} template schema row(s): {}",
                seed_failures.len(),
                yaml_settings.len(),
                seed_failures.join(", ")
            ));
        }
    }

    // Build the in-memory schema.
    let mut settings_list = Vec::new();
    for r in rows {
        let mut entry = serde_json::json!({
            "name": r.name,
            "label": r.label,
            "description": r.description,
            "category": r.category,
            "type": r.type_,
            "default": r.default,
            "current": r.current,
            "docker": r.docker,
            "builtin": yaml_names.contains(&r.name),
        });
        if let Some(a) = r.options.as_array() {
            if !a.is_empty() {
                entry["options"] = r.options;
            }
        }
        settings_list.push(entry);
    }
    *state.template_schema.write().await = serde_json::json!({ "settings": settings_list });

    // Global default GPU (a non-VRECKAN_ app_setting key).
    let gpu = state
        .db
        .get_app_setting("global_default_gpu")
        .await
        .ok()
        .flatten();
    *state.global_default_gpu.write().await = gpu.filter(|g| !g.is_empty());
    info!(
        "Template schema loaded ({} settings); global default GPU: {}.",
        settings_list.len(),
        state
            .global_default_gpu
            .read()
            .await
            .as_deref()
            .unwrap_or("none")
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// GPU detection + system stats + self-container inspection
// ---------------------------------------------------------------------------

/// Detect GPUs on the host by reading each render node's driver from sysfs.
/// Mirrors `detect_gpus`. The driver is the basename of the
/// `device/driver` symlink target (e.g. `.../drivers/drm/i915` -> `i915`).
pub async fn detect_gpus(state: &AppState) {
    let mut gpus: Vec<GpuInfo> = Vec::new();
    let drm = "/sys/class/drm";
    if let Ok(entries) = std::fs::read_dir(drm) {
        // Collect renderD* nodes, sorted numerically.
        let mut render_devices: Vec<String> = entries
            .flatten()
            .filter_map(|e| e.file_name().into_string().ok())
            .filter(|n| n.starts_with("renderD"))
            .collect();
        render_devices.sort_by_key(|n| n.trim_start_matches("renderD").parse::<i64>().unwrap_or(0));

        let mut nvidia_index = 0;
        for device in render_devices {
            let driver_path = format!("{drm}/{device}/device/driver");
            let target = std::fs::read_link(&driver_path)
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_default();
            let driver = std::path::Path::new(&target)
                .file_name()
                .and_then(|f| f.to_str())
                .unwrap_or("")
                .to_string();
            if driver.is_empty() {
                continue;
            }
            let device_path = format!("/dev/dri/{device}");
            let mut gpu = GpuInfo {
                device: device_path,
                driver: driver.clone(),
                r#type: None,
                index: None,
            };
            if driver == "nvidia" {
                gpu.r#type = Some("nvidia".to_string());
                gpu.index = Some(nvidia_index);
                nvidia_index += 1;
            } else {
                gpu.r#type = Some("dri3".to_string());
            }
            gpus.push(gpu);
        }
        info!("Detected {} GPU(s).", gpus.len());
    } else {
        info!("GPU detection could not run ({drm} missing). No GPUs available.");
    }
    *state.available_gpus.write().await = gpus;
}

/// Read the CPU model string from `/proc/cpuinfo` (best-effort).
fn get_cpu_model() -> Option<String> {
    let cpuinfo = std::fs::read_to_string("/proc/cpuinfo").ok()?;
    for line in cpuinfo.lines() {
        if let Some(rest) = line.strip_prefix("model name") {
            if let Some(value) = rest.split_once(':') {
                return Some(value.1.trim().to_string());
            }
        }
    }
    None
}

/// Gather system stats (CPU model + disk usage of the storage path), cached
/// for 60 seconds. Mirrors `_get_system_stats`.
pub fn get_system_stats(settings: &Settings) -> Value {
    // A full disk-usage query would need a platform call; report the storage
    // path's apparent size as a lightweight proxy for now.
    let size = std::fs::metadata(&settings.storage_path)
        .map(|m| m.len())
        .unwrap_or(0);
    serde_json::json!({
        "cpu_model": get_cpu_model(),
        "disk_total": size,
        "disk_used": size,
    })
}

/// Inspect the server's own container (if it runs in one) to build the
/// container-path -> host-path prefix map and discover the Docker network and
/// external port mappings. Mirrors `_inspect_self_container`.
pub async fn inspect_self_container(state: &AppState) {
    if !std::path::Path::new("/var/run/docker.sock").exists() {
        info!("Docker socket not found. Assuming running on host.");
        return;
    }
    let client = match Docker::connect_with_local_defaults() {
        Ok(c) => c,
        Err(e) => {
            warn!("Could not connect to Docker for self-inspection: {e}");
            return;
        }
    };
    // Find our own container by exact name "vreckan", else by hostname. The
    // daemon's name filter is substring-based, so any other container whose
    // name merely contains "vreckan" (e.g. "vreckan-site" on CI hosts) must
    // not be picked up — only an exact match counts, and only then; the
    // hostname fallback below finds the real self-container otherwise.
    let hostname = std::fs::read_to_string("/etc/hostname")
        .map(|s| s.trim().to_string())
        .unwrap_or_default();
    let mut container = None;
    if let Ok(list) = client
        .list_containers(Some(bollard::query_parameters::ListContainersOptions {
            filters: Some(HashMap::from([(
                "name".to_string(),
                vec!["vreckan".to_string()],
            )])),
            ..Default::default()
        }))
        .await
    {
        if let Some(c) = list.iter().find(|c| {
            c.names
                .as_ref()
                .is_some_and(|names| names.iter().any(|n| n.trim_start_matches('/') == "vreckan"))
        }) {
            if let Some(id) = &c.id {
                container = client.inspect_container(id, None).await.ok();
            }
        }
    }
    if container.is_none() && !hostname.is_empty() {
        container = client.inspect_container(&hostname, None).await.ok();
    }
    let container = match container {
        Some(c) => c,
        None => {
            warn!("Could not find self-container. Path remapping disabled.");
            return;
        }
    };
    info!(
        "Found self-container '{}'. Inspecting mounts.",
        container.name.unwrap_or_default()
    );

    // Build the path prefix map from the container's mounts.
    let mut prefix_map = HashMap::new();
    if let Some(mounts) = &container.mounts {
        for m in mounts {
            if let (Some(src), Some(dst)) = (&m.source, &m.destination) {
                prefix_map.insert(dst.clone(), src.clone());
            }
        }
    }
    if !prefix_map.is_empty() {
        info!("Detected container mount prefixes: {prefix_map:?}");
    }
    *state.path_prefix_map.write().await = prefix_map;

    // Discover the network the container is attached to.
    if let Some(networks) = container
        .network_settings
        .as_ref()
        .and_then(|n| n.networks.as_ref())
    {
        if let Some(first) = networks.keys().next() {
            *state.discovered_network.write().await = Some(first.clone());
            info!("Discovered self-container network: {first}");
        }
    }
}

// ---------------------------------------------------------------------------
// Per-app access control
// ---------------------------------------------------------------------------

/// Return true if the user may use the app.
///
/// The user must be listed in `app.users` or belong to *any* of the groups in
/// `app.groups`. `"*"` / `"all"` are wildcards meaning "every user" / "every
/// group". There is no admin bypass: admins are subject to the same per-app
/// access rules as regular users. `user_groups` is the user's full multi-group
/// membership list. Mirrors `_user_can_access_app`.
pub fn user_can_access_app(app: &InstalledApp, username: &str, user_groups: &[String]) -> bool {
    let allowed_users = &app.users;
    let allowed_groups = &app.groups;
    allowed_users
        .iter()
        .any(|u| u == "*" || u == "all" || u == username)
        || allowed_groups
            .iter()
            .any(|g| g == "*" || g == "all" || user_groups.iter().any(|ug| ug == g))
}

// ---------------------------------------------------------------------------
// Launch request models
// ---------------------------------------------------------------------------

/// Body for `POST /api/launch/simple`. Mirrors `models.LaunchRequestSimple`.
#[derive(Clone, Debug, Deserialize)]
pub struct LaunchRequestSimple {
    pub application_id: String,
    #[serde(default)]
    pub home_name: Option<String>,
    #[serde(default)]
    pub language: Option<String>,
    #[serde(default)]
    pub selected_gpu: Option<String>,
    #[serde(default)]
    pub launch_in_room_mode: bool,
    #[serde(default = "default_true")]
    pub wayland_mode: bool,
    #[serde(default)]
    pub session_name: Option<String>,
    /// "Use my VPN" toggle (default off): when set, the caller's BYOVPN
    /// WireGuard tunnel is staged and mounted read-only into the container.
    #[serde(default)]
    pub use_vpn: bool,
}

/// Body for `POST /api/launch/url`. Mirrors `models.LaunchRequestURL`.
#[derive(Clone, Debug, Deserialize)]
pub struct LaunchRequestURL {
    pub url: String,
    pub application_id: String,
    #[serde(default)]
    pub home_name: Option<String>,
    #[serde(default)]
    pub language: Option<String>,
    #[serde(default)]
    pub selected_gpu: Option<String>,
    #[serde(default)]
    pub launch_in_room_mode: bool,
    #[serde(default = "default_true")]
    pub wayland_mode: bool,
    #[serde(default)]
    pub session_name: Option<String>,
    /// "Use my VPN" toggle (default off).
    #[serde(default)]
    pub use_vpn: bool,
}

/// Body for `POST /api/launch/file`. Mirrors `models.LaunchRequestFile`.
#[derive(Clone, Debug, Deserialize)]
pub struct LaunchRequestFile {
    pub application_id: String,
    pub filename: String,
    pub upload_id: String,
    pub total_chunks: i64,
    #[serde(default = "default_true")]
    pub open_file_on_launch: bool,
    #[serde(default)]
    pub home_name: Option<String>,
    #[serde(default)]
    pub language: Option<String>,
    #[serde(default)]
    pub selected_gpu: Option<String>,
    #[serde(default)]
    pub launch_in_room_mode: bool,
    #[serde(default = "default_true")]
    pub wayland_mode: bool,
    #[serde(default)]
    pub session_name: Option<String>,
    /// "Use my VPN" toggle (default off).
    #[serde(default)]
    pub use_vpn: bool,
}

/// Body for `POST /api/launch/file_path`. Mirrors `models.LaunchRequestFilePath`.
#[derive(Clone, Debug, Deserialize)]
pub struct LaunchRequestFilePath {
    pub application_id: String,
    #[serde(default)]
    pub home_name: Option<String>,
    pub filename: String,
    #[serde(default)]
    pub language: Option<String>,
    #[serde(default)]
    pub selected_gpu: Option<String>,
    #[serde(default)]
    pub launch_in_room_mode: bool,
    #[serde(default = "default_true")]
    pub wayland_mode: bool,
    #[serde(default)]
    pub session_name: Option<String>,
    /// "Use my VPN" toggle (default off).
    #[serde(default)]
    pub use_vpn: bool,
}

/// Body for `POST /api/sessions/{id}/send_file`. Mirrors
/// `models.SendFileToSessionRequest`.
#[derive(Clone, Debug, Deserialize)]
pub struct SendFileToSessionRequest {
    pub filename: String,
    pub upload_id: String,
    pub total_chunks: i64,
}

// ---------------------------------------------------------------------------
// Launch helpers (env / docker-override layering)
// ---------------------------------------------------------------------------

/// The base-layer env for app launches, from the template schema.
///
/// A non-docker setting is pushed through only when its `current` value (the
/// admin's base-layer override) is set and differs from `default` (the image
/// baseline). This is the lowest-priority env layer. Mirrors `_schema_default_env`.
fn schema_default_env(schema: &Value) -> HashMap<String, String> {
    let mut env = HashMap::new();
    if let Some(settings) = schema.get("settings").and_then(|s| s.as_array()) {
        for s in settings {
            if s.get("docker").and_then(|v| v.as_bool()).unwrap_or(false) {
                continue;
            }
            let name = match s.get("name").and_then(|v| v.as_str()) {
                Some(n) => n,
                None => continue,
            };
            let current = s.get("current");
            let default = s.get("default").and_then(|v| v.as_str()).unwrap_or("");
            if let Some(c) = current.and_then(|v| v.as_str()) {
                if !c.is_empty() && c != default {
                    env.insert(name.to_string(), c.to_string());
                }
            }
        }
    }
    env
}

/// Parse the `DOCKER_*` entries of a settings dict into docker run-options.
/// Mirrors `_extract_docker_overrides`.
pub fn extract_docker_overrides(settings_dict: &Value) -> HashMap<String, Value> {
    let mut overrides = HashMap::new();
    let obj = match settings_dict.as_object() {
        Some(o) => o,
        None => return overrides,
    };
    let parse_list = |val: &str| -> Vec<String> {
        val.split(',')
            .map(|x| x.trim().to_string())
            .filter(|x| !x.is_empty())
            .collect()
    };
    let parse_kv = |val: &str, sep: char| -> HashMap<String, String> {
        let mut res = HashMap::new();
        for item in val.split(',') {
            if let Some((k, v)) = item.split_once(sep) {
                res.insert(k.trim().to_string(), v.trim().to_string());
            }
        }
        res
    };
    for (k, v) in obj {
        if !k.starts_with("DOCKER_") {
            continue;
        }
        let val = v.as_str().unwrap_or("").trim().to_string();
        if val.is_empty() {
            continue;
        }
        match k.as_str() {
            "DOCKER_PRIVILEGED" => {
                overrides.insert(
                    "privileged".into(),
                    Value::Bool(val.eq_ignore_ascii_case("true")),
                );
            }
            "DOCKER_CAP_ADD" => {
                overrides.insert("cap_add".into(), Value::from(parse_list(&val)));
            }
            "DOCKER_CAP_DROP" => {
                overrides.insert("cap_drop".into(), Value::from(parse_list(&val)));
            }
            "DOCKER_SECURITY_OPT" => {
                overrides.insert("security_opt".into(), Value::from(parse_list(&val)));
            }
            "DOCKER_DEVICES" => {
                overrides.insert("devices".into(), Value::from(parse_list(&val)));
            }
            "DOCKER_DNS" => {
                overrides.insert("dns".into(), Value::from(parse_list(&val)));
            }
            "DOCKER_SHM_SIZE" => {
                overrides.insert("shm_size".into(), Value::String(val));
            }
            "DOCKER_MEM_LIMIT" => {
                overrides.insert("mem_limit".into(), Value::String(val));
            }
            "DOCKER_CPU_SHARES" => {
                if let Ok(n) = val.parse::<i64>() {
                    overrides.insert("cpu_shares".into(), Value::from(n));
                }
            }
            "DOCKER_NANO_CPUS" => {
                if let Ok(n) = val.parse::<i64>() {
                    overrides.insert("nano_cpus".into(), Value::from(n));
                }
            }
            "DOCKER_NETWORK_MODE" => {
                overrides.insert("network_mode".into(), Value::String(val));
            }
            "DOCKER_IPC_MODE" => {
                overrides.insert("ipc_mode".into(), Value::String(val));
            }
            "DOCKER_PID_MODE" => {
                overrides.insert("pid_mode".into(), Value::String(val));
            }
            "DOCKER_GROUP_ADD" => {
                overrides.insert("group_add".into(), Value::from(parse_list(&val)));
            }
            "DOCKER_EXTRA_HOSTS" => {
                overrides.insert("extra_hosts".into(), Value::from(parse_list(&val)));
            }
            "DOCKER_SYSCTLS" => {
                overrides.insert(
                    "sysctls".into(),
                    serde_json::to_value(parse_kv(&val, '=')).unwrap_or_default(),
                );
            }
            "DOCKER_TMPFS" => {
                overrides.insert(
                    "tmpfs".into(),
                    serde_json::to_value(parse_kv(&val, ':')).unwrap_or_default(),
                );
            }
            "DOCKER_BIND_MOUNTS" => {
                overrides.insert("volumes".into(), Value::from(parse_list(&val)));
            }
            "DOCKER_ENV" => {
                overrides.insert(
                    "environment".into(),
                    serde_json::to_value(parse_kv(&val, '=')).unwrap_or_default(),
                );
            }
            _ => {}
        }
    }
    overrides
}

/// The base-layer docker run-options, from the template schema. Mirrors
/// `_schema_docker_overrides`.
fn schema_docker_overrides(schema: &Value) -> HashMap<String, Value> {
    let mut raw = HashMap::new();
    if let Some(settings) = schema.get("settings").and_then(|s| s.as_array()) {
        for s in settings {
            if !s.get("docker").and_then(|v| v.as_bool()).unwrap_or(false) {
                continue;
            }
            let name = match s.get("name").and_then(|v| v.as_str()) {
                Some(n) => n,
                None => continue,
            };
            let current = s.get("current");
            let default = s.get("default").and_then(|v| v.as_str()).unwrap_or("");
            if let Some(c) = current.and_then(|v| v.as_str()) {
                if !c.is_empty() && c != default {
                    raw.insert(name.to_string(), Value::String(c.to_string()));
                }
            }
        }
    }
    extract_docker_overrides(&serde_json::to_value(raw).unwrap_or_default())
}

/// Merge the base-layer docker overrides into an app config as the
/// lowest-priority layer. Values already present in the app config's own
/// docker_overrides win; list-valued keys are unioned; environment dicts are
/// merged key-by-key. Mirrors `_apply_base_docker_overrides`.
fn apply_base_docker_overrides(app_config_dict: &mut Value, schema: &Value) {
    let base = schema_docker_overrides(schema);
    if base.is_empty() {
        return;
    }
    let obj = match app_config_dict.as_object_mut() {
        Some(o) => o,
        None => return,
    };
    let pc = obj
        .entry("provider_config")
        .or_insert_with(|| Value::Object(serde_json::Map::new()));
    let pc_obj = match pc.as_object_mut() {
        Some(o) => o,
        None => return,
    };
    let overrides = pc_obj
        .entry("docker_overrides")
        .or_insert_with(|| Value::Object(serde_json::Map::new()));
    let overrides_obj = match overrides.as_object_mut() {
        Some(o) => o,
        None => return,
    };
    for (k, v) in base {
        match overrides_obj.get_mut(&k) {
            None => {
                overrides_obj.insert(k, v);
            }
            Some(existing) => {
                if k == "devices" || k == "volumes" {
                    if let (Some(a), Some(b)) = (existing.as_array_mut(), v.as_array()) {
                        for item in b {
                            if !a.contains(item) {
                                a.push(item.clone());
                            }
                        }
                    }
                } else if k == "environment" {
                    if let (Some(a), Some(b)) = (existing.as_object_mut(), v.as_object()) {
                        for (ek, ev) in b {
                            a.entry(ek.clone()).or_insert_with(|| ev.clone());
                        }
                    }
                }
            }
        }
    }
}

/// Translate an in-container path to its host path using the discovered
/// prefix map. Mirrors `_translate_path_to_host`.
/// Resolve a possibly-relative path to an absolute one (relative to the
/// process CWD). Mirrors Python's `os.path.abspath`. Docker bind mounts must
/// use absolute host paths — a relative source is rejected with "includes
/// invalid characters for a local volume name".
fn abspath(p: &str) -> String {
    let path = std::path::Path::new(p);
    if path.is_absolute() {
        return p.to_string();
    }
    let cwd = std::env::current_dir().unwrap_or_else(|_| std::path::PathBuf::from("."));
    cwd.join(path).to_string_lossy().into_owned()
}

pub fn translate_path_to_host(map: &HashMap<String, String>, internal_path: &str) -> String {
    if map.is_empty() || internal_path.is_empty() {
        return internal_path.to_string();
    }
    let mut prefixes: Vec<&String> = map.keys().collect();
    prefixes.sort_by_key(|p| std::cmp::Reverse(p.len()));
    for container_prefix in prefixes {
        if internal_path == container_prefix.as_str()
            || internal_path.starts_with(&format!("{container_prefix}/"))
        {
            let host_prefix = &map[container_prefix];
            let relative = internal_path
                .strip_prefix(container_prefix.as_str())
                .unwrap_or("")
                .trim_start_matches('/');
            if relative.is_empty() {
                return host_prefix.clone();
            }
            return format!("{host_prefix}/{relative}");
        }
    }
    internal_path.to_string()
}

/// Add `NET_ADMIN` to an app's docker override `cap_add` (idempotent) so the
/// BYOVPN bring-up can create the wireguard net device (ANT-1598). Merges with
/// any caps an app template already declares rather than clobbering them.
fn ensure_net_admin(app_config_dict: &mut Value) {
    let obj = match app_config_dict.as_object_mut() {
        Some(o) => o,
        None => return,
    };
    let pc = obj
        .entry("provider_config")
        .or_insert_with(|| Value::Object(serde_json::Map::new()));
    if let Value::Object(pc_map) = pc {
        let ov = pc_map
            .entry("docker_overrides")
            .or_insert_with(|| Value::Object(serde_json::Map::new()));
        if let Value::Object(ov_map) = ov {
            let caps = ov_map
                .entry("cap_add")
                .or_insert_with(|| Value::Array(Vec::new()));
            if let Value::Array(caps) = caps {
                if !caps.iter().any(|c| c.as_str() == Some("NET_ADMIN")) {
                    caps.push(Value::String("NET_ADMIN".into()));
                }
            }
        }
    }
}

/// Append a docker-mod to the LSIO `DOCKER_MODS` list without clobbering the
/// mods an app image or template already declares (ANT-1598 F2). Mirrors the
/// no-clobber rule [`ensure_net_admin`] applies to `cap_add`.
///
/// The list is **pipe**-separated, not colon-separated: the image's
/// `/docker-mods` script splits it with `tr '|' '\n'` (verified against
/// `lscr.io/linuxserver/firefox`, MOD_SCRIPT_VER 3.20250825). A colon appears
/// *inside* a remote-mod entry (`linuxserver/mods:universal-code-server`), so
/// splitting on `:` would shatter such an entry. An unparseable/odd value is
/// preserved verbatim as one entry rather than mangled.
///
/// Idempotent: an existing occurrence of `name` is left alone, so replaying the
/// launch (recreate) cannot duplicate it.
fn append_docker_mod(env: &mut HashMap<String, String>, name: &str) -> bool {
    let existing = env.get("DOCKER_MODS").cloned().unwrap_or_default();
    let mut mods: Vec<String> = existing
        .split('|')
        .map(str::trim)
        .filter(|m| !m.is_empty())
        .map(str::to_string)
        .collect();
    if mods.iter().any(|m| m == name) {
        return false;
    }
    let replaced_some = !mods.is_empty();
    mods.push(name.to_string());
    env.insert("DOCKER_MODS".into(), mods.join("|"));
    replaced_some
}

/// Add admin-assigned external volume mounts to a container's volumes dict.
/// Mirrors `_apply_external_mounts`. (The volume-mount manager is ported with
/// the admin endpoints; for now this is a no-op placeholder.)
#[allow(unused_variables)]
fn apply_external_mounts(
    volumes: &mut HashMap<String, VolumeSpec>,
    username: &str,
    host_mount_path: Option<&str>,
) {
    // TODO(port admin): resolve mounts by user/group via volume_mount_manager.
}

/// Sanitize a name for use as a filename. Mirrors `_sanitize_for_filename`.
fn sanitize_for_filename(name: &str) -> String {
    if name.is_empty() {
        return "unnamed".to_string();
    }
    let s = name.to_lowercase().trim().to_string();
    let s: String = s
        .split(|c: char| c.is_whitespace() || c == '_')
        .collect::<Vec<_>>()
        .join("-");
    let s: String = s
        .chars()
        .filter(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == '-')
        .collect();
    s.chars().take(50).collect()
}

/// Return a unique filename in a directory (appending `-1`, `-2`, ...).
/// Mirrors `_get_unique_filename`.
pub fn get_unique_filename(directory: &str, filename: &str) -> String {
    if !std::path::Path::new(&format!("{directory}/{filename}")).exists() {
        return filename.to_string();
    }
    let (name, ext) = match filename.rsplit_once('.') {
        Some((n, e)) => (n, format!(".{e}")),
        None => (filename, String::new()),
    };
    let mut counter = 1;
    loop {
        let new_filename = format!("{name}-{counter}{ext}");
        if !std::path::Path::new(&format!("{directory}/{new_filename}")).exists() {
            return new_filename;
        }
        counter += 1;
    }
}

/// The owner's session URL. Carries the session's `access_token` (the
/// first-hit `initial_session_auth` validates it and sets the session cookie;
/// the WebSocket path and existing consumers rely on it) **and** the same
/// value under `token` — the selkies 2.0.0 WebRTC client sources its
/// `client_token` only from the page URL's `?token=` param, so on a
/// TURN-configured dual-mode image the owner needs it there or signaling
/// rejects the owner's HELLO (`missing or invalid token in secure mode`) and
/// input is dropped (ANT-449). A plain session's owner is addressed by the
/// access token in the token table, so the two params carry the same value.
pub fn owner_session_url(session_id: &str, access_token: &str) -> String {
    format!("/api/apps/session/{session_id}/?access_token={access_token}&token={access_token}")
}

// ---------------------------------------------------------------------------
// Background image pull
// ---------------------------------------------------------------------------

/// Fold one Docker pull progress event into the aggregate per-image progress
/// value. Mirrors `_update_pull_progress`.
fn apply_pull_progress_event(prog: &mut Value, line: &Value) {
    if let Some(status) = line.get("status").and_then(|v| v.as_str()) {
        prog["status"] = Value::String(status.to_string());
    }
    // The daemon keys each layer by its id (bollard `CreateImageInfo.id`);
    // older daemons used a top-level `partial` field for the same purpose.
    let layer_id = line
        .get("id")
        .and_then(|v| v.as_str())
        .or_else(|| line.get("partial").and_then(|v| v.as_str()));
    if let Some(layer_id) = layer_id {
        if !prog.get("_layers").map(|v| v.is_object()).unwrap_or(false) {
            prog["_layers"] = Value::Object(serde_json::Map::new());
        }
        if let Some(layers_obj) = prog.get_mut("_layers").and_then(|v| v.as_object_mut()) {
            let layer = layers_obj
                .entry(layer_id.to_string())
                .or_insert_with(|| serde_json::json!({ "current": 0, "total": 0 }));
            // Only the download phase carries transfer counters. Extraction
            // events reuse the same layer id but report a separate (much
            // smaller) extraction counter; folding those would make the
            // aggregate dip mid-pull. Events without a status (older
            // daemons) are accepted.
            let event_status = line.get("status").and_then(|v| v.as_str());
            let has_counters = matches!(
                event_status,
                Some("Downloading") | Some("Download complete")
            ) || event_status.is_none();
            // Byte counters arrive nested in `progressDetail` on modern
            // daemons; fall back to top-level `current`/`total` for older
            // ones. An event with neither leaves the layer indeterminate.
            if has_counters {
                let detail = line.get("progressDetail");
                if let Some(current) = detail
                    .and_then(|d| d.get("current"))
                    .and_then(|v| v.as_i64())
                    .or_else(|| line.get("current").and_then(|v| v.as_i64()))
                {
                    layer["current"] = Value::Number(current.into());
                }
                if let Some(total) = detail
                    .and_then(|d| d.get("total"))
                    .and_then(|v| v.as_i64())
                    .or_else(|| line.get("total").and_then(|v| v.as_i64()))
                {
                    layer["total"] = Value::Number(total.into());
                }
            }
        }
    }
    if let Some(layers) = prog.get("_layers").and_then(|v| v.as_object()) {
        let mut total = 0i64;
        let mut current = 0i64;
        for v in layers.values() {
            let t = v.get("total").and_then(|x| x.as_i64()).unwrap_or(0);
            if t > 0 {
                total += t;
                current += v.get("current").and_then(|x| x.as_i64()).unwrap_or(0);
            }
        }
        if total > 0 {
            prog["total"] = Value::Number(total.into());
            prog["current"] = Value::Number(current.into());
            prog["percentage"] =
                Value::from(((current as f64 / total as f64) * 1000.0).round() / 10.0);
        }
    }
}

/// Fold one Docker pull progress event into the aggregate per-image progress
/// state.
fn update_pull_progress(state: &AppState, image_name: &str, line: &Value) {
    let mut progress = state
        .pull_progress
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let prog = progress.entry(image_name.to_string()).or_insert(
        serde_json::json!({ "status": "pulling", "percentage": null, "current": 0, "total": 0 }),
    );
    apply_pull_progress_event(prog, line);
}

/// Run the actual pull + metadata caching for an image. The caller must have
/// claimed the image in `pull_status` first. On success the status is cleared;
/// on failure it is left as "pull_failed". Mirrors `_do_pull_and_cache_image`.
pub async fn do_pull_and_cache_image(
    state: &AppState,
    image_name: &str,
    app: Option<InstalledApp>,
) {
    // Test hook: when `pull_noop` is set, leave the image "queued" and return
    // without talking to Docker (mirrors the Python conftest no-op pull). This
    // keeps the `tokio::spawn`-ed task from doing a real, slow bollard pull
    // that would block the test runtime from draining.
    if state.pull_noop.load(std::sync::atomic::Ordering::Relaxed) {
        state
            .pull_status
            .write()
            .await
            .insert(image_name.to_string(), "queued".to_string());
        let _ = app;
        return;
    }
    // Cap the fan-out (ANT-668): claim a pull-concurrency permit *before*
    // the image is marked "pulling", so images waiting on the cap stay
    // "queued" in the UI instead of pretending to download. The permit is
    // held until the pull + metadata cache completes.
    let sem = state.pull_semaphore().await;
    let _permit = match sem.clone().acquire_owned().await {
        Ok(p) => p,
        Err(_) => {
            state
                .pull_status
                .write()
                .await
                .insert(image_name.to_string(), "pull_failed".to_string());
            warn!("Pull semaphore closed while queueing '{image_name}'");
            return;
        }
    };
    state
        .pull_status
        .write()
        .await
        .insert(image_name.to_string(), "pulling".to_string());
    state
        .pull_progress
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .insert(
            image_name.to_string(),
            serde_json::json!({ "status": "pulling", "percentage": null, "current": 0, "total": 0 }),
        );
    let provider = match DockerProvider::new(
        serde_json::json!({ "provider_config": { "image": image_name } }),
    ) {
        // The caller already holds the permit (ANT-668); the provider
        // must not re-acquire it.
        Ok(p) => p.with_pull_sem(sem).pull_sem_held(true),
        Err(e) => {
            state
                .pull_status
                .write()
                .await
                .insert(image_name.to_string(), "pull_failed".to_string());
            warn!(
                "Failed to connect to Docker for pull of '{image_name}': {}",
                e.detail
            );
            return;
        }
    };
    let state_clone = state.clone();
    let image_clone = image_name.to_string();
    let progress_cb: std::sync::Arc<dyn Fn(Value) + Send + Sync> =
        std::sync::Arc::new(move |line: Value| {
            update_pull_progress(&state_clone, &image_clone, &line);
        });
    let result = provider.pull_image(image_name, Some(progress_cb)).await;
    match result {
        Ok(()) => {
            // Cache the image metadata (sha + last_checked_at).
            let local_info = provider.get_local_image_info(image_name).await;
            let mut metadata = state.image_metadata.write().await;
            let entry = metadata
                .entry(image_name.to_string())
                .or_insert_with(|| Value::Object(serde_json::Map::new()))
                .as_object_mut()
                .unwrap();
            if let Some(info) = local_info {
                entry.insert(
                    "sha".to_string(),
                    info.get("id")
                        .and_then(|v| v.as_str())
                        .map(|s| s.to_string())
                        .map(Value::from)
                        .unwrap_or(Value::Null),
                );
                entry.insert(
                    "digests".to_string(),
                    info.get("digests").cloned().unwrap_or(Value::Array(vec![])),
                );
            } else {
                entry.insert("sha".to_string(), Value::Null);
                entry.insert("digests".to_string(), Value::Array(vec![]));
            }
            entry.insert(
                "last_checked_at".to_string(),
                Value::from(
                    std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map(|d| d.as_secs_f64())
                        .unwrap_or(0.0),
                ),
            );
            drop(metadata);
            state.pull_status.write().await.remove(image_name);
            state
                .pull_progress
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .remove(image_name);
            info!("Background pull for '{image_name}' completed successfully.");
        }
        Err(e) => {
            state
                .pull_status
                .write()
                .await
                .insert(image_name.to_string(), "pull_failed".to_string());
            let mut progress = state
                .pull_progress
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(prog) = progress.get_mut(image_name) {
                // One clean message in the UI (no doubled "failed: failed:");
                // the raw daemon string stays in `detail` for admins
                // (ANT-668).
                prog["status"] = Value::String(e.detail.clone());
                if let Some(raw) = &e.raw {
                    prog["detail"] = Value::String(raw.clone());
                }
            }
            warn!(
                "Background pull for '{image_name}' failed: {}{}",
                e.detail,
                e.raw
                    .as_ref()
                    .map(|raw| format!(" (raw: {raw})"))
                    .unwrap_or_default()
            );
        }
    }
    let _ = app;
}

/// The current wall-clock time in unix seconds (the shape used by the
/// metadata-cache timestamps).
fn now_unix_secs() -> f64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

/// The deterministic fake `get_local_image_info` record used by the
/// `fake_provider` test hook (mirrors the fake in the admin check endpoints).
fn fake_local_image_info() -> Value {
    serde_json::json!({
        "id": "sha256:local",
        "short_id": "local123",
        "digests": ["sha256:local"],
    })
}

/// Merge refreshed image metadata into the in-memory cache (keyed by image
/// name), preserving any fields the update does not refresh. With
/// `local_info` (a `get_local_image_info` result) present, writes the local
/// `sha` (image ID) / `digests` and bumps `last_checked_at`; with
/// `remote_check` (`(remote_digest, update_available)`) present, writes the
/// registry comparison and bumps `last_update_checked_at` (ANT-269).
pub async fn persist_image_metadata(
    state: &AppState,
    image_name: &str,
    local_info: Option<&Value>,
    remote_check: Option<(&str, bool)>,
) {
    if local_info.is_none() && remote_check.is_none() {
        return;
    }
    let mut metadata = state.image_metadata.write().await;
    let entry = metadata
        .entry(image_name.to_string())
        .or_insert_with(|| Value::Object(serde_json::Map::new()))
        .as_object_mut()
        .unwrap();
    if let Some(info) = local_info {
        entry.insert(
            "sha".to_string(),
            info.get("id")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string())
                .map(Value::from)
                .unwrap_or(Value::Null),
        );
        entry.insert(
            "digests".to_string(),
            info.get("digests").cloned().unwrap_or(Value::Array(vec![])),
        );
        entry.insert("last_checked_at".to_string(), Value::from(now_unix_secs()));
    }
    if let Some((remote_digest, update_available)) = remote_check {
        entry.insert("remote_digest".to_string(), Value::from(remote_digest));
        entry.insert(
            "update_available".to_string(),
            Value::Bool(update_available),
        );
        entry.insert(
            "last_update_checked_at".to_string(),
            Value::from(now_unix_secs()),
        );
    }
}

/// Inspect a locally-present image and cache its metadata (sha / digests /
/// last_checked_at) into `state.image_metadata` — the same entry shape
/// `do_pull_and_cache_image` writes. Best-effort: a missing image or an
/// unreachable daemon is logged and the entry stays unknown. The
/// `fake_provider` test hook substitutes a deterministic fake record.
/// Used by the startup warm-up, the launch path (after a launch-time pull),
/// and the background auto-update job (ANT-269).
pub async fn cache_local_image_metadata(state: &AppState, image_name: &str) {
    let local_info = if state
        .fake_provider
        .load(std::sync::atomic::Ordering::Relaxed)
    {
        Some(fake_local_image_info())
    } else {
        let provider = match DockerProvider::new(
            serde_json::json!({ "provider_config": { "image": image_name } }),
        ) {
            Ok(p) => p,
            Err(e) => {
                warn!(
                    "Local image metadata lookup failed for '{image_name}': {}",
                    e.detail
                );
                return;
            }
        };
        match provider.get_local_image_info(image_name).await {
            Some(info) => Some(info),
            None => {
                debug!("No local image found for '{image_name}'; leaving metadata unknown.");
                return;
            }
        }
    };
    persist_image_metadata(state, image_name, local_info.as_ref(), None).await;
}

/// Warm the in-memory image-metadata cache at startup (the root-cause fix for
/// the "— unknown" Image column, ANT-266/ANT-269): for each installed app's
/// image (deduped by image name), inspect the local image concurrently and
/// cache its sha/digests, so the installed-apps table shows the real image
/// identity immediately after a restart. Best-effort and non-blocking with
/// respect to failures: a missing image or a down Docker daemon is logged and
/// left unknown, and no `pull_status` changes (this is inspection, not
/// pulling). The `fake_provider` test hook is honored.
pub async fn warm_image_metadata(state: &AppState) {
    let apps = state
        .installed_apps
        .read()
        .await
        .values()
        .cloned()
        .collect::<Vec<_>>();
    let mut images: Vec<String> = apps
        .iter()
        .map(|a| a.provider_config.base.image.clone())
        .collect();
    images.sort();
    images.dedup();
    let mut tasks = Vec::new();
    for image in images {
        let state = state.clone();
        tasks.push(tokio::spawn(async move {
            cache_local_image_metadata(&state, &image).await;
        }));
    }
    for task in tasks {
        let _ = task.await;
    }
}

/// One auto-update tick (ANT-269): for each installed app's image (deduped by
/// image name, fetched concurrently, best-effort) refresh the metadata cache
/// with the local sha/digests and the registry's latest digest
/// (`update_available` = the remote digest is not among the local digests),
/// and — when `auto_update_apps` is on and at least one app using the image
/// has its `auto_update` flag on and an update is available — claim the image
/// in `pull_status` and pull it through the same background path the manual
/// Update button uses (`do_pull_and_cache_image`). A missing local image or a
/// down daemon is logged and never crashes the job. The `fake_provider` test
/// hook is honored.
pub async fn run_auto_update_tick(state: &AppState) {
    let apps = state
        .installed_apps
        .read()
        .await
        .values()
        .cloned()
        .collect::<Vec<_>>();
    let mut by_image: HashMap<String, Vec<InstalledApp>> = HashMap::new();
    for app in apps {
        by_image
            .entry(app.provider_config.base.image.clone())
            .or_default()
            .push(app);
    }
    let enabled = state
        .settings
        .get_setting(&state.db, "auto_update_apps")
        .await
        .as_bool()
        .unwrap_or(true);
    let mut tasks = Vec::new();
    for (image, image_apps) in by_image {
        let state = state.clone();
        tasks.push(tokio::spawn(async move {
            let (local_info, remote_digest) = if state
                .fake_provider
                .load(std::sync::atomic::Ordering::Relaxed)
            {
                let remote = if image == "lscr.io/linuxserver/firefox:latest" {
                    "sha256:local".to_string()
                } else {
                    "sha256:remote".to_string()
                };
                (Some(fake_local_image_info()), Some(remote))
            } else {
                let provider = match DockerProvider::new(
                    serde_json::json!({ "provider_config": { "image": image } }),
                ) {
                    Ok(p) => p,
                    Err(e) => {
                        warn!(
                            "Auto-update tick: failed to connect to Docker for '{image}': {}",
                            e.detail
                        );
                        return;
                    }
                };
                (
                    provider.get_local_image_info(&image).await,
                    provider.get_remote_image_digest(&image).await,
                )
            };
            let local_digests = local_info
                .as_ref()
                .and_then(|i| i.get("digests").and_then(|d| d.as_array()))
                .cloned()
                .unwrap_or_default();
            let update_available = remote_digest
                .as_ref()
                .map(|rd| {
                    !local_digests
                        .iter()
                        .any(|d| d.as_str().map(|s| s.contains(rd)).unwrap_or(false))
                })
                .unwrap_or(false);
            persist_image_metadata(
                &state,
                &image,
                local_info.as_ref(),
                remote_digest.as_deref().map(|rd| (rd, update_available)),
            )
            .await;
            if enabled && update_available && image_apps.iter().any(|a| a.auto_update) {
                let already = matches!(
                    state
                        .pull_status
                        .read()
                        .await
                        .get(&image)
                        .map(|s| s.as_str()),
                    Some("queued") | Some("pulling")
                );
                if !already {
                    state
                        .pull_status
                        .write()
                        .await
                        .insert(image.clone(), "queued".to_string());
                    let app = image_apps
                        .iter()
                        .find(|a| a.auto_update)
                        .cloned()
                        .unwrap_or_else(|| image_apps[0].clone());
                    tokio::spawn(async move {
                        do_pull_and_cache_image(&state, &image, Some(app)).await;
                    });
                }
            }
        }));
    }
    for task in tasks {
        let _ = task.await;
    }
}

/// The scheduled update-check job (ANT-269). The first tick runs immediately
/// at startup (the local metadata warm-up plus the registry digest
/// comparison); afterwards each tick runs every `auto_update_interval_seconds`.
/// Both settings are re-read fresh on every tick (DB-over-env-over-default
/// precedence), so admin edits apply without a restart. When
/// `auto_update_apps` is false the tick is a no-op (mirrors how the ACME job
/// no-ops when ACME is disabled); the local warm-up already ran from
/// `main.rs` at startup in either case. Each completed tick records
/// `last_check_at` / `next_check_at` in `state.auto_update_job` for
/// `GET /api/admin/apps/auto_update_status`.
pub async fn background_auto_update_job(state: AppState) {
    loop {
        let enabled = state
            .settings
            .get_setting(&state.db, "auto_update_apps")
            .await
            .as_bool()
            .unwrap_or(true);
        let interval = state
            .settings
            .get_setting(&state.db, "auto_update_interval_seconds")
            .await
            .as_i64()
            .unwrap_or(3600)
            .max(1) as u64;
        if enabled {
            run_auto_update_tick(&state).await;
        }
        let now = now_unix_secs();
        {
            let mut job = state.auto_update_job.write().await;
            job.last_check_at = Some(now);
            job.next_check_at = Some(now + interval as f64);
        } // write guard dropped here — readers (e.g. the auto_update_status
          // endpoint) no longer block for the whole sleep (ANT-348)
        tokio::time::sleep(std::time::Duration::from_secs(interval)).await;
    }
}

// ---------------------------------------------------------------------------
// BYOVPN tunnel-lifetime monitor (ANT-1645)
// ---------------------------------------------------------------------------

/// How many consecutive `wg-quick down/up` recovery attempts a degraded
/// tunnel gets before the monitor stops retrying and leaves the session
/// flagged (ANT-1645). Probing continues every tick — only the *disruptive*
/// recovery is bounded, so a peer that comes back on its own is still
/// detected and cleared. The count persists on the session row, so a server
/// restart does not reset the backoff.
pub const VPN_RECOVERY_MAX_ATTEMPTS: u32 = 2;

/// Defaults + floors for the monitor's two settings (ANT-1645). Both are
/// admin-editable (`vpn_tunnel_monitor_interval_seconds`,
/// `vpn_tunnel_stale_seconds`) and re-read fresh every tick; the floors keep
/// a misconfigured 0/negative from spinning the exec loop or marking every
/// tunnel permanently stale.
const VPN_MONITOR_DEFAULT_INTERVAL_SECS: i64 = 60;
const VPN_MONITOR_MIN_INTERVAL_SECS: i64 = 10;
const VPN_STALE_DEFAULT_SECS: i64 = 180;
const VPN_STALE_MIN_SECS: i64 = 30;

/// The scheduled tunnel-lifetime monitor (ANT-1645): each tick probes `wg
/// show wg0` inside every ready VPN session, flags stale/dead tunnels on the
/// session row, runs bounded recovery, and emits the operator-facing
/// degradation/recovery events (docs/ops.md §9). Both settings are re-read
/// fresh every tick (DB-over-env-over-default), so admin edits apply without
/// a restart. The first tick runs immediately at startup.
pub async fn background_vpn_tunnel_monitor_job(state: AppState) {
    loop {
        let interval = state
            .settings
            .get_setting(&state.db, "vpn_tunnel_monitor_interval_seconds")
            .await
            .as_i64()
            .unwrap_or(VPN_MONITOR_DEFAULT_INTERVAL_SECS)
            .max(VPN_MONITOR_MIN_INTERVAL_SECS) as u64;
        let threshold = state
            .settings
            .get_setting(&state.db, "vpn_tunnel_stale_seconds")
            .await
            .as_i64()
            .unwrap_or(VPN_STALE_DEFAULT_SECS)
            .max(VPN_STALE_MIN_SECS) as u64;
        run_vpn_monitor_tick(&state, std::time::Duration::from_secs(threshold)).await;
        tokio::time::sleep(std::time::Duration::from_secs(interval)).await;
    }
}

/// What the monitor decided for one session this tick, before the (async)
/// exec + persistence side runs. Pure so the decision table is asserted as
/// state (ANT-914) without a Docker daemon.
#[derive(Clone, Debug, PartialEq)]
enum VpnMonitorPlan {
    /// Nothing to do: healthy and unflagged, inconclusive probe, or a stale
    /// tunnel whose bounded recovery is exhausted (it stays flagged and
    /// logged — quiet, not silently ready).
    Idle,
    /// The tunnel is proven live again: clear any stale verdict.
    Clear,
    /// The tunnel is stale/dead and recovery attempts remain: run one
    /// `wg-quick down/up` cycle. Carries the operator-facing reason.
    Recover(String),
}

/// Decide one session's monitor action from its persisted flags and this
/// tick's probe verdict (ANT-1645). The decision table:
/// - `Inconclusive` → [`VpnMonitorPlan::Idle`]: a dead daemon must never
///   mark a healthy tunnel dead (and never clear a real degradation).
/// - `Healthy` + flagged → [`VpnMonitorPlan::Clear`]: the handshake is fresh
///   again (recovery worked, or the peer came back on its own).
/// - `Healthy` + unflagged → [`VpnMonitorPlan::Idle`]: nothing changed.
/// - `Stale`/`Dead` + attempts remaining → [`VpnMonitorPlan::Recover`].
/// - `Stale`/`Dead` + attempts exhausted → [`VpnMonitorPlan::Idle`]: the
///   `error!` already fired when the budget ran out; re-flagging every tick
///   would be log spam with no new information.
fn vpn_monitor_plan(
    was_stale: bool,
    attempts: u32,
    health: &crate::vpn::TunnelHealth,
) -> VpnMonitorPlan {
    use crate::vpn::TunnelHealth;
    match health {
        TunnelHealth::Inconclusive => VpnMonitorPlan::Idle,
        TunnelHealth::Healthy => {
            if was_stale {
                VpnMonitorPlan::Clear
            } else {
                VpnMonitorPlan::Idle
            }
        }
        TunnelHealth::Stale(reason) | TunnelHealth::Dead(reason) => {
            if attempts >= VPN_RECOVERY_MAX_ATTEMPTS {
                VpnMonitorPlan::Idle
            } else {
                VpnMonitorPlan::Recover(reason.clone())
            }
        }
    }
}

/// The `vpn_stale_detail` text for a failed recovery attempt: the probe
/// reason plus which attempt failed and why (ANT-1645).
fn vpn_monitor_flag_detail(reason: &str, attempt: u32, error: &str) -> String {
    format!(
        "{reason}; recovery attempt {attempt}/{VPN_RECOVERY_MAX_ATTEMPTS} failed: {error}"
    )
}

/// Extract the (app id, container id) of a session's VPN tunnel from its
/// row, or `None` when the session is not a monitored candidate: it did not
/// opt into the VPN, it is not ready yet (the launch-time tunnel gate owns
/// bring-up until then), its primary app is unknown, or no container id is
/// recorded. The container id comes from the per-app `container_registry`
/// entry (the same shape the recreate path reads), falling back to the row's
/// top-level `instance_id` for pre-registry rows.
fn vpn_monitor_candidate(session: &Value) -> Option<(String, String)> {
    if !session.get("use_vpn").and_then(|v| v.as_bool()).unwrap_or(false) {
        return None;
    }
    if !session.get("ready").and_then(|v| v.as_bool()).unwrap_or(true) {
        return None;
    }
    let app_id = session
        .get("provider_app_id")
        .and_then(|v| v.as_str())?
        .to_string();
    let instance_id = session
        .get("container_registry")
        .and_then(|r| r.get(&app_id))
        .and_then(|e| e.get("instance_id"))
        .and_then(|v| v.as_str())
        .or_else(|| session.get("instance_id").and_then(|v| v.as_str()))
        .map(str::to_string)?;
    Some((app_id, instance_id))
}

/// Read the persisted tunnel-monitor verdict off a session row (ANT-1645):
/// `(vpn_stale, vpn_stale_detail)`. Pre-monitor rows carry neither key and
/// read as healthy.
fn vpn_stale_flags(session: &Value) -> (bool, Option<String>) {
    let stale = session
        .get("vpn_stale")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let detail = if stale {
        session
            .get("vpn_stale_detail")
            .and_then(|v| v.as_str())
            .map(str::to_string)
    } else {
        None
    };
    (stale, detail)
}

/// Persist a tunnel-monitor verdict onto a session row and flush the
/// full-replace save (ANT-1645). Transitions are rare (a flag flips at
/// detection/recovery/exhaustion, not per tick), so the save is the same one
/// `mark_background_launch_failed` already pays. A failed save is logged, not
/// fatal: the in-memory row still carries the verdict and the next session
/// event retries the replace (audit finding 1's posture).
async fn set_vpn_monitor_state(
    state: &AppState,
    session_id: &str,
    stale: bool,
    detail: Option<String>,
    attempts: u32,
) {
    {
        let mut sessions = state.sessions.write().await;
        if let Some(s) = sessions.get_mut(session_id) {
            s["vpn_stale"] = Value::Bool(stale);
            s["vpn_stale_detail"] = match detail {
                Some(d) => Value::String(d),
                None => Value::Null,
            };
            s["vpn_recovery_attempts"] = Value::from(i64::from(attempts));
        }
    } // write guard dropped before the save (ANT-348)
    if let Err(e) = save_sessions(state).await {
        error!("[{session_id}] Failed to persist VPN tunnel monitor state: {e}");
    }
}

/// One monitor tick (ANT-1645): snapshot the candidate VPN sessions under a
/// read lock (no lock is held across the exec calls — ANT-348), then per
/// session probe → decide → recover/flag → persist. The exec + persistence
/// wiring is deliberately thin: the decision table lives in
/// [`vpn_monitor_plan`] and the probe/recovery state machines in
/// [`crate::vpn`], both unit-tested without a Docker daemon.
async fn run_vpn_monitor_tick(state: &AppState, threshold: std::time::Duration) {
    let candidates: Vec<(String, String, String, bool, u32)> = {
        let sessions = state.sessions.read().await;
        sessions
            .iter()
            .filter_map(|(sid, s)| {
                let (app_id, instance_id) = vpn_monitor_candidate(s)?;
                let stale = s
                    .get("vpn_stale")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let attempts = s
                    .get("vpn_recovery_attempts")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0)
                    .min(u32::MAX as u64) as u32;
                Some((sid.clone(), app_id, instance_id, stale, attempts))
            })
            .collect()
    };
    if candidates.is_empty() {
        return;
    }
    let installed = state.installed_apps.read().await.clone();
    for (session_id, app_id, instance_id, was_stale, attempts) in candidates {
        // The app must still be installed (an uninstall mid-session leaves
        // nothing to probe); the provider is built from the same app config
        // the launch path uses.
        let Some(app) = installed.get(&app_id) else {
            continue;
        };
        let Ok(provider) = DockerProvider::new(serde_json::to_value(app).unwrap_or_default())
        else {
            continue;
        };
        let health = crate::vpn::probe_tunnel_health(&provider, &instance_id, threshold).await;
        match vpn_monitor_plan(was_stale, attempts, &health) {
            VpnMonitorPlan::Idle => {
                if let crate::vpn::TunnelHealth::Inconclusive = health {
                    debug!(
                        "[{session_id}] BYOVPN monitor: tunnel probe inconclusive (exec infra failure); skipping this tick"
                    );
                }
            }
            VpnMonitorPlan::Clear => {
                info!(
                    "[{session_id}] BYOVPN monitor: the WireGuard handshake is fresh again — VPN degradation cleared"
                );
                set_vpn_monitor_state(state, &session_id, false, None, 0).await;
            }
            VpnMonitorPlan::Recover(reason) => {
                match crate::vpn::recover_tunnel(&provider, &instance_id).await {
                    Ok(()) => {
                        info!(
                            "[{session_id}] BYOVPN monitor: tunnel was degraded ({reason}); recovery re-established the handshake"
                        );
                        set_vpn_monitor_state(state, &session_id, false, None, 0).await;
                    }
                    Err(e) => {
                        let attempt = attempts + 1;
                        let detail = vpn_monitor_flag_detail(&reason, attempt, &e);
                        if attempt >= VPN_RECOVERY_MAX_ATTEMPTS {
                            // Fail loud, exactly once: the budget is spent and
                            // the session stays flagged (visible, not silently
                            // ready) until the tunnel heals or the user recreates.
                            error!(
                                "[{session_id}] BYOVPN monitor: tunnel recovery exhausted after {VPN_RECOVERY_MAX_ATTEMPTS} attempts — {detail}"
                            );
                        } else if !was_stale {
                            // Edge-triggered first detection: one warn per
                            // degradation episode, never one per tick.
                            warn!(
                                "[{session_id}] BYOVPN monitor: tunnel degraded — {detail}"
                            );
                        } else {
                            debug!(
                                "[{session_id}] BYOVPN monitor: retrying tunnel recovery ({attempt}/{VPN_RECOVERY_MAX_ATTEMPTS}) — {detail}"
                            );
                        }
                        set_vpn_monitor_state(state, &session_id, true, Some(detail), attempt)
                            .await;
                    }
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Launch-time selkies capability probe (ANT-438)
// ---------------------------------------------------------------------------

/// Parse `selkies --version` output (`selkies 2.0.0`) into
/// `(major_version, version_string)`.
pub fn parse_selkies_version(output: &str) -> Option<(u32, String)> {
    for tok in output.split_whitespace() {
        let tok = tok.trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '.');
        let mut parts = tok.split('.');
        let Some(major) = parts.next() else { continue };
        let Some(major) = major.parse::<u32>().ok() else {
            continue;
        };
        let rest_ok = parts.all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()));
        if rest_ok {
            return Some((major, tok.to_string()));
        }
    }
    None
}

/// Classify the response of a `GET {subfolder}api/sessions` probe
/// (ANT-438, probe step 1).
///
/// - JSON (200 open / 401 secure): the selkies 2.x token API exists ⇒
///   `Secure`.
/// - 401 with a plain-text body (`"Unauthorized"`): selkies' own secure-mode
///   401 (basic auth passed, session token missing) ⇒ `Secure`. An nginx
///   basic-auth failure, by contrast, answers `text/html`.
/// - HTML: nginx answered instead of selkies — either the pre-2.0
///   xrdp/guacd SPA fallback (Phase 0 finding (f)) or a transient startup
///   error page. Left ambiguous so step 2 (exec) arbitrates.
/// - Anything else: ambiguous.
pub fn classify_sessions_probe(status: u16, content_type: Option<&str>) -> Option<SelkiesProbe> {
    let ct = content_type.unwrap_or("");
    if ct.contains("application/json") || (status == 401 && ct.contains("text/plain")) {
        Some(SelkiesProbe::Secure { version: None })
    } else {
        None
    }
}

/// Probe a freshly launched app container's selkies capability (ANT-438).
///
/// 1. Plain HTTP `GET {subfolder}api/sessions` to the container's port: a
///    JSON response means the selkies 2.x token API is present; an HTML
///    response means the pre-2.0 stack (Phase 0 finding (f)).
/// 2. When that is ambiguous, confirm by exec: `selkies --version` —
///    major < 2 or a missing binary means pre-2.0.
/// 3. When exec is inconclusive too, the initial token-table push is the
///    arbiter — the same fallback the lazy share promotion uses (ANT-305).
///
/// The session must already carry `master_token` (and the `ip`/`port` of the
/// launched container) so step 3 can authenticate the push.
pub async fn probe_selkies_capability(
    state: &AppState,
    provider: &DockerProvider,
    session: &Value,
    session_id: &str,
) -> SelkiesProbe {
    let ip = session.get("ip").and_then(|v| v.as_str()).unwrap_or("");
    let port = session.get("port").and_then(|v| v.as_u64()).unwrap_or(0);
    let url = format!("http://{ip}:{port}/api/apps/session/{session_id}/api/sessions");
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(3))
        .build()
        .unwrap_or_default();
    // Accepted risk (code-scanning #78, rust/cleartext-transmission): cleartext
    // HTTP GET to the locally-launched app container over the host Docker
    // bridge, not an external/untrusted network. Carries `session_id` (+ optional
    // Basic auth); exposure is bounded to host-level (same-host) attackers.
    // Upgrading to loopback TLS / a sidecar is a separate future follow-up, not
    // part of this release.
    let mut req = client.get(&url);
    if let (Some(user), Some(pass)) = (
        session.get("custom_user").and_then(|v| v.as_str()),
        session.get("password").and_then(|v| v.as_str()),
    ) {
        let b64 = base64::engine::general_purpose::STANDARD.encode(format!("{user}:{pass}"));
        req = req.header(reqwest::header::AUTHORIZATION, format!("Basic {b64}"));
    }
    if let Some(verdict) = match req.send().await {
        Ok(resp) => {
            let status = resp.status().as_u16();
            let ct = resp
                .headers()
                .get(reqwest::header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_string();
            let body = resp.text().await.unwrap_or_default();
            let preview: String = body.chars().take(80).collect();
            let verdict = classify_sessions_probe(status, Some(&ct));
            info!(
                "[{session_id}] Capability probe step 1 (GET /api/sessions): status={status} content-type={ct} body={preview:?} => {:?}",
                verdict
            );
            verdict
        }
        Err(e) => {
            info!("[{session_id}] Capability probe step 1 inconclusive (transport): {e}");
            None
        }
    } {
        return verdict;
    }

    // Step 2: confirm by exec when the HTTP answer is ambiguous.
    let instance_id = session
        .get("instance_id")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    if let Some((code, out)) = provider
        .container_exec(
            instance_id,
            &["selkies".to_string(), "--version".to_string()],
            None,
        )
        .await
    {
        let preview: String = out.chars().take(80).collect();
        info!(
            "[{session_id}] Capability probe step 2 (exec selkies --version): code={code} output={preview:?}"
        );
        if let Some((major, version)) = parse_selkies_version(&out) {
            return if major >= 2 {
                SelkiesProbe::Secure {
                    version: Some(version),
                }
            } else {
                SelkiesProbe::Legacy {
                    version: Some(version),
                }
            };
        }
        // The exec ran but the binary is missing: pre-2.0 stack.
        if code == 127 || out.contains("not found") || out.contains("No such file") {
            return SelkiesProbe::Legacy { version: None };
        }
        // Ran without a recognizable version: fall through to step 3.
    }

    // Step 3: the token-table push is the arbiter (ANT-305 fallback).
    if vreckan_collab::collaboration::push_token_table(state, session_id, session).await {
        SelkiesProbe::Secure { version: None }
    } else {
        SelkiesProbe::Legacy { version: None }
    }
}

// ---------------------------------------------------------------------------
// The launch flow
// ---------------------------------------------------------------------------

/// The file an app launch opens (audit finding 15): either bytes already in
/// memory, or a path to a file on the server that gets copied disk-to-disk.
pub enum LaunchFileSource {
    /// File bytes already in memory (the chunked upload path reassembles them).
    Bytes(Vec<u8>),
    /// A file that already exists on the server. It is copied into the
    /// shared-files area with a bounded buffer, so multi-GB stored files never
    /// sit in memory (audit finding 15).
    Path(std::path::PathBuf),
}

/// The shared launch logic behind every launch endpoint. Mirrors
/// `api._launch_common`. Builds the env/volume/GPU config, launches the
/// container via the Docker provider, records the session, and returns the
/// session URL + id.
#[allow(clippy::too_many_arguments)]
pub async fn launch_common(
    state: &AppState,
    application_id: &str,
    username: &str,
    effective_settings: &Value,
    home_name: Option<&str>,
    extra_env: HashMap<String, String>,
    language: Option<&str>,
    selected_gpu: Option<&str>,
    file_source: Option<LaunchFileSource>,
    filename: Option<&str>,
    open_file_on_launch: bool,
    forced_rw_mount: Option<&str>,
    launch_in_room_mode: bool,
    wayland_mode: bool,
    session_name: Option<&str>,
    check_access: bool,
    use_vpn: bool,
) -> Result<LaunchResponse, (StatusCode, String)> {
    let settings = &state.settings;

    // --- Resolve the app ----------------------------------------------------
    let app = state
        .installed_apps
        .read()
        .await
        .get(application_id)
        .cloned()
        .ok_or_else(|| {
            (
                StatusCode::NOT_FOUND,
                format!("Application with ID '{application_id}' not found."),
            )
        })?;

    // --- Per-app access control --------------------------------------------
    if check_access {
        let user_groups = user_manager::get_user(&state.db, username)
            .await
            .map(|u| u.map(|u| u.groups).unwrap_or_default())
            .unwrap_or_default();
        if !user_can_access_app(&app, username, &user_groups) {
            info!(
                "[{username}] Launch denied for '{}': users={:?} groups={:?}",
                app.name, app.users, app.groups
            );
            return Err((
                StatusCode::FORBIDDEN,
                format!("You do not have access to '{}'.", app.name),
            ));
        }
    }

    // --- Session identity ---------------------------------------------------
    let session_id = uuid::Uuid::new_v4().to_string();
    let access_token = random_token(32);
    let subfolder = format!("/api/apps/session/{session_id}/");
    let mut launch_context: Option<Value> = None;

    // Room-mode launches mint the master token + controller/viewer tokens.
    // Plain launches mint the master token too, so the session can enter
    // selkies secure mode at launch with the owner as a first-class
    // controller (ANT-438). A pre-2.0 container ignores the env var and the
    // launch-time capability probe rolls the session back to the legacy
    // path (the documented pre-2.0 fallback).
    let (master_token, controller_token, viewer_token) = if launch_in_room_mode {
        (
            Some(random_token(32)),
            Some(random_token(16)),
            Some(random_token(16)),
        )
    } else {
        (Some(random_token(32)), None, None)
    };
    let custom_user = random_uuid();
    let password = random_uuid();

    // --- Environment (layered) ---------------------------------------------
    let schema = state.template_schema.read().await.clone();
    let mut final_env = schema_default_env(&schema);
    final_env.insert("SUBFOLDER".into(), subfolder);
    final_env.insert("PUID".into(), settings.puid.to_string());
    final_env.insert("PGID".into(), settings.pgid.to_string());
    final_env.insert("CUSTOM_USER".into(), custom_user.clone());
    final_env.insert("PASSWORD".into(), password.clone());
    final_env.insert("TZ".into(), "America/Phoenix".into());
    final_env.insert("SELKIES_ALLOWED_ORIGINS".into(), "*".into());
    if let Some(mt) = &master_token {
        final_env.insert("SELKIES_MASTER_TOKEN".into(), mt.clone());
    }

    // App template env + docker overrides.
    let template = state
        .app_templates
        .read()
        .await
        .get(&app.app_template)
        .cloned();
    let mut docker_overrides_from_template = HashMap::new();
    match &template {
        Some(t) => {
            if let Some(raw) = t.get("settings") {
                let mut template_settings = HashMap::new();
                if let Some(obj) = raw.as_object() {
                    for (k, v) in obj {
                        if !k.starts_with("DOCKER_") {
                            if let Some(s) = v.as_str() {
                                template_settings.insert(k.clone(), s.to_string());
                            }
                        }
                    }
                }
                docker_overrides_from_template = extract_docker_overrides(raw);
                final_env.extend(template_settings);
            }
        }
        None => {
            warn!(
                "[{session_id}] Template '{}' not found for app '{}'. Using container defaults.",
                app.app_template, app.name
            );
        }
    }

    final_env.extend(extra_env);
    if let Some(lang) = language {
        if lang.to_lowercase() != "en_us.utf-8" {
            final_env.insert("LC_ALL".into(), lang.to_string());
        }
    }
    for env_override in &app.provider_config.env {
        final_env.insert(env_override.name.clone(), env_override.value.clone());
    }
    // Always emit an explicit PIXELFLUX_WAYLAND value. Images (e.g. the
    // linuxserver ones) bake `PIXELFLUX_WAYLAND=true` into their config, and a
    // missing launch-env entry would let that default survive a Wayland-off
    // launch. Placed after every other env layer so the launch-time choice is
    // authoritative (on -> "true", off -> "false").
    final_env.insert(
        "PIXELFLUX_WAYLAND".into(),
        if wayland_mode { "true" } else { "false" }.into(),
    );
    if let Some(sn) = session_name {
        final_env.insert("TITLE".into(), format!("{} - {}", app.name, sn));
    }

    // URL launch context + CLI env var mapping.
    if let Some(url) = final_env.get("VRECKAN_URL") {
        launch_context = Some(serde_json::json!({ "type": "url", "value": url }));
        if let Some(url_env_var) = &app.provider_config.url_env_var {
            final_env.insert(url_env_var.clone(), url.clone());
        }
    }

    // --- Docker config (layered overrides) ----------------------------------
    let mut app_config_dict = serde_json::to_value(&app).unwrap_or_default();
    apply_base_docker_overrides(&mut app_config_dict, &schema);
    if !docker_overrides_from_template.is_empty() {
        if let Some(obj) = app_config_dict.as_object_mut() {
            let pc = obj
                .entry("provider_config")
                .or_insert_with(|| Value::Object(serde_json::Map::new()));
            if let Some(pc_obj) = pc.as_object_mut() {
                let overrides = pc_obj
                    .entry("docker_overrides")
                    .or_insert_with(|| Value::Object(serde_json::Map::new()));
                if let Some(ov_obj) = overrides.as_object_mut() {
                    for (k, v) in docker_overrides_from_template {
                        match ov_obj.get_mut(&k) {
                            None => {
                                ov_obj.insert(k, v);
                            }
                            Some(existing) => {
                                if k == "devices" || k == "volumes" {
                                    if let (Some(a), Some(b)) =
                                        (existing.as_array_mut(), v.as_array())
                                    {
                                        for item in b {
                                            if !a.contains(item) {
                                                a.push(item.clone());
                                            }
                                        }
                                    }
                                } else if k == "environment" {
                                    if let (Some(a), Some(b)) =
                                        (existing.as_object_mut(), v.as_object())
                                    {
                                        for (ek, ev) in b {
                                            a.entry(ek.clone()).or_insert_with(|| ev.clone());
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    // --- Volumes + home directory ------------------------------------------
    let mut volumes: HashMap<String, VolumeSpec> = HashMap::new();
    // Every branch of the chain below assigns `host_mount_path`, so no
    // initializer (an initial `None` would be a never-read assignment).
    let mut host_mount_path: Option<String>;
    let mut shared_files_path: Option<String> = None;

    let is_persistent_launch = effective_settings
        .get("persistent_storage")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
        && (home_name.is_none()
            || home_name
                .map(|h| h.to_lowercase() != "cleanroom")
                .unwrap_or(true));

    let ephemeral_base = format!("{}/vreckan_ephemeral", settings.storage_path);

    if let Some(forced) = forced_rw_mount {
        let p = forced.to_string();
        std::fs::create_dir_all(&p).ok();
        host_mount_path = Some(p);
    } else if app.is_meta_app {
        let template_path = format!(
            "{}/{}",
            settings.home_templates_path,
            app.home_template_name.clone().unwrap_or_default()
        );
        if !std::path::Path::new(&template_path).is_dir() {
            return Err((
                StatusCode::INTERNAL_SERVER_ERROR,
                format!(
                    "Home directory template for meta app '{}' not found on server.",
                    app.name
                ),
            ));
        }
        if is_persistent_launch {
            let sanitized = sanitize_for_filename(&app.name);
            let dir = format!("auto-{sanitized}");
            let p = format!("{}/{}/{}", settings.storage_path, username, dir);
            if !std::path::Path::new(&p).exists() {
                info!(
                    "[{session_id}] First launch for meta-app. Copying template '{}' for user '{username}'.",
                    app.home_template_name.as_deref().unwrap_or("")
                );
                copy_tree(&template_path, &p);
            }
            host_mount_path = Some(p);
            shared_files_path = Some(format!(
                "{}/{}/_vreckan_shared_files",
                settings.storage_path, username
            ));
        } else {
            let p = format!("{}/{}", ephemeral_base, uuid::Uuid::new_v4());
            info!(
                "[{session_id}] Launching meta-app in cleanroom mode. Copying template to ephemeral storage."
            );
            copy_tree(&template_path, &p);
            host_mount_path = Some(p);
            shared_files_path = Some(format!("{}/{}_shared", ephemeral_base, session_id));
            std::fs::create_dir_all(shared_files_path.as_ref().unwrap()).ok();
        }
    } else {
        let use_persistent = effective_settings
            .get("persistent_storage")
            .and_then(|v| v.as_bool())
            .unwrap_or(false)
            && app.home_directories;
        let effective_home = if use_persistent {
            home_name
        } else {
            Some("cleanroom")
        };
        match effective_home {
            Some(h) if h.to_lowercase() != "cleanroom" => {
                let p =
                    std::path::Path::new(&format!("{}/{}/{}", settings.storage_path, username, h))
                        .to_string_lossy()
                        .into_owned();
                if !std::path::Path::new(&p).is_dir() {
                    return Err((
                        StatusCode::NOT_FOUND,
                        format!("Home directory '{h}' not found."),
                    ));
                }
                host_mount_path = Some(p);
                shared_files_path = Some(format!(
                    "{}/{}/_vreckan_shared_files",
                    settings.storage_path, username
                ));
            }
            _ => {
                let p = format!("{}/{}", ephemeral_base, uuid::Uuid::new_v4());
                // The ephemeral home dir is bind-mounted into the container, so
                // it must exist on the host before the container is created
                // (Docker rejects a bind whose source path is missing).
                std::fs::create_dir_all(&p).ok();
                let shared = format!("{}/{}_shared", ephemeral_base, session_id);
                std::fs::create_dir_all(&shared).ok();
                host_mount_path = Some(p);
                shared_files_path = Some(shared);
            }
        }
    }

    // --- GPU selection ------------------------------------------------------
    let gpus = state.available_gpus.read().await.clone();
    let global_default = state.global_default_gpu.read().await.clone();
    let mut gpu_config: Option<GpuInfo> = None;
    let user_selected_gpu = selected_gpu.map(|g| !g.is_empty()).unwrap_or(false)
        && effective_settings
            .get("gpu")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
    if user_selected_gpu {
        let sel = selected_gpu.unwrap_or("");
        let gpu_info = gpus.iter().find(|g| g.device == sel).cloned();
        let gpu_info = match gpu_info {
            Some(g) => g,
            None => {
                return Err((
                    StatusCode::BAD_REQUEST,
                    format!("Selected GPU '{sel}' is not available."),
                ))
            }
        };
        if gpu_info.r#type.as_deref() == Some("nvidia") && !app.provider_config.base.nvidia_support
        {
            return Err((
                StatusCode::BAD_REQUEST,
                format!("App '{}' does not support Nvidia GPUs.", app.name),
            ));
        }
        if gpu_info.r#type.as_deref() == Some("dri3") && !app.provider_config.base.dri3_support {
            return Err((
                StatusCode::BAD_REQUEST,
                format!("App '{}' does not support DRI3 GPUs.", app.name),
            ));
        }
        gpu_config = Some(gpu_info);
    } else if let Some(gd) = &global_default {
        if let Some(gpu_info) = gpus.iter().find(|g| &g.device == gd).cloned() {
            let ok = (gpu_info.r#type.as_deref() != Some("nvidia")
                || app.provider_config.base.nvidia_support)
                && (gpu_info.r#type.as_deref() != Some("dri3")
                    || app.provider_config.base.dri3_support);
            if ok {
                info!(
                    "[{session_id}] Using global default GPU '{}' for '{}'.",
                    gpu_info.device, app.name
                );
                gpu_config = Some(gpu_info);
            }
        }
    }
    if let Some(g) = &gpu_config {
        if g.r#type.as_deref() == Some("dri3")
            || (g.r#type.as_deref() == Some("nvidia") && wayland_mode)
        {
            final_env.insert("DRI_NODE".into(), g.device.clone());
            final_env.insert("DRINODE".into(), g.device.clone());
        }
    }

    // --- Autostart script injection ----------------------------------------
    let (autostart_content, autostart_subpath) =
        resolve_autostart(state, &app, wayland_mode, &session_id);
    if let (Some(content), Some(subpath)) = (&autostart_content, &autostart_subpath) {
        let mut hmp = host_mount_path.clone();
        if hmp.is_none() {
            let p = format!("{}/{}", ephemeral_base, uuid::Uuid::new_v4());
            info!("[{session_id}] Created ephemeral storage for autostart script.");
            hmp = Some(p);
            host_mount_path = hmp.clone();
        }
        if let Some(hmp) = &hmp {
            let autostart_file = format!("{hmp}/{subpath}");
            if let Some(parent) = std::path::Path::new(&autostart_file).parent() {
                std::fs::create_dir_all(parent).ok();
            }
            if let Err(e) = std::fs::write(&autostart_file, content) {
                warn!("[{session_id}] Failed to write autostart script: {e}");
            }
        }
    }

    // Ephemeral (cleanroom) launch: the home directory lives under the
    // ephemeral base, so the container is short-lived by design. It gets the
    // `no` restart policy (never resurrected by a daemon restart) and is
    // reaped on session stop and on server shutdown (ANT-378).
    let is_ephemeral_launch = host_mount_path
        .as_deref()
        .is_some_and(|p| p.starts_with(&ephemeral_base));

    // --- Build the volume mounts -------------------------------------------
    let prefix_map = state.path_prefix_map.read().await.clone();
    if let Some(hmp) = &host_mount_path {
        // The host (bind source) path must be absolute for Docker; resolve any
        // relative path against the CWD (mirrors Python's `os.path.abspath`).
        let translated = abspath(&translate_path_to_host(&prefix_map, hmp));
        volumes.insert(
            translated,
            VolumeSpec {
                bind: settings.container_config_path.clone(),
                mode: "rw".into(),
            },
        );
    }
    if let Some(sfp) = &shared_files_path {
        std::fs::create_dir_all(sfp).ok();
        let translated = abspath(&translate_path_to_host(&prefix_map, sfp));
        volumes.insert(
            translated,
            VolumeSpec {
                bind: format!("{}/Desktop/files", settings.container_config_path),
                mode: "rw".into(),
            },
        );
        // ANT-1728: pre-create the nested bind destination inside the home
        // staging dir. When the shared-files target (`{container_config}/
        // Desktop/files`) is nested inside the home mount, the container
        // runtime auto-creates the missing destination *inside* the home bind
        // as root:root; the unprivileged server then cannot remove it on
        // stop and `vreckan_ephemeral/<uuid>/Desktop/files` survives as
        // residue. Creating it here (server-owned) leaves the runtime nothing
        // to auto-create, so the whole staging tree reclaims cleanly.
        //
        // Stage it at the SERVER-side path, not the translated (daemon-side)
        // bind source. `create_dir_all` runs in the server's namespace, and
        // the prefix map is derived from the self-container's own mounts, so
        // the server-side path is exactly what maps through the server bind
        // onto the host directory the daemon mounts. The translated host path
        // is unreachable from inside the server container, so staging there
        // drops the skeleton in the container's own filesystem and leaves the
        // daemon to auto-create the real destination root:root — the residue
        // this fix exists to prevent. This also keeps the skeleton on the same
        // path `cleanup_ephemeral` later removes.
        if is_ephemeral_launch {
            if let Some(hmp) = host_mount_path.as_deref() {
                std::fs::create_dir_all(format!("{hmp}/Desktop/files")).ok();
            }
        }
        // Write the uploaded file into the shared-files area, optionally open it.
        if let (Some(src), Some(fname)) = (&file_source, filename) {
            let file_dest_dir = sfp.clone();
            std::fs::create_dir_all(&file_dest_dir).ok();
            let actual_filename = get_unique_filename(&file_dest_dir, fname);
            let file_location = format!("{file_dest_dir}/{actual_filename}");
            match src {
                LaunchFileSource::Bytes(bytes) => {
                    std::fs::write(&file_location, bytes).ok();
                }
                // `std::fs::copy` streams through a bounded internal buffer,
                // so a multi-GB stored file is moved disk-to-disk without a
                // full in-memory copy (audit finding 15).
                LaunchFileSource::Path(source) => {
                    std::fs::copy(source, &file_location).ok();
                }
            }
            if open_file_on_launch {
                let container_file_path = format!(
                    "{}/Desktop/files/{actual_filename}",
                    settings.container_config_path
                );
                final_env.insert("VRECKAN_FILE".into(), container_file_path);
                launch_context = Some(serde_json::json!({ "type": "file", "value": fname }));
            }
        }
    }
    // `file_path` launches point `VRECKAN_FILE` at a server-side file via the
    // endpoint env; give them the same `launch_context` as the file-upload
    // path so session listings are consistent (ANT-234).
    if launch_context.is_none() {
        if let Some(fp) = final_env.get("VRECKAN_FILE").map(|v| v.as_str()) {
            let fname = std::path::Path::new(fp)
                .file_name()
                .and_then(|f| f.to_str())
                .unwrap_or(fp);
            launch_context = Some(serde_json::json!({ "type": "file", "value": fname }));
        }
    }
    apply_external_mounts(&mut volumes, username, host_mount_path.as_deref());

    // --- BYOVPN (ANT-850): stage the per-session wg0.conf + read-only mount --
    // When the caller opted in ("Use my VPN"), read the user's stored profile
    // plus the on-disk private key, stage a per-session `0400` wg0.conf in the
    // secret store, and bind-mount it read-only at /etc/wireguard/wg0.conf. The
    // image-side mod installs `wireguard-tools` (ANT-1598); the server then brings
    // `wg0` up from that file once the container is ready (see `bring_up_tunnel`).
    // The staged file holds the private key, so the key never appears in the
    // launch form, the DB, or the API (security sign-off, ANT-850).
    if use_vpn {
        let profile = match crate::vpn::load_profile(state, username).await {
            Some(p) => p,
            None => {
                return Err((
                    StatusCode::BAD_REQUEST,
                    "No VPN is configured. Add one in the VPN panel first.".to_string(),
                ))
            }
        };
        let key = crate::vpn::read_key(settings, username).ok_or_else(|| {
            (
                StatusCode::BAD_REQUEST,
                "VPN key not found on the server.".to_string(),
            )
        })?;
        // The peer PreSharedKey, when the tunnel is PSK-only (ANT-1538): it is
        // stored owner-only in the secret store like the key and is threaded
        // into the rendered conf; `None` for keyless tunnels.
        let psk = crate::vpn::read_psk(settings, username);
        let conf = crate::vpn::render_conf(&profile, &key, psk.as_deref());
        // File I/O off the reactor. `stage_session_conf` only needs the secrets
        // dir, so an owned `Settings` clone is moved into the 'static closure —
        // the outer `&Settings` borrow (tied to `state`) is not 'static enough
        // for `spawn_blocking`.
        let settings_owned = settings.clone();
        let sid = session_id.clone();
        let host_conf = tokio::task::spawn_blocking(move || {
            crate::vpn::stage_session_conf(&settings_owned, &sid, &conf)
        })
        .await
        .map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("VPN staging task failed: {e}"),
            )
        })?
        .map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("Failed to stage the VPN configuration: {e}"),
            )
        })?;
        let host_conf_path = host_conf.to_string_lossy().to_string();
        let translated = abspath(&translate_path_to_host(&prefix_map, &host_conf_path));
        volumes.insert(
            translated,
            VolumeSpec {
                bind: "/etc/wireguard/wg0.conf".into(),
                mode: "ro".into(),
            },
        );
        final_env.insert("VRECKAN_VPN".into(), "1".into());

        // (ANT-1598) Sideload the LSIO mod that apt-installs `wireguard-tools`
        // at boot. The mod is a static resource written once under the data
        // root (idempotent) and bind-mounted read-only at /mods/{name}; the
        // image's `run_mods_local` (gated by DOCKER_MODS + DOCKER_MODS_SIDELOAD)
        // copies it to / and its `init-mods-package-install` hook runs
        // `apt-get install` on the listed packages. That hook is gated ahead of
        // `svc-nginx` in the image's s6 graph, so the `wg` tool is present by the
        // time the container passes its readiness health check.
        let settings_for_mod = settings.clone();
        let (mod_dir, sudo_mod_dir) = tokio::task::spawn_blocking(
            move || -> std::io::Result<(std::path::PathBuf, std::path::PathBuf)> {
                let dir = crate::vpn::write_vpn_mod(&settings_for_mod)?;
                let sudo = crate::vpn::write_sudo_mod(&settings_for_mod)?;
                Ok((dir, sudo))
            },
        )
        .await
        .map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("VPN mod write task failed: {e}"),
            )
        })?
        .map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("Failed to prepare the VPN mods: {e}"),
            )
        })?;
        let mod_dir_path = mod_dir.to_string_lossy().to_string();
        let mod_host = abspath(&translate_path_to_host(&prefix_map, &mod_dir_path));
        volumes.insert(
            mod_host,
            VolumeSpec {
                bind: format!("/mods/{}", crate::vpn::VPN_MOD_NAME),
                mode: "ro".into(),
            },
        );
        // (ANT-1648 2-A) The sudo-revocation mod ships beside the wg mod: the
        // image's `%sudo ... NOPASSWD: ALL` line would otherwise let anything
        // in the session's desktop become root without a password — the
        // host-side kill-switch would be trivially undone from inside (e.g. by
        // rewriting resolv.conf back). The mod's sudoers drop-in re-states
        // the group rule without NOPASSWD and turns on sudo usage logging;
        // the bring-up's `verify_sudo_posture` probe fails the session closed
        // when the revocation did not take effect.
        let sudo_mod_dir_path = sudo_mod_dir.to_string_lossy().to_string();
        let sudo_mod_host = abspath(&translate_path_to_host(&prefix_map, &sudo_mod_dir_path));
        volumes.insert(
            sudo_mod_host,
            VolumeSpec {
                bind: format!("/mods/{}", crate::vpn::SUDO_MOD_NAME),
                mode: "ro".into(),
            },
        );
        // Merge rather than clobber (ANT-1598 F2): an app image or template
        // that already declares a `DOCKER_MODS` list keeps it, with ours
        // appended. `DOCKER_MODS_SIDELOAD=true` is what makes the image apply
        // our local mod — note it is *global* in the image's dispatch, so a
        // pre-existing remote mod sharing the list would be skipped by
        // `run_mods_local`. That is latent (no catalog app declares one today);
        // the warn keeps it loud and `docs/BYOVPN.md` records the constraint.
        // Capture the app/template-declared list *before* ours is appended, so
        // the warn fires on the app's own mods rather than on our first
        // (list-creating) append.
        let app_declared_mods = final_env
            .get("DOCKER_MODS")
            .cloned()
            .filter(|s| !s.trim().is_empty());
        append_docker_mod(&mut final_env, crate::vpn::VPN_MOD_NAME);
        append_docker_mod(&mut final_env, crate::vpn::SUDO_MOD_NAME);
        let mod_list = final_env.get("DOCKER_MODS").cloned().unwrap_or_default();
        final_env.insert("DOCKER_MODS_SIDELOAD".into(), "true".into());
        if app_declared_mods.is_some() {
            warn!(
                "[{session_id}] BYOVPN: the app already declares DOCKER_MODS ({mod_list}); vreckan-wg and vreckan-sudo were appended. LSIO applies DOCKER_MODS_SIDELOAD to every entry, so the app's own mod(s) are skipped by run_mods_local for this session."
            );
        }

        // (ANT-1598) `wg-quick up wg0` creates the wireguard net device, which
        // needs `NET_ADMIN`. The app user (PUID) lacks it, so the background
        // bring-up runs via `docker exec -u root`. Merge the cap into the launch
        // without clobbering caps an app template already declares.
        ensure_net_admin(&mut app_config_dict);

        info!(
            "[{session_id}] BYOVPN enabled for {username} (endpoint {}): staged wg0.conf (ro /etc/wireguard/wg0.conf) + mods (ro /mods/vreckan-wg, ro /mods/vreckan-sudo, DOCKER_MODS sideload), NET_ADMIN added",
            profile.endpoint
        );
    }

    // --- Launch the container ----------------------------------------------
    let network = state.discovered_network.read().await.clone();

    let initial_tokens = if launch_in_room_mode {
        let mut ct = serde_json::Map::new();
        ct.insert("role".into(), Value::String("controller".into()));
        ct.insert("slot".into(), Value::Null);
        let mut obj = serde_json::Map::new();
        // The key is the controller token value itself (mirrors Python, where
        // the dict is `{ controller_token: {...} }`).
        obj.insert(
            controller_token.clone().unwrap_or_default(),
            Value::Object(ct),
        );
        Some(Value::Object(obj))
    } else {
        // Plain session: the owner is addressed in the token table by the
        // session access token (the same mapping `push_token_table` uses for
        // a plain session), with first-class MK control. This is what keeps
        // the owner on a distinct token identity from any share-minted
        // visitor, so neither displaces the other on slot 1 (ANT-438).
        let mut ct = serde_json::Map::new();
        ct.insert("role".into(), Value::String("controller".into()));
        ct.insert("slot".into(), Value::Null);
        ct.insert("mk_control".into(), Value::Bool(true));
        let mut obj = serde_json::Map::new();
        obj.insert(access_token.clone(), Value::Object(ct));
        Some(Value::Object(obj))
    };

    // The launch parameters, stored in the session's container registry so a
    // missing container can be re-launched (recreate / relaunch after reboot).
    let mut launch_kwargs = serde_json::Map::new();
    launch_kwargs.insert("session_id".into(), Value::String(session_id.clone()));
    launch_kwargs.insert(
        "env_vars".into(),
        serde_json::to_value(&final_env).unwrap_or_default(),
    );
    launch_kwargs.insert(
        "volumes".into(),
        serde_json::to_value(&volumes).unwrap_or_default(),
    );
    launch_kwargs.insert(
        "gpu_config".into(),
        serde_json::to_value(&gpu_config).unwrap_or_default(),
    );
    launch_kwargs.insert(
        "network".into(),
        serde_json::to_value(&network).unwrap_or_default(),
    );
    launch_kwargs.insert("ephemeral".into(), Value::Bool(is_ephemeral_launch));
    if launch_in_room_mode {
        launch_kwargs.insert("is_collaboration".into(), Value::Bool(true));
    }
    // Both room and plain launches carry the master token + initial token
    // table so a recreate/relaunch (which replays `launch_kwargs`) restores
    // the session's secure mode (ANT-438).
    if let Some(mt) = &master_token {
        launch_kwargs.insert(
            "master_token".into(),
            serde_json::to_value(mt).unwrap_or_default(),
        );
        if let Some(it) = &initial_tokens {
            launch_kwargs.insert("initial_tokens".into(), it.clone());
        }
    }

    // Test hook: when `fake_provider` is set, skip the real Docker daemon and
    // record the launch kwargs + app config (mirrors the Python FakeProvider).
    // The real branch keeps the provider alive so the launch-time capability
    // probe can exec into the container (ANT-438).
    let (instance_details, launch_digest, probe_provider, wait_env, wait_initial_tokens) = if state
        .fake_provider
        .load(std::sync::atomic::Ordering::Relaxed)
    {
        let mut rec = serde_json::Map::new();
        rec.insert("app_config".into(), app_config_dict.clone());
        rec.insert("launch_kwargs".into(), Value::Object(launch_kwargs.clone()));
        *state
            .fake_provider_record
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(Value::Object(rec));
        (
            LaunchResult {
                instance_id: "ctr-1".into(),
                ip: "10.0.0.5".into(),
                port: 3000,
            },
            None,
            None,
            Some(std::collections::HashMap::new()),
            None,
        )
    } else {
        let provider = match DockerProvider::new(app_config_dict.clone()) {
            // Launch-time pulls (image missing locally) join the same
            // process-wide pull cap (ANT-668); the provider acquires
            // the permit inside `pull_image`.
            Ok(p) => p.with_pull_sem(state.pull_semaphore().await),
            Err(e) => {
                return Err((
                    StatusCode::from_u16(e.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
                    e.detail,
                ))
            }
        };
        // ANT-654: the readiness wait + capability probe run in a
        // background task, so the launch response returns as soon as the
        // container is created and started. The background task gets its
        // own copies of the env (health-check auth + SUBFOLDER) and the
        // initial token table.
        let wait_env = Some(final_env.clone());
        let wait_initial_tokens = initial_tokens.clone();
        let result = provider
            .launch(
                &session_id,
                final_env,
                volumes,
                &prefix_map,
                gpu_config.clone(),
                network,
                launch_in_room_mode,
                master_token.clone(),
                initial_tokens,
                is_ephemeral_launch,
            )
            .await;
        let details = match result {
            Ok(d) => d,
            Err(e) => {
                cleanup_ephemeral(&host_mount_path, &ephemeral_base);
                return Err((
                    StatusCode::from_u16(e.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
                    e.detail,
                ));
            }
        };
        // Record the launch digest (best-effort) for out-of-date detection.
        let digest = provider
            .get_remote_image_digest(&app.provider_config.base.image)
            .await;
        (
            details,
            digest,
            Some(provider),
            wait_env,
            wait_initial_tokens,
        )
    };

    // A launch pulls a missing image on demand; cache the image's metadata so
    // the installed-apps table shows the real image identity without admin
    // action (the Rust equivalent of the `initialize` launch-time pull,
    // ANT-269). The `fake_provider` hook is honored inside the helper.
    cache_local_image_metadata(state, &app.provider_config.base.image).await;

    // --- Record the session -------------------------------------------------
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0);
    let mut session = serde_json::json!({
        "instance_id": instance_details.instance_id,
        "ip": instance_details.ip,
        "port": instance_details.port,
        "created_at": now,
        "access_token": access_token,
        "provider_app_id": application_id,
        "username": username,
        "app_name": app.name,
        "app_logo": app.logo,
        "name": session_name,
        "host_mount_path": host_mount_path.clone(),
        "shared_files_path": shared_files_path.clone(),
        "launch_context": launch_context.clone(),
        "custom_user": custom_user.clone(),
        "password": password.clone(),
        "gpu_config": gpu_config.clone(),
        "wayland_mode": wayland_mode,
        "use_vpn": use_vpn,
        "ephemeral": is_ephemeral_launch,
        "launch_image_digest": launch_digest,
        "container_registry": {
            application_id: {
                "instance_id": instance_details.instance_id,
                "ip": instance_details.ip,
                "port": instance_details.port,
                "app_id": application_id,
                "created_at": now,
                "app_config": app_config_dict.clone(),
                "launch_kwargs": Value::Object(launch_kwargs),
            }
        }
    });
    if launch_in_room_mode {
        session["is_collaboration"] = serde_json::json!(true);
        session["controller_token"] = serde_json::json!(controller_token);
        session["viewer_token"] = serde_json::json!(viewer_token);
    }
    if let Some(mt) = &master_token {
        session["master_token"] = serde_json::json!(mt);
        session["viewers"] = serde_json::json!([]);
    }

    // --- Readiness state + capability probe (ANT-438, ANT-654) ---------------
    // Plain sessions enter selkies secure mode at launch: the master token
    // was in the container's boot env and the owner's controller entry is the
    // initial token table. The probe decides promote-vs-legacy-fallback for
    // containers whose catalog record is unknown, and records the detected
    // capability on the session. Room launches are already secure by
    // construction (the readiness gate requires the initial table push to be
    // accepted), so only the capability record is added.
    //
    // Since ANT-654 a real-provider launch records the session as *not*
    // ready and defers the readiness wait + probe to a background task: the
    // launch response returns as soon as the container is created and
    // started, and `GET /sessions/{id}/status` plus the session page's
    // waiting screen surface the background state. The `fake_provider` test
    // hook is ready the moment it is created, so it runs the probe
    // synchronously exactly as before.
    if probe_provider.is_none() {
        apply_selkies_probe(
            state,
            None,
            &mut session,
            &session_id,
            &app,
            launch_in_room_mode,
        )
        .await;
        session["ready"] = Value::Bool(true);
    } else {
        session["ready"] = Value::Bool(false);
    }

    state
        .sessions
        .write()
        .await
        .insert(session_id.clone(), session);
    // Handler with an error channel: the session stays in the live map either
    // way (the container is already running and the next session event
    // retries the full replace), but the client is told the session may not
    // have been persisted (audit finding 1).
    save_sessions(state).await.map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("Session started but failed to persist: {e}"),
        )
    })?;

    if let (Some(provider), Some(wait_env)) = (probe_provider, wait_env) {
        let state_bg = state.clone();
        let session_id_bg = session_id.clone();
        let application_id_bg = application_id.to_string();
        let instance_id = instance_details.instance_id.clone();
        let port = instance_details.port;
        let app_bg = app.clone();
        let host_mount_path_bg = host_mount_path.clone();
        let shared_files_path_bg = shared_files_path.clone();
        let ephemeral_base_bg = ephemeral_base.clone();
        let subfolder = wait_env.get("SUBFOLDER").cloned().unwrap_or_default();
        let use_vpn_bg = use_vpn;
        // (ANT-1648) The firewall apply below needs the session identity (the
        // username selects the stored VPN profile) and the operator's DNS
        // resolver choice; both are captured here so the task owns them.
        let username_bg = username.to_string();
        let dns_resolver_bg = state.settings.byovpn_dns_resolver.trim().to_string();
        tokio::spawn(async move {
            match provider
                .wait_for_container_ready(
                    &instance_id,
                    &session_id_bg,
                    &subfolder,
                    &wait_env,
                    launch_in_room_mode,
                    master_token.as_deref(),
                    wait_initial_tokens.as_ref(),
                )
                .await
            {
                Ok(ip) => {
                    // The session may have been killed while the wait was in
                    // flight; skip the write-back then (kill already ran its
                    // own cleanup).
                    let Some(mut s) = state_bg.sessions.read().await.get(&session_id_bg).cloned()
                    else {
                        return;
                    };
                    s["ip"] = Value::String(ip.clone());
                    if let Some(reg) = s
                        .get_mut("container_registry")
                        .and_then(Value::as_object_mut)
                    {
                        for entry in reg.values_mut() {
                            if entry.get("app_id").and_then(|v| v.as_str())
                                == Some(application_id_bg.as_str())
                            {
                                entry["ip"] = Value::String(ip.clone());
                            }
                        }
                    }
                    apply_selkies_probe(
                        &state_bg,
                        Some(&provider),
                        &mut s,
                        &session_id_bg,
                        &app_bg,
                        launch_in_room_mode,
                    )
                    .await;
                    // ANT-1214: a freshly launched plain session whose probe
                    // resolved Secure must prove its data plane is serving
                    // before the session is ready — the 2026-11-17 incident
                    // (ANT-1211) marked a crash-looping selkies ready,
                    // because the probe's step 2 (`selkies --version`) only
                    // proves the binary exists. Room launches already gate on
                    // the collaboration health check and legacy sessions have
                    // no token API, so neither goes through the WebSocket
                    // liveness check.
                    if !launch_in_room_mode
                        && s.get("selkies_capability").and_then(Value::as_str) == Some("secure")
                    {
                        let auth_header = wait_env
                            .get("CUSTOM_USER")
                            .zip(wait_env.get("PASSWORD"))
                            .map(|(u, p)| {
                                format!(
                                    "Basic {}",
                                    base64::engine::general_purpose::STANDARD
                                        .encode(format!("{u}:{p}"))
                                )
                            });
                        let up = crate::selkies_liveness::wait_for_data_plane(
                            &state_bg,
                            &ip,
                            port,
                            &session_id_bg,
                            master_token.as_deref().unwrap_or(""),
                            auth_header.as_deref(),
                            std::time::Duration::from_secs(SELKIES_LIVENESS_BUDGET_SECS),
                        )
                        .await;
                        if up.is_none() {
                            // The container is still running (the nginx
                            // health check passed); stop it, then run the
                            // same ephemeral cleanup + failure record the
                            // wait-timeout path uses, so the status endpoint
                            // shows the reason instead of clients looping on
                            // 404 indefinitely.
                            provider.stop(&instance_id).await;
                            // The probe already ran above and filled `s` with
                            // the detected capability: hand it over so the
                            // persisted failure row matches the probe
                            // observation (ANT-1216).
                            mark_background_launch_failed(
                                &state_bg,
                                &session_id_bg,
                                format!(
                                    "the session's desktop service (selkies) is not serving: the WebSocket liveness check failed after {SELKIES_LIVENESS_BUDGET_SECS}s (upstream 404/502) — relaunch the session or check the container logs"
                                ),
                                &host_mount_path_bg,
                                shared_files_path_bg.as_deref(),
                                &ephemeral_base_bg,
                                Some(&s),
                            )
                            .await;
                            return;
                        }
                    }
                    // (ANT-1598) Establish the in-container WireGuard tunnel
                    // before the session is ready. The container passed its
                    // nginx readiness check, which (via the image's s6 graph)
                    // happens only after the mod's apt-install of
                    // `wireguard-tools` finished, so the tool is present. Bring
                    // `wg0` up as root from the staged conf and verify a live
                    // handshake. Fail-closed: on any failure stop the container
                    // and record a failed session (the probe already ran above,
                    // so hand over the detected capability).
                    if use_vpn_bg {
                        match crate::vpn::bring_up_tunnel(
                            &provider,
                            &instance_id,
                            &session_id_bg,
                            Some(dns_resolver_bg.as_str()),
                        )
                        .await
                        {
                            Ok(()) => {}
                            Err(e) => {
                                provider.stop(&instance_id).await;
                                mark_background_launch_failed(
                                    &state_bg,
                                    &session_id_bg,
                                    format!(
                                        "the session's VPN tunnel could not be established: {e} — relaunch the session or check the VPN config"
                                    ),
                                    &host_mount_path_bg,
                                    shared_files_path_bg.as_deref(),
                                    &ephemeral_base_bg,
                                    Some(&s),
                                )
                                .await;
                                return;
                            }
                        }
                        // (ANT-1648 1-A) The host-side kill-switch: a full
                        // ruleset reconcile that includes this session (the
                        // map may not carry its IP yet — the readiness task
                        // writes it above — so the spec is handed over).
                        // Fail-closed like the tunnel itself: a session that
                        // is ready but unfiltered is a worse state than a
                        // failed launch, so the container is stopped and the
                        // failure recorded.
                        if let Err(e) = crate::vpn_fw::apply_for_vpn_session(
                            &state_bg,
                            crate::vpn_fw::VpnSessionSpec {
                                session_id: session_id_bg.clone(),
                                username: username_bg.clone(),
                                container_ip: ip.clone(),
                            },
                        )
                        .await
                        {
                            provider.stop(&instance_id).await;
                            mark_background_launch_failed(
                                &state_bg,
                                &session_id_bg,
                                format!(
                                    "the session's VPN firewall ruleset could not be applied: {e} — relaunch the session or check the vreckan-fw-helper service"
                                ),
                                &host_mount_path_bg,
                                shared_files_path_bg.as_deref(),
                                &ephemeral_base_bg,
                                Some(&s),
                            )
                            .await;
                            return;
                        }
                    }
                    s["ready"] = Value::Bool(true);
                    s["launch_failed"] = Value::Bool(false);
                    s["launch_error"] = Value::Null;
                    let mut sessions = state_bg.sessions.write().await;
                    if sessions.contains_key(&session_id_bg) {
                        sessions.insert(session_id_bg.clone(), s);
                    }
                    drop(sessions);
                    // Background task: in-memory state is authoritative and the
                    // next session event retries the full replace (audit
                    // finding 1) — there is no request to return a 500 to.
                    if let Err(e) = save_sessions(&state_bg).await {
                        error!("[{session_id_bg}] Failed to persist session after readiness probe: {e}");
                    }
                    info!("[{session_id_bg}] Session ready. Proxying to {ip}:{port}.");
                }
                Err(e) => {
                    // The wait already stopped the container on timeout; the
                    // cleanup + failure record are shared with the
                    // liveness-gate failure path (ANT-1214). The capability
                    // probe only runs once the container is ready, so it never
                    // ran on this path — pass `None` to keep the row's
                    // pre-probe capability state (ANT-1216).
                    mark_background_launch_failed(
                        &state_bg,
                        &session_id_bg,
                        e.detail,
                        &host_mount_path_bg,
                        shared_files_path_bg.as_deref(),
                        &ephemeral_base_bg,
                        None,
                    )
                    .await;
                }
            }
        });
    }

    info!(
        "[{session_id}] Container started for {username}; readiness is confirmed in the background. Proxying to {}:{}.",
        instance_details.ip, instance_details.port
    );

    let session_url = if launch_in_room_mode {
        format!(
            "/room/{session_id}?access_token={access_token}&token={}",
            controller_token.clone().unwrap_or_default()
        )
    } else {
        owner_session_url(&session_id, &access_token)
    };

    Ok(LaunchResponse {
        session_url,
        session_id,
    })
}

/// Total budget for the launch-time selkies data-plane liveness check
/// (ANT-1214): selkies/nginx need a few seconds after container start, but a
/// dead data plane must fail the launch instead of burning the client's
/// patience — 20s sits in the plan's 10–30s window with ~11 backoff
/// attempts.
const SELKIES_LIVENESS_BUDGET_SECS: u64 = 20;

/// Record a background readiness failure on the session and run the
/// ephemeral cleanup the inline failure path used (ANT-654): `ready=false`,
/// `launch_failed=true`, `launch_error={detail}`, persisted, so the status
/// endpoint surfaces the reason instead of losing it. The container stop is
/// the caller's business — the nginx wait-timeout path stops it inside
/// `wait_for_container_ready`, and the liveness-gate failure path (ANT-1214)
/// stops it before calling here.
///
/// `probed` is the local session clone the capability probe already filled
/// (`apply_selkies_probe`) on the paths where the probe ran before the
/// failure — the liveness-gate timeout (ANT-1214). Its detected
/// `selkies_capability`/`selkies_version` are written back alongside the
/// failure fields so the persisted row matches what the probe observed
/// (ANT-1216) instead of staying `null`. When the container never reached
/// ready (the nginx wait timeout), the probe never ran and `probed` is
/// `None`, so the row keeps its pre-probe capability state.
async fn mark_background_launch_failed(
    state: &AppState,
    session_id: &str,
    detail: String,
    host_mount_path: &Option<String>,
    shared_files_path: Option<&str>,
    ephemeral_base: &str,
    probed: Option<&Value>,
) {
    error!("[{session_id}] Background readiness wait failed: {detail}");
    cleanup_ephemeral(host_mount_path, ephemeral_base);
    // (ANT-1598 F4) A failed launch must not leave the staged per-session
    // `wg0.conf` (the 0400 private-key copy) on disk. Every launch re-stages
    // it, so removing it here is safe; non-VPN sessions are a no-op (absent).
    // Recreate failures deliberately keep it: recreate re-mounts the file from
    // the persisted launch kwargs without re-staging, and removing it would
    // break a retry recreate (Docker auto-creates a directory at a missing
    // bind-mount source). It is removed on session stop and here.
    crate::vpn::cleanup_session_conf(&state.settings, session_id);
    if let Some(sfp) = shared_files_path {
        if sfp.starts_with(ephemeral_base) && std::path::Path::new(sfp).exists() {
            let _ = std::fs::remove_dir_all(sfp);
        }
    }
    let mut sessions = state.sessions.write().await;
    let was_vpn = sessions
        .get(session_id)
        .and_then(|s| s.get("use_vpn"))
        .and_then(Value::as_bool)
        .unwrap_or(false);
    if let Some(s) = sessions.get_mut(session_id) {
        s["ready"] = Value::Bool(false);
        s["launch_failed"] = Value::Bool(true);
        s["launch_error"] = Value::String(detail);
        if let Some(probed) = probed {
            for key in ["selkies_capability", "selkies_version"] {
                if let Some(v) = probed.get(key) {
                    if !v.is_null() {
                        s[key] = v.clone();
                    }
                }
            }
        }
    }
    drop(sessions);
    if let Err(e) = save_sessions(state).await {
        error!("[{session_id}] Failed to persist session after failed readiness wait: {e}");
    }
    // (ANT-1648 1-A) A failed VPN launch can leave the kernel ruleset stale:
    // the failure path stopped the container, and a failed `nft -f` can even
    // leave a partial table behind. Rebuild around the map — the row is now
    // `launch_failed` and skipped by the build, so the dead container's rules
    // go with it. Best effort, VPN sessions only: a non-VPN failure cannot
    // change the ruleset, and the reconcile connects to the Docker daemon.
    if was_vpn {
        crate::vpn_fw::reconcile_vpn_firewall_best_effort(state, "launch failure").await;
    }
}

/// Apply the launch-time capability probe (ANT-438) to a session: record the
/// detected selkies capability + version, run the initial token-table push
/// for a secure plain session, and roll back to the documented legacy path
/// for pre-2.0 containers. With `provider == None` the `fake_selkies_probe`
/// test hook stands in for the live probe (a recorded probe result, or the
/// 2.0.0-class happy path when absent) — the fake provider is ready
/// immediately, so that path runs synchronously; a real provider runs the
/// live probe from the background readiness task (ANT-654).
async fn apply_selkies_probe(
    state: &AppState,
    provider: Option<&DockerProvider>,
    session: &mut Value,
    session_id: &str,
    app: &InstalledApp,
    launch_in_room_mode: bool,
) {
    let probe = if launch_in_room_mode {
        SelkiesProbe::Secure { version: None }
    } else if let Some(p) = provider {
        probe_selkies_capability(state, p, session, session_id).await
    } else {
        // Test hook: a recorded probe result stands in for the live probe;
        // absent one, assume the 2.0.0-class happy path.
        state
            .fake_selkies_probe
            .read()
            .await
            .clone()
            .unwrap_or(SelkiesProbe::Secure { version: None })
    };
    let secure = probe.is_secure();
    session["selkies_capability"] = Value::String(if secure {
        "secure".into()
    } else {
        "legacy".into()
    });
    // Detected version wins; fall back to the catalog's declared
    // `selkiesVersion` (Phase 0 seed) for visibility.
    let detected = match &probe {
        SelkiesProbe::Secure { version } | SelkiesProbe::Legacy { version } => version.clone(),
    };
    session["selkies_version"] =
        serde_json::to_value(detected.or_else(|| app.provider_config.base.selkies_version.clone()))
            .unwrap_or(Value::Null);
    if secure {
        if !launch_in_room_mode {
            // The probe's table push may have raced selkies' own boot;
            // confirm the owner's entry actually landed. Even a final failure
            // keeps the session secure — the promotion is idempotent and is
            // re-pushed on the next share visit (ANT-305).
            let mut pushed = false;
            for _ in 0..5 {
                if vreckan_collab::collaboration::push_token_table(state, session_id, session).await
                {
                    pushed = true;
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_secs(2)).await;
            }
            if !pushed {
                warn!("[{session_id}] Initial token table not accepted after retries; the session stays secure and the table will be re-pushed on the next share visit.");
            }
        }
        info!(
            "[{session_id}] Launch probe: selkies '{}' — secure mode at launch.",
            session["selkies_version"]
        );
    } else {
        // Pre-2.0 container (or its token API rejected the table): roll the
        // session back to the documented legacy path. The boot env's master
        // token is harmless — the pre-2.0 stack never reads it.
        session.as_object_mut().map(|o| o.remove("master_token"));
        session["viewers"] = Value::Array(vec![]);
        info!(
            "[{session_id}] Launch probe: selkies '{}' — legacy path.",
            session["selkies_version"]
        );
    }
}

/// Resolve the autostart script content + subpath for a launch. Mirrors the
/// autostart block in `_launch_common`.
fn resolve_autostart(
    state: &AppState,
    app: &InstalledApp,
    wayland_mode: bool,
    session_id: &str,
) -> (Option<String>, Option<String>) {
    let pc = &app.provider_config.base;
    let (subpath, custom_b64) = if wayland_mode {
        (
            format!("{}/autostart", ".config/labwc"),
            pc.custom_autostart_wayland_script_b64.as_deref(),
        )
    } else {
        (
            format!("{}/autostart", ".config/openbox"),
            pc.custom_autostart_script_b64.as_deref(),
        )
    };
    let content = if let Some(b64) = custom_b64 {
        match base64::engine::general_purpose::STANDARD.decode(b64) {
            Ok(bytes) => Some(String::from_utf8_lossy(&bytes).into_owned()),
            Err(e) => {
                warn!("[{session_id}] Failed to decode custom autostart script: {e}");
                None
            }
        }
    } else if pc.autostart {
        let suffix = if wayland_mode { "-wayland" } else { "" };
        let cache_path = format!(
            "{}/{}/{}{}",
            state.settings.autostart_cache_path, app.id, app.provider_config.base.image, suffix
        );
        std::fs::read_to_string(&cache_path)
            .ok()
            .filter(|s| !s.is_empty())
    } else {
        None
    };
    (content, Some(subpath))
}

/// Copy a directory tree (best-effort, ignoring dangling symlinks). Mirrors
/// `_safe_copytree`.
fn copy_tree(src: &str, dst: &str) {
    let _ = copy_dir_recursive(src, dst);
}

fn copy_dir_recursive(src: &str, dst: &str) -> std::io::Result<()> {
    std::fs::create_dir_all(dst)?;
    for entry in std::fs::read_dir(src)? {
        let entry = entry?;
        let file_type = entry.file_type()?;
        let target = dst.to_string() + "/" + &entry.file_name().to_string_lossy();
        if file_type.is_dir() {
            copy_dir_recursive(&entry.path().to_string_lossy(), &target)?;
        } else if file_type.is_symlink() {
            if let Ok(target_path) = std::fs::read_link(entry.path()) {
                let _ = std::os::unix::fs::symlink(target_path, &target);
            }
        } else {
            std::fs::copy(entry.path(), &target)?;
        }
    }
    Ok(())
}

/// Remove an ephemeral host mount path if it is under the ephemeral base.
fn cleanup_ephemeral(host_mount_path: &Option<String>, ephemeral_base: &str) {
    if let Some(p) = host_mount_path {
        if p.starts_with(ephemeral_base) {
            // ANT-1728: removal failures used to be swallowed silently,
            // leaving residue under the ephemeral base with no log trail.
            if let Err(e) = std::fs::remove_dir_all(p) {
                warn!("Failed to remove ephemeral home directory {p}: {e}");
            }
        }
    }
}

// ---------------------------------------------------------------------------
// File reassembly (for the upload-based launch endpoints)
// ---------------------------------------------------------------------------

/// Resolve an upload id to its on-disk directory, rejecting anything that
/// escapes the upload root. Mirrors `_validated_upload_path`.
pub fn validated_upload_path(
    settings: &Settings,
    upload_id: &str,
) -> Result<String, (StatusCode, String)> {
    let root = std::fs::canonicalize(&settings.upload_dir).map_err(|_| {
        (
            StatusCode::NOT_FOUND,
            "Upload session not found.".to_string(),
        )
    })?;
    let path = std::fs::canonicalize(root.join(upload_id)).map_err(|_| {
        (
            StatusCode::NOT_FOUND,
            "Upload session not found.".to_string(),
        )
    })?;
    let root_str = root.to_string_lossy().into_owned();
    let path_str = path.to_string_lossy().into_owned();
    if path_str == root_str || !path_str.starts_with(&format!("{root_str}/")) {
        return Err((
            StatusCode::NOT_FOUND,
            "Upload session not found.".to_string(),
        ));
    }
    if !path.is_dir() {
        return Err((
            StatusCode::NOT_FOUND,
            "Upload session not found.".to_string(),
        ));
    }
    Ok(path_str)
}

/// Concatenate the uploaded chunks into a single temp file and return its
/// path. Mirrors `_reassemble_file`.
pub fn reassemble_file(
    settings: &Settings,
    upload_id: &str,
    total_chunks: i64,
) -> Result<String, (StatusCode, String)> {
    let upload_dir = validated_upload_path(settings, upload_id)?;
    for i in 0..total_chunks {
        let chunk_path = format!("{upload_dir}/chunk_{i}");
        if !std::path::Path::new(&chunk_path).exists() {
            return Err((
                StatusCode::BAD_REQUEST,
                format!("Missing chunk {i} for upload."),
            ));
        }
    }
    let temp_path = format!("{}/{}-{}", settings.upload_dir, upload_id, random_uuid());
    let mut final_file = std::fs::File::create(&temp_path).map_err(|_| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            "Failed to reassemble file.".to_string(),
        )
    })?;
    for i in 0..total_chunks {
        let chunk_path = format!("{upload_dir}/chunk_{i}");
        let chunk_data = std::fs::read(&chunk_path).map_err(|_| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                "Failed to reassemble file.".to_string(),
            )
        })?;
        use std::io::Write;
        final_file.write_all(&chunk_data).map_err(|_| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                "Failed to reassemble file.".to_string(),
            )
        })?;
    }
    let _ = std::fs::remove_dir_all(&upload_dir);
    Ok(temp_path)
}

// ---------------------------------------------------------------------------
// Route handlers (the E2EE-encrypted catalog + launch endpoints)
// ---------------------------------------------------------------------------

/// `POST /api/applications` — the list of apps the caller may launch.
async fn get_applications(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let user = match auth::verify_token(&state, &headers).await {
        Ok(u) => u,
        Err(e) => {
            // Auth failures are returned in plaintext (mirroring Python, where
            // the HTTPException raised in the auth dependency bypasses the
            // E2EE response wrapper). Routing them through encrypt_response
            // would turn a 401 into a 400 "Secure session required" when no
            // session exists yet.
            return (
                StatusCode::from_u16(e.status()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
                Json(serde_json::json!({ "detail": e.to_string() })),
            )
                .into_response();
        }
    };
    let apps = state.installed_apps.read().await.clone();
    let user_groups = user.record.groups.clone();
    let username = user.record.username.clone();
    let mut user_apps: Vec<Application> = Vec::new();
    for app in apps.values() {
        if user_can_access_app(app, &username, &user_groups) {
            user_apps.push(Application {
                id: app.id.clone(),
                name: app.name.clone(),
                logo: app.logo.clone(),
                r#type: app.provider_config.base.r#type.clone(),
                home_directories: app.home_directories,
                nvidia_support: app.provider_config.base.nvidia_support,
                dri3_support: app.provider_config.base.dri3_support,
                url_support: app.provider_config.base.url_support,
                extensions: app.provider_config.base.extensions.clone(),
                is_meta_app: app.is_meta_app,
                selkies_version: app.provider_config.base.selkies_version.clone(),
            });
        }
    }
    user_apps.sort_by_key(|a| a.name.to_lowercase());
    let value = serde_json::to_value(&user_apps).unwrap_or_default();
    e2ee::encrypt_response(&state, &headers, StatusCode::OK, value).await
}

/// `POST /api/launch/simple` — launch an app with no extra input.
async fn launch_simple(State(state): State<AppState>, headers: HeaderMap, body: Bytes) -> Response {
    let user = match auth::verify_token(&state, &headers).await {
        Ok(u) => u,
        Err(e) => {
            // Auth failures are returned in plaintext (mirroring Python, where
            // the HTTPException raised in the auth dependency bypasses the
            // E2EE response wrapper). Routing them through encrypt_response
            // would turn a 401 into a 400 "Secure session required" when no
            // session exists yet.
            return (
                StatusCode::from_u16(e.status()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
                Json(serde_json::json!({ "detail": e.to_string() })),
            )
                .into_response();
        }
    };
    let decrypted = match e2ee::decrypt_request_body(&state, &headers, body).await {
        Ok(v) => v,
        Err((s, d)) => {
            return e2ee::encrypt_response(&state, &headers, s, serde_json::json!({ "detail": d }))
                .await
        }
    };
    let req: LaunchRequestSimple = match serde_json::from_value(decrypted) {
        Ok(r) => r,
        Err(e) => {
            return e2ee::encrypt_response(
                &state,
                &headers,
                StatusCode::UNPROCESSABLE_ENTITY,
                serde_json::json!({ "detail": format!("Invalid request body: {e}") }),
            )
            .await
        }
    };
    match launch_common(
        &state,
        &req.application_id,
        &user.record.username,
        &user.effective_settings,
        req.home_name.as_deref(),
        HashMap::new(),
        req.language.as_deref(),
        req.selected_gpu.as_deref(),
        None,
        None,
        false,
        None,
        req.launch_in_room_mode,
        req.wayland_mode,
        req.session_name.as_deref(),
        true,
        req.use_vpn,
    )
    .await
    {
        Ok(resp) => {
            e2ee::encrypt_response(
                &state,
                &headers,
                StatusCode::OK,
                serde_json::to_value(&resp).unwrap_or_default(),
            )
            .await
        }
        Err((s, d)) => {
            e2ee::encrypt_response(&state, &headers, s, serde_json::json!({ "detail": d })).await
        }
    }
}

/// `POST /api/launch/url` — launch an app pointed at a URL.
async fn launch_url(State(state): State<AppState>, headers: HeaderMap, body: Bytes) -> Response {
    let user = match auth::verify_token(&state, &headers).await {
        Ok(u) => u,
        Err(e) => {
            // Auth failures are returned in plaintext (mirroring Python, where
            // the HTTPException raised in the auth dependency bypasses the
            // E2EE response wrapper). Routing them through encrypt_response
            // would turn a 401 into a 400 "Secure session required" when no
            // session exists yet.
            return (
                StatusCode::from_u16(e.status()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
                Json(serde_json::json!({ "detail": e.to_string() })),
            )
                .into_response();
        }
    };
    let decrypted = match e2ee::decrypt_request_body(&state, &headers, body).await {
        Ok(v) => v,
        Err((s, d)) => {
            return e2ee::encrypt_response(&state, &headers, s, serde_json::json!({ "detail": d }))
                .await
        }
    };
    let req: LaunchRequestURL = match serde_json::from_value(decrypted) {
        Ok(r) => r,
        Err(e) => {
            return e2ee::encrypt_response(
                &state,
                &headers,
                StatusCode::UNPROCESSABLE_ENTITY,
                serde_json::json!({ "detail": format!("Invalid request body: {e}") }),
            )
            .await
        }
    };
    let mut env = HashMap::new();
    env.insert("VRECKAN_URL".into(), req.url);
    match launch_common(
        &state,
        &req.application_id,
        &user.record.username,
        &user.effective_settings,
        req.home_name.as_deref(),
        env,
        req.language.as_deref(),
        req.selected_gpu.as_deref(),
        None,
        None,
        false,
        None,
        req.launch_in_room_mode,
        req.wayland_mode,
        req.session_name.as_deref(),
        true,
        req.use_vpn,
    )
    .await
    {
        Ok(resp) => {
            e2ee::encrypt_response(
                &state,
                &headers,
                StatusCode::OK,
                serde_json::to_value(&resp).unwrap_or_default(),
            )
            .await
        }
        Err((s, d)) => {
            e2ee::encrypt_response(&state, &headers, s, serde_json::json!({ "detail": d })).await
        }
    }
}

/// `POST /api/launch/file` — launch an app with an uploaded file.
async fn launch_file(State(state): State<AppState>, headers: HeaderMap, body: Bytes) -> Response {
    let user = match auth::verify_token(&state, &headers).await {
        Ok(u) => u,
        Err(e) => {
            // Auth failures are returned in plaintext (mirroring Python, where
            // the HTTPException raised in the auth dependency bypasses the
            // E2EE response wrapper). Routing them through encrypt_response
            // would turn a 401 into a 400 "Secure session required" when no
            // session exists yet.
            return (
                StatusCode::from_u16(e.status()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
                Json(serde_json::json!({ "detail": e.to_string() })),
            )
                .into_response();
        }
    };
    let decrypted = match e2ee::decrypt_request_body(&state, &headers, body).await {
        Ok(v) => v,
        Err((s, d)) => {
            return e2ee::encrypt_response(&state, &headers, s, serde_json::json!({ "detail": d }))
                .await
        }
    };
    let req: LaunchRequestFile = match serde_json::from_value(decrypted) {
        Ok(r) => r,
        Err(e) => {
            return e2ee::encrypt_response(
                &state,
                &headers,
                StatusCode::UNPROCESSABLE_ENTITY,
                serde_json::json!({ "detail": format!("Invalid request body: {e}") }),
            )
            .await
        }
    };
    // Reassemble the uploaded chunks into a temp file and hand the path to
    // `launch_common`, which copies it into the shared-files area with a
    // bounded buffer; the temp file is deleted once the launch is recorded.
    // The reassembled file no longer sits in memory (audit finding 15).
    let (temp_path, safe_filename) =
        match reassemble_file(&state.settings, &req.upload_id, req.total_chunks) {
            Ok(path) => (
                path,
                std::path::Path::new(&req.filename)
                    .file_name()
                    .and_then(|f| f.to_str())
                    .unwrap_or(&req.filename)
                    .to_string(),
            ),
            Err((s, d)) => {
                return e2ee::encrypt_response(
                    &state,
                    &headers,
                    s,
                    serde_json::json!({ "detail": d }),
                )
                .await
            }
        };
    let launch_result = launch_common(
        &state,
        &req.application_id,
        &user.record.username,
        &user.effective_settings,
        req.home_name.as_deref(),
        HashMap::new(),
        req.language.as_deref(),
        req.selected_gpu.as_deref(),
        Some(LaunchFileSource::Path(std::path::PathBuf::from(
            temp_path.clone(),
        ))),
        Some(safe_filename.as_str()),
        req.open_file_on_launch,
        None,
        req.launch_in_room_mode,
        req.wayland_mode,
        req.session_name.as_deref(),
        true,
        req.use_vpn,
    )
    .await;
    let _ = std::fs::remove_file(&temp_path);
    match launch_result {
        Ok(resp) => {
            e2ee::encrypt_response(
                &state,
                &headers,
                StatusCode::OK,
                serde_json::to_value(&resp).unwrap_or_default(),
            )
            .await
        }
        Err((s, d)) => {
            e2ee::encrypt_response(&state, &headers, s, serde_json::json!({ "detail": d })).await
        }
    }
}

/// `POST /api/launch/file_path` — launch an app pointed at a server-side file
/// (requires persistent storage).
async fn launch_file_path(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let user = match auth::verify_token(&state, &headers).await {
        Ok(u) => u,
        Err(e) => {
            // Auth failures are returned in plaintext (mirroring Python, where
            // the HTTPException raised in the auth dependency bypasses the
            // E2EE response wrapper). Routing them through encrypt_response
            // would turn a 401 into a 400 "Secure session required" when no
            // session exists yet.
            return (
                StatusCode::from_u16(e.status()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
                Json(serde_json::json!({ "detail": e.to_string() })),
            )
                .into_response();
        }
    };
    // Persistent storage is required for this endpoint.
    if !user
        .effective_settings
        .get("persistent_storage")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
    {
        return e2ee::encrypt_response(
            &state,
            &headers,
            StatusCode::FORBIDDEN,
            serde_json::json!({ "detail": "Persistent storage is disabled for this account." }),
        )
        .await;
    }
    let decrypted = match e2ee::decrypt_request_body(&state, &headers, body).await {
        Ok(v) => v,
        Err((s, d)) => {
            return e2ee::encrypt_response(&state, &headers, s, serde_json::json!({ "detail": d }))
                .await
        }
    };
    let req: LaunchRequestFilePath = match serde_json::from_value(decrypted) {
        Ok(r) => r,
        Err(e) => {
            return e2ee::encrypt_response(
                &state,
                &headers,
                StatusCode::UNPROCESSABLE_ENTITY,
                serde_json::json!({ "detail": format!("Invalid request body: {e}") }),
            )
            .await
        }
    };
    if let Some(hn) = &req.home_name {
        if hn.to_lowercase() == "cleanroom" {
            return e2ee::encrypt_response(
                &state,
                &headers,
                StatusCode::BAD_REQUEST,
                serde_json::json!({ "detail": "Cannot open a server-side file in 'Cleanroom' mode." }),
            )
            .await;
        }
    }
    let username = user.record.username.clone();
    let shared_files_path = format!(
        "{}/{}/_vreckan_shared_files",
        state.settings.storage_path, username
    );
    let safe_filename = std::path::Path::new(&req.filename)
        .file_name()
        .and_then(|f| f.to_str())
        .unwrap_or(&req.filename)
        .to_string();
    let file_location = format!("{shared_files_path}/{safe_filename}");
    if !std::path::Path::new(&file_location).exists() {
        return e2ee::encrypt_response(
            &state,
            &headers,
            StatusCode::NOT_FOUND,
            serde_json::json!({ "detail": format!("File '{safe_filename}' not found.") }),
        )
        .await;
    }
    let container_file_path = format!(
        "{}/Desktop/files/{safe_filename}",
        state.settings.container_config_path
    );
    let mut env = HashMap::new();
    env.insert("VRECKAN_FILE".into(), container_file_path);
    match launch_common(
        &state,
        &req.application_id,
        &username,
        &user.effective_settings,
        req.home_name.as_deref(),
        env,
        req.language.as_deref(),
        req.selected_gpu.as_deref(),
        None,
        None,
        false,
        None,
        req.launch_in_room_mode,
        req.wayland_mode,
        req.session_name.as_deref(),
        true,
        req.use_vpn,
    )
    .await
    {
        Ok(resp) => {
            e2ee::encrypt_response(
                &state,
                &headers,
                StatusCode::OK,
                serde_json::to_value(&resp).unwrap_or_default(),
            )
            .await
        }
        Err((s, d)) => {
            e2ee::encrypt_response(&state, &headers, s, serde_json::json!({ "detail": d })).await
        }
    }
}

/// `POST /api/admin/status` — system stats, GPUs, and the caller's effective
/// settings/permissions.
async fn admin_status(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let user = match auth::verify_token(&state, &headers).await {
        Ok(u) => u,
        Err(e) => {
            // Auth failures are returned in plaintext (mirroring Python, where
            // the HTTPException raised in the auth dependency bypasses the
            // E2EE response wrapper). Routing them through encrypt_response
            // would turn a 401 into a 400 "Secure session required" when no
            // session exists yet.
            return (
                StatusCode::from_u16(e.status()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
                Json(serde_json::json!({ "detail": e.to_string() })),
            )
                .into_response();
        }
    };
    let stats = get_system_stats(&state.settings);
    let is_admin = user.is_admin();
    let gpu_enabled = user
        .effective_settings
        .get("gpu")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let gpus_value = if gpu_enabled {
        let gpus = state.available_gpus.read().await.clone();
        serde_json::to_value(&gpus).unwrap_or_default()
    } else {
        serde_json::json!([])
    };
    let mut response = serde_json::json!({
        "is_admin": is_admin,
        "username": user.record.username,
        "settings": user.effective_settings,
        "gpus": gpus_value,
        "permissions": user.permissions,
        "roles": user.record.roles,
        "groups": user.record.groups,
    });
    if let (Some(resp_obj), Some(stats_obj)) = (response.as_object_mut(), stats.as_object()) {
        for (k, v) in stats_obj {
            resp_obj.insert(k.clone(), v.clone());
        }
    }
    if let Ok(Some(row)) =
        entities::app_setting::Entity::find_by_id("global_default_gpu".to_string())
            .one(&state.db.conn)
            .await
    {
        response["global_default_gpu"] = serde_json::json!(row.value);
    }
    e2ee::encrypt_response(&state, &headers, StatusCode::OK, response).await
}

/// `GET /api/app_icon/{app_id}` — a custom-uploaded app icon, base64-encoded.
async fn get_app_icon(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(app_id): Path<String>,
) -> Response {
    let user = match auth::verify_token(&state, &headers).await {
        Ok(u) => u,
        Err(e) => {
            // Auth failures are returned in plaintext (mirroring Python, where
            // the HTTPException raised in the auth dependency bypasses the
            // E2EE response wrapper). Routing them through encrypt_response
            // would turn a 401 into a 400 "Secure session required" when no
            // session exists yet.
            return (
                StatusCode::from_u16(e.status()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
                Json(serde_json::json!({ "detail": e.to_string() })),
            )
                .into_response();
        }
    };
    let _ = &user;
    if !is_safe_path_segment(&app_id) {
        return e2ee::encrypt_response(
            &state,
            &headers,
            StatusCode::BAD_REQUEST,
            serde_json::json!({ "detail": "Invalid application ID." }),
        )
        .await;
    }
    let icon_path = format!("{}/{}.png", state.settings.app_icons_path, app_id);
    if !std::path::Path::new(&icon_path).starts_with(&state.settings.app_icons_path) {
        return e2ee::encrypt_response(
            &state,
            &headers,
            StatusCode::FORBIDDEN,
            serde_json::json!({ "detail": "Access denied." }),
        )
        .await;
    }
    if !std::path::Path::new(&icon_path).exists() {
        return e2ee::encrypt_response(
            &state,
            &headers,
            StatusCode::NOT_FOUND,
            serde_json::json!({ "detail": "Icon not found." }),
        )
        .await;
    }
    match std::fs::read(&icon_path) {
        Ok(data) => {
            let b64 = base64::engine::general_purpose::STANDARD.encode(&data);
            e2ee::encrypt_response(
                &state,
                &headers,
                StatusCode::OK,
                serde_json::json!({ "icon_data_b64": b64 }),
            )
            .await
        }
        Err(e) => {
            warn!("Failed to read or encode icon for app {app_id}: {e}");
            e2ee::encrypt_response(
                &state,
                &headers,
                StatusCode::INTERNAL_SERVER_ERROR,
                serde_json::json!({ "detail": "Error retrieving icon." }),
            )
            .await
        }
    }
}

// ---------------------------------------------------------------------------
// Session helpers
// ---------------------------------------------------------------------------

/// True when the session's container was launched from an older image than the
/// one currently pulled locally. Mirrors `_session_out_of_date`.
pub async fn session_out_of_date(state: &AppState, session_data: &Value) -> bool {
    let launch_digest = session_data
        .get("launch_image_digest")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());
    let Some(launch_digest) = launch_digest else {
        return false;
    };
    let Some(app_id) = session_data.get("provider_app_id").and_then(|v| v.as_str()) else {
        return false;
    };
    let apps = state.installed_apps.read().await;
    let Some(app) = apps.get(app_id) else {
        return false;
    };
    let image_name = app.provider_config.base.image.clone();
    let provider = match DockerProvider::new(serde_json::to_value(app).unwrap_or_default()) {
        Ok(p) => p,
        Err(_) => return false,
    };
    let Some(local_info) = provider.get_local_image_info(&image_name).await else {
        return false;
    };
    let local_digests = local_info
        .get("digests")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();
    !local_digests.iter().any(|d| {
        d.as_str()
            .map(|s| s.contains(&launch_digest))
            .unwrap_or(false)
    })
}

/// Stop a session's container(s) and clean up ephemeral storage. Mirrors
/// `_stop_session`.
///
/// The session is removed from the in-memory map before the save (the stop
/// is effective in memory either way); a failed save is returned to the
/// caller so the stop handler can report a 500 instead of warn-and-continue
/// — the stale row is pruned by the next full-replace save (audit finding 1).
pub async fn stop_session(state: &AppState, session_id: &str) -> Result<(), sea_orm::DbErr> {
    info!("[{session_id}] Stopping session...");
    // Prune the per-session in-memory maps the plain-session token-table
    // refresh keeps, or they grow one entry per session for the process
    // lifetime (ANT-470 F5). Done before the found-check so a double-stop or
    // a stale entry still gets cleaned up.
    state.selkies_client_conns.write().await.remove(session_id);
    // The proxy's upstream-connect failure limiter is pruned the same way
    // (ANT-1214): a killed session leaves no accumulators behind.
    vreckan_sessions::proxy_failure_log::prune_session(state, session_id).await;
    state
        .last_pushed_token_tables
        .write()
        .await
        .remove(session_id);
    state
        .token_table_generations
        .write()
        .await
        .remove(session_id);
    let session_data = state.sessions.write().await.remove(session_id);
    let Some(session_data) = session_data else {
        warn!("Attempted to stop session {session_id}, but it was not found.");
        return Ok(());
    };
    // Tell any collaboration-room viewers the session has ended so their room
    // UI shows "session ended" instead of a dead iframe. A no-op for
    // non-collaboration sessions (they have no room connections).
    vreckan_collab::collaboration::notify_session_ended(state, session_id).await;
    // Remove the staged BYOVPN wg0.conf for this session (ANT-850). Best effort
    // and a no-op when the session never opted into a VPN (no staged file), so
    // the owner-only secret-store file does not outlive the session.
    let was_vpn = session_data
        .get("use_vpn")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    if was_vpn {
        crate::vpn::cleanup_session_conf(&state.settings, session_id);
    }
    save_sessions(state).await?;
    // (ANT-1648 1-A) The session is already out of the map (above), so
    // rebuilding the ruleset now drops exactly its container's rules. Best
    // effort: boot, restore, and the next launch/stop reconcile the full map
    // anyway. Only VPN stops need it — a non-VPN stop cannot change the
    // ruleset, and the reconcile connects to the Docker daemon.
    if was_vpn {
        crate::vpn_fw::reconcile_vpn_firewall_best_effort(state, "session stop").await;
    }
    info!("[{session_id}] Session stopped; containers are torn down in the background.");

    // Since ANT-654 the slow part (Docker stop with its 5 s grace period +
    // removal, ephemeral directory cleanup) runs in a background task, so
    // the stop response goes out as soon as the session is gone from the
    // live list. The teardown inputs are taken from the removed session
    // record, which this task owns.
    let registry_map = session_data
        .get("container_registry")
        .cloned()
        .and_then(|v| v.as_object().cloned())
        .unwrap_or_default();
    let host_mount_path = session_data
        .get("host_mount_path")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());
    let shared_files_path = session_data
        .get("shared_files_path")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());
    let storage_path = state.settings.storage_path.clone();
    let state_bg = state.clone();
    let session_id_bg = session_id.to_string();
    tokio::spawn(async move {
        for (app_id, container_info) in registry_map.iter() {
            let Some(instance_id) = container_info.get("instance_id").and_then(|v| v.as_str())
            else {
                continue;
            };
            // The stop path only needs the daemon connection, so fall back to
            // an empty provider when the app was uninstalled since launch —
            // without this the container would be orphaned (ANT-378).
            let provider = match state_bg.installed_apps.read().await.get(app_id).cloned() {
                Some(app) => DockerProvider::new(serde_json::to_value(&app).unwrap_or_default()),
                None => DockerProvider::new(serde_json::json!({})),
            };
            if let Ok(provider) = provider {
                provider.stop(instance_id).await;
            }
        }
        let ephemeral_base = format!("{}/vreckan_ephemeral", storage_path);
        if let Some(hmp) = &host_mount_path {
            if hmp.starts_with(&ephemeral_base) && std::path::Path::new(hmp).exists() {
                // ANT-1728: log removal failures instead of swallowing them —
                // a silent failure here is what let root-owned residue
                // accumulate under the ephemeral base unnoticed.
                if let Err(e) = std::fs::remove_dir_all(hmp) {
                    warn!(
                        "[{session_id_bg}] Failed to remove ephemeral home directory {hmp}: {e}"
                    );
                }
            }
        }
        if let Some(sfp) = &shared_files_path {
            if sfp.starts_with(&ephemeral_base) && std::path::Path::new(sfp).exists() {
                match std::fs::remove_dir_all(sfp) {
                    Ok(()) => info!("[{session_id_bg}] Removed ephemeral shared files directory."),
                    Err(e) => warn!(
                        "[{session_id_bg}] Failed to remove ephemeral shared files directory {sfp}: {e}"
                    ),
                }
            }
        }
        info!("[{session_id_bg}] Containers stopped and cleaned up.");
    });
    Ok(())
}

/// Whether a session was launched with ephemeral (cleanroom) storage.
/// Prefers the explicit flag recorded at launch and falls back to the host
/// mount path for sessions saved before the flag existed (ANT-378).
fn session_is_ephemeral(session_data: &Value, ephemeral_base: &str) -> bool {
    if let Some(v) = session_data.get("ephemeral").and_then(|v| v.as_bool()) {
        return v;
    }
    session_data
        .get("host_mount_path")
        .and_then(|v| v.as_str())
        .is_some_and(|p| p.starts_with(ephemeral_base))
}

/// Stop + remove the containers of every ephemeral session and delete their
/// ephemeral directories (ANT-378). Ephemeral containers use the `no`
/// restart policy, but the daemon still resurrects a container that was
/// *running* when it restarted — so the server reaps them itself: on
/// graceful shutdown (SIGTERM/SIGINT) and on startup, where the same sweep
/// also collects containers orphaned by a previous run that was hard-killed
/// (kill -9). Best effort: a down Docker daemon is logged, never fatal. The
/// session rows are kept so users can recreate them (the launch kwargs are
/// persisted in the container registry).
pub async fn reap_ephemeral_sessions(state: &AppState) {
    let ephemeral_base = format!("{}/vreckan_ephemeral", state.settings.storage_path);
    let sessions = state.sessions.read().await.clone();
    for (session_id, session_data) in sessions.iter() {
        if !session_is_ephemeral(session_data, &ephemeral_base) {
            continue;
        }
        let registry = session_data
            .get("container_registry")
            .cloned()
            .unwrap_or_else(|| serde_json::json!({}));
        for (app_id, container_info) in registry.as_object().cloned().unwrap_or_default() {
            let Some(instance_id) = container_info.get("instance_id").and_then(|v| v.as_str())
            else {
                continue;
            };
            let provider = match container_info.get("app_config") {
                Some(cfg) => DockerProvider::new(cfg.clone()),
                None => DockerProvider::new(serde_json::json!({})),
            };
            match provider {
                Ok(p) => {
                    info!(
                        "[{session_id}] Reaping ephemeral container {} (app '{app_id}').",
                        &instance_id[..instance_id.len().min(12)]
                    );
                    p.stop(instance_id).await;
                }
                Err(e) => {
                    warn!(
                        "[{session_id}] Docker daemon unreachable at reap time; \
                         ephemeral container {} left for the daily sweep: {}",
                        &instance_id[..instance_id.len().min(12)],
                        e.detail
                    );
                }
            }
        }
        for key in ["host_mount_path", "shared_files_path"] {
            let Some(p) = session_data.get(key).and_then(|v| v.as_str()) else {
                continue;
            };
            if p.starts_with(&ephemeral_base) && std::path::Path::new(p).exists() {
                // ANT-1728: log removal failures instead of swallowing them.
                if let Err(e) = std::fs::remove_dir_all(p) {
                    warn!("[{session_id}] Failed to remove ephemeral {key} directory {p}: {e}");
                }
            }
        }
        info!("[{session_id}] Reaped ephemeral session storage.");
    }
}

/// Recreate a session's container(s) from the current image. Mirrors
/// `recreate_session`. Returns the updated session data.
pub async fn recreate_session(
    state: &AppState,
    session_id: &str,
) -> Result<Value, (StatusCode, String)> {
    // Finding 18: clone the session under a read lock, drop the lock, do the
    // container work, then re-read/merge under a write lock. This avoids
    // holding the sessions write lock across Docker stop + relaunch (which
    // can take a minute or more when it pulls an image), unblocking all
    // concurrent readers (collab rooms, session listings, room-WS messages).
    let mut session_data = match state.sessions.read().await.get(session_id).cloned() {
        Some(v) => v,
        None => {
            return Err((StatusCode::NOT_FOUND, "Session not found.".to_string()));
        }
    };
    let registry = session_data
        .get("container_registry")
        .cloned()
        .unwrap_or_else(|| serde_json::json!({}));
    if registry.as_object().map(|o| o.is_empty()).unwrap_or(true)
        && session_data.get("provider_app_id").is_some()
    {
        // Fallback registry from the top-level fields.
        let app_id = session_data["provider_app_id"].as_str().unwrap_or_default();
        let instance_id = session_data["instance_id"].clone();
        session_data["container_registry"] = serde_json::json!({
            app_id: { "instance_id": instance_id }
        });
    }
    let registry = session_data
        .get("container_registry")
        .cloned()
        .unwrap_or_else(|| serde_json::json!({}));
    if registry.as_object().map(|o| o.is_empty()).unwrap_or(true) {
        return Err((
            StatusCode::BAD_REQUEST,
            "Session has no containers to recreate.".to_string(),
        ));
    }
    let primary_app_id = session_data
        .get("provider_app_id")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());
    let registry_map = registry.as_object().cloned().unwrap_or_default();
    let prefix_map = state.path_prefix_map.read().await.clone();
    // (ANT-1598) the persisted session row carries the VPN opt-in flag; the
    // recreated container is launched with the persisted mod/cap/mount, so the
    // only thing to replay is the server-side tunnel bring-up in the background.
    let use_vpn = session_data
        .get("use_vpn")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    // ANT-654: the new containers launch in a not-ready state; the
    // readiness wait + capability probe run in a background task after the
    // recreate response goes out.
    session_data["ready"] = serde_json::json!(false);
    session_data["launch_failed"] = serde_json::json!(false);
    session_data["launch_error"] = Value::Null;
    let mut primary_restored = false;
    let mut pending_waits: Vec<RecreateWait> = Vec::new();
    for (app_id, container_info) in registry_map.iter() {
        let Some(app_config) = container_info.get("app_config") else {
            continue;
        };
        let Some(launch_kwargs) = container_info.get("launch_kwargs") else {
            continue;
        };
        let instance_id = container_info
            .get("instance_id")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());
        // Stop + remove the old container first.
        if let Some(instance_id) = &instance_id {
            if let Ok(provider) = DockerProvider::new(app_config.clone()) {
                provider.stop(instance_id).await;
            }
        }
        // Re-launch from the current image with the original parameters.
        let provider = match DockerProvider::new(app_config.clone()) {
            Ok(p) => p,
            Err(e) => {
                warn!(
                    "[{session_id}] Failed to recreate container for app '{app_id}': {}",
                    e.detail
                );
                continue;
            }
        };
        let env_vars: HashMap<String, String> = launch_kwargs
            .get("env_vars")
            .cloned()
            .and_then(|v| serde_json::from_value(v).ok())
            .unwrap_or_default();
        let volumes: HashMap<String, VolumeSpec> = launch_kwargs
            .get("volumes")
            .cloned()
            .and_then(|v| serde_json::from_value(v).ok())
            .unwrap_or_default();
        let gpu_config: Option<GpuInfo> = launch_kwargs
            .get("gpu_config")
            .cloned()
            .and_then(|v| serde_json::from_value(v).ok());
        let network: Option<String> = launch_kwargs
            .get("network")
            .cloned()
            .and_then(|v| serde_json::from_value(v).ok());
        let is_collaboration = launch_kwargs
            .get("is_collaboration")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let ephemeral = launch_kwargs
            .get("ephemeral")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let master_token: Option<String> = launch_kwargs
            .get("master_token")
            .cloned()
            .and_then(|v| serde_json::from_value(v).ok());
        let initial_tokens = launch_kwargs.get("initial_tokens").cloned();
        if ephemeral {
            // The ephemeral home directory may have been cleaned up while the
            // container was gone (stop/recreate gap); Docker rejects a bind
            // whose source path is missing, so recreate it first (ANT-378).
            let ephemeral_base = format!("{}/vreckan_ephemeral", state.settings.storage_path);
            for (host, spec) in volumes.iter() {
                if host.starts_with(&ephemeral_base) {
                    std::fs::create_dir_all(host).ok();
                    // ANT-1728: also re-stage the nested shared-files
                    // destination inside an ephemeral home so the runtime
                    // does not auto-create it root-owned at relaunch.
                    if spec.bind == state.settings.container_config_path {
                        std::fs::create_dir_all(format!("{host}/Desktop/files")).ok();
                    }
                }
            }
        }
        // ANT-654: the background readiness wait needs its own copies of the
        // launch inputs (the launch call consumes the originals).
        let wait_env = env_vars.clone();
        let wait_initial_tokens = initial_tokens.clone();
        let wait_master_token = master_token.clone();
        match provider
            .launch(
                session_id,
                env_vars,
                volumes,
                &prefix_map,
                gpu_config,
                network,
                is_collaboration,
                master_token,
                initial_tokens,
                ephemeral,
            )
            .await
        {
            Ok(details) => {
                if let Some(reg_obj) = session_data
                    .get_mut("container_registry")
                    .and_then(|r| r.as_object_mut())
                {
                    if let Some(ci) = reg_obj.get_mut(app_id) {
                        ci["instance_id"] = serde_json::json!(details.instance_id);
                        ci["ip"] = serde_json::json!(details.ip);
                        ci["port"] = serde_json::json!(details.port);
                    }
                }
                if Some(app_id.as_str()) == primary_app_id.as_deref() {
                    session_data["instance_id"] = serde_json::json!(details.instance_id);
                    session_data["ip"] = serde_json::json!(details.ip);
                    session_data["port"] = serde_json::json!(details.port);
                    primary_restored = true;
                }
                info!(
                    "[{session_id}] Recreated container for app '{app_id}' ({}).",
                    details.instance_id
                );
                pending_waits.push(RecreateWait {
                    provider,
                    instance_id: details.instance_id,
                    env_vars: wait_env,
                    is_collaboration,
                    master_token: wait_master_token,
                    initial_tokens: wait_initial_tokens,
                    app_id: app_id.clone(),
                });
            }
            Err(e) => {
                warn!(
                    "[{session_id}] Failed to recreate container for app '{app_id}': {}",
                    e.detail
                );
            }
        }
    }
    if !primary_restored {
        // Best-effort: mark the session as failed so the UI reflects that the
        // recreate did not complete (the old container is already stopped).
        {
            let mut sessions = state.sessions.write().await;
            if let Some(current) = sessions.get_mut(session_id) {
                current["ready"] = serde_json::json!(false);
                current["launch_failed"] = serde_json::json!(true);
                current["launch_error"] =
                    serde_json::json!("Could not recreate the session's primary container.");
            }
        }
        // The recreate already failed: log a save failure on top of it
        // instead of masking the real error (the in-memory failure marker is
        // authoritative and the next save retries the full replace).
        if let Err(e) = save_sessions(state).await {
            error!("[{session_id}] Failed to persist session after failed recreate: {e}");
        }
        return Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            "Could not recreate the session's primary container.".to_string(),
        ));
    }
    // Refresh the recorded digest so the session is no longer out of date.
    if let Some(app_id) = &primary_app_id {
        if let Some(app) = state.installed_apps.read().await.get(app_id) {
            let provider = DockerProvider::new(serde_json::to_value(app).unwrap_or_default());
            if let Ok(p) = provider {
                if let Some(digest) = p
                    .get_remote_image_digest(&app.provider_config.base.image)
                    .await
                {
                    session_data["launch_image_digest"] = serde_json::json!(digest);
                }
            }
        }
    }
    // Re-read/merge under the write lock (finding 18): other code may have
    // modified the session while we were doing container work. We merge only
    // the fields we changed, preserving any concurrent updates to other fields
    // (e.g. collab slot/viewer assignments).
    let updated = {
        let mut sessions = state.sessions.write().await;
        if let Some(current) = sessions.get_mut(session_id) {
            current["ready"] = session_data["ready"].clone();
            current["launch_failed"] = session_data["launch_failed"].clone();
            current["launch_error"] = session_data["launch_error"].clone();
            if let Some(reg) = session_data.get("container_registry") {
                current["container_registry"] = reg.clone();
            }
            if primary_restored {
                current["instance_id"] = session_data["instance_id"].clone();
                current["ip"] = session_data["ip"].clone();
                current["port"] = session_data["port"].clone();
            }
            if let Some(digest) = session_data.get("launch_image_digest") {
                if !digest.is_null() {
                    current["launch_image_digest"] = digest.clone();
                }
            }
            current.clone()
        } else {
            session_data.clone()
        }
    };
    // Handler with an error channel: the recreated session stays in the live
    // map either way (the next session event retries the full replace), but
    // the client is told it may not have been persisted (audit finding 1).
    save_sessions(state).await.map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("Session recreated but failed to persist: {e}"),
        )
    })?;

    // ANT-654: run the readiness wait + capability probe in the background
    // so the recreate response returns as soon as the containers are
    // created and started.
    if !pending_waits.is_empty() {
        let app_for_probe = match &primary_app_id {
            Some(id) => state.installed_apps.read().await.get(id).cloned(),
            None => None,
        };
        let is_room = updated
            .get("is_collaboration")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let state_bg = state.clone();
        let session_id_bg = session_id.to_string();
        let primary_app_id_bg = primary_app_id.clone();
        let use_vpn_bg = use_vpn;
        tokio::spawn(async move {
            let mut failed_detail = None;
            let mut primary_ip = None;
            for w in &pending_waits {
                let subfolder = w.env_vars.get("SUBFOLDER").cloned().unwrap_or_default();
                match w
                    .provider
                    .wait_for_container_ready(
                        &w.instance_id,
                        &session_id_bg,
                        &subfolder,
                        &w.env_vars,
                        w.is_collaboration,
                        w.master_token.as_deref(),
                        w.initial_tokens.as_ref(),
                    )
                    .await
                {
                    Ok(ip) if Some(w.app_id.as_str()) == primary_app_id_bg.as_deref() => {
                        primary_ip = Some(ip);
                    }
                    Ok(_) => {}
                    Err(e) => {
                        failed_detail = Some(e.detail);
                        break;
                    }
                }
            }
            // The session may have been killed while the wait was in flight;
            // skip the write-back then.
            let Some(mut s) = state_bg.sessions.read().await.get(&session_id_bg).cloned() else {
                return;
            };
            if let Some(ip) = &primary_ip {
                s["ip"] = Value::String(ip.clone());
                if let Some(reg) = s
                    .get_mut("container_registry")
                    .and_then(Value::as_object_mut)
                {
                    if let Some(entry) =
                        reg.get_mut(primary_app_id_bg.as_deref().unwrap_or_default())
                    {
                        entry["ip"] = Value::String(ip.clone());
                    }
                }
            }
            if let Some(detail) = failed_detail {
                s["ready"] = Value::Bool(false);
                s["launch_failed"] = Value::Bool(true);
                s["launch_error"] = Value::String(detail);
            } else {
                let primary_wait = pending_waits
                    .iter()
                    .find(|w| primary_app_id_bg.as_deref() == Some(w.app_id.as_str()));
                if let (Some(w), Some(app)) = (primary_wait, &app_for_probe) {
                    apply_selkies_probe(
                        &state_bg,
                        Some(&w.provider),
                        &mut s,
                        &session_id_bg,
                        app,
                        is_room,
                    )
                    .await;
                }
                // (ANT-1598) Establish the in-container WireGuard tunnel for a
                // VPN session. The recreated container was launched with the
                // persisted mod bind-mount, DOCKER_MODS env, and NET_ADMIN cap,
                // so only the server-side `wg-quick up wg0` + handshake check is
                // missing. Fail-closed (F1): the gate never lets a VPN session
                // pass without a verified tunnel.
                let vpn_failed = vpn_recreate_gate(
                    &session_id_bg,
                    use_vpn_bg,
                    primary_app_id_bg.as_deref(),
                    &pending_waits,
                    Some(state_bg.settings.byovpn_dns_resolver.trim()),
                )
                .await;
                // (ANT-1648 1-A) The recreated container has a new IP, so the
                // ruleset is rebuilt around it — the spec overrides the stale
                // map row in `build_desired_rules`. Fail closed exactly like
                // the gate: on error the recreated containers are stopped and
                // the failure is recorded as `launch_error`.
                let mut vpn_failed = vpn_failed;
                if vpn_failed.is_none() && use_vpn_bg {
                    if let Err(e) = crate::vpn_fw::apply_for_vpn_session(
                        &state_bg,
                        crate::vpn_fw::VpnSessionSpec {
                            session_id: session_id_bg.clone(),
                            username: s
                                .get("username")
                                .and_then(Value::as_str)
                                .unwrap_or_default()
                                .to_string(),
                            container_ip: primary_ip.clone().unwrap_or_default(),
                        },
                    )
                    .await
                    {
                        for w in &pending_waits {
                            w.provider.stop(&w.instance_id).await;
                        }
                        vpn_failed = Some(format!(
                            "the session's VPN firewall ruleset could not be applied: {e} — relaunch the session or check the vreckan-fw-helper service"
                        ));
                    }
                }
                if let Some(detail) = vpn_failed {
                    s["ready"] = Value::Bool(false);
                    s["launch_failed"] = Value::Bool(true);
                    s["launch_error"] = Value::String(detail);
                } else {
                    s["ready"] = Value::Bool(true);
                    s["launch_failed"] = Value::Bool(false);
                    s["launch_error"] = Value::Null;
                    // ANT-1645: the gate above re-verified the tunnel, so any
                    // stale verdict from before the recreate is cleared (the
                    // recovery backoff resets with it).
                    if use_vpn_bg {
                        s["vpn_stale"] = Value::Bool(false);
                        s["vpn_stale_detail"] = Value::Null;
                        s["vpn_recovery_attempts"] = Value::from(0i64);
                    }
                }
            }
            // (ANT-1648 1-A) Did this VPN recreate fail (readiness wait, VPN
            // gate, or ruleset apply)? The failed row is `launch_failed` and
            // skipped by the ruleset build — see the reconcile below.
            let recreate_vpn_failed = use_vpn_bg
                && s.get("launch_failed")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
            let mut sessions = state_bg.sessions.write().await;
            if sessions.contains_key(&session_id_bg) {
                sessions.insert(session_id_bg.clone(), s);
            }
            drop(sessions);
            // Background task: in-memory state is authoritative and the next
            // session event retries the full replace (audit finding 1).
            if let Err(e) = save_sessions(&state_bg).await {
                error!("[{session_id_bg}] Failed to persist session after recreate probe: {e}");
            }
            // (ANT-1648 1-A) A failed VPN recreate leaves the *old* container's
            // rules in the kernel (the new container never got one, and the old
            // container is stopped). Rebuild around the map — the failed row is
            // `launch_failed` and skipped by the build — so the dead IP's rules
            // do not poison the next session that gets the address. Best
            // effort, VPN failures only.
            if recreate_vpn_failed {
                crate::vpn_fw::reconcile_vpn_firewall_best_effort(&state_bg, "recreate failure")
                    .await;
            }
        });
    }
    Ok(updated)
}

/// A deferred readiness wait for a recreated container (ANT-654): everything
/// `DockerProvider::wait_for_container_ready` needs, owned by the background
/// task.
struct RecreateWait {
    provider: DockerProvider,
    instance_id: String,
    env_vars: HashMap<String, String>,
    is_collaboration: bool,
    master_token: Option<String>,
    initial_tokens: Option<Value>,
    app_id: String,
}

/// The recreate path's VPN gate (ANT-1598 F1, PR #343 review): fail-closed by
/// construction.
///
/// Returns `None` when there is nothing to gate — the session did not opt in,
/// or the tunnel came up with a verified handshake — and the failure `detail`
/// otherwise, which the caller records as `launch_failed`. The invariant it
/// protects: **a VPN session is never marked `ready` without a verified
/// tunnel.** When `use_vpn` is set but no readiness wait for the primary app
/// exists, there is no container to bring the tunnel up on; that is a failure,
/// not a pass. (The pre-fix code returned `None` here and the session went
/// `ready` with no tunnel — the C1 policy-bypass shape.) The `!primary_restored`
/// guard in the recreate handler makes this branch unreachable in production
/// today; the gate fails closed anyway so a future refactor of that guard
/// cannot silently reintroduce the bypass. Pinned by
/// `vpn_recreate_gate_fails_closed_without_primary_wait`.
///
/// The host-side kill-switch (ANT-1648) is *not* the gate's business: the
/// caller rebuilds the ruleset around the recreated container right after a
/// passing gate, with the same fail-closed treatment (stop + record). The
/// gate only threads the operator's DNS resolver through to the tunnel
/// bring-up.
async fn vpn_recreate_gate(
    session_id: &str,
    use_vpn: bool,
    primary_app_id: Option<&str>,
    pending_waits: &[RecreateWait],
    dns_resolver: Option<&str>,
) -> Option<String> {
    if !use_vpn {
        return None;
    }
    let Some(w) = pending_waits
        .iter()
        .find(|w| primary_app_id == Some(w.app_id.as_str()))
    else {
        // Fail closed: no primary container to bring the tunnel up on. Stop
        // whatever recreated containers exist so a failed VPN gate does not
        // leave them running against a dead session.
        for w in pending_waits {
            w.provider.stop(&w.instance_id).await;
        }
        error!(
            "[{session_id}] VPN recreate gate: no readiness wait for the primary app ({})",
            primary_app_id.unwrap_or("<none>")
        );
        return Some(
            "the session's VPN tunnel could not be established: the primary container could not be identified for tunnel bring-up — relaunch the session"
                .to_string(),
        );
    };
    match crate::vpn::bring_up_tunnel(&w.provider, &w.instance_id, session_id, dns_resolver).await {
        Ok(()) => None,
        Err(e) => {
            w.provider.stop(&w.instance_id).await;
            Some(format!(
                "the session's VPN tunnel could not be established: {e} — relaunch the session or check the VPN config"
            ))
        }
    }
}

// ---------------------------------------------------------------------------
// Session route handlers
// ---------------------------------------------------------------------------

/// `GET /api/sessions` — the caller's view of all active sessions, newest
/// first.
///
/// Since ANT-440 the list includes other users' running sessions (not just
/// the caller's own), each annotated with `username`, `is_mine`, and
/// `joinable` so the UI can offer a Join action. Since ANT-472 an other
/// user's plain session is `joinable` only when its owner has expressly
/// granted the caller access (a non-revoked, non-expired named share link,
/// or a persisted participant entry); the UI hides the other rows and the
/// app-card Join affordance follows this flag. `session_url` carries the
/// caller's own token and is populated only for their own sessions.
async fn get_my_sessions(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let user = match auth::verify_token(&state, &headers).await {
        Ok(u) => u,
        Err(e) => {
            // Auth failures are returned in plaintext (mirroring Python, where
            // the HTTPException raised in the auth dependency bypasses the
            // E2EE response wrapper). Routing them through encrypt_response
            // would turn a 401 into a 400 "Secure session required" when no
            // session exists yet.
            return (
                StatusCode::from_u16(e.status()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
                Json(serde_json::json!({ "detail": e.to_string() })),
            )
                .into_response();
        }
    };
    let username = user.record.username.clone();
    let user_groups = user.record.groups.clone();
    // Snapshot the installed-apps table once (the joinable check resolves
    // each session's app access against it).
    let installed_apps = state.installed_apps.read().await.clone();
    let sessions = state.sessions.read().await.clone();
    let mut user_sessions: Vec<ActiveSessionInfo> = Vec::new();
    for (sid, s_data) in sessions.iter() {
        let owner = s_data
            .get("username")
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .to_string();
        let is_mine = owner == username;
        let out_of_date = session_out_of_date(&state, s_data).await;
        let is_collaboration = s_data
            .get("is_collaboration")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        // The caller's own sessions get a direct-open URL with their own
        // token; other users' sessions are entered through a Join.
        let session_url = if is_mine {
            if is_collaboration {
                let token = s_data
                    .get("controller_token")
                    .and_then(|v| v.as_str())
                    .unwrap_or_default();
                Some(format!("/room/{sid}?token={token}"))
            } else {
                let token = s_data
                    .get("access_token")
                    .and_then(|v| v.as_str())
                    .unwrap_or_default();
                Some(owner_session_url(sid, token))
            }
        } else {
            None
        };
        let app_id = s_data
            .get("provider_app_id")
            .and_then(|v| v.as_str())
            .unwrap_or_default();
        // Joinable: the caller's own sessions keep the app-access check (the
        // UI offers Open on them). For another user's plain session the
        // owner's express grant is the sole gate (ANT-472): a non-revoked,
        // non-expired named share link for the caller, or a persisted
        // participant entry (grandfathered v0.8.4 self-serve joiners
        // included). Room sessions have their own invite flow.
        let joinable = if is_mine {
            installed_apps
                .get(app_id)
                .map(|app| user_can_access_app(app, &username, &user_groups))
                .unwrap_or(false)
        } else if is_collaboration {
            false
        } else {
            session_shares::caller_has_session_grant(&state, sid, s_data, &username).await
        };
        // F3 (ANT-468, ANT-444 security report): a file/URL `launch_context`
        // (and the session's custom `name`) can reveal what the owner launched.
        // The UI hides rows the caller can't join, but the API still returns
        // them — so null out both for other users' non-joinable sessions. Own
        // sessions stay fully populated; sessions the caller can join keep
        // them (the caller can open the app anyway, so the context is not
        // sensitive there).
        let reveal_context = is_mine || joinable;
        // ANT-1645: the tunnel-health verdict (the flag is a public health
        // signal; the detail text is the owner's diagnostic — gated below
        // like `launch_error`).
        let (vpn_stale, vpn_stale_detail) = vpn_stale_flags(s_data);
        user_sessions.push(ActiveSessionInfo {
            session_id: sid.clone(),
            app_id: app_id.to_string(),
            app_name: s_data
                .get("app_name")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string(),
            app_logo: s_data
                .get("app_logo")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string(),
            created_at: s_data
                .get("created_at")
                .and_then(|v| v.as_f64())
                .unwrap_or(0.0),
            session_url,
            launch_context: if reveal_context {
                s_data.get("launch_context").cloned()
            } else {
                Some(Value::Null)
            },
            is_collaboration,
            name: if reveal_context {
                s_data
                    .get("name")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string())
            } else {
                None
            },
            out_of_date,
            // ANT-654: readiness state. Pre-ANT-654 session rows have no
            // `ready` flag and always launched synchronously to readiness, so
            // they read as ready.
            ready: s_data
                .get("ready")
                .and_then(|v| v.as_bool())
                .unwrap_or(true),
            launch_failed: s_data
                .get("launch_failed")
                .and_then(|v| v.as_bool())
                .unwrap_or(false),
            launch_error: if reveal_context {
                s_data
                    .get("launch_error")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string())
            } else {
                None
            },
            vpn_stale,
            vpn_stale_detail: if reveal_context {
                vpn_stale_detail
            } else {
                None
            },
            username: owner,
            is_mine,
            joinable,
            participants: if is_mine {
                session_shares::participant_usernames(s_data)
            } else {
                Vec::new()
            },
        });
    }
    user_sessions.sort_by(|a, b| {
        b.created_at
            .partial_cmp(&a.created_at)
            .unwrap_or(std::cmp::Ordering::Equal)
    });
    let value = serde_json::to_value(&user_sessions).unwrap_or_default();
    e2ee::encrypt_response(&state, &headers, StatusCode::OK, value).await
}

/// `GET /api/sessions/{session_id}/status` — readiness probe for a session.
async fn get_session_status(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(session_id): Path<String>,
) -> Response {
    let user = match auth::verify_token(&state, &headers).await {
        Ok(u) => u,
        Err(e) => {
            // Auth failures are returned in plaintext (mirroring Python, where
            // the HTTPException raised in the auth dependency bypasses the
            // E2EE response wrapper). Routing them through encrypt_response
            // would turn a 401 into a 400 "Secure session required" when no
            // session exists yet.
            return (
                StatusCode::from_u16(e.status()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
                Json(serde_json::json!({ "detail": e.to_string() })),
            )
                .into_response();
        }
    };
    let session_data = state.sessions.read().await.get(&session_id).cloned();
    let Some(session_data) = session_data else {
        return e2ee::encrypt_response(
            &state,
            &headers,
            StatusCode::NOT_FOUND,
            serde_json::json!({ "detail": "Session not found or permission denied." }),
        )
        .await;
    };
    if session_data.get("username").and_then(|v| v.as_str()) != Some(user.record.username.as_str())
    {
        return e2ee::encrypt_response(
            &state,
            &headers,
            StatusCode::NOT_FOUND,
            serde_json::json!({ "detail": "Session not found or permission denied." }),
        )
        .await;
    }
    // Since ANT-654 the launch/kill responses return before the container
    // lifecycle has settled, so the session carries an authoritative `ready`
    // flag maintained by the background launch task. The recorded flag wins
    // over the live probe; sessions without it (pre-ANT-654 rows persisted to
    // disk) fall back to the live probe alone.
    let (ready, detail) = match session_data.get("ready").and_then(|v| v.as_bool()) {
        Some(true) => (true, "ready".to_string()),
        Some(false)
            if session_data
                .get("launch_failed")
                .and_then(|v| v.as_bool())
                .unwrap_or(false) =>
        {
            let detail = session_data
                .get("launch_error")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string())
                .unwrap_or_else(|| "App failed to start.".to_string());
            (false, detail)
        }
        Some(false) => {
            let (_, detail) = probe_upstream(&session_data).await;
            (false, detail)
        }
        None => probe_upstream(&session_data).await,
    };
    let launch_failed = session_data
        .get("launch_failed")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let launch_error = if launch_failed {
        session_data
            .get("launch_error")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string())
    } else {
        None
    };
    let mut value = serde_json::json!({
        "ready": ready,
        "detail": detail,
        "launch_failed": launch_failed,
        "launch_error": launch_error,
    });
    // ANT-1645: surface the tunnel-monitor verdict. This endpoint is
    // owner-only, so the detail needs no further gating; the keys are
    // omitted entirely for healthy sessions — the same skip-if-clean shape
    // the session list uses.
    let (vpn_stale, vpn_stale_detail) = vpn_stale_flags(&session_data);
    if vpn_stale {
        if let Some(obj) = value.as_object_mut() {
            obj.insert("vpn_stale".to_string(), Value::Bool(true));
            if let Some(d) = vpn_stale_detail {
                obj.insert("vpn_stale_detail".to_string(), Value::String(d));
            }
        }
    }
    e2ee::encrypt_response(&state, &headers, StatusCode::OK, value).await
}

/// The live upstream health probe behind `get_session_status`: GET the
/// session's root route and classify the answer. Returns `(ready, detail)`.
async fn probe_upstream(session_data: &serde_json::Value) -> (bool, String) {
    let ip = session_data
        .get("ip")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());
    let port = session_data
        .get("port")
        .and_then(|v| v.as_i64())
        .map(|p| p as u16);
    match (ip, port) {
        (Some(ip), Some(port)) => {
            let url = format!("http://{ip}:{port}/");
            match reqwest::Client::builder()
                .timeout(std::time::Duration::from_secs(3))
                .build()
            {
                Ok(client) => match client.get(&url).send().await {
                    Ok(resp) => {
                        let code = resp.status().as_u16();
                        if code < 500 {
                            (true, format!("HTTP {code}"))
                        } else {
                            (false, format!("HTTP {code}"))
                        }
                    }
                    Err(e) => (false, format!("unreachable ({})", e)),
                },
                Err(e) => (false, format!("unreachable ({e})")),
            }
        }
        _ => (false, "No upstream address recorded.".to_string()),
    }
}

/// `DELETE /api/sessions/{session_id}` — stop the caller's session.
async fn stop_my_session(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(session_id): Path<String>,
    body: Bytes,
) -> Response {
    let user = match auth::verify_token(&state, &headers).await {
        Ok(u) => u,
        Err(e) => {
            // Auth failures are returned in plaintext (mirroring Python, where
            // the HTTPException raised in the auth dependency bypasses the
            // E2EE response wrapper). Routing them through encrypt_response
            // would turn a 401 into a 400 "Secure session required" when no
            // session exists yet.
            return (
                StatusCode::from_u16(e.status()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
                Json(serde_json::json!({ "detail": e.to_string() })),
            )
                .into_response();
        }
    };
    // F4-followup (ANT-444 / ANT-471): the stop route authenticated with the
    // SameSite=Lax login cookie but never read its E2EE body, so a cross-site
    // top-level form POST / DELETE from a logged-in victim could stop their own
    // sessions (the response body is E2EE-encrypted, so an attacker learns only
    // the status). Requiring the AES-256-GCM request body is the CSRF gate: the
    // normal client flow (secureFetch with an encrypted empty body) passes, a
    // cross-site form POST / XHR is rejected 400 before anything changes. The
    // decrypted body is unused (the client sends an empty object).
    let _ = match e2ee::decrypt_request_body(&state, &headers, body).await {
        Ok(v) => v,
        Err((s, d)) => {
            return e2ee::encrypt_response(&state, &headers, s, serde_json::json!({ "detail": d }))
                .await
        }
    };
    let session_data = state.sessions.read().await.get(&session_id).cloned();
    let Some(session_data) = session_data else {
        return e2ee::encrypt_response(
            &state,
            &headers,
            StatusCode::NOT_FOUND,
            serde_json::json!({ "detail": "Session not found or permission denied." }),
        )
        .await;
    };
    if session_data.get("username").and_then(|v| v.as_str()) != Some(user.record.username.as_str())
    {
        return e2ee::encrypt_response(
            &state,
            &headers,
            StatusCode::NOT_FOUND,
            serde_json::json!({ "detail": "Session not found or permission denied." }),
        )
        .await;
    }
    // Handler with an error channel: a failed save is a 500 — the stop is
    // effective in memory either way (the stale row is pruned by the next
    // full-replace save), but the client is told it may not have persisted
    // (audit finding 1).
    if let Err(e) = stop_session(&state, &session_id).await {
        return e2ee::encrypt_response(
            &state,
            &headers,
            StatusCode::INTERNAL_SERVER_ERROR,
            serde_json::json!({ "detail": format!("Session stopped but failed to persist: {e}") }),
        )
        .await;
    }
    e2ee::encrypt_response(
        &state,
        &headers,
        StatusCode::NO_CONTENT,
        serde_json::json!({}),
    )
    .await
}

/// `POST /api/sessions/{session_id}/recreate` — recreate the session's
/// container(s) from the current image.
async fn recreate_my_session(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(session_id): Path<String>,
    body: Bytes,
) -> Response {
    let user = match auth::verify_token(&state, &headers).await {
        Ok(u) => u,
        Err(e) => {
            // Auth failures are returned in plaintext (mirroring Python, where
            // the HTTPException raised in the auth dependency bypasses the
            // E2EE response wrapper). Routing them through encrypt_response
            // would turn a 401 into a 400 "Secure session required" when no
            // session exists yet.
            return (
                StatusCode::from_u16(e.status()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
                Json(serde_json::json!({ "detail": e.to_string() })),
            )
                .into_response();
        }
    };
    // F4-followup (ANT-444 / ANT-471): the recreate route authenticated with the
    // SameSite=Lax login cookie but never read its E2EE body, so a cross-site
    // top-level form POST from a logged-in victim could recreate their sessions
    // (the response body is E2EE-encrypted, so an attacker learns only the
    // status). Requiring the AES-256-GCM request body is the CSRF gate: the
    // normal client flow (secureFetch with an encrypted empty body) passes, a
    // cross-site form POST / XHR is rejected 400 before anything changes. The
    // decrypted body is unused (the client sends an empty object).
    let _ = match e2ee::decrypt_request_body(&state, &headers, body).await {
        Ok(v) => v,
        Err((s, d)) => {
            return e2ee::encrypt_response(&state, &headers, s, serde_json::json!({ "detail": d }))
                .await
        }
    };
    let session_data = state.sessions.read().await.get(&session_id).cloned();
    let Some(session_data) = session_data else {
        return e2ee::encrypt_response(
            &state,
            &headers,
            StatusCode::NOT_FOUND,
            serde_json::json!({ "detail": "Session not found or permission denied." }),
        )
        .await;
    };
    if session_data.get("username").and_then(|v| v.as_str()) != Some(user.record.username.as_str())
    {
        return e2ee::encrypt_response(
            &state,
            &headers,
            StatusCode::NOT_FOUND,
            serde_json::json!({ "detail": "Session not found or permission denied." }),
        )
        .await;
    }
    match recreate_session(&state, &session_id).await {
        Ok(updated) => {
            let is_collaboration = updated
                .get("is_collaboration")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let session_url = if is_collaboration {
                let token = updated
                    .get("controller_token")
                    .and_then(|v| v.as_str())
                    .unwrap_or_default();
                format!("/room/{session_id}?token={token}")
            } else {
                let token = updated
                    .get("access_token")
                    .and_then(|v| v.as_str())
                    .unwrap_or_default();
                owner_session_url(&session_id, token)
            };
            let value = serde_json::json!({ "session_id": session_id, "session_url": session_url });
            e2ee::encrypt_response(&state, &headers, StatusCode::OK, value).await
        }
        Err((s, d)) => {
            e2ee::encrypt_response(&state, &headers, s, serde_json::json!({ "detail": d })).await
        }
    }
}

/// `POST /api/sessions/{session_id}/join` — self-serve join (ANT-440): mint
/// the caller their own participant token into a running plain session and
/// return the session URL that admits them. No share link or owner URL
/// needed. Idempotent per (session, user): re-joining returns the caller's
/// existing participant token.
///
/// Statuses: 400 the E2EE body gate rejected the request (F4); 404 the
/// session is gone; 409 it is a room session (rooms use their own invite
/// flow); 403 the session's owner has not granted the caller access
/// (a named share link, or a persisted participant entry — ANT-472); 500
/// the mint failed.
async fn join_my_session(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(session_id): Path<String>,
    body: Bytes,
) -> Response {
    let user = match auth::verify_token(&state, &headers).await {
        Ok(u) => u,
        Err(e) => {
            // Auth failures are returned in plaintext (mirroring Python, where
            // the HTTPException raised in the auth dependency bypasses the
            // E2EE response wrapper). Routing them through encrypt_response
            // would turn a 401 into a 400 "Secure session required" when no
            // session exists yet.
            return (
                StatusCode::from_u16(e.status()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
                Json(serde_json::json!({ "detail": e.to_string() })),
            )
                .into_response();
        }
    };
    // F4 (ANT-444 / ANT-469): the web client authenticates with the HttpOnly
    // login cookie. Since ANT-653 the CORS layer exists and defaults to
    // loose, so a cross-site page can reach this route fully authenticated
    // (credentialed XHR) and would otherwise mint the victim a participant
    // token — the E2EE request body is the CSRF gate, not the absence of a
    // CORS layer: a cross-site form POST (and a XHR that never completed the
    // E2EE handshake) cannot set the X-Session-ID header or carry an
    // AES-256-GCM body, so requiring the body rejects it 400 before any
    // token is minted, while the normal client flow (secureFetch with an
    // encrypted body) passes. The decrypted body is unused (the client sends
    // an empty object).
    let _ = match e2ee::decrypt_request_body(&state, &headers, body).await {
        Ok(v) => v,
        Err((s, d)) => {
            return e2ee::encrypt_response(&state, &headers, s, serde_json::json!({ "detail": d }))
                .await
        }
    };
    let session_data = state.sessions.read().await.get(&session_id).cloned();
    let Some(session_data) = session_data else {
        return e2ee::encrypt_response(
            &state,
            &headers,
            StatusCode::NOT_FOUND,
            serde_json::json!({ "detail": "Session not found or permission denied." }),
        )
        .await;
    };
    // Room sessions use their own invite flow: v1 defers joining a room
    // (it would mint a participant into the room's MK/slot model).
    if session_data
        .get("is_collaboration")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
    {
        return e2ee::encrypt_response(
            &state,
            &headers,
            StatusCode::CONFLICT,
            serde_json::json!({ "detail": "Room sessions use their own invite flow." }),
        )
        .await;
    }
    // The owner's express grant is the sole join gate (ANT-472): a
    // non-revoked, non-expired named share link for the caller, or a
    // persisted participant entry (grandfathered v0.8.4 self-serve joiners
    // included). The per-app access check no longer blocks a join — the
    // owner may invite a user with no entry in the app's allowlist.
    let granted = session_shares::caller_has_session_grant(
        &state,
        &session_id,
        &session_data,
        &user.record.username,
    )
    .await;
    if !granted {
        return e2ee::encrypt_response(
            &state,
            &headers,
            StatusCode::FORBIDDEN,
            serde_json::json!({ "detail": "The session owner has not granted you access." }),
        )
        .await;
    }
    match session_shares::grant_session_join_access(&state, &session_id, &user.record.username)
        .await
    {
        Some(session_url) => {
            // Report the mode the session is in after the grant so the UI
            // can surface the WebSockets single-controller tradeoff.
            let secure = state
                .sessions
                .read()
                .await
                .get(&session_id)
                .and_then(|s| s.get("master_token").and_then(|v| v.as_str()))
                .map(|m| !m.is_empty())
                .unwrap_or(false);
            let value = serde_json::json!({
                "session_url": session_url,
                "join_mode": if secure { "secure" } else { "legacy" },
            });
            e2ee::encrypt_response(&state, &headers, StatusCode::OK, value).await
        }
        None => {
            e2ee::encrypt_response(
                &state,
                &headers,
                StatusCode::INTERNAL_SERVER_ERROR,
                serde_json::json!({ "detail": "Failed to join the session." }),
            )
            .await
        }
    }
}

/// `POST /api/sessions/{session_id}/send_file` — send an uploaded file into a
/// running session's storage.
async fn send_file_to_session(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(session_id): Path<String>,
    body: Bytes,
) -> Response {
    let user = match auth::verify_token(&state, &headers).await {
        Ok(u) => u,
        Err(e) => {
            // Auth failures are returned in plaintext (mirroring Python, where
            // the HTTPException raised in the auth dependency bypasses the
            // E2EE response wrapper). Routing them through encrypt_response
            // would turn a 401 into a 400 "Secure session required" when no
            // session exists yet.
            return (
                StatusCode::from_u16(e.status()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
                Json(serde_json::json!({ "detail": e.to_string() })),
            )
                .into_response();
        }
    };
    let decrypted = match e2ee::decrypt_request_body(&state, &headers, body).await {
        Ok(v) => v,
        Err((s, d)) => {
            return e2ee::encrypt_response(&state, &headers, s, serde_json::json!({ "detail": d }))
                .await
        }
    };
    let req: SendFileToSessionRequest = match serde_json::from_value(decrypted) {
        Ok(r) => r,
        Err(e) => {
            return e2ee::encrypt_response(
                &state,
                &headers,
                StatusCode::UNPROCESSABLE_ENTITY,
                serde_json::json!({ "detail": format!("Invalid request body: {e}") }),
            )
            .await
        }
    };
    let session_data = state.sessions.read().await.get(&session_id).cloned();
    let Some(session_data) = session_data else {
        return e2ee::encrypt_response(
            &state,
            &headers,
            StatusCode::NOT_FOUND,
            serde_json::json!({ "detail": "Session not found or permission denied." }),
        )
        .await;
    };
    if session_data.get("username").and_then(|v| v.as_str()) != Some(user.record.username.as_str())
    {
        return e2ee::encrypt_response(
            &state,
            &headers,
            StatusCode::NOT_FOUND,
            serde_json::json!({ "detail": "Session not found or permission denied." }),
        )
        .await;
    }
    let Some(host_mount_path) = session_data.get("host_mount_path").and_then(|v| v.as_str()) else {
        return e2ee::encrypt_response(
            &state,
            &headers,
            StatusCode::BAD_REQUEST,
            serde_json::json!({ "detail": "Cannot send files to this session as it has no mounted storage." }),
        )
        .await;
    };
    let reassembled = match reassemble_file(&state.settings, &req.upload_id, req.total_chunks) {
        Ok(p) => p,
        Err((s, d)) => {
            return e2ee::encrypt_response(&state, &headers, s, serde_json::json!({ "detail": d }))
                .await
        }
    };
    let safe_filename = std::path::Path::new(&req.filename)
        .file_name()
        .and_then(|f| f.to_str())
        .unwrap_or(&req.filename)
        .to_string();
    let ephemeral_base = format!("{}/vreckan_ephemeral", state.settings.storage_path);
    let is_persistent = !host_mount_path.starts_with(&ephemeral_base);
    let file_dest_dir = if is_persistent {
        format!(
            "{}/{}/_vreckan_shared_files",
            state.settings.storage_path, user.record.username
        )
    } else {
        format!("{host_mount_path}/Desktop/files")
    };
    let _ = std::fs::create_dir_all(&file_dest_dir);
    let actual_filename = get_unique_filename(&file_dest_dir, &safe_filename);
    let file_location = format!("{file_dest_dir}/{actual_filename}");
    if let Err(e) = std::fs::rename(&reassembled, &file_location) {
        let _ = std::fs::remove_file(&reassembled);
        warn!("Failed to move reassembled file to session storage: {e}");
        return e2ee::encrypt_response(
            &state,
            &headers,
            StatusCode::INTERNAL_SERVER_ERROR,
            serde_json::json!({ "detail": "Could not place file in session storage." }),
        )
        .await;
    }
    info!(
        "[{session_id}] User '{}' wrote file '{actual_filename}' (as '{safe_filename}') to session.",
        user.record.username
    );
    let value = serde_json::json!({
        "status": "success",
        "message": format!("File '{safe_filename}' sent to session."),
    });
    e2ee::encrypt_response(&state, &headers, StatusCode::OK, value).await
}

// ---------------------------------------------------------------------------
// Router
// ---------------------------------------------------------------------------

/// The E2EE-encrypted catalog + launch + session router. Mirrors
/// `encrypted_router` and `session_router`. Mounted under `/api` (see
/// `app.rs`).
pub fn catalog_router() -> Router<AppState> {
    Router::new()
        .route("/applications", post(get_applications))
        .route("/launch/simple", post(launch_simple))
        .route("/launch/url", post(launch_url))
        .route("/launch/file", post(launch_file))
        .route("/launch/file_path", post(launch_file_path))
        .route("/admin/status", post(admin_status))
        .route("/app_icon/{app_id}", get(get_app_icon))
        .route("/sessions", get(get_my_sessions))
        .route("/sessions/{session_id}/status", get(get_session_status))
        .route("/sessions/{session_id}", delete(stop_my_session))
        .route("/sessions/{session_id}/recreate", post(recreate_my_session))
        .route("/sessions/{session_id}/join", post(join_my_session))
        .route(
            "/sessions/{session_id}/send_file",
            post(send_file_to_session),
        )
        // BYOVPN (ANT-850): the caller's own WireGuard tunnel config. Merged here
        // so every mount point of `catalog_router` (the admin app + the test
        // harnesses) exposes `/api/vpn` with no extra wiring.
        .merge(crate::vpn::vpn_router())
}

#[cfg(test)]
mod tests {
    use super::*;
    use sea_orm::{ColumnTrait, QueryFilter};

    #[test]
    fn parse_version_standard() {
        assert_eq!(
            parse_selkies_version("selkies 2.0.0"),
            Some((2, "2.0.0".to_string()))
        );
        assert_eq!(
            parse_selkies_version("selkies 1.4.3\n"),
            Some((1, "1.4.3".to_string()))
        );
        assert_eq!(
            parse_selkies_version("SELKIES_RELEASE=2.1.2 selkies 2.1.2"),
            Some((2, "2.1.2".to_string()))
        );
    }

    #[test]
    fn parse_version_absent_or_garbage() {
        assert_eq!(parse_selkies_version(""), None);
        assert_eq!(parse_selkies_version("/usr/bin/selkies: not found"), None);
        assert_eq!(parse_selkies_version("No such file or directory"), None);
    }

    #[test]
    fn ensure_net_admin_creates_missing_override_tree() {
        // No provider_config / docker_overrides / cap_add yet — the helper must
        // create the whole path and add the cap.
        let mut dict = serde_json::json!({ "name": "test" });
        ensure_net_admin(&mut dict);
        assert_eq!(
            dict["provider_config"]["docker_overrides"]["cap_add"],
            serde_json::json!(["NET_ADMIN"])
        );
    }

    #[test]
    fn ensure_net_admin_merges_with_existing_caps() {
        // An app template already declares a cap — `NET_ADMIN` is appended, not
        // clobbered.
        let mut dict = serde_json::json!({
            "provider_config": {
                "docker_overrides": { "cap_add": ["SYS_ADMIN"] }
            }
        });
        ensure_net_admin(&mut dict);
        assert_eq!(
            dict["provider_config"]["docker_overrides"]["cap_add"],
            serde_json::json!(["SYS_ADMIN", "NET_ADMIN"])
        );
    }

    #[test]
    fn ensure_net_admin_is_idempotent() {
        // A second call must not duplicate the cap.
        let mut dict = serde_json::json!({
            "provider_config": {
                "docker_overrides": { "cap_add": ["NET_ADMIN"] }
            }
        });
        ensure_net_admin(&mut dict);
        ensure_net_admin(&mut dict);
        assert_eq!(
            dict["provider_config"]["docker_overrides"]["cap_add"],
            serde_json::json!(["NET_ADMIN"])
        );
    }

    #[test]
    fn append_docker_mod_appends_without_clobbering() {
        // F2: a template/image that already declares mods keeps them; ours is
        // appended to the pipe-separated list (the image's `/docker-mods`
        // script splits on `|`, and a colon appears *inside* remote-mod
        // entries, so colon-splitting would shatter them).
        let mut env = HashMap::from([(
            "DOCKER_MODS".to_string(),
            "linuxserver/mods:universal-code-server".to_string(),
        )]);
        let merged = append_docker_mod(&mut env, "vreckan-wg");
        assert!(merged);
        assert_eq!(
            env["DOCKER_MODS"],
            "linuxserver/mods:universal-code-server|vreckan-wg"
        );
    }

    #[test]
    fn append_docker_mod_is_idempotent_and_starts_empty() {
        let mut env = HashMap::new();
        // Empty env: the entry is simply set; `false` = nothing was merged
        // over (the caller only warns when it replaces an existing list).
        assert!(!append_docker_mod(&mut env, "vreckan-wg"));
        assert_eq!(env["DOCKER_MODS"], "vreckan-wg");
        // Replay (recreate) must not duplicate the entry.
        assert!(!append_docker_mod(&mut env, "vreckan-wg"));
        assert_eq!(env["DOCKER_MODS"], "vreckan-wg");
    }

    #[tokio::test]
    async fn vpn_recreate_gate_fails_closed_without_primary_wait() {
        // F1 regression (PR #343 review): a VPN session whose recreate produced
        // no readiness wait for the primary app must NOT pass the gate — the
        // pre-fix code returned `None` here and the session was marked `ready`
        // without a tunnel (the C1 policy-bypass shape).
        let detail = vpn_recreate_gate("sess-1", true, Some("app-firefox"), &[], None)
            .await
            .expect("empty pending_waits must fail closed (F1)");
        assert!(detail.contains("relaunch"), "{detail}");
        assert!(
            vpn_recreate_gate("sess-1", true, None, &[], None)
                .await
                .is_some(),
            "missing primary_app_id must fail closed (F1)"
        );
        assert!(
            vpn_recreate_gate("sess-1", false, Some("app-firefox"), &[], None)
                .await
                .is_none(),
            "non-VPN sessions must not be gated"
        );
    }

    // ------------------------------------------------------------------
    // BYOVPN tunnel-lifetime monitor (ANT-1645)
    // ------------------------------------------------------------------

    #[test]
    fn vpn_monitor_candidate_extracts_the_primary_container() {
        let row = serde_json::json!({
            "use_vpn": true,
            "ready": true,
            "provider_app_id": "app-firefox",
            "instance_id": "top-level-cid",
            "container_registry": { "app-firefox": { "instance_id": "registry-cid" } },
        });
        // The per-app registry entry is the container of record...
        assert_eq!(
            vpn_monitor_candidate(&row),
            Some(("app-firefox".to_string(), "registry-cid".to_string()))
        );
        // ...and pre-registry rows fall back to the top-level instance id.
        let legacy = serde_json::json!({
            "use_vpn": true,
            "ready": true,
            "provider_app_id": "app-firefox",
            "instance_id": "top-level-cid",
        });
        assert_eq!(
            vpn_monitor_candidate(&legacy),
            Some(("app-firefox".to_string(), "top-level-cid".to_string()))
        );
    }

    #[test]
    fn vpn_monitor_candidate_skips_non_candidates() {
        let mut row = serde_json::json!({
            "use_vpn": true,
            "ready": true,
            "provider_app_id": "app-firefox",
            "instance_id": "cid",
        });
        // Not a VPN session.
        row["use_vpn"] = serde_json::json!(false);
        assert_eq!(vpn_monitor_candidate(&row), None);
        row["use_vpn"] = serde_json::json!(true);
        // Not ready yet: the launch-time tunnel gate owns bring-up.
        row["ready"] = serde_json::json!(false);
        assert_eq!(vpn_monitor_candidate(&row), None);
        // A missing `ready` key reads as ready (pre-ANT-654 rows).
        row.as_object_mut().unwrap().remove("ready");
        assert!(vpn_monitor_candidate(&row).is_some());
        // No primary app recorded.
        row.as_object_mut().unwrap().remove("provider_app_id");
        assert_eq!(vpn_monitor_candidate(&row), None);
    }

    #[test]
    fn vpn_monitor_plan_covers_the_decision_table() {
        use crate::vpn::TunnelHealth;
        // Inconclusive never acts: a dead daemon must not mark a healthy
        // tunnel dead, nor clear a real degradation.
        assert_eq!(
            vpn_monitor_plan(false, 0, &TunnelHealth::Inconclusive),
            VpnMonitorPlan::Idle
        );
        assert_eq!(
            vpn_monitor_plan(true, 1, &TunnelHealth::Inconclusive),
            VpnMonitorPlan::Idle
        );
        // Healthy + flagged → clear; healthy + unflagged → idle.
        assert_eq!(
            vpn_monitor_plan(true, 1, &TunnelHealth::Healthy),
            VpnMonitorPlan::Clear
        );
        assert_eq!(
            vpn_monitor_plan(false, 0, &TunnelHealth::Healthy),
            VpnMonitorPlan::Idle
        );
        // Stale/dead with attempts remaining → recover (reason carried).
        assert_eq!(
            vpn_monitor_plan(false, 0, &TunnelHealth::Stale("r".into())),
            VpnMonitorPlan::Recover("r".to_string())
        );
        assert_eq!(
            vpn_monitor_plan(true, 1, &TunnelHealth::Dead("d".into())),
            VpnMonitorPlan::Recover("d".to_string())
        );
        // Exhausted budget → idle: the session stays flagged and the
        // fail-loud `error!` already fired when the budget ran out.
        assert_eq!(
            vpn_monitor_plan(
                true,
                VPN_RECOVERY_MAX_ATTEMPTS,
                &TunnelHealth::Stale("r".into())
            ),
            VpnMonitorPlan::Idle
        );
    }

    #[test]
    fn vpn_monitor_flag_detail_names_the_attempt_and_reason() {
        let d = vpn_monitor_flag_detail(
            "the last handshake was 4 minutes ago",
            1,
            "wg-quick up wg0 failed (exit 1)",
        );
        assert!(d.contains("the last handshake was 4 minutes ago"), "{d}");
        assert!(d.contains("recovery attempt 1/2"), "{d}");
        assert!(d.contains("wg-quick up wg0 failed (exit 1)"), "{d}");
    }

    #[test]
    fn vpn_stale_flags_read_the_row_verdict() {
        // Pre-monitor rows carry neither key.
        let bare = serde_json::json!({ "ready": true });
        assert_eq!(vpn_stale_flags(&bare), (false, None));
        // A flagged row surfaces its detail.
        let flagged = serde_json::json!({
            "vpn_stale": true,
            "vpn_stale_detail": "the last handshake was 4 minutes ago",
        });
        assert_eq!(
            vpn_stale_flags(&flagged),
            (true, Some("the last handshake was 4 minutes ago".to_string()))
        );
        // A detail without the flag is not surfaced (the flag is the gate).
        let orphan = serde_json::json!({ "vpn_stale_detail": "stale text" });
        assert_eq!(vpn_stale_flags(&orphan), (false, None));
    }

    fn session_info_stub(vpn_stale: bool, detail: Option<&str>) -> ActiveSessionInfo {
        ActiveSessionInfo {
            session_id: "sess-1".to_string(),
            app_id: "app-1".to_string(),
            app_name: "App".to_string(),
            app_logo: "logo".to_string(),
            created_at: 0.0,
            session_url: None,
            launch_context: None,
            is_collaboration: false,
            name: None,
            out_of_date: false,
            ready: true,
            launch_failed: false,
            launch_error: None,
            vpn_stale,
            vpn_stale_detail: detail.map(str::to_string),
            username: "alice".to_string(),
            is_mine: true,
            joinable: true,
            participants: Vec::new(),
        }
    }

    #[test]
    fn active_session_info_omits_clean_vpn_state() {
        // Healthy: neither key appears (the skip-if-clean shape the list
        // already uses for `launch_failed`).
        let v = serde_json::to_value(session_info_stub(false, None)).unwrap();
        assert!(v.get("vpn_stale").is_none(), "{v}");
        assert!(v.get("vpn_stale_detail").is_none(), "{v}");
        // Degraded: both appear.
        let v = serde_json::to_value(session_info_stub(true, Some("stale detail"))).unwrap();
        assert_eq!(v["vpn_stale"], serde_json::json!(true));
        assert_eq!(v["vpn_stale_detail"], serde_json::json!("stale detail"));
        // Flagged without a detail: only the flag appears.
        let v = serde_json::to_value(session_info_stub(true, None)).unwrap();
        assert_eq!(v["vpn_stale"], serde_json::json!(true));
        assert!(v.get("vpn_stale_detail").is_none(), "{v}");
    }

    #[tokio::test]
    async fn set_vpn_monitor_state_persists_the_verdict() {
        let (dir, state) = fresh_state("vpn-monitor-persist").await;
        let sid = "sess-vpn-1";
        state.sessions.write().await.insert(
            sid.to_string(),
            serde_json::json!({
                "use_vpn": true,
                "ready": true,
                "provider_app_id": "app-1",
                "instance_id": "cid-1",
            }),
        );
        set_vpn_monitor_state(&state, sid, true, Some("stale detail".to_string()), 1).await;
        // The in-memory row carries the verdict...
        let row = state.sessions.read().await.get(sid).cloned().unwrap();
        assert_eq!(row["vpn_stale"], serde_json::json!(true));
        assert_eq!(row["vpn_stale_detail"], serde_json::json!("stale detail"));
        assert_eq!(row["vpn_recovery_attempts"], Value::from(1i64));
        // ...and the full-replace save persisted it: a fresh state over the
        // same database restores the verdict (the restart-does-not-reset-the-
        // backoff property).
        let db2 = vreckan_core::db::connect(&format!(
            "sqlite://{}?mode=rwc",
            dir.join("vreckan.db").display()
        ))
        .await
        .unwrap();
        db2.init().await.unwrap();
        let state2 = AppState::new(vreckan_core::settings::Settings::from_env(), db2);
        load_sessions(&state2).await.unwrap();
        let row2 = state2.sessions.read().await.get(sid).cloned().unwrap();
        assert_eq!(row2["vpn_stale"], serde_json::json!(true));
        assert_eq!(row2["vpn_recovery_attempts"], Value::from(1i64));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn classify_probe_json_is_secure() {
        assert_eq!(
            classify_sessions_probe(200, Some("application/json")),
            Some(SelkiesProbe::Secure { version: None })
        );
        assert_eq!(
            classify_sessions_probe(401, Some("application/json; charset=utf-8")),
            Some(SelkiesProbe::Secure { version: None })
        );
    }

    #[test]
    fn classify_probe_401_plain_is_secure() {
        // selkies' own secure-mode 401 (basic auth passed, session token
        // missing) answers "Unauthorized" as plain text — that is the
        // definitive secure-mode signal.
        assert_eq!(
            classify_sessions_probe(401, Some("text/plain; charset=utf-8")),
            Some(SelkiesProbe::Secure { version: None })
        );
        assert_eq!(
            classify_sessions_probe(401, Some("text/plain")),
            Some(SelkiesProbe::Secure { version: None })
        );
    }

    #[test]
    fn classify_probe_html_is_ambiguous() {
        // nginx answered instead of selkies: either the pre-2.0 SPA
        // fallback or a transient startup error page — let the exec
        // arbitrate (a 5xx HTML page must not permanently mark a 2.x
        // container legacy).
        assert_eq!(
            classify_sessions_probe(200, Some("text/html; charset=utf-8")),
            None
        );
        assert_eq!(classify_sessions_probe(404, Some("text/html")), None);
        assert_eq!(classify_sessions_probe(502, Some("text/html")), None);
    }

    #[test]
    fn classify_probe_other_is_ambiguous() {
        assert_eq!(classify_sessions_probe(200, None), None);
        // A non-401 plain body is not selkies' secure-mode 401.
        assert_eq!(classify_sessions_probe(502, Some("text/plain")), None);
        assert_eq!(classify_sessions_probe(200, Some("text/plain")), None);
    }

    fn fresh_pull_progress() -> Value {
        serde_json::json!({ "status": "pulling", "percentage": null, "current": 0, "total": 0 })
    }

    #[test]
    fn pull_progress_modern_daemon_shape() {
        // The daemon streams one `CreateImageInfo` per layer: id + status,
        // with byte counters nested in `progressDetail`. Two layers of 100 and
        // 200 bytes; the stream interleaves the layers like a real pull.
        let mut prog = fresh_pull_progress();
        apply_pull_progress_event(&mut prog, &serde_json::json!({ "status": "Pulling" }));
        assert_eq!(prog["percentage"], Value::Null);

        apply_pull_progress_event(
            &mut prog,
            &serde_json::json!({ "id": "sha256:aaa", "status": "Waiting" }),
        );
        apply_pull_progress_event(
            &mut prog,
            &serde_json::json!({ "id": "sha256:aaa", "status": "Downloading",
                                 "progressDetail": { "current": 25, "total": 100 } }),
        );
        assert_eq!(prog["percentage"], serde_json::json!(25.0));

        apply_pull_progress_event(
            &mut prog,
            &serde_json::json!({ "id": "sha256:bbb", "status": "Downloading",
                                 "progressDetail": { "current": 50, "total": 200 } }),
        );
        // 75 of 300 bytes across both layers.
        assert_eq!(prog["percentage"], serde_json::json!(25.0));
        assert_eq!(prog["current"], serde_json::json!(75));
        assert_eq!(prog["total"], serde_json::json!(300));

        apply_pull_progress_event(
            &mut prog,
            &serde_json::json!({ "id": "sha256:aaa", "status": "Download complete",
                                 "progressDetail": { "current": 100, "total": 100 } }),
        );
        apply_pull_progress_event(
            &mut prog,
            &serde_json::json!({ "id": "sha256:aaa", "status": "Pull complete" }),
        );
        apply_pull_progress_event(
            &mut prog,
            &serde_json::json!({ "id": "sha256:bbb", "status": "Download complete",
                                 "progressDetail": { "current": 200, "total": 200 } }),
        );
        apply_pull_progress_event(
            &mut prog,
            &serde_json::json!({ "id": "sha256:bbb", "status": "Pull complete" }),
        );
        assert_eq!(prog["percentage"], serde_json::json!(100.0));
        assert_eq!(prog["status"], "Pull complete");
        // The internal per-layer map is tracked under a `_`-prefixed key so
        // the API response can strip it (see the installed-apps endpoint).
        assert!(prog["_layers"].is_object());
        assert!(prog.get("_layers").unwrap().get("sha256:aaa").is_some());
    }

    #[test]
    fn pull_progress_older_daemon_top_level_counters() {
        // Pre-`progressDetail` daemons report counters at the top level and
        // identify the layer with `partial`; both fall back cleanly.
        let mut prog = fresh_pull_progress();
        apply_pull_progress_event(
            &mut prog,
            &serde_json::json!({ "partial": "layer-1", "status": "Downloading",
                                 "current": 40, "total": 100 }),
        );
        assert_eq!(prog["percentage"], serde_json::json!(40.0));
        assert!(prog["_layers"].get("layer-1").is_some());
    }

    #[test]
    fn pull_progress_indeterminate_without_sizes() {
        // Layers that only ever report status strings ("Waiting",
        // "Verifying Checksum", "Pull complete") carry no byte counters, so
        // the aggregate percentage must stay null (the UI shows an
        // indeterminate indicator instead of a frozen 0%).
        let mut prog = fresh_pull_progress();
        apply_pull_progress_event(
            &mut prog,
            &serde_json::json!({ "id": "sha256:ccc", "status": "Waiting" }),
        );
        apply_pull_progress_event(
            &mut prog,
            &serde_json::json!({ "id": "sha256:ccc", "status": "Verifying Checksum" }),
        );
        apply_pull_progress_event(
            &mut prog,
            &serde_json::json!({ "id": "sha256:ccc", "status": "Pull complete" }),
        );
        assert_eq!(prog["percentage"], Value::Null);
        assert_eq!(prog["total"], serde_json::json!(0));
        assert!(prog["_layers"].get("sha256:ccc").is_some());
    }

    #[test]
    fn pull_progress_extract_counters_do_not_regress() {
        // Extraction events reuse the layer id but report their own (much
        // smaller) extraction counter; folding those in would make the
        // aggregate dip mid-pull. Only download-phase counters count.
        let mut prog = fresh_pull_progress();
        apply_pull_progress_event(
            &mut prog,
            &serde_json::json!({ "id": "sha256:eee", "status": "Downloading",
                                 "progressDetail": { "current": 90, "total": 100 } }),
        );
        assert_eq!(prog["percentage"], serde_json::json!(90.0));
        apply_pull_progress_event(
            &mut prog,
            &serde_json::json!({ "id": "sha256:eee", "status": "Extracting",
                                 "progressDetail": { "current": 7, "total": 140 } }),
        );
        assert_eq!(prog["percentage"], serde_json::json!(90.0));
        assert_eq!(prog["current"], serde_json::json!(90));
        assert_eq!(prog["total"], serde_json::json!(100));
        // The phase text still tracks the daemon's status string.
        assert_eq!(prog["status"], "Extracting");
    }

    #[test]
    fn pull_progress_percentage_rounds_to_tenths() {
        let mut prog = fresh_pull_progress();
        apply_pull_progress_event(
            &mut prog,
            &serde_json::json!({ "id": "sha256:ddd", "status": "Downloading",
                                 "progressDetail": { "current": 1, "total": 3 } }),
        );
        // 33.333…% rounds to one decimal place.
        assert_eq!(prog["percentage"], serde_json::json!(33.3));
    }

    // ------------------------------------------------------------------
    // Durable-store failure injection (audit findings 1–2, 4)
    // ------------------------------------------------------------------

    async fn fresh_state(name: &str) -> (std::path::PathBuf, AppState) {
        let dir = std::env::temp_dir().join(format!(
            "vreckan-catalog-test-{}-{}-{}",
            std::process::id(),
            name,
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let db = vreckan_core::db::connect(&format!(
            "sqlite://{}?mode=rwc",
            dir.join("vreckan.db").display()
        ))
        .await
        .unwrap();
        db.init().await.unwrap();
        (
            dir,
            AppState::new(vreckan_core::settings::Settings::from_env(), db),
        )
    }

    fn minimal_app(id: &str) -> vreckan_core::shared::InstalledApp {
        serde_json::from_value(serde_json::json!({
            "id": id,
            "name": id,
            "logo": "x",
            "provider": "docker",
            "provider_config": {
                "image": "python:3.12-slim",
                "port": 8080,
                "nvidia_support": false,
                "dri3_support": false,
                "type": "docker",
                "url_support": false,
                "open_support": false,
                "extensions": []
            }
        }))
        .unwrap()
    }

    /// F1: a write failure mid-rewrite must fail the save AND roll the whole
    /// delete+reinsert back — the table is the pre-save state, not a
    /// partially-emptied one.
    #[tokio::test]
    async fn save_installed_apps_write_failure_rolls_back_the_rewrite() {
        let (dir, state) = fresh_state("save-installed-apps-rollback").await;
        let conn = &state.db.conn;
        for id in ["keep-a", "keep-b"] {
            entities::installed_app::Entity::insert(entities::installed_app::ActiveModel {
                id: sea_orm::ActiveValue::Set(id.to_string()),
                data: sea_orm::ActiveValue::Set(serde_json::to_value(&minimal_app(id)).unwrap()),
            })
            .exec(conn)
            .await
            .unwrap();
        }
        // The in-memory map is empty: a successful save would delete both
        // rows; the failed one must leave them in place.
        state
            .db
            .fail_writes
            .store(true, std::sync::atomic::Ordering::Relaxed);
        let err = save_installed_apps(&state).await.unwrap_err();
        assert!(err.to_string().contains("simulated write failure"));
        state
            .db
            .fail_writes
            .store(false, std::sync::atomic::Ordering::Relaxed);

        assert_eq!(
            entities::installed_app::Entity::find()
                .all(conn)
                .await
                .unwrap()
                .len(),
            2,
            "failed save must not drop rows"
        );

        save_installed_apps(&state).await.unwrap();
        assert_eq!(
            entities::installed_app::Entity::find()
                .all(conn)
                .await
                .unwrap()
                .len(),
            0,
            "the converged save applies the (empty) map"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// F2: a failed load must not touch `state.installed_apps`.
    #[tokio::test]
    async fn load_installed_apps_read_failure_leaves_map_untouched() {
        let (dir, state) = fresh_state("load-installed-apps-fail").await;
        entities::installed_app::Entity::insert(entities::installed_app::ActiveModel {
            id: sea_orm::ActiveValue::Set("db-app".to_string()),
            data: sea_orm::ActiveValue::Set(serde_json::to_value(&minimal_app("db-app")).unwrap()),
        })
        .exec(&state.db.conn)
        .await
        .unwrap();
        state
            .installed_apps
            .write()
            .await
            .insert("mem-app".to_string(), minimal_app("mem-app"));

        state
            .db
            .fail_reads
            .store(true, std::sync::atomic::Ordering::Relaxed);
        let err = load_installed_apps(&state).await.unwrap_err();
        assert!(err.to_string().contains("simulated read failure"));
        state
            .db
            .fail_reads
            .store(false, std::sync::atomic::Ordering::Relaxed);

        let map = state.installed_apps.read().await.clone();
        assert_eq!(map.len(), 1, "failed load must not replace the map");
        assert!(map.contains_key("mem-app"));
        assert!(!map.contains_key("db-app"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// F1: app stores — same rollback guarantee.
    #[tokio::test]
    async fn save_app_stores_write_failure_rolls_back_the_rewrite() {
        let (dir, state) = fresh_state("save-app-stores-rollback").await;
        let conn = &state.db.conn;
        for name in ["store-a", "store-b"] {
            entities::app_store::Entity::insert(entities::app_store::ActiveModel {
                name: sea_orm::ActiveValue::Set(name.to_string()),
                url: sea_orm::ActiveValue::Set(format!("https://example.com/{name}.yml")),
            })
            .exec(conn)
            .await
            .unwrap();
        }
        state
            .app_stores
            .write()
            .await
            .push(vreckan_core::shared::AppStore {
                name: "store-a".to_string(),
                url: "https://example.com/store-a.yml".to_string(),
            });

        state
            .db
            .fail_writes
            .store(true, std::sync::atomic::Ordering::Relaxed);
        let err = save_app_stores(&state).await.unwrap_err();
        assert!(err.to_string().contains("simulated write failure"));
        state
            .db
            .fail_writes
            .store(false, std::sync::atomic::Ordering::Relaxed);

        assert_eq!(
            entities::app_store::Entity::find()
                .all(conn)
                .await
                .unwrap()
                .len(),
            2,
            "failed save must not drop rows"
        );

        save_app_stores(&state).await.unwrap();
        let rows = entities::app_store::Entity::find().all(conn).await.unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].name, "store-a");

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// F2: a failed load must not touch `state.app_stores`.
    #[tokio::test]
    async fn load_app_stores_read_failure_leaves_map_untouched() {
        let (dir, state) = fresh_state("load-app-stores-fail").await;
        entities::app_store::Entity::insert(entities::app_store::ActiveModel {
            name: sea_orm::ActiveValue::Set("db-store".to_string()),
            url: sea_orm::ActiveValue::Set("https://example.com/db.yml".to_string()),
        })
        .exec(&state.db.conn)
        .await
        .unwrap();
        state
            .app_stores
            .write()
            .await
            .push(vreckan_core::shared::AppStore {
                name: "mem-store".to_string(),
                url: "https://example.com/mem.yml".to_string(),
            });

        state
            .db
            .fail_reads
            .store(true, std::sync::atomic::Ordering::Relaxed);
        let err = load_app_stores(&state).await.unwrap_err();
        assert!(err.to_string().contains("simulated read failure"));
        state
            .db
            .fail_reads
            .store(false, std::sync::atomic::Ordering::Relaxed);

        let stores = state.app_stores.read().await.clone();
        assert_eq!(stores.len(), 1, "failed load must not replace the list");
        assert_eq!(stores[0].name, "mem-store");

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// F4 (no daemon needed): entries with no liveness signal keep their
    /// in-memory data; restored-only rows resurrect; live-only rows are kept.
    #[tokio::test]
    async fn reconcile_keeps_live_entries_without_liveness_signal() {
        let (dir, state) = fresh_state("reconcile-no-signal").await;
        let conn = &state.db.conn;
        // Restored table: `live-1` carries stale data, `restored-only` only
        // exists in the table.
        entities::session_record::Entity::insert(entities::session_record::ActiveModel {
            session_id: sea_orm::ActiveValue::Set("live-1".to_string()),
            data: sea_orm::ActiveValue::Set(serde_json::json!({ "source": "restored" })),
        })
        .exec(conn)
        .await
        .unwrap();
        entities::session_record::Entity::insert(entities::session_record::ActiveModel {
            session_id: sea_orm::ActiveValue::Set("restored-only".to_string()),
            data: sea_orm::ActiveValue::Set(serde_json::json!({ "source": "restored" })),
        })
        .exec(conn)
        .await
        .unwrap();
        // Live map: `live-1` with fresh data and an empty registry (no
        // liveness signal), plus `live-only`.
        state.sessions.write().await.insert(
            "live-1".to_string(),
            serde_json::json!({ "source": "live", "container_registry": {} }),
        );
        state.sessions.write().await.insert(
            "live-only".to_string(),
            serde_json::json!({ "source": "live" }),
        );

        reconcile_sessions_after_restore(&state).await.unwrap();

        let map = state.sessions.read().await.clone();
        assert_eq!(map.len(), 3, "merged map: {map:?}");
        assert_eq!(
            map["live-1"]["source"], "live",
            "no-signal live entry must win"
        );
        assert_eq!(
            map["restored-only"]["source"], "restored",
            "restored-only must resurrect"
        );
        assert_eq!(map["live-only"]["source"], "live", "live-only must be kept");

        // The merged map is persisted (a restart would reload it).
        let rows = entities::session_record::Entity::find()
            .all(conn)
            .await
            .unwrap();
        let table: std::collections::HashMap<_, _> =
            rows.into_iter().map(|r| (r.session_id, r.data)).collect();
        assert_eq!(table["live-1"]["source"], "live");
        assert_eq!(table.len(), 3);

        let _ = std::fs::remove_dir_all(&dir);
    }

    async fn docker_client() -> Option<Docker> {
        let Ok(client) = Docker::connect_with_local_defaults() else {
            return None;
        };
        if client.ping().await.is_ok() {
            Some(client)
        } else {
            None
        }
    }

    /// F4 (daemon-gated, skip when dockerless): a session whose containers
    /// are verified dead (present, `state.running == false`) yields to the
    /// restored row; a session with a running container keeps its live entry.
    #[tokio::test]
    async fn reconcile_verified_dead_yields_to_restored_row() {
        let Some(client) = docker_client().await else {
            eprintln!("skipping reconcile_verified_dead test: no Docker daemon");
            return;
        };
        use bollard::query_parameters::{
            CreateContainerOptions, CreateImageOptions, ListImagesOptions, RemoveContainerOptions,
        };
        use futures_util::StreamExt;
        use std::collections::HashMap;

        // Make sure the probe image is present; skip the test rather than
        // fail when the registry is unreachable.
        let image = "python:3.12-slim";
        let mut filters = HashMap::new();
        filters.insert("reference".to_string(), vec![image.to_string()]);
        let has_image = client
            .list_images(Some(ListImagesOptions {
                filters: Some(filters),
                ..Default::default()
            }))
            .await
            .map(|l| !l.is_empty())
            .unwrap_or(false);
        if !has_image {
            // `create_image` is the synchronous pull (mirrors the provider's
            // own pull path) and yields a stream of progress events.
            let mut stream = client.create_image(
                Some(CreateImageOptions {
                    from_image: Some(image.to_string()),
                    ..Default::default()
                }),
                None,
                None,
            );
            let mut pull_failed = false;
            while let Some(event) = stream.next().await {
                if event.is_err() {
                    pull_failed = true;
                    break;
                }
            }
            if pull_failed {
                eprintln!("skipping reconcile_verified_dead test: image pull failed");
                return;
            }
        }

        async fn start_sleep(client: &Docker) -> Option<String> {
            let body: bollard::models::ContainerCreateBody =
                serde_json::from_value(serde_json::json!({
                    "Image": "python:3.12-slim",
                    "Cmd": ["python", "-c", "import time; time.sleep(3600)"]
                }))
                .ok()?;
            client
                .create_container(
                    Some(CreateContainerOptions {
                        name: Some(format!("ant-875-{}-reconcile", rand::random::<u64>())),
                        ..Default::default()
                    }),
                    body,
                )
                .await
                .ok()
                .map(|r| r.id)
        }

        let Some(dead_id) = start_sleep(&client).await else {
            eprintln!("skipping reconcile_verified_dead test: container create failed");
            return;
        };
        let Some(live_id) = start_sleep(&client).await else {
            let _ = client.remove_container(&dead_id, None).await;
            eprintln!("skipping reconcile_verified_dead test: container create failed");
            return;
        };
        let force_remove = Some(RemoveContainerOptions {
            force: true,
            ..Default::default()
        });
        if client.start_container(&live_id, None).await.is_err() {
            let _ = client.remove_container(&live_id, force_remove).await;
            let _ = client.remove_container(&dead_id, None).await;
            eprintln!("skipping reconcile_verified_dead test: container start failed");
            return;
        }
        // `stop_container` blocks until the container is down, which is
        // exactly the "verified dead" state the reconcile must see.
        if client.stop_container(&dead_id, None).await.is_err() {
            let _ = client.remove_container(&live_id, force_remove).await;
            let _ = client.remove_container(&dead_id, None).await;
            eprintln!("skipping reconcile_verified_dead test: container stop failed");
            return;
        }

        let (dir, state) = fresh_state("reconcile-verified-dead").await;
        let conn = &state.db.conn;
        let dead_cfg = serde_json::json!({});
        let live_cfg = serde_json::json!({});
        entities::session_record::Entity::insert(entities::session_record::ActiveModel {
            session_id: sea_orm::ActiveValue::Set("s-dead".to_string()),
            data: sea_orm::ActiveValue::Set(serde_json::json!({ "source": "restored" })),
        })
        .exec(conn)
        .await
        .unwrap();
        entities::session_record::Entity::insert(entities::session_record::ActiveModel {
            session_id: sea_orm::ActiveValue::Set("s-live".to_string()),
            data: sea_orm::ActiveValue::Set(serde_json::json!({ "source": "restored" })),
        })
        .exec(conn)
        .await
        .unwrap();
        state.sessions.write().await.insert(
            "s-dead".to_string(),
            serde_json::json!({
                "source": "live",
                "container_registry": { "app-1": { "instance_id": dead_id, "app_config": dead_cfg } }
            }),
        );
        state.sessions.write().await.insert(
            "s-live".to_string(),
            serde_json::json!({
                "source": "live",
                "container_registry": { "app-1": { "instance_id": live_id, "app_config": live_cfg } }
            }),
        );

        reconcile_sessions_after_restore(&state).await.unwrap();

        let map = state.sessions.read().await.clone();
        assert_eq!(
            map["s-dead"]["source"], "restored",
            "verified-dead session must yield to the restored row"
        );
        assert_eq!(
            map["s-live"]["source"], "live",
            "running-container session must keep its live entry"
        );

        // Cleanup: remove both containers and the scratch database.
        let _ = client.remove_container(&dead_id, None).await;
        let _ = client.remove_container(&live_id, force_remove).await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Minimal HTTP responder: answers every request with `200
    /// application/json {}` so the secure probe's initial token-table push
    /// succeeds on the first attempt — without it, `apply_selkies_probe`
    /// burns its 5x2s retry sleeps against a refused connection.
    async fn spawn_ok_http_server() -> (u16, tokio::task::JoinHandle<()>) {
        use tokio::io::AsyncWriteExt;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let _ = stream
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
                        )
                        .await;
                });
            }
        });
        (port, handle)
    }

    /// F1 (ANT-1215 QA): after a launch that fails the liveness gate, the
    /// persisted session row must keep the capability the probe detected
    /// during the same launch — not regress to `selkies_capability: null`.
    /// Drives the production order: the (hook) probe fills the session, the
    /// (hook) liveness check fails, and the background task records the
    /// failure with the probed session (ANT-1216).
    #[tokio::test]
    async fn liveness_gate_failure_persists_the_detected_capability() {
        let (dir, state) = fresh_state("liveness-fail-capability").await;
        let (port, server) = spawn_ok_http_server().await;
        let app = minimal_app("selkies-app");
        let session_id = "s-liveness-fail";
        // The session row as launch_common records it for a real-provider
        // launch: not ready, the probe not run yet.
        let mut s = serde_json::json!({
            "instance_id": "ctr-1",
            "ip": "127.0.0.1",
            "port": port as u64,
            "username": "u1",
            "master_token": "mtok",
            "ready": false,
        });
        state
            .sessions
            .write()
            .await
            .insert(session_id.to_string(), s.clone());

        // The recorded probe resolves Secure with a detected version — the
        // shape a live 2.x probe returns.
        *state.fake_selkies_probe.write().await = Some(SelkiesProbe::Secure {
            version: Some("2.1.2".into()),
        });
        apply_selkies_probe(&state, None, &mut s, session_id, &app, false).await;
        assert_eq!(s["selkies_capability"], "secure");
        assert_eq!(s["selkies_version"], "2.1.2");

        // The data-plane check exhausts its budget (the incident's 404
        // masquerading as a 502, recorded on the hook) — the launch-failure
        // branch runs with the probed session.
        *state.fake_selkies_liveness.write().await =
            Some(vreckan_core::shared::SelkiesLivenessHook {
                up_after: None,
                detail: Some("upstream 404 text/html (nginx 502 masquerading as 404)".into()),
            });
        let up = crate::selkies_liveness::wait_for_data_plane(
            &state,
            "127.0.0.1",
            port as i64,
            session_id,
            "mtok",
            None,
            std::time::Duration::from_secs(SELKIES_LIVENESS_BUDGET_SECS),
        )
        .await;
        assert!(
            up.is_none(),
            "the recorded hook must fail the liveness gate"
        );
        let detail = format!(
            "the session's desktop service (selkies) is not serving: the WebSocket liveness check failed after {SELKIES_LIVENESS_BUDGET_SECS}s (upstream 404/502) — relaunch the session or check the container logs"
        );
        mark_background_launch_failed(
            &state,
            session_id,
            detail.clone(),
            &None,
            None,
            &dir.display().to_string(),
            Some(&s),
        )
        .await;

        // In-memory row: the failure fields plus the probe observation.
        let row = state
            .sessions
            .read()
            .await
            .get(session_id)
            .cloned()
            .unwrap();
        assert_eq!(row["ready"], false);
        assert_eq!(row["launch_failed"], true);
        assert_eq!(row["launch_error"], detail);
        assert_eq!(
            row["selkies_capability"], "secure",
            "the failure path must not regress the detected capability to null"
        );
        assert_eq!(row["selkies_version"], "2.1.2");

        // The durable row — the one the QA report observed as null (F1).
        let persisted = entities::session_record::Entity::find()
            .filter(entities::session_record::Column::SessionId.eq(session_id))
            .one(&state.db.conn)
            .await
            .unwrap()
            .expect("the failure record must be persisted");
        assert_eq!(persisted.data["launch_failed"], true);
        assert_eq!(persisted.data["launch_error"], detail);
        assert_eq!(persisted.data["selkies_capability"], "secure");
        assert_eq!(persisted.data["selkies_version"], "2.1.2");

        server.abort();
        let _ = server.await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The nginx wait-timeout branch: the probe only runs once the container
    /// is ready, so it never ran on this path — the row keeps its pre-probe
    /// capability state instead of gaining one (ANT-1216).
    #[tokio::test]
    async fn wait_timeout_failure_keeps_pre_probe_capability_state() {
        let (dir, state) = fresh_state("wait-timeout-capability").await;
        let session_id = "s-wait-timeout";
        state.sessions.write().await.insert(
            session_id.to_string(),
            serde_json::json!({
                "instance_id": "ctr-1",
                "ip": "10.0.0.5",
                "port": 3000,
                "username": "u1",
                "ready": false,
            }),
        );

        mark_background_launch_failed(
            &state,
            session_id,
            "the container did not report ready within the launch budget".to_string(),
            &None,
            None,
            &dir.display().to_string(),
            None,
        )
        .await;

        let row = state
            .sessions
            .read()
            .await
            .get(session_id)
            .cloned()
            .unwrap();
        assert_eq!(row["ready"], false);
        assert_eq!(row["launch_failed"], true);
        assert!(
            row.get("selkies_capability")
                .map(Value::is_null)
                .unwrap_or(true),
            "no probe ran before this failure: the capability must stay unset"
        );

        let persisted = entities::session_record::Entity::find()
            .filter(entities::session_record::Column::SessionId.eq(session_id))
            .one(&state.db.conn)
            .await
            .unwrap()
            .expect("the failure record must be persisted");
        assert_eq!(persisted.data["launch_failed"], true);
        assert!(persisted
            .data
            .get("selkies_capability")
            .map(Value::is_null)
            .unwrap_or(true));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
