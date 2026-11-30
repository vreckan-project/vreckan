// VPN (BYOVPN — ANT-850). Owns the #modal-vpn settings panel: read the
// caller's stored profile/key state, accept a pasted WireGuard .conf or the
// individual fields, and create/update/rotate or delete the tunnel. The
// private key is only ever sent on create or rotation (a blank key field keeps
// the stored one); it is never read back out of the API.
import { $, toast } from "../util.js";
import { secureFetch } from "../api.js";
import { t } from "../i18n.js";
import { attachStaticModalDismissal, confirmModal } from "../modal.js";

// The current stored state: { has_key: bool, profile?: VpnProfile }.
async function fetchVpnStatus() {
  const res = await secureFetch("/api/vpn", { method: "GET" });
  return res || { has_key: false, profile: null };
}

// True when a profile AND a stored key exist (a launch with use_vpn requires
// both — the server 400s otherwise).
export async function checkVpnConfigured() {
  const s = await fetchVpnStatus();
  return !!(s && s.profile && s.has_key);
}

function refreshVpnMeta(status) {
  const hasKey = !!(status && status.has_key);
  const profile = status && status.profile;
  $("vpn-status").textContent = profile
    ? `${t("vpn.configuredAs", { label: profile.label })} · ${hasKey ? t("vpn.keyStored") : t("vpn.noKey")}`
    : t("vpn.noKey");
  // A key is only mandatory when none is stored yet; otherwise the field is
  // an optional rotation ("leave blank to keep the current key").
  $("vpn-key-required").hidden = hasKey;
  $("vpn-key-hint").hidden = !hasKey;
  $("vpn-delete").hidden = !profile;
}

// Pre-fill the form from an existing profile (so edits are incremental) and
// reset the .conf paste + private key to blank.
function renderVpnForm(status) {
  const profile = status && status.profile;
  $("vpn-label").value = profile ? profile.label || "" : "";
  $("vpn-endpoint").value = profile ? profile.endpoint || "" : "";
  $("vpn-peer").value = profile ? profile.peer_public_key || "" : "";
  $("vpn-allowed").value = profile ? profile.allowed_ips || "" : "";
  $("vpn-address").value = profile ? profile.address || "" : "";
  $("vpn-conf").value = "";
  $("vpn-key").value = "";
  $("vpn-error").hidden = true;
  refreshVpnMeta(status);
}

// Open the settings panel, loading the caller's current state first.
export async function openVpnModal() {
  $("modal-vpn").hidden = false;
  let status = { has_key: false, profile: null };
  try {
    status = await fetchVpnStatus();
  } catch (_) {
    /* a failed status fetch still lets the user enter a fresh config */
  }
  renderVpnForm(status);
  const focusEl = status.profile ? $("vpn-endpoint") : $("vpn-conf");
  try {
    focusEl.focus();
  } catch (_) {
    /* focus can throw if the modal was dismissed mid-load */
  }
}

export function closeVpnModal() {
  $("modal-vpn").hidden = true;
}

function notifyVpnChanged() {
  window.dispatchEvent(new Event("vreckan:vpn-changed"));
}

// Create / update / rotate: a pasted .conf is the source of truth; otherwise
// the individual fields are sent. A non-blank private key is written (and the
// key field is cleared so the user isn't re-asked); blank keeps the stored one.
async function saveVpn(e) {
  if (e) e.preventDefault();
  const errEl = $("vpn-error");
  const saveBtn = $("vpn-save");
  errEl.hidden = true;
  saveBtn.disabled = true;
  try {
    const body = {};
    const conf = $("vpn-conf").value.trim();
    if (conf) {
      body.config = conf;
    } else {
      body.label = $("vpn-label").value.trim() || null;
      body.endpoint = $("vpn-endpoint").value.trim() || null;
      body.peer_public_key = $("vpn-peer").value.trim() || null;
      body.allowed_ips = $("vpn-allowed").value.trim() || null;
      body.address = $("vpn-address").value.trim() || null;
    }
    const key = $("vpn-key").value.trim();
    if (key) body.key = key;
    const status = await secureFetch("/api/vpn", { method: "PUT", body });
    toast(t("vpn.saved"));
    $("vpn-key").value = ""; // the key is stored now; no need to re-send it
    refreshVpnMeta(status || { has_key: true });
    notifyVpnChanged();
  } catch (err) {
    errEl.textContent = err.message;
    errEl.hidden = false;
  } finally {
    saveBtn.disabled = false;
  }
}

// Revoke the tunnel (profile row + stored key).
async function deleteVpn() {
  const ok = await confirmModal(t("vpn.deleteConfirm"), {
    danger: true,
    confirmLabel: t("vpn.delete"),
  });
  if (!ok) return;
  try {
    await secureFetch("/api/vpn", { method: "DELETE" });
    toast(t("vpn.deleted"));
    renderVpnForm({ has_key: false, profile: null });
    notifyVpnChanged();
  } catch (err) {
    const errEl = $("vpn-error");
    errEl.textContent = err.message;
    errEl.hidden = false;
  }
}

// Wire the panel's controls (called once from app init). The "Add a VPN"
// button in the launch modal opens the same panel.
export function initVpnModal() {
  $("vpn-form").addEventListener("submit", saveVpn);
  $("vpn-cancel").addEventListener("click", closeVpnModal);
  $("vpn-delete").addEventListener("click", deleteVpn);
  $("btn-open-vpn-from-launch").addEventListener("click", openVpnModal);
  attachStaticModalDismissal($("modal-vpn"), closeVpnModal);
}
