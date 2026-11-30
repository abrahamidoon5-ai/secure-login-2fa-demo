// Interactive WebCrypto Security Simulator for the VB.NET + MySQL 2FA Project
const PEPPER = "UniProject_Pepper_#9fK2!xQ7$mZ4@vL8";
const AES_KEY_SEED = "UniProject_AES256_MasterKey_2026_SecureLogin!";

const db = {
  users: [],
  auditLogs: [],
  backupLogs: []
};

let pendingUser = null;
let currentOtp = null;
let otpExpiresAt = 0;
let currentUser = null;
let autoBackupTimer = null;

function bufToBase64(buf) {
  return btoa(String.fromCharCode(...new Uint8Array(buf)));
}

function base64ToBuf(b64) {
  const bin = atob(b64);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return bytes;
}

function generateSalt() {
  const arr = new Uint8Array(32);
  crypto.getRandomValues(arr);
  return bufToBase64(arr);
}

async function hashPassword(password, saltB64) {
  const enc = new TextEncoder();
  const keyMaterial = await crypto.subtle.importKey(
    "raw",
    enc.encode(password + PEPPER),
    { name: "PBKDF2" },
    false,
    ["deriveBits"]
  );
  const derived = await crypto.subtle.deriveBits(
    { name: "PBKDF2", salt: base64ToBuf(saltB64), iterations: 100000, hash: "SHA-256" },
    keyMaterial,
    256
  );
  return bufToBase64(derived);
}

async function getAesKey() {
  const enc = new TextEncoder();
  const digest = await crypto.subtle.digest("SHA-256", enc.encode(AES_KEY_SEED));
  return crypto.subtle.importKey("raw", digest, { name: "AES-GCM" }, false, ["encrypt", "decrypt"]);
}

async function encryptText(plain) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const key = await getAesKey();
  const cipher = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, new TextEncoder().encode(plain));
  return bufToBase64(iv) + "." + bufToBase64(cipher);
}

async function decryptText(payload) {
  const [ivB64, dataB64] = payload.split(".");
  const key = await getAesKey();
  const plain = await crypto.subtle.decrypt({ name: "AES-GCM", iv: base64ToBuf(ivB64) }, key, base64ToBuf(dataB64));
  return new TextDecoder().decode(plain);
}

function generateOtp() {
  const buf = new Uint32Array(1);
  crypto.getRandomValues(buf);
  return String(buf[0] % 1000000).padStart(6, "0");
}

function logAudit(username, eventType, details) {
  db.auditLogs.unshift({
    id: db.auditLogs.length + 1,
    username,
    event: eventType,
    details,
    time: new Date().toLocaleTimeString()
  });
  renderInspector();
}

function renderInspector() {
  document.getElementById("dbUsersView").textContent = JSON.stringify(
    db.users.map(u => ({
      username: u.username,
      role: u.role,
      active: u.active,
      password_salt: u.salt.slice(0, 18) + "...",
      password_hash: u.hash.slice(0, 22) + "...",
      email_encrypted: u.emailEncrypted.slice(0, 26) + "..."
    })),
    null,
    2
  );

  document.getElementById("dbLogsView").textContent = JSON.stringify(
    { audit_logs: db.auditLogs.slice(0, 6), backup_logs: db.backupLogs.slice(0, 4) },
    null,
    2
  );
  renderAdminUserList();
}

function switchTab(name) {
  document.querySelectorAll(".tab").forEach(t => t.classList.toggle("active", t.dataset.tab === name));
  document.querySelectorAll(".tab-panel").forEach(p => p.classList.toggle("active", p.id === "tab-" + name));
}

document.querySelectorAll(".tab").forEach(btn => {
  btn.addEventListener("click", () => switchTab(btn.dataset.tab));
});

function setStatus(id, msg, ok) {
  const el = document.getElementById(id);
  el.textContent = msg;
  el.className = "status " + (ok ? "ok" : "err");
}

async function seedAdmin() {
  const salt = generateSalt();
  const hash = await hashPassword("Admin@12345", salt);
  const emailEncrypted = await encryptText("admin@localhost.local");
  const noteEncrypted = await encryptText("System Administrator private encrypted note.");
  db.users.push({
    username: "admin",
    fullName: "System Administrator",
    emailEncrypted,
    noteEncrypted,
    salt,
    hash,
    role: "Administrator",
    active: true
  });
  logAudit("admin", "SYSTEM_INIT", "Seeded default Administrator with unique Salt + Pepper.");
}

document.getElementById("btnRegister").addEventListener("click", async () => {
  const username = document.getElementById("regUsername").value.trim();
  const fullName = document.getElementById("regFullName").value.trim();
  const email = document.getElementById("regEmail").value.trim();
  const pw = document.getElementById("regPassword").value;

  if (!/^[a-zA-Z0-9_.-]{3,30}$/.test(username)) return setStatus("regStatus", "Username must be 3-30 characters.", false);
  if (db.users.some(u => u.username.toLowerCase() === username.toLowerCase())) return setStatus("regStatus", "Username already exists!", false);
  if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email)) return setStatus("regStatus", "Enter a valid email address.", false);
  if (!/(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[^a-zA-Z0-9]).{8,}/.test(pw)) {
    return setStatus("regStatus", "Password needs 8+ chars with upper, lower, digit & symbol.", false);
  }

  const salt = generateSalt();
  const hash = await hashPassword(pw, salt);
  const emailEncrypted = await encryptText(email);
  const noteEncrypted = await encryptText("Welcome! This private note is encrypted with AES.");

  db.users.push({ username, fullName, emailEncrypted, noteEncrypted, salt, hash, role: "Normal User", active: true });
  logAudit(username, "USER_REGISTERED", "Created Normal User with unique 32-byte salt.");
  setStatus("regStatus", `User '${username}' registered! Try logging in now.`, true);
});

function issueOtpFor(user) {
  pendingUser = user;
  currentOtp = generateOtp();
  otpExpiresAt = Date.now() + 5 * 60 * 1000;
  document.getElementById("otpBanner").textContent = `[DEMO 2FA INBOX for ${user.username}] Your 6-digit OTP is: ${currentOtp}`;
  logAudit(user.username, "OTP_GENERATED", "CSPRNG 6-digit 2FA OTP issued (5-min expiry).");
}

document.getElementById("btnLogin").addEventListener("click", async () => {
  const username = document.getElementById("loginUsername").value.trim();
  const pw = document.getElementById("loginPassword").value;
  const user = db.users.find(u => u.username === username);
  if (!user) {
    logAudit(username || "(empty)", "LOGIN_FAILED", "Unknown username.");
    return setStatus("loginStatus", "Invalid username or password.", false);
  }
  if (!user.active) return setStatus("loginStatus", "Account deactivated by Administrator.", false);

  const computed = await hashPassword(pw, user.salt);
  if (computed !== user.hash) {
    logAudit(username, "LOGIN_FAILED", "Wrong password.");
    return setStatus("loginStatus", "Invalid username or password.", false);
  }

  logAudit(username, "LOGIN_STEP1_OK", "Password verified; moving to 2FA OTP.");
  setStatus("loginStatus", "Step 1 passed! Proceeding to OTP...", true);
  issueOtpFor(user);
  switchTab("otp");
});

document.getElementById("btnVerifyOtp").addEventListener("click", async () => {
  if (!pendingUser) return setStatus("otpStatus", "Complete Step 1 login first.", false);
  const entered = document.getElementById("otpInput").value.trim();
  if (Date.now() > otpExpiresAt) return setStatus("otpStatus", "OTP expired. Click Resend OTP.", false);
  if (entered !== currentOtp) {
    logAudit(pendingUser.username, "2FA_FAILED", "Incorrect OTP entered.");
    return setStatus("otpStatus", "Invalid OTP code.", false);
  }

  currentUser = pendingUser;
  pendingUser = null;
  currentOtp = null;
  logAudit(currentUser.username, "2FA_SUCCESS", `Full 2FA login succeeded (${currentUser.role}).`);
  await openDashboard();
  switchTab("dashboard");
});

document.getElementById("btnResendOtp").addEventListener("click", () => {
  if (!pendingUser) return setStatus("otpStatus", "Log in with password first.", false);
  issueOtpFor(pendingUser);
  setStatus("otpStatus", "New OTP generated above.", true);
});

async function openDashboard() {
  document.getElementById("dashLocked").classList.add("hidden");
  document.getElementById("dashContent").classList.remove("hidden");
  document.getElementById("dashUserTitle").textContent = `Welcome, ${currentUser.username}`;
  document.getElementById("dashRoleText").textContent = `2FA Verified | Role: ${currentUser.role}`;
  document.getElementById("secretNoteInput").value = await decryptText(currentUser.noteEncrypted);
  document.getElementById("adminOnlySection").classList.toggle("hidden", currentUser.role !== "Administrator");
  renderAdminUserList();
}

document.getElementById("btnSaveNote").addEventListener("click", async () => {
  if (!currentUser) return;
  currentUser.noteEncrypted = await encryptText(document.getElementById("secretNoteInput").value);
  logAudit(currentUser.username, "NOTE_UPDATED", "Saved AES-encrypted personal note.");
  setStatus("noteStatus", "Encrypted & saved!", true);
});

async function runBackup(mode) {
  if (!currentUser || currentUser.role !== "Administrator") return;
  const snapshot = JSON.stringify({ users: db.users, auditLogs: db.auditLogs });
  const encryptedPayload = await encryptText(snapshot);
  const fname = `backup_${new Date().toISOString().replace(/[:.]/g, "-")}.encbak`;
  db.backupLogs.unshift({
    file: fname,
    destination: "127.0.0.1:9090 (Simulated Server)",
    mode,
    bytes: encryptedPayload.length,
    status: "Success"
  });
  logAudit(currentUser.username, `BACKUP_${mode.toUpperCase()}`, `Encrypted backup ${fname} stored.`);
  setStatus("backupStatus", `${mode} backup succeeded: ${fname} (${encryptedPayload.length} encrypted chars).`, true);
}

document.getElementById("btnRunBackup").addEventListener("click", () => runBackup("Manual"));
document.getElementById("chkAutoBackup").addEventListener("change", (e) => {
  clearInterval(autoBackupTimer);
  if (e.target.checked) {
    autoBackupTimer = setInterval(() => runBackup("Automatic"), 15000);
    setStatus("backupStatus", "Automatic backup enabled (every 15s in web demo).", true);
  } else {
    setStatus("backupStatus", "Automatic backup paused.", false);
  }
});

function renderAdminUserList() {
  const container = document.getElementById("adminUserList");
  if (!container) return;
  container.innerHTML = "";
  db.users.forEach(u => {
    const row = document.createElement("div");
    row.className = "user-row";
    row.innerHTML = `<span><strong>${u.username}</strong> (${u.role}) &mdash; ${u.active ? "Active" : "Disabled"}</span>`;
    if (u.username !== "admin") {
      const btn = document.createElement("button");
      btn.className = "btn primary";
      btn.textContent = u.role === "Administrator" ? "Make Normal User" : "Promote Admin";
      btn.onclick = () => {
        u.role = u.role === "Administrator" ? "Normal User" : "Administrator";
        logAudit(currentUser.username, "ADMIN_USER_UPDATE", `Changed ${u.username} role to ${u.role}.`);
      };
      row.appendChild(btn);
    }
    container.appendChild(row);
  });
}

document.getElementById("btnLogout").addEventListener("click", () => {
  clearInterval(autoBackupTimer);
  document.getElementById("chkAutoBackup").checked = false;
  if (currentUser) logAudit(currentUser.username, "LOGOUT", "Session ended.");
  currentUser = null;
  document.getElementById("dashLocked").classList.remove("hidden");
  document.getElementById("dashContent").classList.add("hidden");
  switchTab("login");
});

seedAdmin().then(renderInspector);
