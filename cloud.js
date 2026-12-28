// ACC Visits – Firebase layer: sign-in, shared plan, access and change logs.
import { initializeApp } from "https://www.gstatic.com/firebasejs/10.12.2/firebase-app.js";
import {
  getAuth, onAuthStateChanged, signInWithEmailAndPassword, createUserWithEmailAndPassword,
  sendEmailVerification, sendPasswordResetEmail, signOut,
  EmailAuthProvider, reauthenticateWithCredential, updatePassword
} from "https://www.gstatic.com/firebasejs/10.12.2/firebase-auth.js";
import {
  initializeFirestore, persistentLocalCache, collection, doc, onSnapshot, setDoc, deleteDoc,
  addDoc, serverTimestamp, query, orderBy, limit, writeBatch
} from "https://www.gstatic.com/firebasejs/10.12.2/firebase-firestore.js";

const $ = id => document.getElementById(id);
const esc = s => String(s ?? "").replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const ACC = window.ACC_ACCESS || { admins: [], editors: [], viewers: [] };
const lc = s => String(s || "").trim().toLowerCase();
const roleOf = m => { m = lc(m); return ACC.admins.includes(m) ? "admin" : ACC.editors.includes(m) ? "editor" : ACC.viewers.includes(m) ? "viewer" : null; };
const ROLE_NAME = { admin: "Admin", editor: "Editor", viewer: "View only" };

/* ---------- styles for the sign-in screen, toasts and logs ---------- */
const css = document.createElement("style");
css.textContent = `
#gate{position:fixed;inset:0;z-index:100;display:grid;place-items:center;padding:1.2rem;background:linear-gradient(145deg,#3a93b8,#1f5f7a);font-family:Calibri,Carlito,"Segoe UI",sans-serif}
#gate[hidden]{display:none!important}
#gate .box{width:min(26rem,100%);background:#fff;border-radius:1.2rem;padding:1.6rem 1.5rem;box-shadow:0 1.5rem 3rem #0005;color:#1d1b2b}
#gate .top{display:flex;align-items:center;gap:.7rem;margin-bottom:1rem}
#gate .top img{width:3rem;height:3rem;border-radius:.8rem}
#gate h1{font-size:1.3rem;margin:0;line-height:1.15}#gate h1 small{display:block;font-size:.85rem;font-weight:400;color:#5b6470}
#gate p{margin:.4rem 0 .9rem;color:#3c4450;font-size:.95rem;line-height:1.4}
#gate label{display:grid;gap:.25rem;font-size:.8rem;font-weight:700;color:#3180a2;margin-bottom:.7rem;letter-spacing:.03em}
#gate input{font:inherit;font-size:1rem;padding:.6rem .75rem;border:1px solid #c9d6de;border-radius:.6rem;color:#1d1b2b}
#gate input:focus{outline:2px solid #f7b40d;border-color:#f7b40d}
#gate .grow{display:flex;gap:.5rem;flex-wrap:wrap;margin-top:.3rem}
#gate button{font:inherit;font-weight:700;border:0;border-radius:2rem;padding:.6rem 1.1rem;cursor:pointer}
#gate .pri{background:#3180a2;color:#fff;flex:1}#gate .sec{background:#eef5f8;color:#3180a2}
#gate .lnk{background:none;color:#3180a2;padding:.4rem 0;text-decoration:underline;font-weight:400}
#gate .msg{min-height:1.2rem;font-size:.88rem;margin-top:.6rem;color:#c0392b}#gate .msg.ok{color:#2e7d4f}
.who{display:inline-flex;flex-direction:column;justify-content:center;font-size:.72rem;line-height:1.15;color:var(--mute);margin-inline-end:.3rem;text-align:end}
.who b{color:var(--ink);font-size:.8rem}
#toast{position:fixed;left:50%;bottom:1.4rem;transform:translateX(-50%);z-index:90;background:#1d1b2b;color:#fff;padding:.6rem 1rem;border-radius:.7rem;font-size:.9rem;box-shadow:0 .6rem 1.4rem #0004;max-width:90vw}
#toast[hidden]{display:none}
#impBar{margin:.6rem 0;padding:.8rem 1rem;border-radius:.8rem;background:color-mix(in srgb,var(--gold) 18%,var(--card));border:1px solid var(--gold);display:flex;gap:.6rem;align-items:center;flex-wrap:wrap}
#impBar b{flex:1 1 16rem}
.logs .lt2{width:100%;border-collapse:collapse;font-size:.84rem}
.logs .lt2 th{position:sticky;top:0;background:var(--brand);color:#fff;text-align:start;padding:.4rem .5rem}
.logs .lt2 td{padding:.35rem .5rem;border-top:1px solid var(--line);vertical-align:top}
.logs .lw{max-height:70vh;overflow:auto;border:1px solid var(--line);border-radius:.6rem;margin-top:.5rem}
.logs .act{display:inline-block;padding:.05rem .5rem;border-radius:1rem;font-size:.74rem;font-weight:700;color:#fff;background:var(--gray)}
.logs .act.open{background:var(--blue)}.logs .act.add{background:var(--teal)}.logs .act.edit{background:var(--gold);color:#1d1b2b}
.logs .act.delete{background:var(--red)}.logs .act.done,.logs .act.undone{background:#2e9e5b}.logs .act.joint{background:var(--pur)}
.logs .act.import,.logs .act.restore{background:var(--mag)}
.logs .ch{color:var(--mute);font-size:.78rem}
.logs .lf{display:flex;gap:.5rem;flex-wrap:wrap;align-items:center;margin-top:.4rem}
body.role-viewer #addB,body.role-viewer .chk,body.role-viewer [data-id],body.role-viewer [data-del],body.role-viewer [data-joint],
body.role-viewer [data-new],body.role-viewer [data-newjoint],body.role-viewer #addAic,body.role-viewer .ac .ctl input,body.role-viewer .ac .ctl select,
body:not(.role-admin) #resB,body:not(.role-admin) #delAdded{display:none!important}
`;
document.head.appendChild(css);

/* ---------- sign-in screen ---------- */
const gate = document.createElement("div");
gate.id = "gate";
gate.innerHTML = `<div class="box"><div class="top"><img src="icon-192.png" alt=""><h1>ACC Visits<small>Dr. R.G.S. Madhupriya – visit calendar</small></h1></div><div id="gBody"></div></div>`;
document.body.appendChild(gate);
const toast = document.createElement("div"); toast.id = "toast"; toast.hidden = true; document.body.appendChild(toast);
let tt; const say = t => { toast.textContent = t; toast.hidden = false; clearTimeout(tt); tt = setTimeout(() => toast.hidden = true, 4500); };

const screen = html => { $("gBody").innerHTML = html; gate.hidden = false; };
const msg = (t, ok) => { const m = $("gMsg"); if (m) { m.textContent = t; m.className = "msg" + (ok ? " ok" : ""); } };
const friendly = e => {
  const c = (e && e.code) || "";
  if (c.includes("invalid-credential") || c.includes("wrong-password") || c.includes("user-not-found")) return "Email or password is not right. New here? Use Set up account.";
  if (c.includes("email-already-in-use")) return "This email already has an account. Use Sign in, or Forgot password.";
  if (c.includes("weak-password")) return "Use a password of at least 6 characters.";
  if (c.includes("invalid-email")) return "Please type a full email address.";
  if (c.includes("too-many-requests")) return "Too many tries. Please wait a few minutes and try again.";
  if (c.includes("network")) return "No internet connection. Please check and try again.";
  return "Something went wrong (" + (c || "error") + "). Please try again.";
};

function showSignIn(prefill) {
  screen(`<p>Sign in with your Apollo Outlook ID.</p>
    <label>Outlook email<input id="gEmail" type="email" autocomplete="username" placeholder="name@apollohospitals.com" value="${esc(prefill || "")}"></label>
    <label>Password<input id="gPass" type="password" autocomplete="current-password" placeholder="Your password"></label>
    <div class="grow"><button class="pri" id="gIn">Sign in</button></div>
    <p style="font-size:.82rem;margin:.6rem 0 0">No password yet? Ask Hemakumar for your login.</p>
    <button class="lnk" id="gForgot">Forgot password?</button>
    <div class="msg" id="gMsg"></div>`);
  const em = () => lc($("gEmail").value), pw = () => $("gPass").value;
  $("gPass").addEventListener("keydown", e => { if (e.key === "Enter") $("gIn").click(); });
  $("gIn").onclick = async () => {
    if (!em() || !pw()) return msg("Type your email and password.");
    msg("Signing in…", true);
    try { await signInWithEmailAndPassword(auth, em(), pw()); } catch (e) { msg(friendly(e)); }
  };
  if ($("gNew")) $("gNew").onclick = async () => {
    if (!roleOf(em())) return msg("This email is not on the access list. Please ask Hemakumar to add you.");
    if (pw().length < 6) return msg("Choose a password of at least 6 characters, then press Set up account.");
    msg("Creating your account…", true);
    try {
      const cred = await createUserWithEmailAndPassword(auth, em(), pw());
      await sendEmailVerification(cred.user, { url: location.href.split("#")[0] });
    } catch (e) { msg(friendly(e)); }
  };
  $("gForgot").onclick = async () => {
    if (!em()) return msg("Type your email first, then press Forgot password.");
    try { await sendPasswordResetEmail(auth, em()); msg("A reset link is on its way to your Outlook inbox. Check Junk too.", true); }
    catch (e) { msg(friendly(e)); }
  };
}

function showVerify(user) {
  screen(`<p>We sent a confirmation link to <b>${esc(user.email)}</b>. Open it in Outlook (check the <b>Junk</b> folder too), then come back and press Continue.</p>
    <div class="grow"><button class="pri" id="gCont">Continue</button><button class="sec" id="gResend">Send link again</button></div>
    <button class="lnk" id="gOut">Use a different email</button><div class="msg" id="gMsg"></div>`);
  $("gCont").onclick = async () => {
    await user.reload();
    if (!auth.currentUser.emailVerified) return msg("Not confirmed yet. Open the link in the email first.");
    await auth.currentUser.getIdToken(true);
    start(auth.currentUser);
  };
  $("gResend").onclick = async () => { try { await sendEmailVerification(user, { url: location.href.split("#")[0] }); msg("Sent again. Check Inbox and Junk.", true); } catch (e) { msg(friendly(e)); } };
  $("gOut").onclick = () => signOut(auth);
}

function showChangePw() {
  screen(`<p>Change the password for <b>${esc(auth.currentUser.email)}</b>.</p>
    <label>Current password<input id="gOld" type="password" autocomplete="current-password"></label>
    <label>New password (6+ characters)<input id="gNew1" type="password" autocomplete="new-password"></label>
    <div class="grow"><button class="pri" id="gSave">Save new password</button><button class="sec" id="gCancel">Cancel</button></div>
    <div class="msg" id="gMsg"></div>`);
  $("gCancel").onclick = () => { gate.hidden = true; };
  $("gSave").onclick = async () => {
    const u = auth.currentUser, nw = $("gNew1").value;
    if (nw.length < 6) return msg("Use at least 6 characters.");
    try {
      await reauthenticateWithCredential(u, EmailAuthProvider.credential(u.email, $("gOld").value));
      await updatePassword(u, nw);
      msg("Password changed.", true); setTimeout(() => { gate.hidden = true; }, 1200);
    } catch (e) { msg(friendly(e)); }
  };
}

function showNoAccess(user) {
  screen(`<p><b>${esc(user.email)}</b> is not on the access list for this calendar.</p><p>Please ask Hemakumar to add you.</p>
    <div class="grow"><button class="sec" id="gOut">Sign out</button></div>`);
  $("gOut").onclick = () => signOut(auth);
}

/* ---------- Firebase ---------- */
const cfg = window.FIREBASE_CONFIG;
let auth, db;
if (!cfg || !cfg.apiKey) {
  screen(`<p><b>Setup in progress.</b> The shared calendar is being connected. Please check back soon.</p>`);
} else {
  const app = initializeApp(cfg);
  auth = getAuth(app);
  db = initializeFirestore(app, { localCache: persistentLocalCache() });
  onAuthStateChanged(auth, user => {
    if (!user) { stop(); return showSignIn(); }
    if (!roleOf(user.email)) { stop(); return showNoAccess(user); }
    start(user);
  });
}

/* ---------- shared plan sync ---------- */
let me = null, role = null, ready = false, last = new Map(), unsubs = [], started = "";
const FIELDS = ["id", "date", "slot", "act", "loc", "type", "own", "dr", "focus", "st", "added", "prevSt", "solo"];
const clean = e => { const o = {}; for (const k of FIELDS) if (e[k] !== undefined && e[k] !== null) o[k] = e[k]; o.dr = !!o.dr; return o; };
const canon = o => JSON.stringify(o, Object.keys(o).sort());
const LABEL = { date: "Date", slot: "Slot", act: "Activity", loc: "Place", type: "Type", own: "Manager", dr: "Dr. joins", focus: "Focus", st: "Status" };
const changes = (b, a) => {
  if (!b || !a) return "";
  return Object.keys(LABEL).filter(k => String(b[k] ?? "") !== String(a[k] ?? "")).map(k => `${LABEL[k]}: ${b[k] ?? "—"} → ${a[k] ?? "—"}`).join(" · ");
};
const isJ = e => /Hemakumar/.test(e?.own || "") && /Deepan/.test(e?.own || "");
const kindOf = (b, a) => {
  if (!b) return "add";
  if (!a) return "delete";
  const diff = Object.keys(LABEL).filter(k => String(b[k] ?? "") !== String(a[k] ?? ""));
  if (diff.length === 1 && diff[0] === "st" && (a.st === "Done" || b.st === "Done")) return a.st === "Done" ? "done" : "undone";
  if (diff.includes("own") && isJ(a) !== isJ(b)) return "joint";
  return "edit";
};
function log(action, id, before, after) {
  if (!db || !me) return Promise.resolve();
  const ref = after || before || {};
  return addDoc(collection(db, "logs"), {
    t: serverTimestamp(), email: lc(me.email), action, eventId: id ? String(id) : "",
    title: ref.act || "", date: ref.date || "", changes: changes(before, after),
    before: before || null, after: after || null
  }).catch(() => {});
}

function stop() {
  unsubs.forEach(u => u()); unsubs = []; ready = false; me = null; role = null; last = new Map();
  document.body.classList.remove("role-admin", "role-editor", "role-viewer");
  document.querySelector(".who")?.remove(); $("signOutB")?.remove(); $("chPwB")?.remove(); $("impBar")?.remove();
  document.querySelector('[data-tabbtn="logs"]')?.remove(); document.querySelector('[data-tab="logs"]')?.remove();
}

function start(user) {
  if (started === user.uid && ready) { gate.hidden = true; return; }
  stop(); started = user.uid; me = user; role = roleOf(user.email);
  gate.hidden = true;
  document.body.classList.add("role-" + role);
  const tools = document.querySelector(".tools");
  if (tools) {
    const w = document.createElement("span"); w.className = "who";
    w.innerHTML = `<b>${esc(user.email.split("@")[0])}</b>${esc(ROLE_NAME[role])}`;
    tools.prepend(w);
    const menu = document.querySelector(".more .menu");
    if (menu) { const cp = document.createElement("button"); cp.className = "chip"; cp.id = "chPwB"; cp.textContent = "Change my password"; cp.onclick = showChangePw; menu.appendChild(cp);
      const b = document.createElement("button"); b.className = "chip"; b.id = "signOutB"; b.textContent = "Sign out"; b.onclick = () => signOut(auth); menu.appendChild(b); }
  }
  const note = document.querySelector(".note");
  if (note) note.textContent = role === "viewer"
    ? "You have view-only access. The plan updates live as the team makes changes."
    : "Changes save to the shared plan straight away, so everyone sees them, and each change is logged.";
  const key = "acc-open-" + user.uid;
  if (!sessionStorage.getItem(key)) { sessionStorage.setItem(key, "1"); log("open", "", null, null); }

  unsubs.push(onSnapshot(collection(db, "events"), snap => {
    const arr = snap.docs.map(d => { const x = d.data(); return { ...x, id: x.id ?? (Number(d.id) || d.id) }; })
      .sort((a, b) => String(a.date).localeCompare(String(b.date)));
    last = new Map(arr.map(e => [String(e.id), canon(clean(e))]));
    ready = true;
    window.__setD && window.__setD(arr);
    importBar(arr.length === 0 && !snap.metadata.fromCache && role === "admin");
  }, err => say("Couldn't load the plan: " + (err.code || err.message))));

  if (role === "admin") logsUI();
}

window.__sync = D => {
  if (!ready || !db) return;
  if (role === "viewer") { window.__setD([...last.values()].map(j => JSON.parse(j))); return; }
  const cur = new Map(D.map(e => [String(e.id), clean(e)]));
  for (const [id, e] of cur) {
    const j = canon(e);
    if (last.get(id) === j) continue;
    const before = last.has(id) ? JSON.parse(last.get(id)) : null;
    last.set(id, j);
    setDoc(doc(db, "events", id), e).then(() => log(kindOf(before, e), id, before, e))
      .catch(err => say("Couldn't save that change (" + (err.code || "error") + ")."));
  }
  for (const id of [...last.keys()]) {
    if (cur.has(id)) continue;
    const before = JSON.parse(last.get(id)); last.delete(id);
    deleteDoc(doc(db, "events", id)).then(() => log("delete", id, before, null))
      .catch(err => say("Couldn't delete that item (" + (err.code || "error") + ")."));
  }
};

/* ---------- first-time import (admin) ---------- */
function importBar(show) {
  $("impBar")?.remove();
  if (!show) return;
  let local = [];
  try { local = JSON.parse(localStorage.getItem("madhupriya-cal-v1")) || []; } catch (e) {}
  const bar = document.createElement("div"); bar.id = "impBar";
  bar.innerHTML = `<b>The shared plan is empty. Load the plan once to start.</b>
    <button class="chip add" id="impSeed">Load starting plan (${(window.__SEED || []).length} items)</button>
    ${local.length ? `<button class="chip" id="impLocal">Load this device's copy (${local.length} items, with your edits)</button>` : ""}`;
  document.querySelector(".kpis")?.before(bar);
  const run = async (rows, label) => {
    const b = writeBatch(db);
    rows.forEach((e, i) => { const c = clean({ ...e, id: e.id ?? i + 1 }); b.set(doc(db, "events", String(c.id)), c); });
    try { await b.commit(); log("import", "", null, { act: label + " · " + rows.length + " items" }); say("Plan loaded for everyone."); }
    catch (err) { say("Couldn't load the plan (" + (err.code || "error") + ")."); }
  };
  $("impSeed").onclick = () => run(window.__SEED || [], "Starting plan");
  $("impLocal") && ($("impLocal").onclick = () => run(local, "Device copy"));
}

/* ---------- Logs tab (admin only) ---------- */
let logRows = [], logFilter = "all";
function logsUI() {
  const nav = document.querySelector(".tabs");
  if (!nav || document.querySelector('[data-tabbtn="logs"]')) return;
  const b = document.createElement("button"); b.setAttribute("role", "tab"); b.dataset.tabbtn = "logs";
  b.innerHTML = `Logs<small id="tc-logs"></small>`; b.style.setProperty("--c", "var(--pur)");
  nav.appendChild(b);
  const sec = document.createElement("section"); sec.className = "card logs"; sec.dataset.tab = "logs"; sec.hidden = true;
  sec.innerHTML = `<h2>Access &amp; change log</h2>
    <div class="hint" style="margin:.1rem 0 0">Who opened the app and who changed what, newest first. Only you can see this. Restore puts an item back the way it was before that change.</div>
    <div class="lf"><button class="chip" data-lf="all" aria-pressed="true">Everything</button><button class="chip" data-lf="changes">Changes only</button><button class="chip" data-lf="open">Openings only</button><span style="flex:1"></span><button class="chip" id="logCsv">Download log (CSV)</button></div>
    <div class="lw"><table class="lt2"><thead><tr><th>When</th><th>Who</th><th>What</th><th>Item</th><th></th></tr></thead><tbody id="logB"><tr><td colspan="5">Loading…</td></tr></tbody></table></div>`;
  (document.querySelector('[data-tab="aic"]') || document.querySelector(".note")).after(sec);
  sec.addEventListener("click", e => {
    const f = e.target.closest("[data-lf]");
    if (f) { logFilter = f.dataset.lf; sec.querySelectorAll("[data-lf]").forEach(x => x.setAttribute("aria-pressed", String(x === f))); drawLogs(); return; }
    const r = e.target.closest("[data-restore]"); if (r) restore(r.dataset.restore, r);
  });
  $("logCsv").onclick = () => {
    const q = x => `"${String(x ?? "").replace(/"/g, '""')}"`;
    const rows = ["When,Who,Action,Item,Item date,Changes", ...logRows.map(l => [when(l), l.email, l.action, l.title, l.date, l.changes].map(q).join(","))];
    const a = document.createElement("a"); a.href = URL.createObjectURL(new Blob(["\ufeff" + rows.join("\r\n")], { type: "text/csv" }));
    a.download = "ACC-visits-log.csv"; document.body.appendChild(a); a.click(); a.remove();
  };
  unsubs.push(onSnapshot(query(collection(db, "logs"), orderBy("t", "desc"), limit(500)), snap => {
    logRows = snap.docs.map(d => ({ _id: d.id, ...d.data() })); drawLogs();
  }, err => { $("logB").innerHTML = `<tr><td colspan="5">Couldn't load the log (${esc(err.code || "error")}).</td></tr>`; }));
}
const when = l => l.t?.toDate ? l.t.toDate().toLocaleString("en-GB", { day: "numeric", month: "short", year: "numeric", hour: "2-digit", minute: "2-digit" }) : "just now";
const WHAT = { open: "Opened app", add: "Added", edit: "Edited", delete: "Deleted", done: "Marked done", undone: "Un-marked done", joint: "Joint change", import: "Loaded plan", restore: "Restored" };
function drawLogs() {
  const L = logRows.filter(l => logFilter === "all" || (logFilter === "open" ? l.action === "open" : l.action !== "open"));
  const tc = $("tc-logs"); if (tc) tc.textContent = logRows.filter(l => l.action !== "open").length;
  $("logB").innerHTML = L.length ? L.map(l => `<tr><td style="white-space:nowrap">${esc(when(l))}</td><td>${esc(String(l.email || "").split("@")[0])}</td>
    <td><span class="act ${esc(l.action)}">${esc(WHAT[l.action] || l.action)}</span></td>
    <td>${esc(l.title)}${l.date ? ` <span class="ch">· ${esc(l.date)}</span>` : ""}${l.changes ? `<div class="ch">${esc(l.changes)}</div>` : ""}</td>
    <td>${["add", "edit", "delete", "done", "undone", "joint"].includes(l.action) && l.eventId ? `<button class="chip" data-restore="${esc(l._id)}">Restore</button>` : ""}</td></tr>`).join("")
    : `<tr><td colspan="5">Nothing logged yet.</td></tr>`;
}
async function restore(logId, btn) {
  const l = logRows.find(x => x._id === logId); if (!l) return;
  if (btn.dataset.sure !== "1") { btn.dataset.sure = "1"; btn.textContent = "Click again to restore"; setTimeout(() => { if (btn.isConnected) { btn.dataset.sure = ""; btn.textContent = "Restore"; } }, 3500); return; }
  const id = l.eventId, nowJ = last.has(id) ? JSON.parse(last.get(id)) : null;
  try {
    if (l.action === "add") { await deleteDoc(doc(db, "events", id)); await log("restore", id, nowJ, null); }
    else if (l.before) { const b = clean(l.before); await setDoc(doc(db, "events", id), b); await log("restore", id, nowJ, b); }
    say("Restored.");
  } catch (err) { say("Couldn't restore (" + (err.code || "error") + ")."); }
}
