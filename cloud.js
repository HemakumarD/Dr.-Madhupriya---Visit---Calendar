// ACC Visits – Firebase layer: sign-in, shared plan, access and change logs.
import { initializeApp } from "https://www.gstatic.com/firebasejs/10.12.2/firebase-app.js";
import {
  getAuth, onAuthStateChanged, signInWithEmailAndPassword, createUserWithEmailAndPassword,
  sendEmailVerification, sendPasswordResetEmail, signOut,
  EmailAuthProvider, reauthenticateWithCredential, updatePassword
} from "https://www.gstatic.com/firebasejs/10.12.2/firebase-auth.js";
import {
  initializeFirestore, persistentLocalCache, collection, doc, onSnapshot, setDoc, deleteDoc,
  addDoc, serverTimestamp, query, orderBy, limit, writeBatch, getDoc, updateDoc,
  persistentMultipleTabManager, terminate, clearIndexedDbPersistence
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
.who{display:inline-flex;align-items:center;gap:.5rem;font-size:.72rem;line-height:1.15;color:var(--mute);margin-inline-end:.2rem;padding-inline-start:.9rem;border-inline-start:1px solid var(--line);min-height:2.4rem}
.who .wt{display:flex;flex-direction:column}.who b{color:var(--ink);font-size:.84rem}
.who .av{width:2.1rem;height:2.1rem;border-radius:50%;display:grid;place-items:center;color:#fff;font-weight:800;font-size:.78rem;flex:none;box-shadow:0 0 0 2px #fff,0 0 0 3px var(--line)}
/* tidy header: one row, everything the same height and centred */
header .tools{display:flex;align-items:center;gap:.5rem;flex-wrap:wrap;margin-inline-start:auto}header #owners{margin-inline-start:auto}header #owners+.tools{margin-inline-start:0}
#owners{display:inline-flex;gap:.2rem;background:var(--chip);padding:.22rem;border-radius:.95rem;align-items:center}
#owners .chip{background:transparent;min-height:2.05rem;padding:.2rem .85rem;border-radius:.7rem;font-weight:600}
#owners .chip[aria-pressed=true]{background:var(--sel);color:#fff;box-shadow:0 2px 6px #0b1a2b26}
header .tools .chip,header .tools summary.chip{min-height:2.4rem;display:inline-flex;align-items:center}
#syncB,#onBtn{min-height:2.4rem;display:inline-flex;align-items:center;gap:.35rem;font-size:.8rem!important;padding:0 .8rem!important}
#syncB{border-radius:.8rem 0 0 .8rem!important}#onB{margin-inline-start:-.5rem}#onBtn{border-radius:0 .8rem .8rem 0!important;border-inline-start:0!important}
#toast{position:fixed;left:50%;bottom:1.4rem;transform:translateX(-50%);z-index:90;background:#1d1b2b;color:#fff;padding:.6rem 1rem;border-radius:.7rem;font-size:.9rem;box-shadow:0 .6rem 1.4rem #0004;max-width:90vw}
#toast[hidden]{display:none}
#impBar{margin:.6rem 0;padding:.8rem 1rem;border-radius:.8rem;background:color-mix(in srgb,var(--gold) 18%,var(--card));border:1px solid var(--gold);display:flex;gap:.6rem;align-items:center;flex-wrap:wrap}
#impBar b{flex:1 1 16rem}
.logs .lt2{width:100%;border-collapse:collapse;font-size:.84rem}
.logs .lt2 th{position:sticky;top:0;background:var(--brand);color:#fff;text-align:start;padding:.4rem .5rem}
.logs .lt2 td{padding:.28rem .5rem;border-top:1px solid var(--line);vertical-align:middle;line-height:1.3}
.logs .lt2{table-layout:fixed}.logs .lt2 th:nth-child(1){width:8.5rem}.logs .lt2 th:nth-child(2){width:9.5rem}.logs .lt2 th:nth-child(3){width:13rem}.logs .lt2 th:nth-child(5){width:6rem}
.logs .lt2 td.lt{white-space:nowrap;color:var(--mute);font-variant-numeric:tabular-nums}.logs .lt2 tr.ld td{background:var(--chip);font-weight:800;font-size:.78rem;color:var(--brand);padding:.3rem .5rem;border-top:2px solid var(--line)}
.logs .rst{font:inherit;font-size:.74rem;font-weight:700;padding:.1rem .6rem;border-radius:1rem;border:1px solid var(--line);background:#fff;color:var(--ink);cursor:pointer}.logs .rst:hover{background:var(--chip)}
.logs .lw{max-height:70vh;overflow:auto;border:1px solid var(--line);border-radius:.6rem;margin-top:.5rem}
.logs .act{display:inline-block;padding:.05rem .5rem;border-radius:1rem;font-size:.74rem;font-weight:700;color:#fff;background:var(--gray)}
.logs .act.open{background:var(--blue)}.logs .act.add{background:var(--teal)}.logs .act.edit{background:var(--gold);color:#1d1b2b}
.logs .act.delete{background:var(--red)}.logs .act.done,.logs .act.undone{background:#2e9e5b}.logs .act.joint{background:var(--pur)}.logs .act.postpone{background:#e8710a}.logs .act.prepone{background:#0b6fa8}
.logs .act.bot-mail,.logs .act.bot-file,.logs .act.bot-confirm,.logs .act.bot-move,.logs .act.bot-ad{background:#5b5bd6}.logs .act.mail-skip,.logs .act.mail-unskip,.logs .act.mail-add,.logs .act.mail-delete{background:var(--teal)}
.logs .act.import,.logs .act.restore,.logs .act.file-add,.logs .act.file-delete,.logs .act.pt-add,.logs .act.pt-update,.logs .act.pt-delete{background:var(--mag)}
#fbPts .pth{display:flex;justify-content:space-between;gap:.6rem;flex-wrap:wrap;align-items:center}
#fbPts .pst{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,9rem),1fr));gap:.55rem;margin:.6rem 0}
#fbPts .pst div{background:var(--chip);border-radius:.8rem;padding:.5rem .75rem;border-top:3px solid var(--sc)}#fbPts .pst b{display:block;font-size:1.4rem;color:var(--sc);line-height:1.1}#fbPts .pst span{font-size:.78rem;color:var(--mute)}
#fbPts .cbot{display:grid;grid-template-columns:auto 1fr;gap:.8rem;align-items:start;border-radius:1rem;padding:.8rem;background:radial-gradient(120% 140% at 10% 0%,#3a1d40 0%,#1a1126 55%,#100b18 100%);color:#f3e9f7;margin-bottom:.8rem;box-shadow:inset 0 0 0 1px #ffffff14}
#fbPts .cbot h3{margin:0 0 .15rem;color:#fff;font-size:1.02rem}#fbPts .cbot .sub{font-size:.8rem;color:#c9b3d4;margin-bottom:.4rem}
#fbPts .fu{display:grid;grid-template-columns:1fr auto;gap:.5rem;align-items:center;padding:.45rem .6rem;border-radius:.7rem;background:#ffffff0d;border:1px solid #ffffff1a;margin-top:.35rem}
#fbPts .fu b{color:#fff}#fbPts .fu small{display:block;color:#d8c4e2;font-size:.8rem}#fbPts .fu .q{color:#ffc6ec;font-weight:700}
#fbPts .fu .bt{display:flex;gap:.3rem;flex-wrap:wrap;justify-content:flex-end}#fbPts .fu button{font:inherit;font-size:.8rem;font-weight:700;border-radius:2rem;padding:.28rem .7rem;cursor:pointer;border:1px solid #ffffff40;background:#ffffff14;color:#fff}
#fbPts .fu button.y{background:#2e9e5b;border-color:#2e9e5b}#fbPts .fu button.p{background:var(--mag);border-color:var(--mag)}
#fbPts .pf{display:flex;gap:.4rem;flex-wrap:wrap;align-items:center;margin:.4rem 0}#fbPts .pf input{font:inherit;padding:.35rem .6rem;border:1px solid var(--line);border-radius:2rem;background:var(--chip);color:inherit;min-width:12rem}
#fbPts .tw{overflow:auto;border:1px solid var(--line);border-radius:.7rem;max-height:70vh}
#fbPts table{width:100%;border-collapse:collapse;font-size:.85rem}#fbPts th{position:sticky;top:0;background:var(--mag);color:#fff;text-align:start;padding:.4rem .5rem;white-space:nowrap}
#fbPts td{padding:.38rem .5rem;border-top:1px solid var(--line);vertical-align:top}#fbPts tr.ip td{background:color-mix(in srgb,var(--mag) 6%,transparent)}#fbPts tr.tot td{font-weight:800;background:var(--chip)}
#fbPts .sg{display:inline-block;font-size:.74rem;font-weight:700;border-radius:1rem;padding:.08rem .5rem;color:#fff;background:var(--gray);white-space:nowrap}
#fbPts .sg.booked{background:var(--blue)}#fbPts .sg.op{background:var(--gold);color:#1d1b2b}#fbPts .sg.adm{background:var(--ora)}#fbPts .sg.dis{background:var(--pur)}#fbPts .sg.closed{background:#2e9e5b}#fbPts .sg.nc,#fbPts .sg.noshow{background:#8b889a}
#fbPts .num{text-align:end;white-space:nowrap}
#ptDlg{position:fixed;inset:0;z-index:96;background:#000a;display:grid;place-items:center;padding:1rem}#ptDlg[hidden]{display:none}
#ptDlg .pb{background:var(--card);color:var(--ink);border-radius:1rem;padding:1rem 1.1rem;width:min(44rem,100%);max-height:92vh;overflow:auto}
#ptDlg h2{margin:0 0 .2rem}#ptDlg h4{margin:.8rem 0 .3rem;font-size:.9rem;color:var(--mag)}
#ptDlg .g{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,10rem),1fr));gap:.5rem}
#ptDlg label{display:grid;gap:.2rem;font-size:.78rem;font-weight:700}#ptDlg input,#ptDlg select,#ptDlg textarea{font:inherit;font-weight:400;padding:.42rem .55rem;border:1px solid var(--line);border-radius:.55rem;background:var(--chip);color:inherit}
#ptDlg .pv{font-size:.8rem;background:color-mix(in srgb,var(--mag) 10%,var(--card));border-radius:.6rem;padding:.4rem .6rem;margin:.3rem 0}
#ptDlg .ipr{display:grid;grid-template-columns:repeat(4,minmax(0,1fr)) auto;gap:.4rem;align-items:end;margin-bottom:.35rem}#ptDlg .ipr button{border:0;background:none;color:var(--red);font-size:1.1rem;cursor:pointer}
#ptDlg .ck{display:flex;gap:.4rem;align-items:center;font-weight:700;font-size:.85rem}
#onB{position:relative}#onBtn{font:inherit;font-size:.78rem;font-weight:800;border-radius:2rem;padding:.25rem .7rem;border:1px solid var(--line);background:var(--chip);color:inherit;cursor:pointer;white-space:nowrap}#onBtn.some{background:#e7f6ec;color:#2e7d32;border-color:#b7e0c2}
.onl{position:absolute;right:0;top:calc(100% + .4rem);z-index:60;min-width:17rem;background:#fff;color:#1d2b44;border:1px solid var(--line);border-radius:.8rem;box-shadow:0 10px 30px #0b1a2b30;padding:.6rem .7rem}.onl[hidden]{display:none}.onh{font-size:.72rem;font-weight:800;text-transform:uppercase;letter-spacing:.04em;color:var(--mute);margin-bottom:.35rem}
.onr{display:grid;grid-template-columns:auto 1fr;gap:.1rem .5rem;align-items:center;padding:.35rem 0;border-top:1px solid var(--line)}.onr:first-of-type{border-top:0}.onr .dot{width:.6rem;height:.6rem;border-radius:50%;grid-row:span 2}.dot.g{background:#2e9e5b;box-shadow:0 0 0 3px #2e9e5b33}.dot.y{background:#e0a800}.dot.x{background:#b7bcc6}.ods{display:flex;flex-wrap:wrap;gap:.25rem;grid-column:2}.ond{font-size:.75rem;background:var(--chip);border-radius:1rem;padding:.05rem .5rem}.ond.off{background:none;color:var(--mute);padding:0}
#syncB{font:inherit;font-size:.78rem;font-weight:800;border-radius:2rem;padding:.25rem .7rem;border:1px solid transparent;cursor:pointer;white-space:nowrap}#syncB.ok{background:#e7f6ec;color:#2e7d32;border-color:#b7e0c2;cursor:default}#syncB.wait{background:#fff6dd;color:#9a6b00;border-color:#f0d98a}#syncB.bad{background:#fde8e8;color:#c0392b;border-color:#f3b4b4;animation:mhl 1.2s ease-in-out 3}
#fbMail .mh{display:flex;justify-content:space-between;gap:.6rem;flex-wrap:wrap;align-items:center}
#fbMail .mf{display:flex;gap:.4rem;flex-wrap:wrap;align-items:center;margin:.6rem 0}#fbMail .mf input{font:inherit;padding:.35rem .6rem;border:1px solid var(--line);border-radius:2rem;background:var(--chip);color:inherit;min-width:12rem}
#fbMail .mw{overflow:auto;border:1px solid var(--line);border-radius:.7rem;max-height:72vh}
#fbMail table{width:100%;border-collapse:collapse;font-size:.86rem}#fbMail th{position:sticky;top:0;background:var(--teal);color:#fff;text-align:start;padding:.4rem .5rem;white-space:nowrap;z-index:1}
#fbMail td{padding:.4rem .5rem;border-top:1px solid var(--line);vertical-align:top}#fbMail tr.dh td{background:var(--chip);font-weight:800;color:var(--teal);border-top:2px solid var(--teal)}
#fbMail .dir{display:inline-block;font-size:.72rem;font-weight:800;border-radius:1rem;padding:.05rem .5rem;color:#fff}#fbMail .dir.sent{background:var(--blue)}#fbMail .dir.received{background:#2e9e5b}
#fbMail .mst{font-weight:700}#fbMail .who2{font-size:.78rem;color:var(--mute)}#fbMail .auto{font-size:.68rem;color:var(--teal);font-weight:800}
#fbMail .lk2{color:var(--brand);font-weight:700;text-decoration:none;white-space:nowrap}#fbMail .evl{all:unset;cursor:pointer;color:var(--brand);font-weight:700;text-decoration:underline;white-space:nowrap}
#fbMail .mbot{display:flex;gap:.8rem;align-items:flex-start;margin:.7rem 0 .2rem;padding:.7rem .8rem;border-radius:.9rem;background:linear-gradient(135deg,#5b5bd61a,#0b7f9514);border:1px solid #5b5bd640}
#fbMail{position:relative}#fbMail .mdock{width:290px;height:160px;flex:none;position:relative}#fbMail .mdock .pbox2{position:absolute;left:0;top:0;width:107px;height:160px}#fbMail .mdock .pbox2 svg{width:100%;height:100%}#fbMail .mdock .pbox{position:absolute;left:0;top:0;width:128px;height:160px}#fbMail .mdock .pbox svg{width:100%;height:100%}
@media (max-width:640px){#fbMail .mbot{flex-direction:column}}
#mRoam{position:absolute;left:0;top:0;width:168px;height:150px;z-index:5;transition:left 2s linear,top 2s linear;cursor:pointer}
#mRoam svg{width:168px;height:150px;overflow:visible;display:block}
#mRoam .bub{position:absolute;bottom:calc(100% - 4px);left:90px;width:max-content;max-width:250px;background:#1d2b44;color:#fff;font-size:.8rem;line-height:1.3;padding:.45rem .65rem;border-radius:.8rem .8rem .8rem .2rem;box-shadow:0 6px 18px #0b1a2b40;opacity:0;transform:translateY(6px);transition:.25s;pointer-events:none}
#mRoam.edgeR .bub{left:auto;right:90px;border-radius:.8rem .8rem .2rem .8rem}#mRoam .bub.on{opacity:1;transform:none}
#mRoam .atv{transform-box:fill-box;transform-origin:center;transition:transform .6s}#mRoam.goL .atv{transform:scaleX(-1)}
#mRoam.walk{pointer-events:none}
.mVis{position:absolute;width:74px;height:96px;z-index:5;pointer-events:none}.mVis svg{width:74px;height:90px;display:block}.mVis .vn{position:absolute;left:50%;bottom:-8px;transform:translateX(-50%);color:#fff;font-size:.62rem;font-weight:800;border-radius:1rem;padding:.05rem .45rem;white-space:nowrap}
.mVis .bub{position:absolute;bottom:calc(100% - 2px);right:30px;width:max-content;max-width:230px;background:#fff;color:#1d2b44;border:2px solid #1d2b44;font-size:.8rem;line-height:1.3;padding:.4rem .6rem;border-radius:.8rem .8rem .2rem .8rem;box-shadow:0 6px 18px #0b1a2b30;opacity:0;transform:translateY(6px);transition:.25s}.mVis .bub.on{opacity:1;transform:none}#mRoam .atWh{transform-box:fill-box;transform-origin:center}#mRoam.walk .atWh{animation:pmSpin 1.6s linear infinite}
#mRoam .puffs,#mRoam .beam{opacity:0}#mRoam.walk .puffs{animation:atPuff 1.4s ease-out infinite}#mRoam.walk .beam{opacity:.8}
#mRoam.walk .atvRide{animation:atBump 1.1s ease-in-out infinite}
#mRoam .crank{transform-box:fill-box;transform-origin:center}#mRoam.walk .crank{animation:pmSpin 1.2s linear infinite}
@keyframes atBump{0%,100%{transform:translateY(0) rotate(0)}25%{transform:translateY(-1.5px) rotate(-1.5deg)}50%{transform:translateY(.5px) rotate(.8deg)}75%{transform:translateY(-1px) rotate(1.4deg)}}
@keyframes atPuff{0%{opacity:.9;transform:translateX(0) scale(.6)}100%{opacity:0;transform:translateX(-10px) scale(1.4)}}
#mRoam.talk .pmArm{animation:pmWave .45s ease-in-out infinite alternate;transform-box:fill-box;transform-origin:100% 50%}
#mRoam.talk .atv .pmArm{transform-origin:0% 50%;animation-duration:.6s}@keyframes pmSpin{to{transform:rotate(360deg)}}@keyframes pmBob{to{transform:translateY(-2px)}}@keyframes pmWave{from{transform:rotate(-10deg)}to{transform:rotate(28deg)}}
.mhl{animation:mhl .9s ease-in-out 4}@keyframes mhl{50%{box-shadow:0 0 0 6px #e2711d66;transform:scale(1.08)}}#fbMail .mbb{flex:1;min-width:0}#fbMail .mbb>b{color:#5b5bd6}#fbMail .mbb p{margin:.15rem 0 .4rem}
#fbMail .msteps{margin:.2rem 0 .5rem;padding-inline-start:1.2rem;font-size:.85rem}#fbMail .msteps li{margin:.1rem 0}
#fbMail .mpc{display:flex;gap:.5rem;align-items:center;flex-wrap:wrap;justify-content:space-between;background:var(--card,#fff);border:1px solid var(--line);border-inline-start:4px solid #5b5bd6;border-radius:.6rem;padding:.4rem .6rem;margin:.3rem 0}
#fbMail .mpc .t{min-width:0;flex:1}#fbMail .mpc small{display:block;color:var(--mute);font-size:.78rem}
.mab{display:inline-flex;gap:.3rem;flex-wrap:wrap;align-items:center}.mab a,.mab button{font:inherit;font-size:.78rem;font-weight:700;border:1px solid #5b5bd6;color:#5b5bd6;background:transparent;border-radius:1rem;padding:.15rem .55rem;cursor:pointer;text-decoration:none;white-space:nowrap}
.mab .go{background:#5b5bd6;color:#fff}.mab .sk{border-color:var(--line);color:var(--mute)}
#fbMail .att{margin-top:.25rem;font-size:.78rem}#fbMail .att .al{margin:.15rem 0;display:flex;gap:.35rem;align-items:center;flex-wrap:wrap}#fbMail .att .nm{display:inline-block;background:var(--chip);border-radius:.4rem;padding:.05rem .4rem;margin:.1rem .2rem .1rem 0}
#fbMail .att .ok{color:#2e9e5b;font-weight:800}#fbMail .att .nn{color:var(--mute);font-weight:700}#fbMail .mnext{font-size:.75rem;color:var(--mute)}
#mailDlg{position:fixed;inset:0;z-index:96;background:#000a;display:grid;place-items:center;padding:1rem}#mailDlg[hidden]{display:none}
#mailDlg .pb{background:var(--card);color:var(--ink);border-radius:1rem;padding:1rem 1.1rem;width:min(36rem,100%);max-height:92vh;overflow:auto}
#mailDlg .g{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,10rem),1fr));gap:.5rem}#mailDlg label{display:grid;gap:.2rem;font-size:.78rem;font-weight:700;margin-bottom:.4rem}
#mailDlg input,#mailDlg select,#mailDlg textarea{font:inherit;font-weight:400;padding:.42rem .55rem;border:1px solid var(--line);border-radius:.55rem;background:var(--chip);color:inherit}
#mailDlg .acts3{display:flex;gap:.5rem;justify-content:flex-end;margin-top:.6rem}
#chatFab{position:fixed;right:1.1rem;bottom:4.9rem;z-index:92;width:58px;height:58px;border-radius:50%;border:0;cursor:pointer;color:#fff;background:linear-gradient(135deg,#00c9a7,#0b7f95);box-shadow:0 .6rem 1.4rem #0005;display:grid;place-items:center;font-size:1.6rem}
#chatFab .bd{position:absolute;top:-4px;right:-4px;min-width:22px;height:22px;border-radius:11px;background:#e52592;color:#fff;font-size:.75rem;font-weight:800;display:grid;place-items:center;padding:0 5px;border:2px solid #fff}
#chatFab .bd[hidden]{display:none}
#chatBox{position:fixed;right:1.1rem;bottom:1.1rem;z-index:97;width:min(390px,94vw);height:min(580px,78vh);display:flex;flex-direction:column;background:var(--card);color:var(--ink);border-radius:1.1rem;box-shadow:0 1.4rem 3rem #0006;overflow:hidden;font-family:Calibri,Carlito,"Segoe UI",sans-serif}
#chatBox[hidden]{display:none}
#chatBox .ch{display:flex;align-items:center;gap:.6rem;padding:.7rem .9rem;color:#fff;background:linear-gradient(135deg,#0b7f95,#00a88a)}
#chatBox .ch b{display:block;font-size:1.02rem}#chatBox .ch small{opacity:.85;font-size:.76rem}#chatBox .ch button{margin-left:auto;background:#ffffff26;border:0;color:#fff;width:32px;height:32px;border-radius:50%;font-size:1.1rem;cursor:pointer}
#chatBox .cm{flex:1;overflow-y:auto;padding:.8rem;display:flex;flex-direction:column;gap:.35rem;background:color-mix(in srgb,var(--chip) 70%,var(--card))}
#chatBox .dy{align-self:center;font-size:.72rem;font-weight:800;color:var(--mute);background:var(--card);border-radius:1rem;padding:.12rem .7rem;margin:.4rem 0}
#chatBox .mg{max-width:80%;align-self:flex-start;background:var(--card);border-radius:.9rem .9rem .9rem .25rem;padding:.4rem .65rem;box-shadow:0 1px 2px #0001;border-left:3px solid var(--uc)}
#chatBox .mg.me{align-self:flex-end;background:#d9f5ee;color:#0e2a26;border-radius:.9rem .9rem .25rem .9rem;border-left:0;border-right:3px solid #00a88a}
#chatBox .mg .nm{font-size:.74rem;font-weight:800;color:var(--uc)}#chatBox .mg p{margin:.05rem 0;white-space:pre-wrap;word-wrap:break-word;font-size:.95rem;line-height:1.35}
#chatBox .mg .tm{font-size:.68rem;opacity:.6;text-align:right}#chatBox .mg .dl{border:0;background:none;color:inherit;opacity:.45;cursor:pointer;font-size:.7rem;padding:0 0 0 .4rem}
#chatBox .mg .dl:hover{opacity:1;color:#d24b4b}
#chatBox .ci{display:flex;gap:.5rem;padding:.6rem;border-top:1px solid var(--line);background:var(--card)}
#chatBox textarea{flex:1;resize:none;font:inherit;font-size:.95rem;padding:.55rem .7rem;border:1px solid var(--line);border-radius:1.2rem;background:var(--chip);color:inherit;max-height:7rem}
#chatBox .snd{border:0;width:44px;height:44px;border-radius:50%;background:#00a88a;color:#fff;font-size:1.1rem;cursor:pointer;flex:none}#chatBox .snd:disabled{opacity:.5}
#chatBox .att{border:0;background:none;font-size:1.3rem;cursor:pointer;flex:none;width:36px}#chatBox .att:disabled{opacity:.4}
#chatBox .cimg{all:unset;cursor:pointer;display:block;margin:.2rem 0}#chatBox .cimg img{display:block;max-width:220px;max-height:220px;border-radius:.6rem}
#chatBox .mg a{color:#0b6fa8;word-break:break-all}#chatBox .odl{display:inline-block;margin-top:.15rem;background:#e8f1fb;border:1px solid #b9d3ee;border-radius:.6rem;padding:.25rem .6rem;text-decoration:none;font-weight:700;word-break:normal}
#chatBox .lbx{position:absolute;inset:0;background:#000d;display:grid;place-items:center;z-index:2}#chatBox .lbx[hidden]{display:none}
#chatBox .lbi img{max-width:100%;max-height:calc(78vh - 2rem);display:block}#chatBox .lbx button{position:absolute;top:.6rem;right:.6rem;background:#fff3;border:0;color:#fff;width:34px;height:34px;border-radius:50%;font-size:1.1rem;cursor:pointer}
#chatBox{position:fixed}#chatBox .emp{margin:auto;text-align:center;color:var(--mute);font-size:.9rem;padding:1rem}
#ptDlg .acts3{display:flex;gap:.5rem;justify-content:flex-end;flex-wrap:wrap;margin-top:.8rem}#ptDlg .msg{color:var(--red);font-size:.85rem;min-height:1.1rem;margin-top:.4rem}
.logs .ch{color:var(--mute);font-size:.78rem}
.logs .lf{display:flex;gap:.5rem;flex-wrap:wrap;align-items:center;margin-top:.4rem}

#fbFiles .ff{display:flex;gap:.45rem;flex-wrap:wrap;align-items:center;margin:.5rem 0}
#fbFiles .fg{display:grid;grid-template-columns:repeat(auto-fill,minmax(min(100%,11rem),1fr));gap:.8rem}
#fbFiles .fc{all:unset;cursor:pointer;display:block;border:1px solid var(--line);border-radius:.8rem;overflow:hidden;background:var(--card);box-shadow:0 .2rem .6rem #0001}
#fbFiles .fc:hover{box-shadow:0 .4rem 1rem #0002}
#fbFiles .th{aspect-ratio:4/3;background:var(--chip);display:grid;place-items:center;overflow:hidden}
#fbFiles .th img{width:100%;height:100%;object-fit:cover}
#fbFiles .th .lk{font-size:2rem}
#fbFiles .cap{padding:.5rem .6rem}#fbFiles .cap b{display:block;font-size:.9rem;line-height:1.2}
#fbFiles .cap .m{font-size:.74rem;color:var(--mute)}
#fbFiles .k{display:inline-block;margin-top:.3rem;font-size:.68rem;font-weight:700;color:#fff;border-radius:1rem;padding:.05rem .5rem;background:var(--teal)}
#fbFiles .k.brochure{background:var(--blue)}#fbFiles .k.cme{background:var(--ora)}#fbFiles .k.ticket{background:var(--pur)}
#fbFiles .empty2{padding:1rem;color:var(--mute)}
#fileDlg{position:fixed;inset:0;z-index:95;background:#000a;display:grid;place-items:center;padding:1rem}
#fileDlg[hidden]{display:none}
#fileDlg .fb{background:var(--card);color:var(--ink);border-radius:1rem;padding:1.1rem;width:min(30rem,100%);max-height:92vh;overflow:auto}
#fileDlg .fb.big{width:min(60rem,100%)}
#fileDlg img{max-width:100%;max-height:72vh;display:block;margin:0 auto;border-radius:.4rem}
#fileDlg label{display:grid;gap:.25rem;font-size:.8rem;font-weight:700;margin-bottom:.6rem}
#fileDlg input,#fileDlg select{font:inherit;padding:.45rem .6rem;border:1px solid var(--line);border-radius:.55rem;background:var(--chip);color:inherit}
#fileDlg .acts3{display:flex;gap:.5rem;justify-content:flex-end;flex-wrap:wrap;margin-top:.6rem}
#fileDlg .seg{display:flex;gap:.4rem;margin-bottom:.6rem}
#fileDlg .hint2{font-size:.8rem;color:var(--mute);margin:.2rem 0 .6rem}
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
  /* multi-tab cache: the installed app and a browser tab can both be open and both stay live */
  db = initializeFirestore(app, { localCache: persistentLocalCache({ tabManager: persistentMultipleTabManager() }), experimentalAutoDetectLongPolling: true });
  onAuthStateChanged(auth, user => {
    if (!user) { stop(); return showSignIn(); }
    if (!roleOf(user.email)) { stop(); return showNoAccess(user); }
    start(user);
  });
}

/* ---------- live-sync badge: shows when the app is only showing its saved copy, with a one-tap fix ---------- */
let syncT0 = 0, syncLive = false, syncTimer = null;
function setSync(fromCache) {
  const b = $("syncB"); syncLive = !fromCache; if (!b) return;
  clearTimeout(syncTimer);
  if (syncLive) { b.className = "syncb ok"; b.textContent = "● Live"; b.title = "Connected – changes sync instantly"; b.dataset.sure = ""; localStorage.setItem("acc-last-sync", new Date().toISOString()); return; }
  const lastOk = localStorage.getItem("acc-last-sync"), when = lastOk ? new Date(lastOk).toLocaleString("en-GB", { day: "numeric", month: "short", hour: "2-digit", minute: "2-digit" }) : "";
  b.className = "syncb wait"; b.textContent = "⏳ Connecting…";
  syncTimer = setTimeout(() => { if (!syncLive) { b.className = "syncb bad"; b.textContent = "⚠ Not syncing – tap to fix"; b.title = "Showing the copy saved on this device" + (when ? " (last live " + when + ")" : "") + ". Tap to reconnect."; } }, 12000);
}
async function fixSync() {
  const b = $("syncB"); if (!b || syncLive) return;
  if (b.dataset.sure !== "1") { b.dataset.sure = "1"; b.textContent = "Tap again: clear saved copy & reload"; return; }
  b.textContent = "Reconnecting…";
  try { await terminate(db); await clearIndexedDbPersistence(db); } catch (e) {}
  try { const ks = await caches.keys(); await Promise.all(ks.map(k => caches.delete(k))); } catch (e) {}
  location.reload();
}
addEventListener("online", () => { if (!syncLive && $("syncB")) $("syncB").textContent = "⏳ Connecting…"; });

/* ---------- who is online: each device sends a small "I'm here" every minute while the app is open ---------- */
let presence = [], presTimer = null, presDrawT = null;
const devKind = () => {
  if (/[?&]source=app\b/.test(location.search)) sessionStorage.setItem("acc-src-app", "1");
  const app = ["standalone", "minimal-ui", "fullscreen", "window-controls-overlay"].some(m => matchMedia(`(display-mode: ${m})`).matches) || navigator.standalone === true || sessionStorage.getItem("acc-src-app") === "1" || document.referrer.startsWith("android-app://"), mob = /Android|iPhone|iPad|iPod|Mobile/i.test(navigator.userAgent);
  return mob ? (app ? "mobile-app" : "mobile-web") : (app ? "desktop-app" : "web");
};
const DEV = { "mobile-app": ["📱", "Mobile app"], "mobile-web": ["📱", "Mobile browser"], "desktop-app": ["💻", "Desktop app"], "web": ["🌐", "Web browser"] };
function presenceStart(user) {
  let did = localStorage.getItem("acc-dev-id"); if (!did) { did = Math.random().toString(36).slice(2, 10); localStorage.setItem("acc-dev-id", did); }
  const ref = doc(db, "presence", user.uid + "_" + did + "_" + devKind()); /* the app and a browser tab on the same computer share storage, so keep one note per kind */
  const beat = state => setDoc(ref, { email: lc(user.email), device: devKind(), state, t: serverTimestamp() }).catch(() => {});
  beat(document.hidden ? "away" : "active");
  clearInterval(presTimer); presTimer = setInterval(() => { if (me) beat(document.hidden ? "away" : "active"); }, 60000);
  document.addEventListener("visibilitychange", () => { if (me) beat(document.hidden ? "away" : "active"); });
  addEventListener("pagehide", () => { if (me) beat("left"); });
  unsubs.push(() => { clearInterval(presTimer); beat("left"); });
  unsubs.push(onSnapshot(collection(db, "presence"), snap => { presence = snap.docs.map(d => ({ id: d.id, ...d.data() })); drawOnline(); }, () => { const n = $("onN"); if (n) n.textContent = "?"; }));
  clearInterval(presDrawT); presDrawT = setInterval(drawOnline, 30000);
}
function drawOnline() {
  const n = $("onN"), L = $("onL"); if (!n) return;
  const now = Date.now(), ms = p => p.t?.toMillis ? p.t.toMillis() : (p.t?.toDate ? p.t.toDate().getTime() : now);
  const live = presence.filter(p => p.state !== "left" && now - ms(p) < 150000);
  const people = [...new Set(live.map(p => p.email))];
  n.textContent = people.length + " online";
  $("onBtn").classList.toggle("some", people.length > 1);
  if (!L || L.hidden) return;
  const ago = t => { const m = Math.round((now - t) / 60000); return m < 1 ? "just now" : m < 60 ? m + " min ago" : m < 1440 ? Math.round(m / 60) + " h ago" : new Date(t).toLocaleDateString("en-GB", { day: "numeric", month: "short" }); };
  const all = Object.keys(CHAT_NAMES);
  L.innerHTML = `<div class="onh">Who's here now</div>` + all.map(em => {
    const [nm, col] = CHAT_NAMES[em], mine = presence.filter(p => p.email === em).sort((a, b) => ms(b) - ms(a)), on = mine.filter(p => live.includes(p));
    const lastSeen = mine.length ? ms(mine[0]) : 0;
    const devs = on.length ? on.map(p => `<span class="ond">${DEV[p.device]?.[0] || "🌐"} ${DEV[p.device]?.[1] || "Web"}${p.state === "away" ? " · idle" : ""}</span>`).join("") : `<span class="ond off">${lastSeen ? "Last seen " + ago(lastSeen) : "Not seen yet"}</span>`;
    return `<div class="onr"><span class="dot ${on.length ? (on.some(p => p.state === "active") ? "g" : "y") : "x"}"></span><b style="color:${col}">${esc(nm)}${em === lc(me.email) ? " (you)" : ""}</b><div class="ods">${devs}</div></div>`;
  }).join("");
}

/* ---------- mail bot → calendar: the AIC team's replies confirm dates automatically; proposed new dates wait for one tap ---------- */
let botreqs = [];
const reqEv = r => [...last.values()].map(j => JSON.parse(j)).find(e => e.type === "AIC Visit" && e.date === r.evDate && (!r.loc || String(e.loc || e.act).toLowerCase().includes(String(r.loc).toLowerCase().split(" ")[0]))) || [...last.values()].map(j => JSON.parse(j)).find(e => e.type === "AIC Visit" && e.date === r.evDate);
function botReqStart() {
  unsubs.push(onSnapshot(collection(db, "botreq"), snap => { botreqs = snap.docs.map(d => ({ id: d.id, ...d.data() })); processReqs(); try { drawWatch(); } catch (e) {} window.__all && window.__all(); }, () => {}));
}
async function markReq(r, result) { try { await updateDoc(doc(db, "botreq", r.id), { done: "1", doneBy: lc(me.email), result }); } catch (e) {} }
function processReqs() {
  if (!me || role === "viewer" || !ready || !last.size) return;
  processAdReqs();
  botreqs.filter(r => !r.done && r.action === "confirm").forEach(r => {
    const e = reqEv(r);
    if (!e) return markReq(r, "no matching AIC date");
    if (e.st === "Confirmed" || e.st === "Done") return markReq(r, "already " + e.st);
    if (window.__botApply && window.__botApply(e.id, { st: "Confirmed" })) { log("bot-confirm", String(e.id), null, { act: e.act + " – confirmed by mail" + (r.from ? " from " + r.from : ""), date: e.date }); markReq(r, "confirmed"); say(`✉ Mail bot: ${e.act} (${e.date}) marked Confirmed from the AIC team's reply.`); }
  });
}
/* ad / creative news from mails: "adplan" = an ad is planned, "creative" = creative received/ready, "adbooked" = newspaper ad booked */
function processAdReqs() {
  const T = { adplan: ["p"], creative: ["p", "c"], adbooked: ["p", "a"] };
  botreqs.filter(r => !r.done && T[r.action]).forEach(r => {
    const e = reqEv(r); if (!e) return markReq(r, "no matching AIC date");
    const cur = String(e.prep || "").split(",").filter(Boolean), add = T[r.action].filter(k => !cur.includes(k));
    if (!add.length) return markReq(r, "already set");
    if (window.__botApply && window.__botApply(e.id, { prep: [...cur, ...add].join(",") })) {
      const what = { adplan: "ad planned", creative: "creative ready", adbooked: "newspaper ad booked" }[r.action];
      log("bot-ad", String(e.id), null, { act: `${e.act} – ${what} (from mail${r.from ? " by " + r.from : ""}${r.note ? ": " + r.note : ""})`, date: e.date });
      markReq(r, what); say(`✉ Mail bot: ${e.act} (${e.date}) – ${what}.`);
    }
  });
}
/* AIC surveillance bot: shows what the mail bot last checked and did for the AIC tracker */
function drawWatch() {
  const el = document.getElementById("aicWatch"); if (!el || !window.gBot) return;
  const auto = mails.filter(m => m.src === "auto").map(m => m.at || "").sort().pop() || "";
  const acts = botreqs.filter(r => r.done && r.result && !/no matching|already/.test(r.result)).sort((a, b) => String(b.at || "").localeCompare(String(a.at || ""))).slice(0, 3);
  const wait = botreqs.filter(r => !r.done && r.action === "move").length;
  const f = t => { try { return new Date(t).toLocaleString("en-IN", { day: "numeric", month: "short", hour: "2-digit", minute: "2-digit" }); } catch (e) { return t; } };
  el.innerHTML = `<svg width="44" height="50" viewBox="-22 -24 44 62" aria-hidden="true">${window.gBot(0, 0, "#4285F4", 7, .9)}</svg><div><div><span class="dot"></span><b>AIC watch bot</b> – reads AIC mails twice a day (10:47 & 17:47) for confirmations, date changes and ad news.</div><div class="awl">${auto ? "Last mail check: " + esc(f(auto)) : "Waiting for the first mail check"}${wait ? ` · ${wait} date change${wait > 1 ? "s" : ""} waiting for approval` : ""}${acts.length ? " · Recent: " + acts.map(r => esc((r.loc || "") + " " + (r.evDate || "").slice(5) + " – " + r.result)).join("; ") : ""}</div></div>`;
}
setInterval(() => { try { drawWatch(); } catch (e) {} }, 15000);
window.__botSug = () => botreqs.filter(r => !r.done && r.action === "move" && r.newDate).map(r => { const e = reqEv(r); return e ? { id: r.id, act: e.act, evId: e.id, evDate: r.evDate, newDate: r.newDate, from: r.from || "", note: r.note || "" } : null; }).filter(Boolean);
document.addEventListener("click", async ev => {
  const a = ev.target.closest("[data-bapply]"), ig = ev.target.closest("[data-bignore]");
  if (!a && !ig) return; ev.stopPropagation();
  const r = botreqs.find(x => x.id === (a || ig).dataset.bapply || x.id === (a || ig).dataset.bignore); if (!r) return;
  if (ig) { markReq(r, "ignored"); say("Ignored."); return; }
  const e = reqEv(r); if (!e) { markReq(r, "no matching AIC date"); return; }
  if (window.__botApply(e.id, { date: r.newDate, moved: e.moved || e.date, why: "AIC team mail" + (r.from ? " (" + r.from + ")" : "") + (r.note ? ": " + r.note : "") })) { log("bot-move", String(e.id), null, { act: e.act + " moved " + e.date + " → " + r.newDate, date: r.newDate }); markReq(r, "moved"); say("Date changed from the AIC team's mail."); }
});

/* ---------- morning-bot feed: a private summary the 8:30 AM bot can read without signing in ---------- */
let feedKey = "", feedT = null, feedAt = "";
function botFeedStart() {
  unsubs.push(onSnapshot(doc(db, "config", "bot"), s => { feedKey = s.exists() ? String(s.data().feedKey || "") : ""; drawBotConn(); queueFeed(); }, () => {}));
}
function queueFeed() { if (!feedKey || !me || role === "viewer") return; clearTimeout(feedT); feedT = setTimeout(writeFeed, 4000); }
async function writeFeed() {
  if (!feedKey || !db || !me) return;
  try {
    const ev = [...last.values()].map(j => JSON.parse(j)).map(e => ({ id: String(e.id), date: e.date || "", act: e.act || "", loc: e.loc || "", st: e.st || "", type: e.type || "", own: e.own || "", dr: !!e.dr, prep: e.prep || "" }));
    const fp = attPending().map(m => ({ subject: m.subject || "", from: m.from || "", n: attList(m).length - attSaved(m) }));
    const lm = mails.slice(0, 6).map(m => ({ at: m.at || "", from: m.from || "", subject: m.subject || "", status: m.status || "" }));
    await setDoc(doc(db, "botfeed", feedKey), { t: serverTimestamp(), by: lc(me.email), events: JSON.stringify(ev), ptDue: (window.__ptDue ? window.__ptDue() : []).length, filesPending: JSON.stringify(fp), lastMails: JSON.stringify(lm) });
    feedAt = new Date().toISOString(); drawBotConn();
  } catch (e) {}
}
function drawBotConn() {
  const b = $("botConn"); if (!b) return;
  b.innerHTML = feedKey
    ? `🤖 <b>Morning bot connected</b> – it reads a private summary of the plan at 8:30 AM on weekdays.${feedAt ? ` Summary updated ${esc(new Date(feedAt).toLocaleTimeString("en-GB", { hour: "2-digit", minute: "2-digit" }))}.` : ""}`
    : `🤖 <b>Connect the morning bot:</b> paste the bot key here once <input id="bkIn" placeholder="fd_…" style="font:inherit;padding:.25rem .5rem;border:1px solid var(--line);border-radius:.5rem;min-width:14rem"> <button class="chip add" id="bkSave">Connect</button>`;
  const sv = $("bkSave"); if (sv) sv.onclick = async () => { const v = $("bkIn").value.trim(); if (!/^fd_[\w-]{10,}$/.test(v)) return say("That doesn't look like the bot key."); try { await setDoc(doc(db, "config", "bot"), { feedKey: v }); say("Morning bot connected."); } catch (err) { say("Couldn't connect (" + (err.code || "error") + "). Check the key and the Firestore rules."); } };
}

/* ---------- shared plan sync ---------- */
let me = null, role = null, ready = false, last = new Map(), unsubs = [], started = "";
const FIELDS = ["id", "date", "slot", "act", "loc", "type", "own", "dr", "focus", "st", "added", "prevSt", "solo", "moved", "why", "leave", "prep"];
const clean = e => { const o = {}; for (const k of FIELDS) if (e[k] !== undefined && e[k] !== null) o[k] = e[k]; o.dr = !!o.dr; return o; };
const canon = o => JSON.stringify(o, Object.keys(o).sort());
const LABEL = { date: "Date", why: "Reason", slot: "Slot", act: "Activity", loc: "Place", type: "Type", own: "Manager", dr: "Dr. joins", focus: "Focus", st: "Status" };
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
  if (diff.includes("date") && diff.every(k => ["date", "why", "st"].includes(k))) return a.date > b.date ? "postpone" : "prepone";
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
  document.querySelector('[data-tabbtn="logs"]')?.remove(); document.querySelector('[data-tab="logs"]')?.remove(); $("fbFiles")?.remove(); $("fileDlg")?.remove();
  document.querySelector('[data-tabbtn="pts"]')?.remove(); $("fbPts")?.remove(); $("ptDlg")?.remove();
  $("chatFab")?.remove(); $("chatBox")?.remove();
  document.querySelector('[data-tabbtn="mail"]')?.remove(); $("fbMail")?.remove(); $("mailDlg")?.remove(); window.__pts = null; window.__ptAdd = null; window.__ptByEv = {}; try { pts = []; } catch (e) {}
}

function start(user) {
  if (started === user.uid && ready) { gate.hidden = true; return; }
  stop(); started = user.uid; me = user; role = roleOf(user.email);
  gate.hidden = true;
  document.body.classList.add("role-" + role);
  const tools = document.querySelector(".tools");
  if (tools) {
    const w = document.createElement("span"); w.className = "who";
    const fullName = (CHAT_NAMES[lc(user.email)] || [user.email.split("@")[0]])[0], ini = fullName.replace(/^Dr\.?\s*/, "").split(/\s+/).map(x => x[0]).join("").slice(0, 2).toUpperCase();
    w.innerHTML = `<span class="av" style="background:${(CHAT_NAMES[lc(user.email)] || [0, "#5b6b82"])[1]}">${esc(ini)}</span><span class="wt"><b>${esc(fullName)}</b>${esc(ROLE_NAME[role])}</span>`;
    tools.prepend(w);
    const sb = document.createElement("button"); sb.id = "syncB"; sb.className = "syncb wait"; sb.type = "button"; sb.textContent = "⏳ Connecting…"; sb.title = "Live sync status"; sb.onclick = fixSync; w.after(sb);
    const ob = document.createElement("div"); ob.id = "onB"; ob.className = "onb"; ob.innerHTML = `<button type="button" id="onBtn" title="Who is using the app right now">👥 <span id="onN">…</span></button><div id="onL" class="onl" hidden></div>`; sb.after(ob);
    $("onBtn").onclick = () => { $("onL").hidden = !$("onL").hidden; drawOnline(); };
    document.addEventListener("click", e => { if (!e.target.closest("#onB") && $("onL")) $("onL").hidden = true; });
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

  syncT0 = Date.now();
  unsubs.push(onSnapshot(collection(db, "events"), { includeMetadataChanges: true }, snap => {
    setSync(snap.metadata.fromCache); queueFeed(); setTimeout(processReqs, 500);
    const arr = snap.docs.map(d => { const x = d.data(); return { ...x, id: x.id ?? (Number(d.id) || d.id) }; })
      .sort((a, b) => String(a.date).localeCompare(String(b.date)));
    last = new Map(arr.map(e => [String(e.id), canon(clean(e))]));
    ready = true;
    window.__setD && window.__setD(arr);
    importBar(arr.length === 0 && !snap.metadata.fromCache && role === "admin");
  }, err => say("Couldn't load the plan: " + (err.code || err.message))));

  presenceStart(user);
  botFeedStart();
  botReqStart();
  if (role === "admin") logsUI();
  filesUI();
  ptsUI();
  mailUI();
  chatUI();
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
    <div id="botConn" class="hint" style="margin:.2rem 0 .6rem;padding:.45rem .7rem;border-radius:.6rem;background:var(--chip)"></div>
    <div class="lw"><table class="lt2"><thead><tr><th>When</th><th>Who</th><th>What</th><th>Item</th><th></th></tr></thead><tbody id="logB"><tr><td colspan="5">Loading…</td></tr></tbody></table></div>`;
  (document.querySelector('[data-tab="aic"]') || document.querySelector(".note")).after(sec);
  drawBotConn();
  sec.addEventListener("click", e => {
    const f = e.target.closest("[data-lf]");
    if (f) { logFilter = f.dataset.lf; sec.querySelectorAll("[data-lf]").forEach(x => x.setAttribute("aria-pressed", String(x === f))); drawLogs(); return; }
    const r = e.target.closest("[data-restore]"); if (r) restore(r.dataset.restore, r);
  });
  $("logCsv").onclick = () => {
    const q = x => `"${String(x ?? "").replace(/"/g, '""')}"`;
    const rows = ["When,Who,Action,Item,Item date,Changes", ...allLogs().map(l => [when(l), l.email, WHAT[l.action] || l.action, l.title, l.date, l.changes].map(q).join(","))];
    const a = document.createElement("a"); a.href = URL.createObjectURL(new Blob(["\ufeff" + rows.join("\r\n")], { type: "text/csv" }));
    a.download = "ACC-visits-log.csv"; document.body.appendChild(a); a.click(); a.remove();
  };
  unsubs.push(onSnapshot(query(collection(db, "logs"), orderBy("t", "desc"), limit(500)), snap => {
    logRows = snap.docs.map(d => ({ _id: d.id, ...d.data() })); drawLogs();
  }, err => { $("logB").innerHTML = `<tr><td colspan="5">Couldn't load the log (${esc(err.code || "error")}).</td></tr>`; }));
}
const when = l => l.t?.toDate ? l.t.toDate().toLocaleString("en-GB", { day: "numeric", month: "short", year: "numeric", hour: "2-digit", minute: "2-digit" }) : "just now";
const WHAT = { open: "Opened app", add: "Added", edit: "Edited", delete: "Deleted", done: "Marked done", undone: "Un-marked done", joint: "Joint change", postpone: "Postponed", prepone: "Preponed", import: "Loaded plan", restore: "Restored", "file-add": "Attached file", "file-delete": "Removed file", "pt-add": "Added patient", "pt-update": "Updated patient", "pt-delete": "Removed patient", "mail-add": "Added mail row", "mail-delete": "Removed mail row", "mail-skip": "Marked not needed", "mail-unskip": "Undid not needed", "bot-mail": "Mail bot: new mail", "bot-confirm": "Mail bot: confirmed date", "bot-move": "Applied mail date change", "bot-ad": "Mail bot: ad / creative", "bot-file": "Mail bot: copied file" };
/* the scheduled mail bot cannot write to the log (it has no sign-in), so its work is shown here from the bulletin itself */
function allLogs() {
  const T = iso => { const d = new Date(iso); return isNaN(d) ? null : { toDate: () => d, ms: d.getTime() }; };
  const bot = [
    ...(typeof mails !== "undefined" ? mails : []).filter(m => m.src === "auto").map(m => ({ _id: "b_" + m.id, t: T(m.at), email: "mail-bot", action: "bot-mail", title: m.subject || "", date: m.evDate || "", changes: [m.from && "From " + m.from, m.status].filter(Boolean).join(" · ") })),
    ...(typeof matt !== "undefined" ? matt : []).map(a => ({ _id: "c_" + a.id, t: T(a.at), email: "mail-bot", action: "bot-file", title: a.name || "", date: "", changes: a.big ? "Too big to copy – open the mail" : "Ready for 📁 Save to Files" }))
  ].filter(l => l.t);
  const ms = l => l.t?.ms ?? (l.t?.toMillis ? l.t.toMillis() : (l.t?.toDate ? l.t.toDate().getTime() : Date.now()));
  return [...logRows, ...bot].sort((a, b) => ms(b) - ms(a));
}
function drawLogs() {
  let L = allLogs().filter(l => logFilter === "all" || (logFilter === "open" ? l.action === "open" : l.action !== "open"));
  const tc = $("tc-logs"); if (tc) tc.textContent = logRows.filter(l => l.action !== "open").length;
  const ms = l => l.t?.ms ?? (l.t?.toMillis ? l.t.toMillis() : (l.t?.toDate ? l.t.toDate().getTime() : Date.now()));
  /* squeeze repeated "Opened app" by the same person within an hour into one row */
  const G = [];
  L.forEach(l => { const p = G[G.length - 1];
    if (l.action === "open" && p && p.action === "open" && p.email === l.email && ms(p._first) - ms(l) < 3600e3) { p._n++; p._first = l; }
    else G.push({ ...l, _n: 1, _first: l }); });
  let day = "", rows = "";
  G.forEach(l => {
    const d = new Date(ms(l)), dk = d.toLocaleDateString("en-GB", { weekday: "short", day: "numeric", month: "short", year: "numeric" });
    if (dk !== day) { day = dk; rows += `<tr class="ld"><td colspan="5">${esc(dk)}</td></tr>`; }
    const tm = d.toLocaleTimeString("en-GB", { hour: "2-digit", minute: "2-digit" }), t0 = l._n > 1 ? new Date(ms(l._first)).toLocaleTimeString("en-GB", { hour: "2-digit", minute: "2-digit" }) : "";
    rows += `<tr><td class="lt">${l._n > 1 ? esc(t0) + "–" : ""}${esc(tm)}</td><td>${esc(String(l.email || "").split("@")[0])}</td>
    <td><span class="act ${esc(l.action)}">${esc(WHAT[l.action] || l.action)}${l._n > 1 ? " ×" + l._n : ""}</span></td>
    <td>${esc(l.title)}${l.date ? ` <span class="ch">· ${esc(l.date)}</span>` : ""}${l.changes ? `<div class="ch">${esc(l.changes)}</div>` : ""}</td>
    <td>${["add", "edit", "delete", "done", "undone", "joint"].includes(l.action) && l.eventId ? `<button class="rst" data-restore="${esc(l._id)}">Restore</button>` : ""}</td></tr>`;
  });
  $("logB").innerHTML = rows || `<tr><td colspan="5">Nothing logged yet.</td></tr>`;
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

/* ---------- Files & tickets (shared attachments) ---------- */
let files = [], fFilter = "all";
const KINDS = { flyer: "Flyer", brochure: "Brochure", cme: "CME invite", attend: "CME attendee list", ticket: "Ticket", mail: "Mail attachment" };
function filesUI() {
  if ($("fbFiles")) return;
  const sec = document.createElement("section");
  sec.className = "card"; sec.id = "fbFiles"; sec.dataset.tab = "files";
  sec.hidden = document.querySelector('[data-tabbtn="files"]')?.getAttribute("aria-selected") !== "true";
  sec.innerHTML = `<div style="display:flex;justify-content:space-between;gap:.6rem;flex-wrap:wrap;align-items:center"><div><h2 style="margin:0">Flyers, brochures, CME invites &amp; tickets</h2>
    <div class="hint" style="margin:.1rem 0 0">Shared with Hemakumar, Deepan and Dr. Madhupriya. Tap one to view it full size.</div></div>
    <button class="chip add" id="fAdd">+ Attach file</button></div>
    <div class="ff" id="fF"></div><div class="fg" id="fG"><div class="empty2">Loading…</div></div>`;
  ($("flySec") || document.querySelector(".note")).before(sec);
  const dlg = document.createElement("div"); dlg.id = "fileDlg"; dlg.hidden = true; document.body.appendChild(dlg);
  dlg.addEventListener("click", e => { if (e.target === dlg) dlg.hidden = true; });
  sec.addEventListener("click", e => {
    const f = e.target.closest("[data-ff]"); if (f) { fFilter = f.dataset.ff; drawFiles(); return; }
    const c = e.target.closest("[data-fid]"); if (c) { viewFile(c.dataset.fid); return; }
    if (e.target.closest("#fAdd")) addFile();
  });
  unsubs.push(onSnapshot(collection(db, "files"), snap => {
    files = snap.docs.map(d => ({ id: d.id, ...d.data() }))
      .sort((a, b) => String(b.date || b.atIso || "").localeCompare(String(a.date || a.atIso || "")));
    const m = {}; files.forEach(f => { if (f.evId) m[f.evId] = (m[f.evId] || 0) + 1; }); window.__fileByEv = m;
    drawFiles(); drawMail(true); window.__all && window.__all();
  }, err => { $("fG").innerHTML = `<div class="empty2">Couldn't load files (${esc(err.code || "error")}).</div>`; }));
}
function drawFiles() {
  const n = k => files.filter(f => k === "all" || f.kind === k).length;
  $("fF").innerHTML = [["all", "All"], ...Object.entries(KINDS).map(([k, v]) => [k, k === "attend" ? "Attendee lists" : v + "s"])]
    .map(([k, l]) => `<button class="chip" data-ff="${k}" aria-pressed="${k === fFilter}">${esc(l)} · ${n(k)}</button>`).join("");
  const L = files.filter(f => fFilter === "all" || f.kind === fFilter);
  $("fG").innerHTML = L.length ? L.map(f => `<button class="fc" data-fid="${esc(f.id)}"><div class="th">${f.type === "image" && f.thumb ? `<img src="${esc(f.thumb)}" alt="${esc(f.title)}" loading="lazy">` : f.type === "mailatt" ? `<span class="lk">${fIcon(f.title)}</span>` : `<span class="lk">🔗</span>`}</div>
    <div class="cap"><b>${esc(f.title)}</b><div class="m">${f.date ? esc(new Date(f.date + "T00:00:00").toLocaleDateString("en-GB", { day: "numeric", month: "short", year: "numeric" })) + " · " : ""}${esc(String(f.by || "").split("@")[0])}</div>
    <span class="k ${esc(f.kind)}">${esc(KINDS[f.kind] || f.kind)}</span></div></button>`).join("")
    : `<div class="empty2">Nothing here yet. Use + Attach file to add a flyer, brochure, CME invite or ticket.</div>`;
}
const loadImg = file => new Promise((res, rej) => { const u = URL.createObjectURL(file), i = new Image(); i.onload = () => res(i); i.onerror = () => rej(new Error("This picture type can't be read. Please use a JPG or PNG.")); i.src = u; });
function shrink(img, maxSide, maxChars) {
  let side = maxSide, q = 0.85, out = "";
  for (let i = 0; i < 12; i++) {
    const r = Math.min(1, side / Math.max(img.naturalWidth, img.naturalHeight));
    const c = document.createElement("canvas"); c.width = Math.round(img.naturalWidth * r); c.height = Math.round(img.naturalHeight * r);
    const x = c.getContext("2d"); x.fillStyle = "#fff"; x.fillRect(0, 0, c.width, c.height); x.drawImage(img, 0, 0, c.width, c.height);
    out = c.toDataURL("image/jpeg", q);
    if (out.length <= maxChars) return out;
    if (q > 0.55) q -= 0.1; else side = Math.round(side * 0.8);
  }
  return out.length <= maxChars ? out : null;
}
window.__fileAdd = pre => addFile(pre);
function addFile(pre) {
  pre = pre || {};
  const d = $("fileDlg");
  d.innerHTML = `<div class="fb"><h2 style="margin:0 0 .6rem">Attach a file</h2>
    <div class="seg"><button class="chip" data-mode="img" aria-pressed="true">Picture (JPG/PNG)</button><button class="chip" data-mode="link" aria-pressed="false">OneDrive / SharePoint link</button></div>
    <div id="mImg"><label>Picture<input type="file" id="fFile" accept="image/*"></label><div class="hint2">Photos of tickets, flyers and invites. The app shrinks them to save space. For PDFs, use the link option.</div></div>
    <div id="mLink" hidden><label>Link (starts with https://)<input type="url" id="fUrl" placeholder="https://apollohospitals-my.sharepoint.com/…"></label><div class="hint2">In OneDrive, choose Share → Copy link, then paste it here.</div></div>
    <label>Title<input id="fTitle" placeholder="e.g. Ongole CME invite"></label>
    <label>Type<select id="fKind">${Object.entries(KINDS).map(([k, v]) => `<option value="${k}">${v}</option>`).join("")}</select></label>
    <label>Event date (optional)<input type="date" id="fDate"></label>
    <div class="msg" id="fMsg" style="font-size:.85rem;color:var(--red);min-height:1.1rem"></div>
    <div class="acts3"><button class="chip" id="fCancel">Cancel</button><button class="chip add" id="fSave">Save</button></div></div>`;
  d.hidden = false;
  if (pre.title) $("fTitle").value = pre.title; if (pre.kind) $("fKind").value = pre.kind; if (pre.date) $("fDate").value = pre.date;
  if (pre.kind === "attend") d.querySelector("h2").textContent = "Attach the attendee list (photo)";
  if (pre.kind === "mail") { d.querySelector("h2").textContent = "Save a mail attachment to Files"; d.querySelector(".fb h2").insertAdjacentHTML("afterend", `<div class="hint2" style="margin:-.3rem 0 .5rem">${pre.att ? "Attachment: <b>" + esc(pre.att) + "</b><br>" : ""}Photo or scan → choose Picture. PDF, Word or Excel → save it in OneDrive, then use the link option.</div>`); }
  let mode = "img"; const m = t => { $("fMsg").textContent = t; };
  d.querySelectorAll("[data-mode]").forEach(b => b.onclick = () => { mode = b.dataset.mode; d.querySelectorAll("[data-mode]").forEach(x => x.setAttribute("aria-pressed", String(x === b))); $("mImg").hidden = mode !== "img"; $("mLink").hidden = mode !== "link"; });
  $("fFile").onchange = () => { const f = $("fFile").files[0]; if (f && !$("fTitle").value) $("fTitle").value = f.name.replace(/\.[^.]+$/, ""); if (f && f.type === "application/pdf") m("PDFs are too big to store for free. Upload it to OneDrive and use the link option."); else m(""); };
  $("fCancel").onclick = () => { d.hidden = true; };
  $("fSave").onclick = async () => {
    const title = $("fTitle").value.trim(), kind = $("fKind").value, date = $("fDate").value || "";
    if (!title) return m("Please add a title.");
    const id = "f" + Date.now().toString(36) + Math.random().toString(36).slice(2, 6);
    const meta = { title, kind, date, by: lc(me.email), at: serverTimestamp(), atIso: new Date().toISOString(), ...(pre.evId ? { evId: pre.evId } : {}), ...(pre.mailId ? { mailId: pre.mailId } : {}), ...(pre.attName ? { attName: pre.attName } : {}) };
    $("fSave").disabled = true;
    try {
      if (mode === "link") {
        const url = $("fUrl").value.trim();
        if (!/^https:\/\/\S+$/i.test(url)) { $("fSave").disabled = false; return m("Paste a link that starts with https://"); }
        await setDoc(doc(db, "files", id), { ...meta, type: "link", url });
      } else {
        const f = $("fFile").files[0];
        if (!f) { $("fSave").disabled = false; return m("Choose a picture first."); }
        if (!/^image\//.test(f.type)) { $("fSave").disabled = false; return m("That isn't a picture. For PDFs, use the link option."); }
        m("Preparing picture…");
        const img = await loadImg(f);
        const full = shrink(img, 2000, 900000), thumb = shrink(img, 420, 60000);
        if (!full || !thumb) { $("fSave").disabled = false; return m("This picture is too large even after shrinking. Try a smaller one."); }
        m("Saving…");
        await setDoc(doc(db, "blobs", id), { data: full });
        await setDoc(doc(db, "files", id), { ...meta, type: "image", thumb });
      }
      log("file-add", "", null, { act: title + " (" + (KINDS[kind] || kind) + ")", date });
      d.hidden = true; say("Attached. Everyone on the team can see it now.");
    } catch (err) { $("fSave").disabled = false; m("Couldn't save (" + (err.code || err.message || "error") + ")."); }
  };
}
async function viewFile(id) {
  const f = files.find(x => x.id === id); if (!f) return;
  const d = $("fileDlg");
  d.innerHTML = `<div class="fb big"><div id="fBody" style="min-height:8rem;display:grid;place-items:center">${f.type === "image" ? `<img src="${esc(f.thumb)}" alt="">` : ""}</div>
    <div style="margin-top:.6rem"><b>${esc(f.title)}</b> <span class="hint">${esc(KINDS[f.kind] || f.kind)}${f.date ? " · " + esc(f.date) : ""} · added by ${esc(String(f.by || "").split("@")[0])}</span></div>
    <div class="acts3">${f.type === "link" ? `<a class="chip add" href="${esc(f.url)}" target="_blank" rel="noopener">Open link</a>` : f.type === "mailatt" ? `<a class="chip add" id="fOpen" target="_blank" rel="noopener" hidden>Open</a><a class="chip" id="fDown" hidden>⬇ Download</a>` : `<a class="chip" id="fOpen" target="_blank" rel="noopener" hidden>Open full size</a>`}
    <button class="chip" id="fDel">Delete</button><button class="chip" id="fClose">Close</button></div></div>`;
  d.hidden = false;
  $("fClose").onclick = () => { d.hidden = true; };
  if (role === "viewer") $("fDel").hidden = true;
  $("fDel").onclick = async () => {
    const b = $("fDel"); if (b.dataset.sure !== "1") { b.dataset.sure = "1"; b.textContent = "Click again to delete"; return; }
    try { await deleteDoc(doc(db, "files", id)); if (f.type === "image") await deleteDoc(doc(db, "blobs", id)).catch(() => {}); log("file-delete", "", { act: f.title + " (" + (KINDS[f.kind] || f.kind) + ")", date: f.date }, null); d.hidden = true; say("Removed."); }
    catch (err) { say("Couldn't delete (" + (err.code || "error") + ")."); }
  };
  if (f.type === "mailatt") {
    const body = $("fBody"); body.innerHTML = `<div class="hint">${fIcon(f.title)} Loading ${esc(f.title)} (${kb(f.size || 0)})…</div>`;
    try {
      const meta = await getDoc(doc(db, "mailatt", f.attId)); if (!meta.exists()) throw new Error("missing");
      const n = +meta.data().chunks || 0, parts = [];
      for (let i = 0; i < n; i++) { const s = await getDoc(doc(db, "mailchunk", f.attId + "_" + i)); if (!s.exists()) throw new Error("part missing"); parts.push(s.data().data); }
      const bin = atob(parts.join("")), u8 = new Uint8Array(bin.length); for (let i = 0; i < bin.length; i++) u8[i] = bin.charCodeAt(i);
      const url = URL.createObjectURL(new Blob([u8], { type: f.mime || "application/octet-stream" }));
      body.innerHTML = /^image\//.test(f.mime || "") ? `<img src="${url}" alt="">` : /pdf/.test(f.mime || "") ? `<iframe src="${url}" style="width:100%;height:60vh;border:0;border-radius:.5rem" title="${esc(f.title)}"></iframe>` : `<div style="font-size:3rem">${fIcon(f.title)}</div><div class="hint">Tap ⬇ Download to open it in ${/\.xlsx?$/i.test(f.title) ? "Excel" : /\.pptx?$/i.test(f.title) ? "PowerPoint" : /\.docx?$/i.test(f.title) ? "Word" : "its app"}.</div>`;
      const o = $("fOpen"), dn = $("fDown"); if (o) { o.href = url; o.hidden = false; } if (dn) { dn.href = url; dn.download = f.title; dn.hidden = false; }
    } catch (err) { body.innerHTML = `<div class="hint">Couldn't load this file (${esc(err.code || err.message || "error")}).</div>`; }
  }
  if (f.type === "image") {
    try {
      const snap = await getDoc(doc(db, "blobs", id));
      const data = snap.exists() ? snap.data().data : null;
      if (data && $("fBody")) {
        $("fBody").innerHTML = `<img src="${esc(data)}" alt="${esc(f.title)}">`;
        const o = $("fOpen"); if (o) { o.hidden = false; o.onclick = e => { e.preventDefault(); const w = window.open(); if (w) { w.document.title = f.title; w.document.body.style.margin = "0"; const im = w.document.createElement("img"); im.src = data; im.style.maxWidth = "100%"; w.document.body.appendChild(im); } }; }
      }
    } catch (err) { say("Couldn't load the full picture (" + (err.code || "error") + ")."); }
  }
}


/* ---------- Patients: OP → IP tracker with the Conversion bot (lean ID mode) ---------- */
let pts = [], ptF = "all", ptQ = "", ptView = "list";
const PST = { booked: "OP booked", op: "OP done · IP decision pending", adm: "Admitted", dis: "Discharged · details pending", closed: "Closed · billed", nc: "Not converted", noshow: "No-show" };
const SRC = ["AIC OPD", "CME", "Field visit", "Direct / walk-in", "Other"];
const NCR = ["OP consultation only", "Treatment elsewhere", "Not fit / not indicated", "Patient declined", "Lost to follow-up", "Other"];
const todayIso = () => { const d = new Date(); return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, "0")}-${String(d.getDate()).padStart(2, "0")}`; };
const addDays = (d, n) => { const x = new Date(d + "T00:00:00"); x.setDate(x.getDate() + n); return `${x.getFullYear()}-${String(x.getMonth() + 1).padStart(2, "0")}-${String(x.getDate()).padStart(2, "0")}`; };
const fdt = d => d ? new Date(d + "T00:00:00").toLocaleDateString("en-GB", { day: "numeric", month: "short", year: "2-digit" }) : "";
const rs = n => n || n === 0 ? "₹" + Number(n).toLocaleString("en-IN") : "";
function stageOf(p) {
  if (p.nc) return "nc";
  if (p.noshow) return "noshow";
  const ips = p.ips || [];
  if (ips.length) { const l = ips[ips.length - 1]; if (!l.dod) return "adm"; if (!l.bill || !l.amt || !p.lead || !p.uhid) return "dis"; return "closed"; }
  return p.opDate ? "op" : "booked";
}
function dueOf(p, t) {
  const s = stageOf(p), snoozed = p.snooze && p.snooze > t, ips = p.ips || [], l = ips[ips.length - 1];
  if (s === "booked" && p.appt && p.appt < t) return { lv: 2.2, q: `OP was due ${fdt(p.appt)} – did the patient come?`, a: ["came", "noshow", "rebook"], date: p.appt };
  if (s === "booked" && p.appt === t) return { lv: 2.4, q: "OP today – mark when the patient comes", a: ["came"], date: p.appt };
  if (s === "op" && !snoozed) return { lv: 2, q: `OP done ${fdt(p.opDate)} – converted to IP?`, a: ["admit", "nc", "later"], date: p.opDate };
  if (s === "adm" && !snoozed && l.doa <= addDays(t, -3)) return { lv: 1.6, q: `Admitted since ${fdt(l.doa)} – discharged yet?`, a: ["disc", "later"], date: l.doa };
  if (s === "dis") { const miss = [!p.lead && "Salesforce Lead ID", !p.uhid && "UHID", !l.bill && "bill no.", !l.amt && "amount"].filter(Boolean); return { lv: 1.8, q: `Discharged – add ${miss.join(", ")}`, a: ["upd"], date: l.dod }; }
  return null;
}
window.__ptStage = stageOf;
window.__ptDue = () => { const t = todayIso(); return pts.map(p => { const d = dueOf(p, t); return d ? { ...d, p } : null; }).filter(Boolean).sort((a, b) => b.lv - a.lv); };
window.__ptFilter = f => { ptF = f || "all"; drawPts(); };

function ptsUI() {
  if ($("fbPts")) return;
  const nav = document.querySelector(".tabs");
  if (nav && !document.querySelector('[data-tabbtn="pts"]')) {
    const b = document.createElement("button"); b.setAttribute("role", "tab"); b.dataset.tabbtn = "pts"; b.innerHTML = `Patients<small id="tc-pts"></small>`; b.style.setProperty("--c", "var(--mag)");
    (document.querySelector('[data-tabbtn="files"]') || nav.lastChild).before(b);
  }
  const sec = document.createElement("section"); sec.className = "card"; sec.id = "fbPts"; sec.dataset.tab = "pts";
  sec.hidden = document.querySelector('[data-tabbtn="pts"]')?.getAttribute("aria-selected") !== "true";
  sec.innerHTML = `<div class="pth"><div><h2 style="margin:0">Patients · OP → IP tracker</h2><div class="hint" style="margin:.1rem 0 0">Every OP request is followed until the patient is admitted, discharged and billed. Store initials and the last 4 digits of the mobile only – full details stay in Salesforce / HIS.</div></div>
    <div style="display:flex;gap:.4rem;flex-wrap:wrap"><button class="chip add" id="ptAddB">+ Add OP request</button><button class="chip" id="ptCsv">Download register (CSV)</button></div></div>
    <div class="pst" id="ptStats"></div><div id="ptBot"></div>
    <div class="pf" id="ptF"></div>
    <div class="pf"><input id="ptQ" type="search" placeholder="Search initials, city, UHID, Lead ID, doctor…"><span style="flex:1"></span><button class="chip" data-pv="list" aria-pressed="true">Patients</button><button class="chip" data-pv="reg" aria-pressed="false">Register (OP + IP)</button></div>
    <div class="tw" id="ptT"></div>`;
  (document.querySelector('[data-tab="files"]') || document.querySelector(".note")).before(sec);
  const dlg = document.createElement("div"); dlg.id = "ptDlg"; dlg.hidden = true; document.body.appendChild(dlg);
  dlg.addEventListener("click", e => { if (e.target === dlg) dlg.hidden = true; });
  $("ptAddB").onclick = () => ptForm(null, {});
  $("ptQ").oninput = () => { ptQ = $("ptQ").value.trim().toLowerCase(); drawPts(); };
  $("ptCsv").onclick = ptCsv;
  sec.addEventListener("click", e => {
    const f = e.target.closest("[data-pf2]"); if (f) { ptF = f.dataset.pf2; drawPts(); return; }
    const v = e.target.closest("[data-pv]"); if (v) { ptView = v.dataset.pv; sec.querySelectorAll("[data-pv]").forEach(x => x.setAttribute("aria-pressed", String(x === v))); drawPts(); return; }
    const o = e.target.closest("[data-pto]"); if (o) { ptForm(pts.find(p => p.id === o.dataset.pto)); return; }
    const a = e.target.closest("[data-pta]"); if (a) ptQuick(a.dataset.pta, a.dataset.pid);
  });
  window.__ptAdd = pre => ptForm(null, pre || {});
  window.__ptOpen = id => { const p = pts.find(x => x.id === id); if (p) ptForm(p); };
  unsubs.push(onSnapshot(collection(db, "patients"), snap => {
    pts = snap.docs.map(d => ({ id: d.id, ...d.data() })).sort((a, b) => (b.sn || 0) - (a.sn || 0)); queueFeed();
    window.__pts = pts;
    const m = {}; pts.forEach(p => { if (p.evId) m[p.evId] = (m[p.evId] || 0) + 1; }); window.__ptByEv = m;
    drawPts(); window.__all && window.__all();
  }, err => { $("ptT").innerHTML = `<div class="empty2">Couldn't load patients (${esc(err.code || "error")}). If this says permission-denied, the Firestore rules need the patients section.</div>`; }));
}

function drawPts() {
  if (!$("fbPts")) return;
  const t = todayIso(), due = window.__ptDue(), tc = $("tc-pts"); if (tc) tc.textContent = due.length ? `${due.length} to follow up` : pts.length || "";
  const seen = pts.filter(p => p.opDate).length, cv = pts.filter(p => (p.ips || []).length).length;
  const rev = pts.reduce((s, p) => s + (+p.opAmt || 0) + (p.ips || []).reduce((u, i) => u + (+i.amt || 0), 0), 0);
  $("ptStats").innerHTML = [["var(--blue)", pts.length, "OP requests"], ["var(--gold)", seen, "Came for OP"], ["var(--ora)", cv, "Admitted (IP)"], ["var(--mag)", seen ? Math.round(cv / seen * 100) + "%" : "–", "OP → IP conversion"], ["#2e9e5b", rs(rev) || "₹0", "Billed (OP + IP)"], [due.length ? "var(--red)" : "#2e9e5b", due.length, "Follow-ups pending"]]
    .map(([c, v, l]) => `<div style="--sc:${c}"><b>${esc(v)}</b><span>${l}</span></div>`).join("");
  const AB = { came: ["y", "✓ Came for OP"], noshow: ["", "Didn't come"], rebook: ["", "New OP date"], admit: ["y", "Admitted"], nc: ["", "Not converted"], later: ["", "Ask in 2 days"], disc: ["p", "Add discharge"], upd: ["p", "Add details"] };
  $("ptBot").innerHTML = `<div class="cbot"><svg viewBox="-34 -46 68 84" width="64" height="80" aria-hidden="true">${window.gBot ? window.gBot(0, 0, "#e52592", 2) : ""}</svg><div><h3>Conversion bot</h3><div class="sub">${due.length ? `I keep asking until every patient is admitted, discharged and billed – or closed. ${due.length} need${due.length > 1 ? "" : "s"} an answer.` : "All patients are up to date. I'll ask again when an OP date passes or a step is missing."}</div>
    ${due.slice(0, 8).map(d => `<div class="fu"><div><b>#${d.p.sn} · ${esc(d.p.ini)}${d.p.age ? " (" + esc(d.p.age) + ")" : ""}</b> <small><span class="q">${esc(d.q)}</span> · ${esc(d.p.city || "")} · ref. ${esc(d.p.refBy || "—")} → ${esc(d.p.refTo || "—")}</small></div>
      <div class="bt">${d.a.map(k => `<button class="${AB[k][0]}" data-pta="${k}" data-pid="${esc(d.p.id)}">${AB[k][1]}</button>`).join("")}<button data-pto="${esc(d.p.id)}">Open</button></div></div>`).join("")}${due.length > 8 ? `<div class="sub" style="margin-top:.4rem">+ ${due.length - 8} more – use the Follow-up filter below.</div>` : ""}</div></div>`;
  const cnt = k => k === "all" ? pts.length : k === "due" ? due.length : pts.filter(p => stageOf(p) === k || (k === "adm" && stageOf(p) === "dis")).length;
  $("ptF").innerHTML = [["all", "All"], ["due", "Follow-up due"], ["booked", "OP booked"], ["op", "OP done"], ["adm", "Admitted"], ["closed", "Billed"], ["nc", "Not converted"], ["noshow", "No-show"]]
    .map(([k, l]) => `<button class="chip" data-pf2="${k}" aria-pressed="${k === ptF}">${l} · ${cnt(k)}</button>`).join("");
  const dueIds = new Set(due.map(d => d.p.id));
  let L = pts.filter(p => ptF === "all" || (ptF === "due" ? dueIds.has(p.id) : ptF === "adm" ? ["adm", "dis"].includes(stageOf(p)) : stageOf(p) === ptF));
  if (ptQ) L = L.filter(p => [p.ini, p.city, p.uhid, p.lead, p.refBy, p.refTo, p.mob4, p.src].join(" ").toLowerCase().includes(ptQ));
  const tot = p => (+p.opAmt || 0) + (p.ips || []).reduce((u, i) => u + (+i.amt || 0), 0);
  if (ptView === "list") {
    $("ptT").innerHTML = L.length ? `<table><thead><tr><th>S.No</th><th>Patient</th><th>Mobile</th><th>City</th><th>Referred by</th><th>Referred to</th><th>OP date</th><th>Source</th><th>Stage</th><th class="num">Billed</th><th></th></tr></thead><tbody>${L.map(p => `<tr><td>${p.sn}</td><td><b>${esc(p.ini)}</b>${p.age ? " · " + esc(p.age) : ""}</td><td>${p.mob4 ? "••••" + esc(p.mob4) : ""}</td><td>${esc(p.city || "")}</td><td>${esc(p.refBy || "")}</td><td>${esc(p.refTo || "")}</td><td>${fdt(p.opDate || p.appt)}</td><td>${esc(p.src || "")}</td><td><span class="sg ${stageOf(p)}">${PST[stageOf(p)]}</span>${(p.ips || []).length > 1 ? ` <span class="sg">${p.ips.length} admissions</span>` : ""}</td><td class="num">${rs(tot(p) || "")}</td><td><button class="chip" data-pto="${esc(p.id)}">Update</button></td></tr>`).join("")}</tbody></table>`
      : `<div class="empty2" style="padding:1rem">${pts.length ? "Nothing matches." : "No patients yet. Use + Add OP request, or 👥 Patients on an AIC OPD in the day plan."}</div>`;
  } else {
    const rows = []; let sum = 0;
    L.slice().sort((a, b) => (a.sn || 0) - (b.sn || 0)).forEach(p => {
      if (p.opDate) { rows.push(`<tr><td>${p.sn}</td><td>${esc(p.lead || "")}</td><td>${esc(p.ini)}</td><td>${p.mob4 ? "••••" + esc(p.mob4) : ""}</td><td>${esc(p.uhid || "")}</td><td>${fdt(p.opDate)} <span class="sg op">OP</span></td><td></td><td>${esc(p.refBy || "")}</td><td>${esc(p.refTo || "")}</td><td>${esc(p.opBill || "")}</td><td class="num">${rs(p.opAmt)}</td></tr>`); sum += +p.opAmt || 0; }
      (p.ips || []).forEach((i, k) => { rows.push(`<tr class="ip"><td>${p.sn}.${k + 1}</td><td>${esc(p.lead || "")}</td><td>${esc(p.ini)}</td><td>${p.mob4 ? "••••" + esc(p.mob4) : ""}</td><td>${esc(p.uhid || "")}</td><td>${fdt(i.doa)} <span class="sg adm">IP</span></td><td>${fdt(i.dod)}</td><td>${esc(p.refBy || "")}</td><td>${esc(p.refTo || "")}</td><td>${esc(i.bill || "")}</td><td class="num">${rs(i.amt)}</td></tr>`); sum += +i.amt || 0; });
    });
    $("ptT").innerHTML = rows.length ? `<table><thead><tr><th>S.No</th><th>Salesforce ID (Lead ID)</th><th>Patient</th><th>Mobile</th><th>UHID</th><th>D.O.A.</th><th>D.O.D.</th><th>Referred by</th><th>Referred to</th><th>Bill Number</th><th class="num">Amount</th></tr></thead><tbody>${rows.join("")}<tr class="tot"><td colspan="10">Total (OP + IP)</td><td class="num">${rs(sum)}</td></tr></tbody></table>`
      : `<div class="empty2" style="padding:1rem">The register fills in once patients come for OP or get admitted.</div>`;
  }
}

function ptCsv() {
  const q = x => `"${String(x ?? "").replace(/"/g, '""')}"`, out = [["S.No", "Visit", "Salesforce ID (Lead ID)", "Patient (initials)", "Age", "Mobile (last 4)", "City", "UHID", "D.O.A.", "D.O.D.", "Referred by", "Referred to", "Bill Number", "Amount", "Source", "Stage"]];
  pts.slice().sort((a, b) => (a.sn || 0) - (b.sn || 0)).forEach(p => {
    const base = [p.lead, p.ini, p.age, p.mob4, p.city, p.uhid];
    if (p.opDate) out.push([p.sn, "OP", ...base, p.opDate, "", p.refBy, p.refTo, p.opBill, p.opAmt, p.src, PST[stageOf(p)]]);
    (p.ips || []).forEach((i, k) => out.push([`${p.sn}.${k + 1}`, "IP", ...base, i.doa, i.dod, p.refBy, p.refTo, i.bill, i.amt, p.src, PST[stageOf(p)]]));
    if (!p.opDate && !(p.ips || []).length) out.push([p.sn, "OP request", ...base, p.appt, "", p.refBy, p.refTo, "", "", p.src, PST[stageOf(p)]]);
  });
  const a = document.createElement("a"); a.href = URL.createObjectURL(new Blob(["\ufeff" + out.map(r => r.map(q).join(",")).join("\r\n")], { type: "text/csv" }));
  a.download = "ACC-patient-register.csv"; document.body.appendChild(a); a.click(); a.remove();
}

async function ptSave(p, before) {
  p.upIso = new Date().toISOString(); p.upBy = lc(me.email);
  try {
    await setDoc(doc(db, "patients", p.id), JSON.parse(JSON.stringify(p)));
    const ch = before ? Object.keys({ ...p, ...before }).filter(k => !["upIso", "upBy", "at"].includes(k) && JSON.stringify(p[k] ?? "") !== JSON.stringify(before[k] ?? "")).join(", ") : "";
    log(before ? "pt-update" : "pt-add", "", null, { act: `#${p.sn} ${p.ini} – ${PST[stageOf(p)]}${ch ? " (changed: " + ch + ")" : ""}`, date: p.appt || "" });
    return true;
  } catch (err) { say("Couldn't save the patient (" + (err.code || "error") + ")."); return false; }
}
async function ptQuick(k, id) {
  const p0 = pts.find(x => x.id === id); if (!p0) return; const before = JSON.parse(JSON.stringify(p0)), p = JSON.parse(JSON.stringify(p0)), t = todayIso();
  if (k === "came") { p.opDate = p.appt && p.appt <= t ? p.appt : t; delete p.snooze; return ptForm(p, null, before, "op"); }
  if (k === "noshow") { p.noshow = true; if (await ptSave(p, before)) say("Marked as no-show. Use Open → New OP date if they rebook."); return; }
  if (k === "rebook") return ptForm(p, null, before, "appt");
  if (k === "admit") { p.ips = [...(p.ips || []), { doa: t, dod: "", bill: "", amt: "" }]; delete p.snooze; return ptForm(p, null, before, "ip"); }
  if (k === "nc") return ptForm(p, null, before, "nc");
  if (k === "later") { p.snooze = addDays(t, 2); if (await ptSave(p, before)) say("OK – I'll ask again in 2 days."); return; }
  return ptForm(p, null, before, k === "disc" ? "ip" : "ids");
}

function ptForm(p, pre, before, focus) {
  const isNew = !p; pre = pre || {};
  const P = p ? JSON.parse(JSON.stringify(p)) : { id: "p" + Date.now().toString(36) + Math.random().toString(36).slice(2, 5), sn: Math.max(0, ...pts.map(x => +x.sn || 0)) + 1, ini: "", age: "", mob4: "", city: pre.city || "", refBy: "", refTo: pre.refTo || "", appt: pre.appt || todayIso(), src: pre.src || "Direct / walk-in", evId: pre.evId || "", by: lc(me.email), atIso: new Date().toISOString(), ips: [] };
  before = before || (p ? JSON.parse(JSON.stringify(pts.find(x => x.id === p.id) || p)) : null);
  const ev = P.evId && window.__ev ? window.__ev(P.evId) : null, d = $("ptDlg"), ro = role === "viewer";
  const ipRow = (i, k) => `<div class="ipr" data-ipk="${k}"><label>D.O.A.<input type="date" data-ip="doa" value="${esc(i.doa || "")}"></label><label>D.O.D.<input type="date" data-ip="dod" value="${esc(i.dod || "")}"></label><label>Bill no.<input data-ip="bill" value="${esc(i.bill || "")}"></label><label>Amount (₹)<input type="number" min="0" data-ip="amt" value="${esc(i.amt ?? "")}"></label><button type="button" data-iprm="${k}" title="Remove this admission">✕</button></div>`;
  d.innerHTML = `<div class="pb"><h2>${isNew ? "Add OP request" : `Patient #${P.sn} · ${esc(P.ini)}`}</h2>
    <div class="hint">${isNew ? "" : `<span style="display:inline-block;font-size:.74rem;font-weight:700;border-radius:1rem;padding:.08rem .5rem;color:#fff;background:var(--mag)">${PST[stageOf(P)]}</span> `}${ev ? `Linked to ${esc(ev.act)} · ${fdt(ev.date)}` : ""}</div>
    <div class="pv">🔒 Lean mode: initials and the last 4 digits of the mobile only. Keep full names and numbers in Salesforce / HIS.</div>
    <h4>1 · OP request</h4><div class="g">
      <label>S.No<input value="${P.sn}" disabled></label>
      <label>Initials *<input id="pIni" maxlength="8" placeholder="e.g. R.K." value="${esc(P.ini)}"></label>
      <label>Age<input id="pAge" type="number" min="0" max="120" value="${esc(P.age)}"></label>
      <label>Mobile – last 4 digits<input id="pMob" inputmode="numeric" maxlength="4" placeholder="1234" value="${esc(P.mob4)}"></label>
      <label>City<input id="pCity" value="${esc(P.city)}"></label>
      <label>Referred by<input id="pRefBy" list="ptRefs" placeholder="Referring doctor" value="${esc(P.refBy)}"></label>
      <label>Referred to<input id="pRefTo" list="ptRefs2" value="${esc(P.refTo)}"></label>
      <label>OP appointment date *<input id="pAppt" type="date" value="${esc(P.appt)}"></label>
      <label>Source<select id="pSrc">${SRC.map(x => `<option${x === P.src ? " selected" : ""}>${x}</option>`).join("")}</select></label></div>
    <datalist id="ptRefs">${[...new Set(pts.map(x => x.refBy).filter(Boolean))].map(x => `<option value="${esc(x)}">`).join("")}</datalist>
    <datalist id="ptRefs2"><option value="Dr. R.G.S. Madhupriya">${[...new Set(pts.map(x => x.refTo).filter(Boolean))].map(x => `<option value="${esc(x)}">`).join("")}</datalist>
    <h4>2 · IDs</h4><div class="g"><label>Salesforce ID (Lead ID)<input id="pLead" value="${esc(P.lead || "")}"></label><label>UHID<input id="pUhid" value="${esc(P.uhid || "")}"></label></div>
    <h4>3 · OP visit</h4><div class="g"><label>OP date (came)<input id="pOpD" type="date" value="${esc(P.opDate || "")}"></label><label>OP bill no.<input id="pOpB" value="${esc(P.opBill || "")}"></label><label>OP amount (₹)<input id="pOpA" type="number" min="0" value="${esc(P.opAmt ?? "")}"></label></div>
    <h4>4 · Admissions (IP) – add one row per admission, including re-admissions</h4><div id="pIps">${(P.ips || []).map(ipRow).join("")}</div><button type="button" class="chip" id="pIpAdd">+ Add admission</button>
    <h4>5 · Outcome</h4><div class="g"><label class="ck"><input type="checkbox" id="pNs"${P.noshow ? " checked" : ""}> Did not come (no-show)</label><label>Not converted – reason<select id="pNc"><option value="">— still in process —</option>${NCR.map(x => `<option${x === P.nc ? " selected" : ""}>${x}</option>`).join("")}</select></label></div>
    <label style="margin-top:.5rem">Note<textarea id="pNote" rows="2" maxlength="300" placeholder="No clinical details – just follow-up notes">${esc(P.note || "")}</textarea></label>
    <div class="msg" id="pMsg"></div>
    <div class="acts3">${!isNew && !ro ? `<button class="chip" id="pDel">Delete</button>` : ""}<span style="flex:1"></span><button class="chip" id="pCan">Cancel</button>${ro ? "" : `<button class="chip add" id="pSave">Save</button>`}</div></div>`;
  d.hidden = false;
  const m = t => { $("pMsg").textContent = t; };
  const readIps = () => [...d.querySelectorAll(".ipr")].map(r => { const o = {}; r.querySelectorAll("[data-ip]").forEach(i => o[i.dataset.ip] = i.value.trim()); return o; });
  $("pIpAdd").onclick = () => { const cur = readIps(); cur.push({ doa: todayIso() }); $("pIps").innerHTML = cur.map(ipRow).join(""); };
  $("pIps").onclick = e => { const x = e.target.closest("[data-iprm]"); if (!x) return; const cur = readIps(); cur.splice(+x.dataset.iprm, 1); $("pIps").innerHTML = cur.map(ipRow).join(""); };
  $("pCan").onclick = () => { d.hidden = true; };
  const fx = { op: "pOpD", appt: "pAppt", ip: "pIps", nc: "pNc", ids: "pLead" }[focus] || "pIni";
  setTimeout(() => { const el = $(fx); el?.scrollIntoView({ block: "center" }); (el?.querySelector?.("input:last-of-type") || el)?.focus?.(); if (focus === "ip") { const rows = d.querySelectorAll(".ipr"); rows[rows.length - 1]?.querySelector('[data-ip="dod"]')?.focus(); } }, 30);
  if ($("pDel")) $("pDel").onclick = async () => { const b = $("pDel"); if (b.dataset.sure !== "1") { b.dataset.sure = "1"; b.textContent = "Click again to delete"; return; }
    try { await deleteDoc(doc(db, "patients", P.id)); log("pt-delete", "", { act: `#${P.sn} ${P.ini}` }, null); d.hidden = true; say("Patient removed."); } catch (err) { m("Couldn't delete (" + (err.code || "error") + ")."); } };
  if ($("pSave")) $("pSave").onclick = async () => {
    const ini = $("pIni").value.trim().toUpperCase(), mob = $("pMob").value.trim();
    if (!ini) return m("Please add the patient's initials.");
    if (!/^[A-Z][A-Z. ]{0,7}$/.test(ini) || /[A-Z]{4,}/.test(ini)) return m("Initials only please (e.g. R.K. or RK) – no full names.");
    if (mob && !/^\d{4}$/.test(mob)) return m("Mobile: type only the last 4 digits.");
    if (!$("pAppt").value) return m("Please add the OP appointment date.");
    const ips = readIps().filter(i => i.doa || i.dod || i.bill || i.amt);
    for (const i of ips) { if (!i.doa) return m("Each admission needs a D.O.A."); if (i.dod && i.dod < i.doa) return m("D.O.D. can't be before D.O.A."); }
    Object.assign(P, { ini, age: $("pAge").value.trim(), mob4: mob, city: $("pCity").value.trim(), refBy: $("pRefBy").value.trim(), refTo: $("pRefTo").value.trim(), appt: $("pAppt").value, src: $("pSrc").value,
      lead: $("pLead").value.trim(), uhid: $("pUhid").value.trim(), opDate: $("pOpD").value, opBill: $("pOpB").value.trim(), opAmt: $("pOpA").value.trim(), ips, noshow: $("pNs").checked, nc: $("pNc").value, note: $("pNote").value.trim() });
    if (before && P.appt !== before.appt && P.appt >= todayIso() && before.noshow) P.noshow = false;
    if (ips.length && !P.opDate) P.opDate = P.appt;
    $("pSave").disabled = true;
    if (await ptSave(P, isNew ? null : before)) { d.hidden = true; say(isNew ? `Patient #${P.sn} added. The Conversion bot will follow up.` : "Saved."); } else $("pSave").disabled = false;
  };
}


/* ---------- Mail bulletin: mails to/from/CC Dr. Madhupriya, date-wise ---------- */
let mails = [], mF = "all", mQ = "";
function mailUI() {
  if ($("fbMail")) return;
  const nav = document.querySelector(".tabs");
  if (nav && !document.querySelector('[data-tabbtn="mail"]')) {
    const b = document.createElement("button"); b.setAttribute("role", "tab"); b.dataset.tabbtn = "mail"; b.innerHTML = `Mail bulletin<small id="tc-mail"></small>`; b.style.setProperty("--c", "var(--teal)");
    (document.querySelector('[data-tabbtn="files"]') || nav.lastChild).before(b);
  }
  const sec = document.createElement("section"); sec.className = "card"; sec.id = "fbMail"; sec.dataset.tab = "mail";
  sec.hidden = document.querySelector('[data-tabbtn="mail"]')?.getAttribute("aria-selected") !== "true";
  sec.innerHTML = `<div class="mh"><div><h2 style="margin:0">Mail bulletin · Dr. Madhupriya</h2><div class="hint" style="margin:.1rem 0 0">Every mail sent, received or CC'd about Dr. Madhupriya, newest first, with a one-line status. Rows marked <span class="auto">AUTO</span> come from the mail bot.</div></div>
    <button class="chip add" id="mAdd">+ Add mail</button></div>
    <div id="mBot"></div><div class="mf" id="mF"></div><div class="mw" id="mT"><div class="empty2" style="padding:1rem">Loading…</div></div>`;
  (document.querySelector('[data-tab="files"]') || document.querySelector(".note")).before(sec);
  const dlg = document.createElement("div"); dlg.id = "mailDlg"; dlg.hidden = true; document.body.appendChild(dlg);
  dlg.addEventListener("click", e => { if (e.target === dlg) dlg.hidden = true; });
  $("mAdd").onclick = () => mailForm();
  sec.addEventListener("click", e => {
    const f = e.target.closest("[data-mf]"); if (f) { mF = f.dataset.mf; drawMail(); return; }
    const ev = e.target.closest("[data-mev]"); if (ev && window.__goDay) { window.__goDay(ev.dataset.mev); return; }
    const del = e.target.closest("[data-mdel]"); if (del) mailDel(del);
  });
  sec.addEventListener("input", e => { if (e.target.id === "mQ") { mQ = e.target.value.trim().toLowerCase(); drawMail(true); } });
  unsubs.push(onSnapshot(collection(db, "mailatt"), snap => { matt = snap.docs.map(d => ({ id: d.id, ...d.data() })); drawMail(true); if ($("logB")) drawLogs(); }, () => {}));
  unsubs.push(onSnapshot(collection(db, "bulletin"), snap => {
    mails = snap.docs.map(d => ({ id: d.id, ...d.data() })).sort((a, b) => String(b.at || "").localeCompare(String(a.at || "")));
    const m = {}; mails.forEach(x => { if (x.evDate) m[x.evDate] = (m[x.evDate] || 0) + 1; }); window.__mailByDate = m;
    drawMail(); if ($("logB")) drawLogs(); window.__all && window.__all();
  }, err => { $("mT").innerHTML = `<div class="empty2" style="padding:1rem">Couldn't load the bulletin (${esc(err.code || "error")}). If this says permission-denied, the Firestore rules need the bulletin section.</div>`; }));
}
const attList = m => String(m.att || "").split("|").map(x => x.trim()).filter(Boolean);
let matt = []; /* attachment copies the mail bot fetched from Outlook: {id, mailId, name, mime, size, chunks, big} */
const attMeta = (m, name) => matt.find(a => a.mailId === m.id && a.name === name);
const attIn = (m, name) => files.some(f => f.mailId === m.id && f.attName === name);
const attSaved = m => { const L = attList(m), named = L.filter(n => attIn(m, n)).length, old = files.filter(f => f.mailId === m.id && !f.attName).length; return Math.min(L.length, named + old); };
const kb = n => n > 1048576 ? (n / 1048576).toFixed(1) + " MB" : Math.max(1, Math.round(n / 1024)) + " KB";
const fIcon = n => /\.pdf$/i.test(n) ? "📕" : /\.(xlsx?|csv)$/i.test(n) ? "📊" : /\.(pptx?)$/i.test(n) ? "📽" : /\.(docx?)$/i.test(n) ? "📘" : /\.(png|jpe?g|gif|webp|heic)$/i.test(n) ? "🖼" : "📄";
const attPending = () => mails.filter(m => attList(m).length && !m.skip && attSaved(m) < attList(m).length);
window.__mailPend = () => attPending().map(m => ({ id: m.id, subject: m.subject || "", from: m.from || "", date: String(m.at || "").slice(0, 10), link: /^https:\/\//.test(m.link || "") ? m.link : "", att: attList(m), saved: attSaved(m) }));
function attCell(m) {
  const L = attList(m); if (!L.length) return "";
  const lk = /^https:\/\//.test(m.link || "") ? m.link : "", ed = role !== "viewer";
  const line = a => {
    const meta = attMeta(m, a);
    let act;
    if (attIn(m, a)) act = `<span class="ok">✓ In Files</span>`;
    else if (m.skip) act = `<span class="nn">Not needed</span>`;
    else if (meta && !meta.big) act = ed ? `<span class="mab"><button class="go" data-matt="${esc(meta.id)}">📁 Save to Files</button></span> <span class="nn">${kb(+meta.size || 0)}</span>` : "";
    else if (meta && meta.big) act = `<span class="nn">Too big to copy (${kb(+meta.size || 0)})</span>${ed ? ` <span class="mab">${lk ? `<a href="${esc(lk)}" target="_blank" rel="noopener">⬇ Open mail</a>` : ""}<button class="sk" data-msave="${esc(m.id)}" data-mname="${esc(a)}">Upload myself</button></span>` : ""}`;
    else act = `<span class="nn">⏳ Mail bot copies it at its next round</span>${ed ? ` <span class="mab"><button class="sk" data-msave="${esc(m.id)}" data-mname="${esc(a)}">Upload myself</button></span>` : ""}`;
    return `<div class="al"><span class="nm">${fIcon(a)} ${esc(a)}</span> ${act}</div>`;
  };
  const all = attSaved(m) >= L.length;
  const foot = all ? "" : m.skip ? `<div class="al"><span class="nn">Marked not needed · ${esc(String(m.skipBy || "").split("@")[0])}</span>${ed ? ` <span class="mab"><button class="sk" data-munskip="${esc(m.id)}">Undo</button></span>` : ""}</div>`
    : ed ? `<div class="al"><span class="mab"><button class="sk" data-mskip="${esc(m.id)}">Not needed</button></span></div>` : "";
  return `<div class="att">${L.map(line).join("")}${foot}</div>`;
}
function nextCheck() {
  const ist = new Date(Date.now() + 5.5 * 36e5); /* clock in India time */
  for (let d = 0; d < 8; d++) for (const [h, mi] of [[10, 47], [17, 47]]) {
    const c = new Date(Date.UTC(ist.getUTCFullYear(), ist.getUTCMonth(), ist.getUTCDate() + d, h, mi));
    const wd = c.getUTCDay(); if (wd === 0 || wd === 6 || c <= ist) continue;
    return (d === 0 ? "today" : d === 1 ? "tomorrow" : c.toLocaleDateString("en-GB", { weekday: "long", timeZone: "UTC" })) + " at " + (h === 10 ? "10:47 AM" : "5:47 PM");
  }
  return "";
}
function drawMailBot() {
  const box = $("mBot"); if (!box) return;
  const P = attPending(), wk = new Date(Date.now() - 7 * 864e5).toISOString(), recent = mails.filter(m => (m.at || "") >= wk), lastM = mails[0];
  window.__mailFacts = { pend: P.length, week: recent.length, total: mails.length, last: lastM ? { from: lastM.from || "", status: lastM.status || lastM.subject || "", date: String(lastM.at || "").slice(0, 10) } : null };
  const svg = `<div class="mdock" id="mDock"><div class="pbox2" title="India Post box">${window.redPostBox ? window.redPostBox(P.length) : ""}</div></div>`;
  let body;
  if (P.length) {
    body = `<p>I found <b>${P.length} mail${P.length > 1 ? "s" : ""} with attachments</b> that ${P.length > 1 ? "are" : "is"} not in <b>Files</b> yet. Please save ${P.length > 1 ? "them" : "it"} so all three of you have ${P.length > 1 ? "them" : "it"} in one place:</p>
      <ol class="msteps"><li>I bring a copy of each attachment from Outlook into the app at every mail round.</li><li>Tap <b>📁 Save to Files</b> – the file goes straight into <b>Files &amp; tickets</b>, no downloading needed.</li><li>The row turns <b style="color:#2e9e5b">✓ In Files</b>. Use <b>Not needed</b> for logos, signatures or duplicates.</li></ol>
      ${P.slice(0, 4).map(m => { const L = attList(m), lk = /^https:\/\//.test(m.link || "") ? m.link : ""; return `<div class="mpc"><div class="t"><b>${esc(m.subject || "(no subject)")}</b><small>${esc(m.from || "")} · ${esc(String(m.at || "").slice(0, 10))} · 📎 ${esc(L.join(", "))}${attSaved(m) ? ` · ${attSaved(m)} of ${L.length} saved` : ""}</small></div>${role !== "viewer" ? `<span class="mab">${lk ? `<a href="${esc(lk)}" target="_blank" rel="noopener">⬇ Open mail</a>` : ""}<button class="go" data-mattall="${esc(m.id)}">📁 Save to Files</button><button class="sk" data-mskip="${esc(m.id)}">Not needed</button></span>` : ""}</div>`; }).join("")}
      ${P.length > 4 ? `<div class="mnext">…and ${P.length - 4} more – look for 📎 in the table below.</div>` : ""}`;
  } else if (mails.length) {
    body = `<p>✓ All mail attachments are saved in Files. <b>${recent.length}</b> mail${recent.length === 1 ? "" : "s"} in the last 7 days${lastM ? `; latest from <b>${esc(lastM.from || "—")}</b>: ${esc(lastM.status || lastM.subject || "")}` : ""}.</p>`;
  } else {
    body = `<p>I read Hemakumar's Outlook and add every mail sent, received or CC'd about Dr. Madhupriya here – and I'll tell you when an attachment needs saving to Files.</p>`;
  }
  const nc = nextCheck();
  setTimeout(() => { mRoam.start(); mRoam.refresh(); }, 0);
  box.innerHTML = `<div class="mbot">${svg}<div class="mbb"><b>Mail bot</b>${body}${nc ? `<div class="mnext">🕑 Next Outlook check: ${esc(nc)} (weekdays 10:47 AM & 5:47 PM)</div>` : ""}</div></div>`;
}
/* the postman Mail bot rolls around the Mail bulletin tab: to each mail whose attachments are not in Files yet, then back to its dock */
const mRoam = (() => {
  let el = null, timer = null, turn = 0, busy = false, idle = 0;
  const sec = () => $("fbMail");
  const art = () => window.mBotCycle ? window.mBotCycle(attPending().length) : "";
  const wait = ms => new Promise(r => setTimeout(r, ms));
  function rel(node) { const a = sec().getBoundingClientRect(), b = node.getBoundingClientRect(); return { x: b.left - a.left, y: b.top - a.top, w: b.width, h: b.height }; }
  function place(x, y, anim) {
    const s = sec(); x = Math.max(0, Math.min(s.clientWidth - 168, x)); y = Math.max(0, y);
    if (!anim) el.style.transition = "none";
    el.classList.toggle("edgeR", x > s.clientWidth - 300); el.style.left = x + "px"; el.style.top = y + "px";
    if (!anim) { void el.offsetWidth; el.style.transition = ""; }
  }
  const SPEED = 55; /* pixels per second – an easy ATV pace */
  async function leg(x, y) {
    const cx = parseFloat(el.style.left) || 0, cy = parseFloat(el.style.top) || 0, d = Math.hypot(x - cx, y - cy);
    if (d < 2) return;
    const t = Math.min(9, Math.max(1.2, d / SPEED));
    if (Math.abs(x - cx) > 2) el.classList.toggle("goL", x < cx);
    el.style.transitionDuration = t + "s"; el.classList.add("walk"); try { el.querySelector("svg").unpauseAnimations(); } catch (e) {} place(x, y, true);
    await wait(t * 1000 + 120);
  }
  async function moveTo(x, y) {
    const s = sec(); x = Math.max(0, Math.min(s.clientWidth - 168, x)); y = Math.max(0, y);
    const cy = parseFloat(el.style.top) || 0;
    await leg(x, cy); await leg(x, y); el.classList.remove("walk"); try { el.querySelector("svg").pauseAnimations(); } catch (e) {}
  }
  function homeXY() { const d = $("mDock"); if (!d) return null; const p = rel(d); return { x: p.x + 112, y: p.y + 10 }; }
  async function home(now) { const p = homeXY(); if (!p) return; if (now) place(p.x, p.y, false); else await moveTo(p.x, p.y); }
  async function say(t, ms) { el.classList.remove("goL"); const b = el.querySelector(".bub"); b.textContent = t; b.classList.add("on"); el.classList.add("talk"); await wait(ms || 4200); b.classList.remove("on"); el.classList.remove("talk"); }
  function ensure() {
    const s = sec(); if (!s) return false;
    if (!el || !el.isConnected) {
      el = document.createElement("div"); el.id = "mRoam"; el.title = "Mail bot – tap to see the attachments to save";
      el.innerHTML = `<div class="bub"></div><svg viewBox="-84 -108 168 150" aria-hidden="true">${art()}</svg>`; try { el.querySelector("svg").pauseAnimations(); } catch (e) {}
      el.onclick = () => { const b = $("mBot"); if (b) b.scrollIntoView({ behavior: "smooth", block: "center" }); };
      s.appendChild(el); home(true);
    }
    return true;
  }
  const inView = node => { const sc = node.closest(".mw"); if (!sc) return true; const a = sc.getBoundingClientRect(), b = node.getBoundingClientRect(); return b.top >= a.top + 34 && b.bottom <= a.bottom - 4; };
  /* now and then a patrol bot walks into the Mail bulletin tab, asks the postman something, gets an answer from the mails and walks off */
  let visitN = 0, vk = 0;
  const VISITORS = [
    ["AIC chaser", "#1a73e8", 2, () => "Postman, any reply from the AIC team?", () => {
      const m = mails.find(x => /AIC/i.test([x.subject, x.status, x.from, x.to].join(" ")));
      return m ? `Latest on AIC (${String(m.at || "").slice(0, 10)}, ${m.from || "—"}): ${m.status || m.subject}` : "No AIC mail yet – I'm watching Outlook for it."; }],
    ["Planner bot", "#3180a2", 0, () => "Anything in the mails that changes the plan?", () => {
      const m = mails.find(x => x.evDate);
      return m ? `Yes – a mail about ${new Date(m.evDate + "T00:00:00").toLocaleDateString("en-GB", { day: "numeric", month: "short" })}: ${m.status || m.subject}. Check that day on the calendar.` : "Nothing date-related in the mails right now."; }],
    ["Alert bot", "#c5221f", 4, () => "Any attachments still not saved?", () => {
      const n = attPending().length; return n ? `${n} mail${n > 1 ? "s" : ""} still ${n > 1 ? "have" : "has"} files waiting – I'm riding round to remind everyone!` : "None – every attachment is in Files ✓"; }]
  ];
  async function visit() {
    const s = sec(), hp = homeXY(); if (!hp) return;
    await home();
    const [nm, col, idx, q, a] = VISITORS[vk++ % VISITORS.length];
    const v = document.createElement("div"); v.className = "mVis"; v.title = nm;
    v.innerHTML = `<div class="bub"></div><svg viewBox="-34 -46 68 84" aria-hidden="true">${window.gBot ? window.gBot(0, 0, col, idx) : ""}</svg><span class="vn" style="background:${col}">${esc(nm)}</span>`;
    s.appendChild(v);
    const y = hp.y + 150 - 96, x0 = s.clientWidth - 80, x1 = Math.min(s.clientWidth - 80, hp.x + 176);
    v.style.transition = "none"; v.style.left = x0 + "px"; v.style.top = y + "px"; void v.offsetWidth;
    const t = Math.min(8, Math.max(1.5, (x0 - x1) / 70)); v.style.transition = `left ${t}s linear`; v.classList.add("walk", "goL"); v.style.left = x1 + "px";
    await wait(t * 1000 + 150); v.classList.remove("walk");
    const vb = v.querySelector(".bub"); vb.textContent = q(); vb.classList.add("on"); await wait(3000); vb.classList.remove("on");
    await say(a(), 5200);
    vb.textContent = "Thanks, postman! 👍"; vb.classList.add("on"); await wait(1600); vb.classList.remove("on");
    v.classList.remove("goL"); v.classList.add("walk"); v.style.left = x0 + "px"; await wait(t * 1000 + 150);
    v.style.transition = "opacity .5s"; v.style.opacity = "0"; await wait(550); v.remove();
  }
  async function tick() {
    const s = sec(); if (busy || !s || s.hidden || s.offsetParent === null || document.hidden || !ensure()) return;
    let off = false; try { off = localStorage.getItem("acc-roam") === "off"; } catch (e) {}
    if (off) { if (!el.classList.contains("walk")) home(true); return; }
    busy = true;
    if (mails.length && ++visitN % 6 === 1) { try { await visit(); } finally { busy = false; } return; }
    try {
      const P = attPending();
      if (P.length) {
        idle = 0;
        const m = P[turn++ % P.length];
        const ids = matt.filter(a => a.mailId === m.id).map(a => a.id);
        const btns = [...s.querySelectorAll([`[data-mattall="${CSS.escape(m.id)}"]`, `[data-msave="${CSS.escape(m.id)}"]`, ...ids.map(x => `[data-matt="${CSS.escape(x)}"]`)].join(","))].filter(inView);
        const onScreen = b => { const q = b.getBoundingClientRect(); return q.top >= 90 && q.bottom <= innerHeight - 10; };
        const tb = btns.find(b => b.closest("#mT") && onScreen(b)) || btns.find(b => b.closest("#mBot") && onScreen(b)) || btns.find(onScreen) || btns.find(b => b.closest("#mBot"));
        if (tb) {
          const r = rel(tb), g = rel(tb.closest(".mab") || tb); if (g.x - 174 >= 0) await moveTo(g.x - 174, r.y + r.h - 146); else await moveTo(g.x, r.y - 152);
          tb.classList.add("mhl");
          const L = attList(m).slice(attSaved(m));
          await say(`📎 ${L.slice(0, 2).join(", ")}${L.length > 2 ? ` +${L.length - 2} more` : ""} from ${m.from || "this mail"} – I've brought it here. Tap 📁 Save to Files!`, 5600);
          tb.classList.remove("mhl");
        }
        if (turn % P.length === 0) { await home(); await say(P.length > 1 ? `That's ${P.length} mails with files waiting. I'll keep reminding you!` : "One mail with files waiting. I'll keep reminding you!", 3200); }
      } else if (++idle % 4 === 1) {
        const f = window.__mailFacts || {}, nc = nextCheck();
        const lines = mails.length ? ["✓ All attachments are saved in Files. Nice work!", `📬 ${f.week || 0} mail${f.week === 1 ? "" : "s"} about Dr. Madhupriya this week.`, nc ? `🕑 My next Outlook round is ${nc}.` : ""].filter(Boolean)
          : ["📮 No mails yet – I'll bring them in from Outlook."];
        const t = lines[turn++ % lines.length], f2 = $("mF");
        if (f2 && turn % 2 === 0) { const r = rel(f2); await moveTo(s.clientWidth - 190, r.y - 126); await say(t, 3600); await home(); }
        else { await home(); await say(t, 3600); }
      } else await home();
    } finally { busy = false; }
  }
  return {
    start() { if (!timer) timer = setInterval(tick, 2000); },
    refresh() { if (el && el.isConnected && !el.classList.contains("walk")) { const v = el.querySelector("svg"); v.innerHTML = art(); try { v.pauseAnimations(); } catch (e) {} } }
  };
})();
function drawMail(keepSearch) {
  if (!$("fbMail")) return;
  queueFeed();
  drawMailBot();
  const tc = $("tc-mail"), wk = new Date(Date.now() - 7 * 864e5).toISOString(); if (tc) tc.textContent = mails.filter(m => (m.at || "") >= wk).length || "";
  const n = k => mails.filter(m => k === "all" || m.dir === k).length;
  if (!keepSearch) $("mF").innerHTML = [["all", "All"], ["received", "Received"], ["sent", "Sent"]].map(([k, l]) => `<button class="chip" data-mf="${k}" aria-pressed="${k === mF}">${l} · ${n(k)}</button>`).join("") + `<input id="mQ" type="search" placeholder="Search subject, person, status…" value="${esc(mQ)}">`;
  let L = mails.filter(m => mF === "all" || m.dir === mF);
  if (mQ) L = L.filter(m => [m.subject, m.from, m.to, m.status].join(" ").toLowerCase().includes(mQ));
  let day = "", rows = "";
  L.forEach(m => {
    const d = new Date(m.at), dk = isNaN(d) ? String(m.at || "").slice(0, 10) : d.toLocaleDateString("en-GB", { weekday: "short", day: "numeric", month: "short", year: "numeric" });
    if (dk !== day) { day = dk; rows += `<tr class="dh"><td colspan="6">${esc(dk)}</td></tr>`; }
    const tm = isNaN(d) ? "" : d.toLocaleTimeString("en-GB", { hour: "2-digit", minute: "2-digit" });
    rows += `<tr><td style="white-space:nowrap">${esc(tm)}<br><span class="dir ${esc(m.dir)}">${m.dir === "sent" ? "↗ Sent" : "↙ Received"}</span>${m.src === "auto" ? '<br><span class="auto">AUTO</span>' : ""}</td>
      <td><b>${esc(m.from || "")}</b><div class="who2">to ${esc(m.to || "—")}</div></td><td>${esc(m.subject || "")}${attCell(m)}</td><td class="mst">${esc(m.status || "")}</td>
      <td>${m.evDate ? `<button class="evl" data-mev="${esc(m.evDate)}">${esc(new Date(m.evDate + "T00:00:00").toLocaleDateString("en-GB", { day: "numeric", month: "short" }))}</button>` : ""}</td>
      <td style="white-space:nowrap">${/^https:\/\//.test(m.link || "") ? `<a class="lk2" href="${esc(m.link)}" target="_blank" rel="noopener">Open ↗</a>` : ""}${role === "admin" ? ` <button class="chip" data-mdel="${esc(m.id)}" title="Remove row">✕</button>` : ""}</td></tr>`;
  });
  $("mT").innerHTML = rows ? `<table><thead><tr><th>Time</th><th>From → To / CC</th><th>Subject</th><th>Status</th><th>Activity</th><th></th></tr></thead><tbody>${rows}</tbody></table>`
    : `<div class="empty2" style="padding:1rem">${mails.length ? "Nothing matches." : "No mails yet. Use + Add mail, or switch on the mail bot to fill this automatically."}</div>`;
}
async function mailDel(b) {
  if (b.dataset.sure !== "1") { b.dataset.sure = "1"; b.textContent = "Sure?"; setTimeout(() => { if (b.isConnected) { b.dataset.sure = ""; b.textContent = "✕"; } }, 3000); return; }
  const m = mails.find(x => x.id === b.dataset.mdel);
  try { await deleteDoc(doc(db, "bulletin", b.dataset.mdel)); log("mail-delete", "", { act: m ? m.subject : "" }, null); } catch (err) { say("Couldn't remove (" + (err.code || "error") + ")."); }
}
document.addEventListener("click", async e => {
  const op = e.target.closest("[data-mopen]");
  if (op) { e.stopPropagation(); if (/^https:\/\//.test(op.dataset.mopen)) window.open(op.dataset.mopen, "_blank", "noopener"); return; }
  const one = e.target.closest("[data-matt]"), allB = e.target.closest("[data-mattall]");
  if ((one || allB) && me) {
    e.stopPropagation();
    let list;
    if (one) list = matt.filter(a => a.id === one.dataset.matt);
    else { const m = mails.find(x => x.id === allB.dataset.mattall); list = m ? attList(m).filter(n => !attIn(m, n)).map(n => attMeta(m, n)).filter(a => a && !a.big && !files.some(f => f.attId === a.id)) : []; if (!list.length && m) { const L = attList(m), a = L.find(n => !attIn(m, n)) || L[0] || ""; addFile({ kind: "mail", mailId: m.id, att: a, attName: a, title: (a.replace(/\.[^.]+$/, "") || m.subject || "Mail attachment").slice(0, 80), date: m.evDate || String(m.at || "").slice(0, 10) }); return; } }
    const b = one || allB; b.disabled = true;
    try {
      for (const a of list) {
        if (files.some(f => f.attId === a.id)) continue;
        const m = mails.find(x => x.id === a.mailId) || {}, id = "f" + Date.now().toString(36) + Math.random().toString(36).slice(2, 6);
        await setDoc(doc(db, "files", id), { title: String(a.name).slice(0, 120), kind: "mail", type: "mailatt", attId: a.id, attName: a.name, mailId: a.mailId, mime: a.mime || "", size: +a.size || 0,
          date: m.evDate || String(m.at || "").slice(0, 10), by: lc(me.email), at: serverTimestamp(), atIso: new Date().toISOString() });
        log("file-add", "", null, { act: a.name + " (from mail)", date: m.evDate || "" });
      }
      say(list.length > 1 ? `${list.length} files saved to Files.` : "Saved to Files.");
    } catch (err) { b.disabled = false; say("Couldn't save (" + (err.code || "error") + ")."); }
    return;
  }
  const sv = e.target.closest("[data-msave]");
  if (sv) { e.stopPropagation(); const m = mails.find(x => x.id === sv.dataset.msave); if (!m) return; const L = attList(m), a = sv.dataset.mname || L.find(n => !attIn(m, n)) || L[0] || "";
    addFile({ kind: "mail", mailId: m.id, att: a, attName: a, title: (a.replace(/\.[^.]+$/, "") || m.subject || "Mail attachment").slice(0, 80), date: m.evDate || String(m.at || "").slice(0, 10) }); return; }
  const sk = e.target.closest("[data-mskip],[data-munskip]");
  if (sk && me) { e.stopPropagation(); const id = sk.dataset.mskip || sk.dataset.munskip, on = !!sk.dataset.mskip;
    try { await updateDoc(doc(db, "bulletin", id), { skip: on, skipBy: on ? lc(me.email) : "" }); say(on ? "Marked as not needed." : "Back on the list."); const mm = mails.find(x => x.id === id); log(on ? "mail-skip" : "mail-unskip", "", null, { act: (mm && mm.subject) || "Mail attachment", date: (mm && mm.evDate) || "" }); }
    catch (err) { say("Couldn't update (" + (err.code || "error") + "). The Firestore rules may need the new bulletin section."); } }
});
function mailForm() {
  const d = $("mailDlg"), now = new Date(Date.now() - new Date().getTimezoneOffset() * 6e4).toISOString().slice(0, 16);
  d.innerHTML = `<div class="pb"><h2 style="margin:0 0 .5rem">Add a mail to the bulletin</h2>
    <div class="g"><label>Date &amp; time<input type="datetime-local" id="mAt" value="${now}"></label><label>Direction<select id="mDir"><option value="received">↙ Received</option><option value="sent">↗ Sent</option></select></label></div>
    <div class="g"><label>From<input id="mFrom" placeholder="e.g. Sreenivasulu T"></label><label>To / CC<input id="mTo" placeholder="e.g. Balaji S, Dr. Madhupriya"></label></div>
    <label>Subject<input id="mSub" maxlength="200"></label>
    <label>Status (one line)<input id="mSt" maxlength="200" placeholder="e.g. AIC team acknowledged – confirming 23/24 Jan"></label>
    <div class="g"><label>Linked activity date (optional)<input type="date" id="mEv"></label><label>Outlook link (optional)<input id="mLk" placeholder="https://outlook.office365.com/…"></label></div>
    <div class="msg" id="mMsg" style="color:var(--red);font-size:.85rem;min-height:1.1rem"></div>
    <div class="acts3"><button class="chip" id="mCan">Cancel</button><button class="chip add" id="mSave">Save</button></div></div>`;
  d.hidden = false;
  $("mCan").onclick = () => { d.hidden = true; };
  $("mSave").onclick = async () => {
    const sub = $("mSub").value.trim(), lk = $("mLk").value.trim();
    if (!sub) return ($("mMsg").textContent = "Please add the subject.");
    if (lk && !/^https:\/\//.test(lk)) return ($("mMsg").textContent = "The link must start with https://");
    const row = { at: new Date($("mAt").value || Date.now()).toISOString(), dir: $("mDir").value, from: $("mFrom").value.trim(), to: $("mTo").value.trim(), subject: sub, status: $("mSt").value.trim(), evDate: $("mEv").value, link: lk, src: "manual", by: lc(me.email) };
    $("mSave").disabled = true;
    try { await setDoc(doc(db, "bulletin", "m" + Date.now().toString(36)), row); log("mail-add", "", null, { act: sub, date: row.evDate }); d.hidden = true; say("Added to the mail bulletin."); }
    catch (err) { $("mSave").disabled = false; $("mMsg").textContent = "Couldn't save (" + (err.code || "error") + ")."; }
  };
}


/* ---------- Team chat: only Hemakumar, Deepan and Dr. Madhupriya ---------- */
const CHAT_NAMES = { "hemakumar_dh@apollohospitals.com": ["Hemakumar D", "#0b7f95"], "deepankumar_r@apollohospitals.com": ["Deepan Kumar R", "#e2711d"], "drmadhupriya_rgs@apollohospitals.com": ["Dr. Madhupriya", "#c2479f"] };
let chats = [], chatOpen = false, chatFirst = true;
const chatKey = () => "acc-chat-seen-" + (me ? lc(me.email) : "");
function chatUI() {
  if ($("chatFab")) return;
  const fab = document.createElement("button"); fab.id = "chatFab"; fab.title = "Team chat"; fab.setAttribute("aria-label", "Open team chat");
  fab.innerHTML = `💬<span class="bd" hidden></span>`; document.body.appendChild(fab);
  const box = document.createElement("div"); box.id = "chatBox"; box.hidden = true; box.setAttribute("role", "dialog"); box.setAttribute("aria-label", "Team chat");
  box.innerHTML = `<div class="ch"><span style="font-size:1.5rem">💬</span><div><b>Team chat</b><small>Hemakumar · Deepan · Dr. Madhupriya – only you three</small></div><button id="chatX" aria-label="Close chat">✕</button></div>
    <div class="cm" id="chatM"><div class="emp">Loading…</div></div>
    <div class="ci"><button class="att" id="chatA" title="Attach a photo" aria-label="Attach a photo">📎</button><input type="file" id="chatF" accept="image/*" hidden><textarea id="chatT" rows="1" maxlength="1500" placeholder="Type a message or paste a OneDrive link…"></textarea><button class="snd" id="chatS" aria-label="Send">➤</button></div>
    <div class="lbx" id="chatL" hidden><div class="lbi" id="chatLI"></div><button id="chatLX" aria-label="Close">✕</button></div>`;
  document.body.appendChild(box);
  const open = v => { chatOpen = v; box.hidden = !v; fab.hidden = v; if (v) { markSeen(); drawChat(true); setTimeout(() => $("chatT").focus(), 50); } };
  fab.onclick = () => open(true); $("chatX").onclick = () => open(false);
  if (role === "viewer") { $("chatT").disabled = true; $("chatT").placeholder = "View only"; $("chatS").disabled = true; }
  const send = async () => {
    const t = $("chatT").value.trim(); if (!t) return;
    $("chatS").disabled = true;
    try {
      await setDoc(doc(db, "chat", "c" + Date.now().toString(36) + Math.random().toString(36).slice(2, 5)), { by: lc(me.email), text: t, at: serverTimestamp(), atIso: new Date().toISOString() });
      $("chatT").value = ""; $("chatT").style.height = "";
    } catch (err) { say("Couldn't send (" + (err.code || "error") + "). If this says permission-denied, the Firestore rules need the chat section."); }
    $("chatS").disabled = false; $("chatT").focus();
  };
  $("chatS").onclick = send;
  $("chatA").onclick = () => $("chatF").click();
  $("chatF").onchange = async () => {
    const f = $("chatF").files[0]; $("chatF").value = ""; if (!f) return;
    if (!/^image\//.test(f.type)) return say("Only photos can be attached. For PDFs or Excel, paste a OneDrive link.");
    const cap = $("chatT").value.trim();
    $("chatA").disabled = $("chatS").disabled = true; say("Sending photo…");
    try {
      const img = await loadImg(f), full = shrink(img, 1800, 900000), thumb = shrink(img, 480, 70000);
      if (!full || !thumb) throw { code: "photo too large" };
      const id = "c" + Date.now().toString(36) + Math.random().toString(36).slice(2, 5);
      await setDoc(doc(db, "blobs", "chat_" + id), { data: full });
      await setDoc(doc(db, "chat", id), { by: lc(me.email), text: cap || "📷 Photo", cap: !!cap, thumb, blob: "chat_" + id, at: serverTimestamp(), atIso: new Date().toISOString() });
      $("chatT").value = ""; $("chatT").style.height = ""; say("Photo sent.");
    } catch (err) { say("Couldn't send the photo (" + (err.code || err.message || "error") + ")."); }
    $("chatA").disabled = $("chatS").disabled = false;
  };
  $("chatLX").onclick = () => { $("chatL").hidden = true; };
  $("chatL").onclick = e => { if (e.target.id === "chatL") $("chatL").hidden = true; };
  $("chatT").addEventListener("keydown", e => { if (e.key === "Enter" && !e.shiftKey) { e.preventDefault(); send(); } });
  $("chatT").addEventListener("input", e => { e.target.style.height = "auto"; e.target.style.height = Math.min(e.target.scrollHeight, 112) + "px"; });
  $("chatM").addEventListener("click", async e => {
    const im = e.target.closest("[data-cimg]");
    if (im) { const m = chats.find(x => x.id === im.dataset.cimg); if (!m) return; $("chatLI").innerHTML = `<img src="${esc(m.thumb)}" alt="">`; $("chatL").hidden = false;
      try { const s = await getDoc(doc(db, "blobs", m.blob)); if (s.exists() && !$("chatL").hidden) $("chatLI").innerHTML = `<img src="${esc(s.data().data)}" alt="Photo">`; } catch (err) {} return; }
    const d = e.target.closest("[data-cdel]"); if (!d) return;
    if (d.dataset.sure !== "1") { d.dataset.sure = "1"; d.textContent = "delete?"; setTimeout(() => { if (d.isConnected) { d.dataset.sure = ""; d.textContent = "✕"; } }, 3000); return; }
    try { const m = chats.find(x => x.id === d.dataset.cdel); await deleteDoc(doc(db, "chat", d.dataset.cdel)); if (m && m.blob) deleteDoc(doc(db, "blobs", m.blob)).catch(() => {}); } catch (err) { say("Couldn't delete (" + (err.code || "error") + ")."); }
  });
  unsubs.push(onSnapshot(query(collection(db, "chat"), orderBy("at", "desc"), limit(300)), snap => {
    const prev = new Set(chats.map(m => m.id));
    chats = snap.docs.map(d => ({ id: d.id, ...d.data() })).sort((a, b) => String(a.atIso || "").localeCompare(String(b.atIso || "")));
    const fresh = chats.filter(m => !prev.has(m.id) && m.by !== lc(me.email));
    if (!chatFirst && !chatOpen && fresh.length) { const m = fresh[fresh.length - 1]; say(`💬 ${(CHAT_NAMES[m.by] || [m.by.split("@")[0]])[0]}: ${String(m.text).slice(0, 80)}`); }
    chatFirst = false;
    if (chatOpen) markSeen();
    drawChat(chatOpen); badge();
  }, err => { $("chatM").innerHTML = `<div class="emp">Couldn't load the chat (${esc(err.code || "error")}). If this says permission-denied, the Firestore rules need the chat section.</div>`; }));
}
function linkify(t) {
  return esc(t).replace(/https:\/\/[^\s<]+/g, u => {
    const clean = u.replace(/&amp;/g, "&"), od = /sharepoint\.com|onedrive\.live\.com|1drv\.ms/i.test(clean);
    return od ? `<a class="odl" href="${u}" target="_blank" rel="noopener">📄 Open in OneDrive</a>` : `<a href="${u}" target="_blank" rel="noopener">${u.length > 48 ? u.slice(0, 45) + "…" : u}</a>`;
  });
}
function markSeen() { const last = chats.length ? chats[chats.length - 1].atIso : new Date().toISOString(); try { localStorage.setItem(chatKey(), last || ""); } catch (e) {} badge(); }
function badge() {
  let seen = ""; try { seen = localStorage.getItem(chatKey()) || ""; } catch (e) {}
  const n = chats.filter(m => m.by !== lc(me.email) && String(m.atIso || "") > seen).length, b = document.querySelector("#chatFab .bd");
  if (b) { b.hidden = !n; b.textContent = n > 99 ? "99+" : n; }
}
function drawChat(scroll) {
  const box = $("chatM"); if (!box) return;
  const atBottom = box.scrollHeight - box.scrollTop - box.clientHeight < 60;
  if (!chats.length) { box.innerHTML = `<div class="emp">No messages yet.<br>Say hello to the team 👋</div>`; return; }
  let day = "", h = "";
  chats.forEach(m => {
    const d = new Date(m.atIso || Date.now()), dk = d.toLocaleDateString("en-GB", { weekday: "short", day: "numeric", month: "short", year: "numeric" });
    if (dk !== day) { day = dk; h += `<div class="dy">${esc(dk)}</div>`; }
    const mine = m.by === lc(me.email), [nm, col] = CHAT_NAMES[m.by] || [String(m.by || "").split("@")[0], "#8b889a"];
    h += `<div class="mg${mine ? " me" : ""}" style="--uc:${col}">${mine ? "" : `<div class="nm">${esc(nm)}</div>`}${m.thumb ? `<button class="cimg" data-cimg="${esc(m.id)}" title="Tap to view full size"><img src="${esc(m.thumb)}" alt="Photo"></button>` : ""}${m.thumb && !m.cap ? "" : `<p>${linkify(m.text)}</p>`}<div class="tm">${d.toLocaleTimeString("en-GB", { hour: "2-digit", minute: "2-digit" })}${mine || role === "admin" ? `<button class="dl" data-cdel="${esc(m.id)}" title="Delete message">✕</button>` : ""}</div></div>`;
  });
  box.innerHTML = h;
  if (scroll || atBottom) box.scrollTop = box.scrollHeight;
}
