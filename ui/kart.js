const { invoke } = window.__TAURI__.core;
const $ = (id) => document.getElementById(id);

const state = { drivers: [], choice: null, file: null, certs: [], selected: null, busy: false };

function el(tag, cls, text) {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text != null) e.textContent = text;
  return e;
}

function show(kind, text) {
  const m = $("msg");
  if (!text) { m.hidden = true; return; }
  m.hidden = false;
  m.className = `msg ${kind}`;
  m.textContent = text;
}

function isPfx() { return state.choice === "pfx"; }
function needsFile() { return state.choice === "pfx" || state.choice === "diger"; }

function sync() {
  $("filerow").hidden = !needsFile();
  $("file").textContent = state.file || "Dosya seçilmedi";
  $("pinlbl").textContent = isPfx() ? "PFX şifresi" : "Kart şifresi";
  const has = state.selected != null;
  $("go").disabled = state.busy;
  $("check").disabled = state.busy || !has;
  $("sign").disabled = state.busy || !has;
}

function option(value, title, sub, warn) {
  const l = el("label", "option");
  const r = el("input");
  r.type = "radio";
  r.name = "drv";
  r.value = value;
  r.onchange = () => { state.choice = value; state.file = null; sync(); if (!needsFile()) $("pin").focus(); };
  const t = el("div");
  t.append(el("div", "t", title));
  if (sub) t.append(el("div", "s", sub));
  if (warn) t.append(el("div", "warn", warn));
  l.append(r, t);
  return { l, r };
}

function drawCerts(list, fromSession) {
  state.certs = list;
  state.selected = list.length ? 0 : null;
  $("certbox").hidden = list.length === 0;
  $("certtitle").textContent = fromSession ? "Açık oturumdaki sertifikalar" : "Sertifika seçiniz";
  const box = $("certs");
  box.replaceChildren();
  list.forEach((c, i) => {
    const b = el("button", "cert");
    b.type = "button";
    b.setAttribute("role", "radio");
    b.setAttribute("aria-checked", String(i === state.selected));
    b.append(
      el("div", "name", c.cn),
      el("div", "meta", [c.kimlik, c.saglayici].filter(Boolean).join(" · ")),
      el("div", "meta", `Son geçerlilik ${c.bitis} · ${c.kullanim}`),
    );
    b.onclick = () => {
      state.selected = i;
      for (const x of box.children) x.setAttribute("aria-checked", String(x === b));
      show();
      sync();
    };
    b.ondblclick = sign;
    box.append(b);
  });
  sync();
}

async function busy(text, f) {
  state.busy = true;
  sync();
  show("info", text);
  try { return await f(); } finally { state.busy = false; sync(); }
}

async function login(e) {
  e.preventDefault();
  if (state.busy) return;
  const d = state.drivers.find((x) => x.yol === state.choice);
  if (d && d.uyari) return show("err", `Bu sürücü kullanılamaz: ${d.uyari}.`);
  const yol = d ? d.yol : state.file;
  if (!yol) return show("err", isPfx() ? "Lütfen PFX dosyasını seçiniz." : "Lütfen sürücü dosyasını seçiniz.");
  const pin = $("pin").value;
  if (!pin) { $("pin").focus(); return show("err", "Lütfen şifrenizi giriniz."); }
  $("pin").value = "";
  try {
    const list = await busy("Karta bağlanılıyor…", () =>
      invoke("kart_giris", { tip: isPfx() ? "PKCS12" : "PKCS11", yol, pin }));
    drawCerts(list, false);
    show();
    $("sign").focus();
  } catch (err) {
    show("err", String(err));
    $("pin").focus();
  }
}

async function check() {
  const c = state.certs[state.selected];
  if (!c) return;
  try {
    const [ok, text] = await busy("Sertifika doğrulanıyor…", () => invoke("gecerli_mi", { alias: c.alias }));
    show(ok ? "ok" : "err", text);
  } catch (err) { show("err", String(err)); }
}

async function sign() {
  const c = state.certs[state.selected];
  if (!c || state.busy) return;
  try {
    await busy("İmzalama başlatılıyor…", () => invoke("sertifika_sec", { alias: c.alias }));
  } catch (err) { show("err", String(err)); }
}

async function init() {
  const info = await invoke("kart_bilgi");
  $("reason").textContent = `${info.neden} için imzalama sertifikası gerekiyor`;
  state.drivers = info.suruculer;
  const box = $("drivers");
  let first = null;
  for (const d of info.suruculer) {
    const o = option(d.yol, d.etiket, d.aciklama, d.uyari);
    box.append(o.l);
    if (!first && !d.uyari) first = o;
  }
  box.append(option("diger", "Başka PKCS#11 sürücüsü", "Sürücü dosyasını kendiniz seçin").l);
  const pfx = option("pfx", "PFX / P12 dosyası", "Yazılım sertifikası (mali mühür yedeği vb.)");
  box.append(pfx.l);
  (first || pfx).r.checked = true;
  state.choice = (first || pfx).r.value;
  sync();
  $("pin").focus();
  try {
    const open = await invoke("oturum_sertifikalari");
    if (open && open.length && !state.certs.length) drawCerts(open, true);
  } catch { /* no session */ }
}

$("browse").onclick = async () => {
  try {
    const p = await invoke("dosya_sec", { pfx: isPfx() });
    if (p) { state.file = p; sync(); $("pin").focus(); }
  } catch (err) { show("err", String(err)); }
};
$("pinform").onsubmit = login;
$("check").onclick = check;
$("sign").onclick = sign;
$("cancel").onclick = () => invoke("kart_iptal");
document.addEventListener("keydown", (e) => { if (e.key === "Escape") invoke("kart_iptal"); });

init();
