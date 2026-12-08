const { invoke } = window.__TAURI__.core;
const { listen } = window.__TAURI__.event;
const $ = (id) => document.getElementById(id);

const OS = { windows: "Windows", linux: "Linux", macos: "macOS" };
const ARCH = { x86_64: "x64", aarch64: "ARM64", arm64ec: "ARM64", x86: "x86" };

function el(tag, cls, text) {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text != null) e.textContent = text;
  return e;
}

let portalsDrawn = false;

async function refresh() {
  let d;
  try { d = await invoke("durum"); } catch { return; }
  $("ver").textContent = `Sürüm ${d.surum} · ${OS[d.os] || d.os} ${ARCH[d.mimari] || d.mimari}`;
  $("srv").textContent = `wss://localhost:${d.port} üzerinden portallara hizmet veriyor`;
  if (!portalsDrawn) {
    portalsDrawn = true;
    for (const p of d.portallar) {
      const b = el("button", "portal");
      b.append(el("span", null, p.ad), el("span", "arrow", "↗"));
      b.title = p.url;
      b.onclick = () => invoke("ac", { hedef: p.id });
      $("portals").append(b);
    }
  }
  const o = d.oturum;
  const names = $("names");
  names.replaceChildren();
  $("logout").hidden = o.durum !== "acik";
  if (o.durum === "acik") {
    $("sesdot").className = "dot";
    $("ses").className = "";
    $("ses").replaceChildren(el("div", null, `Açık · ${o.adlar.length} sertifika`), el("div", "muted small path", o.kaynak));
    for (const n of o.adlar) names.append(el("span", "chip", n));
  } else if (o.durum === "mesgul") {
    $("sesdot").className = "dot busy";
    $("ses").className = "";
    $("ses").textContent = "Kart şu an bir işlemde kullanılıyor…";
  } else {
    $("sesdot").className = "dot idle";
    $("ses").className = "muted";
    $("ses").textContent = "Açık oturum yok. Portalda kartla giriş yaptığınızda burada görünür.";
  }
}

function ask() {
  $("confirm").hidden = false;
  $("no").focus();
}

$("logs").onclick = () => invoke("ac", { hedef: "gunluk" });
$("logout").onclick = async () => { await invoke("oturumu_kapat"); setTimeout(refresh, 300); };
$("no").onclick = () => { $("confirm").hidden = true; };
$("yes").onclick = () => invoke("uygulamayi_kapat");
document.addEventListener("keydown", (e) => {
  if (e.key === "Escape") $("confirm").hidden = true;
});
listen("kapat-sor", ask);

// ---- updates
let busyUpdate = false;

function showUpdate(u) {
  $("upd").hidden = false;
  $("updtitle").textContent = `Yeni sürüm hazır: ${u.surum}`;
  $("updsub").textContent = u.kendisi
    ? `Kullandığınız sürüm ${u.mevcut}. Güncelleme indirilip kurulur, uygulama yeniden başlar.`
    : `Kullandığınız sürüm ${u.mevcut}. Bu kurulum paket yöneticisiyle güncellenir.`;
  $("updgo").textContent = u.kendisi ? "Güncelle" : "İndirme sayfası";
  const notes = (u.notlar || "").replace(/[#*`]/g, "").trim();
  $("updnotes").hidden = !notes;
  $("updnotes").textContent = notes;
}

function mb(n) { return (n / 1048576).toFixed(1); }

$("updgo").onclick = async () => {
  if (busyUpdate) return;
  busyUpdate = true;
  $("updgo").disabled = true;
  $("updbar").hidden = false;
  $("updfill").className = "bar-fill indeterminate";
  $("updsub").textContent = "İndiriliyor…";
  try {
    await invoke("guncelle");
  } catch (err) {
    $("updsub").textContent = String(err);
    $("updbar").hidden = true;
    $("updgo").disabled = false;
    busyUpdate = false;
  }
};

listen("guncelleme-var", (e) => { if (!busyUpdate) showUpdate(e.payload); });
listen("guncelleme-ilerleme", (e) => {
  const { indirilen, toplam } = e.payload;
  if (toplam) {
    $("updfill").className = "bar-fill";
    $("updfill").style.width = `${Math.min(100, (indirilen / toplam) * 100).toFixed(0)}%`;
    $("updsub").textContent = `İndiriliyor… ${mb(indirilen)} / ${mb(toplam)} MB`;
    if (indirilen >= toplam) $("updsub").textContent = "Kuruluyor, uygulama yeniden başlayacak…";
  } else {
    $("updsub").textContent = `İndiriliyor… ${mb(indirilen)} MB`;
  }
});

$("chk").onclick = async () => {
  $("chk").disabled = true;
  $("chkmsg").textContent = "Denetleniyor…";
  try {
    const u = await invoke("guncelleme_denetle");
    if (u) { showUpdate(u); $("chkmsg").textContent = ""; }
    else $("chkmsg").textContent = "En güncel sürümü kullanıyorsunuz.";
  } catch (err) {
    $("chkmsg").textContent = String(err);
  } finally {
    $("chk").disabled = false;
  }
};

refresh();
setInterval(refresh, 2000);
