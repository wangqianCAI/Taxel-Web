(() => {
  "use strict";
  const byId = id => document.getElementById(id);
  const form = byId("unlock"), password = byId("password"), submit = byId("submit");
  const config = JSON.parse(document.querySelector('meta[name="taxel"]').content);
  const bytes = hex => Uint8Array.from(hex.match(/../g), s => parseInt(s, 16));
  const encode = text => new TextEncoder().encode(text);
  const lifetime = 30 * 86400000;
  const channel = "Taxel-Web-v1";
  let expires = 0, locked = false, timer;
  let remembered = false, pending = null, checking = null, navigating = false;

  // Only the small public entry page is checked. Weekly content stays encrypted.
  async function latestConfig() {
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 4000);
    try {
      const response = await fetch("index.html?check=" + Date.now(), {
        cache: "no-store", signal: controller.signal
      });
      if (!response.ok) return null;
      const doc = new DOMParser().parseFromString(await response.text(), "text/html");
      const next = JSON.parse(doc.querySelector('meta[name="taxel"]').content);
      if (/^[a-f0-9]{64}$/.test(next.bundle) && /^[a-f0-9]{16}$/.test(next.shell)) return next;
    } catch { /* Keep the current page usable until the network recovers. */ }
    finally { clearTimeout(timeout); }
    return null;
  }

  function navigateTo(next) {
    const url = new URL(location.href);
    const version = next.shell + "-" + next.bundle.slice(0, 16);
    // Avoid redirect loops while different CDN nodes are catching up.
    if (url.searchParams.get("v") === version || navigating) return false;
    url.searchParams.set("v", version);
    navigating = true;
    location.replace(url);
    return true;
  }

  function applyUpdate() {
    if (!pending || locked || document.hidden || document.querySelector("dialog[open]")) return;
    if (remembered) {
      if (!document.activeElement.matches("input,textarea")) navigateTo(pending);
    } else if (!byId("update-site")) {
      // A temporary session cannot survive navigation without asking for a password.
      const button = document.createElement("button");
      button.id = "update-site";
      button.textContent = "更新周报";
      button.onclick = () => navigateTo(pending);
      byId("lock-site").before(button);
    }
  }

  function checkUpdates() {
    if (locked || navigating || document.hidden || checking) return;
    checking = latestConfig().then(next => {
      if (!next || locked) return;
      if (next.bundle === config.bundle && next.shell === config.shell) return;
      pending = next;
      applyUpdate();
    }).finally(() => { checking = null; });
  }

  function status(message, error = false) {
    byId("notice").textContent = message;
    byId("notice").classList.toggle("error", error);
  }
  // Structured cloning keeps the non-extractable CryptoKey in this browser.
  async function savedKey(action, value) {
    const db = await new Promise((resolve, reject) => {
      const req = indexedDB.open(channel, 1);
      req.onupgradeneeded = () => req.result.createObjectStore("keys");
      req.onerror = () => reject(req.error);
      req.onsuccess = () => resolve(req.result);
    });
    try {
      return await new Promise((resolve, reject) => {
        const tx = db.transaction("keys", action === "get" ? "readonly" : "readwrite");
        const store = tx.objectStore("keys");
        const req = action === "put" ? store.put(value, "login") : store[action]("login");
        tx.oncomplete = () => resolve(req.result);
        tx.onabort = () => reject(tx.error);
      });
    } finally { db.close(); }
  }
  async function lock(broadcast = true) {
    if (locked) return;
    locked = true;
    document.body.replaceChildren();
    if (broadcast) {
      try { await savedKey("delete"); }
      catch { alert("无法清除登录记录，请在浏览器中清除此站点的数据。"); }
      try { localStorage.setItem(channel, String(Date.now())); } catch {}
    }
    location.reload();
  }
  function checkExpiry() {
    clearTimeout(timer);
    if (!expires || locked) return;
    if (Date.now() >= expires) return lock();
    timer = setTimeout(checkExpiry, Math.min(86400000, expires - Date.now()));
  }
  async function derive(value) {
    const raw = await hashwasm.argon2id({
      password: value, salt: bytes(config.salt), parallelism: 1, iterations: 3,
      memorySize: 32768, hashLength: 32, outputType: "binary"
    });
    try { return await crypto.subtle.importKey("raw", raw, "AES-GCM", false, ["decrypt"]); }
    finally { raw.fill(0); }
  }
  function decrypt(key, payload, label) {
    return crypto.subtle.decrypt({name: "AES-GCM", iv: payload.subarray(0, 12),
      additionalData: encode(label)}, key, payload.subarray(12));
  }
  async function reader(kek) {
    const raw = await decrypt(kek, bytes(config.wrapped), channel);
    const key = await crypto.subtle.importKey("raw", raw, "AES-GCM", false, ["decrypt"]);
    new Uint8Array(raw).fill(0);
    return async (id, signal) => {
      if (!/^[0-9a-f]{64}$/.test(id)) throw Error("Bad asset ID");
      const response = await fetch("data/" + id + ".bin", {signal});
      if (!response.ok) throw Error("Missing asset");
      return decrypt(key, new Uint8Array(await response.arrayBuffer()), id);
    };
  }

  function bindNotes(pub, read) {
    let active;
    pub.closePreview = () => {
      if (!active) return;
      active.abort();
      active = null;
    };
    pub.openPreview = (id, pages, name) => {
      active = new AbortController();
      const {signal} = active;
      const urls = [];
      const preview = byId("file-preview"), link = byId("file-export");
      const list = document.createElement("div");
      list.className = "pdf-pages";
      preview.replaceChildren(list);
      preview.scrollTop = 0;
      async function asset(file, type) {
        const plain = await read(file, signal);
        if (signal.aborted) throw Error("Closed");
        const url = URL.createObjectURL(new Blob([plain], {type}));
        urls.push(url);
        return url;
      }
      const observer = new IntersectionObserver(entries => {
        for (const {target, isIntersecting} of entries) {
          if (!isIntersecting) continue;
          observer.unobserve(target);
          asset(target.dataset.page, "image/jpeg").then(url => { target.src = url; })
            .catch(() => { target.alt += "加载失败，请重新打开笔记。"; });
        }
      }, {rootMargin: "600px"});
      signal.addEventListener("abort", () => {
        observer.disconnect();
        urls.forEach(url => URL.revokeObjectURL(url));
      });
      pages.forEach((page, i) => {
        const img = document.createElement("img");
        img.style.aspectRatio = "auto 210 / 297";
        img.alt = name + " · 第 " + (i + 1) + " 页";
        img.dataset.page = page;
        list.append(img);
        observer.observe(img);
      });
      asset(id, "application/pdf").then(url => {
        link.download = name;
        link.href = url;
        link.hidden = false;
      }).catch(() => {
        if (!signal.aborted) byId("attachment-status").textContent = "原文件下载失败，请重新打开笔记。";
      });
    };
    document.addEventListener("click", async event => {
      const a = event.target.closest("a[href]");
      if (!a || a.origin !== location.origin) return;
      const path = decodeURIComponent(a.pathname);
      const file = Object.keys(pub.originals).find(name => path.endsWith(name));
      if (!file) return;
      event.preventDefault();
      try {
        const download = document.createElement("a");
        download.href = URL.createObjectURL(new Blob([await read(pub.originals[file])], {type:"application/pdf"}));
        download.download = file.split("/").pop();
        download.click();
        setTimeout(() => URL.revokeObjectURL(download.href), 60000);
      } catch { alert("无法下载论文，请稍后重试。"); }
    });
  }

  async function showSite(read, data) {
    const css = document.createElement("style");
    css.textContent = data.css;
    document.head.append(css);
    document.title = "Taxel · VTLA 行业周报";
    document.body.innerHTML = data.html;
    window.taxelPublication = data.publication;
    bindNotes(data.publication, read);
    const exit = document.createElement("button");
    exit.type = "button";
    exit.id = "lock-site";
    exit.textContent = "退出登录";
    exit.onclick = () => lock();
    document.querySelector(".mast-inner").append(exit);
    const script = document.createElement("script");
    script.src = URL.createObjectURL(new Blob([data.js], {type: "text/javascript"}));
    script.onload = () => URL.revokeObjectURL(script.src);
    script.onerror = () => alert("周报加载失败，请刷新重试。");
    document.body.append(script);
    document.addEventListener("visibilitychange", () => {
      checkExpiry();
      checkUpdates();
    });
    window.addEventListener("pageshow", async event => {
      if (!event.persisted) return;
      checkExpiry();
      if (remembered) {
        try {
          if ((await savedKey("get"))?.expires !== expires) return lock(false);
        } catch { return lock(false); }
      }
      checkUpdates();
    });
    window.addEventListener("online", checkUpdates);
    setInterval(checkUpdates, 120000);
    document.addEventListener("close", applyUpdate, true);
    document.addEventListener("focusout", () => { if (pending) setTimeout(applyUpdate, 0); });
    checkExpiry();
  }

  async function unlock(saved) {
    submit.disabled = true;
    status("正在解锁…");
    try {
      const kek = saved ? saved.key : await derive(password.value.trim());
      let read;
      try { read = await reader(kek); }
      catch {
        if (saved) await savedKey("delete");
        status(saved ? "登录已失效，请重新输入密码。" : "密码不正确，请重试。", true);
        password.select();
        return;
      }
      password.value = "";
      status("正在载入周报…");
      const data = JSON.parse(new TextDecoder().decode(await read(config.bundle)));
      if (locked) return;
      if (saved) {
        expires = saved.expires;
        remembered = true;
      }
      else if (byId("remember").checked) {
        expires = Date.now() + lifetime;
        try {
          await savedKey("put", {key: kek, expires});
          remembered = true;
        }
        catch { alert("浏览器无法记住登录状态，本次仍可阅读。"); }
      }
      if (!locked) await showSite(read, data);
    } catch {
      status("无法载入周报，请检查网络并刷新重试。", true);
    } finally { submit.disabled = false; }
  }
  byId("reveal").onclick = event => {
    const hidden = password.type === "password";
    password.type = hidden ? "text" : "password";
    event.target.textContent = hidden ? "隐藏" : "显示";
  };
  form.onsubmit = event => {
    event.preventDefault();
    if (!submit.disabled) unlock(null);
  };
  window.addEventListener("storage", e => {
    if (e.key === channel && !byId("gate")) lock(false);
  });
  (async () => {
    if (!window.crypto?.subtle || !window.hashwasm || !window.WebAssembly) {
      status("请使用支持加密的新版浏览器，通过 HTTPS 打开。", true);
      return;
    }
    // Resolve a cached entry before fetching a bundle that may have been retired.
    const latest = await latestConfig();
    if (latest) {
      if (latest.shell !== config.shell && navigateTo(latest)) return;
      config.bundle = latest.bundle;
    }
    try {
      const saved = await savedKey("get");
      if (saved && saved.expires > Date.now() && saved.expires <= Date.now() + lifetime) {
        return unlock(saved);
      }
      if (saved) await savedKey("delete");
    } catch { byId("remember").disabled = true; }
    status("仅在个人设备上勾选记住登录。");
    submit.disabled = false;
  })();
})();
