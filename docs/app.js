const MAGIC = [70, 65, 69, 49];

export async function decryptPayload(data, password) {
  const bytes = data instanceof Uint8Array ? data : new Uint8Array(data);
  if (bytes.length < 49 || MAGIC.some((value, index) => bytes[index] !== value)) {
    throw new Error("Invalid encrypted file");
  }
  const salt = bytes.slice(4, 20);
  const iv = bytes.slice(20, 32);
  const ciphertext = bytes.subarray(32);
  const material = await globalThis.crypto.subtle.importKey(
    "raw", new TextEncoder().encode(password), "PBKDF2", false, ["deriveKey"]
  );
  const key = await globalThis.crypto.subtle.deriveKey(
    { name: "PBKDF2", salt, iterations: 250000, hash: "SHA-256" },
    material,
    { name: "AES-GCM", length: 256 },
    false,
    ["decrypt"]
  );
  return globalThis.crypto.subtle.decrypt({ name: "AES-GCM", iv }, key, ciphertext);
}

async function sha256(data) {
  return [...new Uint8Array(await globalThis.crypto.subtle.digest("SHA-256", data))]
    .map(byte => byte.toString(16).padStart(2, "0")).join("");
}

async function downloadPayload(path, sizeBytes, onProgress) {
  if (!Number.isSafeInteger(sizeBytes) || sizeBytes < 1 || sizeBytes > 150_000_000) {
    throw Error("integrity_failed");
  }
  const expectedSize = sizeBytes + 48; // FAE1 header and AES-GCM tag.
  const controller = new AbortController();
  let idleTimer;
  const resetIdleTimer = () => {
    clearTimeout(idleTimer);
    idleTimer = setTimeout(() => controller.abort(), 30000);
  };
  resetIdleTimer();
  try {
    onProgress(0, expectedSize);
    const response = await fetch("./" + path, {cache:"no-store", signal:controller.signal});
    if (!response.ok || !response.body) throw Error("download_failed");
    const reader = response.body.getReader();
    const bytes = new Uint8Array(expectedSize);
    let received = 0;
    let lastUpdate = -Infinity;
    while (true) {
      const {done, value} = await reader.read();
      if (done) break;
      resetIdleTimer();
      if (received + value.length > expectedSize) throw Error("integrity_failed");
      bytes.set(value, received);
      received += value.length;
      const now = performance.now();
      if (now - lastUpdate >= 500 || received === expectedSize) {
        onProgress(received, expectedSize);
        lastUpdate = now;
      }
    }
    if (received !== expectedSize) throw Error("integrity_failed");
    return bytes;
  } finally {
    clearTimeout(idleTimer);
    controller.abort();
  }
}

// FAD2: copy matching blocks from the old file and insert changed bytes.
export async function applyDelta(baseData, patchData) {
  const base = new Uint8Array(baseData);
  const patch = new Uint8Array(patchData);
  if (patch.length < 88 || String.fromCharCode(...patch.subarray(0, 4)) !== "FAD2") throw Error("invalid_patch");
  const view = new DataView(patch.buffer, patch.byteOffset, patch.byteLength);
  const number = offset => {
    const value = Number(view.getBigUint64(offset, false));
    if (!Number.isSafeInteger(value)) throw Error("invalid_patch");
    return value;
  };
  const baseSize = number(4), newSize = number(12), count = view.getUint32(84, false);
  const hex = bytes => [...bytes].map(byte => byte.toString(16).padStart(2, "0")).join("");
  if (base.length !== baseSize || newSize > 150_000_000 || count > 100_000 ||
      await sha256(base) !== hex(patch.subarray(20, 52))) throw Error("invalid_patch");
  const result = new Uint8Array(newSize);
  let position = 88, written = 0;
  for (let index = 0; index < count; index++) {
    const kind = patch[position++];
    let data;
    if (kind === 0) {
      const offset = number(position), length = number(position + 8);position += 16;
      if (offset > baseSize || length > baseSize - offset) throw Error("invalid_patch");
      data = base.subarray(offset, offset + length);
    } else if (kind === 1) {
      const length = number(position);position += 8;
      if (length > patch.length - position) throw Error("invalid_patch");
      data = patch.subarray(position, position + length);position += length;
    } else throw Error("invalid_patch");
    if (data.length > newSize - written) throw Error("invalid_patch");
    result.set(data, written);written += data.length;
  }
  if (position !== patch.length || written !== newSize ||
      await sha256(result) !== hex(patch.subarray(52, 84))) throw Error("invalid_patch");
  return result.buffer;
}

if (typeof document !== "undefined") {
  const form=document.getElementById("download-form"),field=document.getElementById("access-key");
  const button=document.getElementById("download-button"),status=document.getElementById("status"),manual=document.getElementById("manual-download");
  const note=document.getElementById("platform-note");
  const previousFile=document.getElementById("previous-file"),previousRow=document.getElementById("previous-file-row");
  const accessRow=document.getElementById("access-key-row"),savedRow=document.getElementById("saved-key-row");
  const activation=document.getElementById("activate-updates"),activationNote=document.getElementById("activation-note");
  const keyStorage="fitness_download_access_key_v1";
  let savedKey="";
  try {savedKey=localStorage.getItem(keyStorage) || "";} catch (_) {}
  let currentUrl=null,prepared=null,busy=false,pcPatchAvailable=false,androidLinkSupported=false,manifestPromise=null;
  const loadManifest=()=>manifestPromise ||= (async () => {
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 15000);
    try {
      const response = await fetch("./downloads.json",{cache:"no-store",signal:controller.signal});
      if (!response.ok) throw Error("manifest_failed");
      return await response.json();
    } finally { clearTimeout(timeout); }
  })().catch(error=>{manifestPromise=null;throw error;});
  const showProgress = label => (received, total) => {
    const mb = bytes => (bytes / 1_000_000).toLocaleString("ru", {maximumFractionDigits:1});
    const percent = Math.floor(received * 100 / total);
    status.textContent = `${label}: ${percent}% (${mb(received)} из ${mb(total)} МБ)…`;
  };
  const selected=()=>form.querySelector('[name="platform"]:checked').value;
  const initial=new URL(location.href).searchParams.get("platform") || (/Android/i.test(navigator.userAgent)?"android":"pc");
  if(["android","pc"].includes(initial))form.querySelector('[name="platform"][value="'+initial+'"]').checked=true;
  const descriptions={android:"Android: APK устанавливается поверх прежней версии. Данные сохраняются.",pc:"ПК: один файл FitnessAgent-PC.html открывается в Chrome или Edge. Установка и архиватор не нужны. Картинки внутри, данные хранятся в браузере. Для переноса используйте резервную копию. При обновлении заменяйте файл в той же папке и открывайте тем же браузером."};
  function refreshKeyUi(){
    accessRow.hidden=Boolean(savedKey);savedRow.hidden=!savedKey;field.required=!savedKey;
    activation.hidden=activationNote.hidden=!savedKey || selected()!=="android" || !androidLinkSupported;
  }
  function reset(){
    if(busy)return;
    prepared=null;manual.hidden=true;document.getElementById("fallback-download").hidden=true;status.textContent="";note.textContent=descriptions[selected()];previousRow.hidden=selected()!=="pc" || !pcPatchAvailable;
    button.textContent=selected()==="android"?"Подготовить Android APK":"Подготовить версию для ПК";
    refreshKeyUi();
    if(currentUrl){URL.revokeObjectURL(currentUrl);currentUrl=null;}
  }
  document.getElementById("forget-key").addEventListener("click",()=>{
    try {localStorage.removeItem(keyStorage);} catch (_) {}
    savedKey="";field.value="";reset();field.focus();
  });
  activation.addEventListener("click",()=>{
    if (!savedKey) return;
    location.href="intent://activate/"+encodeURIComponent(savedKey)+"#Intent;scheme=fitnessagent;package=ru.fitnessagent.app;end";
  });
  form.querySelectorAll('[name="platform"]').forEach(r=>r.addEventListener("change",()=>{previousFile.value="";reset();}));
  previousFile.addEventListener("change",reset);reset();
  loadManifest().then(manifest=>{
    pcPatchAvailable=Boolean(manifest.pc?.patch);
    androidLinkSupported=Number(manifest.android?.versionCode)>=11;
    document.getElementById("release-version").textContent="Android "+(manifest.android?.versionName || "—")+" · ПК "+(manifest.pc?.versionName || "—");
    reset();
  }).catch(()=>{});
  manual.addEventListener("click",async event=>{
    if(!prepared)return;
    // A second explicit click keeps saving inside a browser user gesture.
    if(selected()==="pc" && typeof window.showSaveFilePicker==="function") {
      event.preventDefault();
      try {
        const handle=await window.showSaveFilePicker({suggestedName:prepared.fileName,types:[{description:"Фитнес-тренер для ПК",accept:{"text/html":[".html"]}}]});
        const writable=await handle.createWritable();await writable.write(prepared.blob);await writable.close();
        status.textContent="Файл сохранён. Откройте его в Chrome или Edge.";
      } catch(error){status.textContent=error.name==="AbortError"?"Сохранение отменено. Можно нажать Скачать ещё раз.":"Браузер не смог сохранить файл. Нажмите Запасная ссылка ниже.";document.getElementById("fallback-download").hidden=false;}
    }
  });
  form.addEventListener("submit",async event=>{
    event.preventDefault();const password=savedKey || field.value.trim();if(!password)return;
    busy=true;button.disabled=true;form.querySelectorAll('[name="platform"]').forEach(r=>r.disabled=true);
    manual.hidden=true;document.getElementById("fallback-download").hidden=true;prepared=null;
    status.textContent="Получаю сведения о версии…";
    try {
      if(!globalThis.crypto?.subtle)throw Error("secure_browser_required");
      const manifest=await loadManifest();const target=manifest[selected()];
      if(!target || !/^[A-Za-z0-9.-]+\.enc$/.test(target.url) || !/^[a-f0-9]{64}$/i.test(target.sha256))throw Error("invalid_manifest");
      let payload=null,compact=false;
      const patch=target.patch,oldFile=selected()==="pc"?previousFile.files[0]:null;
      if(oldFile && patch && /^[A-Za-z0-9.-]+\.enc$/.test(patch.url) && /^[a-f0-9]{64}$/i.test(patch.baseSha256) &&
          /^[a-f0-9]{64}$/i.test(patch.sha256) && patch.sizeBytes>0 && patch.sizeBytes<target.sizeBytes) {
        try {
          status.textContent="Проверяю прежний файл…";
          const base=await oldFile.arrayBuffer();
          if(await sha256(base)===patch.baseSha256.toLowerCase()) {
            const encrypted=await downloadPayload(patch.url,patch.sizeBytes,showProgress("Скачиваю компактное обновление"));
            status.textContent="Расшифровываю пакет изменений…";
            const delta=await decryptPayload(encrypted,password);
            if(delta.byteLength!==patch.sizeBytes || await sha256(delta)!==patch.sha256.toLowerCase())throw Error("invalid_patch");
            payload=await applyDelta(base,delta);compact=true;
          }
        } catch(error) {if(["OperationError","AbortError"].includes(error.name))throw error;payload=null;}
      }
      if(!payload) {
        const encrypted=await downloadPayload(target.url,target.sizeBytes,showProgress("Скачиваю версию "+target.versionName));
        status.textContent="Скачано. Расшифровываю файл…";
        payload=await decryptPayload(encrypted,password);
      }
      const hash=await sha256(payload);
      if(hash!==target.sha256.toLowerCase() || payload.byteLength!==target.sizeBytes)throw Error("integrity_failed");
      let remembered=false;
      try {localStorage.setItem(keyStorage,password);savedKey=password;remembered=true;} catch (_) {}
      if(currentUrl)URL.revokeObjectURL(currentUrl);
      const blob=new Blob([payload],{type:target.mime});currentUrl=URL.createObjectURL(blob);
      prepared={blob,fileName:target.fileName};manual.href=currentUrl;manual.download=target.fileName;
      manual.textContent=selected()==="android" ? "Скачать Android APK" : "Скачать файл для ПК";
      const fallback=document.getElementById("fallback-download");fallback.href=currentUrl;fallback.download=target.fileName;
      manual.hidden=false;field.value="";refreshKeyUi();status.textContent=(compact?"Компактное обновление готово. ":"Файл готов. ")+(remembered?"Ключ сохранён для следующих загрузок. ":"Браузер не разрешил сохранить ключ. ")+"Нажмите кнопку Скачать ниже.";
    } catch(error) {
      if(error.name==="OperationError" && savedKey){try{localStorage.removeItem(keyStorage);}catch(_){}savedKey="";refreshKeyUi();}
      status.textContent=error.name==="OperationError" ? "Ключ не подошёл или файл повреждён. Проверьте ключ и повторите."
        : error.name==="AbortError" ? "Сервер перестал отвечать. Проверьте подключение и повторите попытку."
        : error.message==="secure_browser_required" ? "Откройте эту страницу в актуальном Chrome или Edge по адресу https://pavliksergeev378-eng.github.io/fitness-agent-downloads/."
        : "Не удалось подготовить файл. Проверьте подключение и повторите.";
    } finally {busy=false;button.disabled=false;form.querySelectorAll('[name="platform"]').forEach(r=>r.disabled=false);}
  });
}
