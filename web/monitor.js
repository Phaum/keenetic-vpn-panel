const monitoringPathNames = { direct: "Напрямую", nfqws: "nfqws", vpn: "VPN", current: "Текущий путь" };
let monitorPending = false;

function setupRouteOrder() {
  const list = byId("route-order");
  if (!list) return;
  const input = form.elements.namedItem("monitoring.fallback_order");
  const names = {direct:"Напрямую", nfqws:"NFQWS", vpn:"VPN"};
  let drag;
  function sync(notify) {
    const keys = [...list.children].map((row, i) => {
      row.querySelector(".route-number").textContent = i + 1;
      row.querySelector("[data-step='-1']").disabled = i === 0;
      row.querySelector("[data-step='1']").disabled = i === list.children.length - 1;
      return row.dataset.path;
    });
    input.value = keys.join(",");
    if (notify) {
      input.dispatchEvent(new Event("change",{bubbles:true}));
      setText("route-order-status",keys.map(key=>names[key]).join(" → "));
    }
  }
  function render() {
    const order = input.value==="vpn-first" ? "direct,vpn,nfqws" : input.value;
    const keys = order.split(",");
    if (keys.length!==3 || new Set(keys).size!==3 || keys.some(k=>!Object.hasOwn(names,k))) keys.splice(0,keys.length,...Object.keys(names));
    list.innerHTML = keys.map(key=>`<li data-path="${key}">
      <span class="route-grip" aria-hidden="true">⠿</span><span class="route-number"></span>
      <strong>${names[key]}</strong>
      <button type="button" class="ghost small" data-step="-1" aria-label="${names[key]} вверх">↑</button>
      <button type="button" class="ghost small" data-step="1" aria-label="${names[key]} вниз">↓</button>
    </li>`).join("");
    sync(false);
  }
  list.addEventListener("click", event=>{
    const button=event.target.closest("[data-step]");
    if(!button || drag) return;
    const row=button.closest("li");
    if (button.dataset.step==="1") row.nextElementSibling.after(row);
    else row.previousElementSibling.before(row);
    sync(true);
    (button.disabled ? row.querySelector("button:enabled") : button).focus({preventScroll:true});
  });
  list.addEventListener("pointerdown",event=>{
    const row=event.target.closest("li");
    if(!row || event.target.closest("button") || event.button!==0 || !event.isPrimary) return;
    list.setPointerCapture(event.pointerId);
    drag={row,id:event.pointerId,start:event.clientY,top:row.getBoundingClientRect().top,original:[...list.children]};
    row.classList.add("moving");
  });
  list.addEventListener("pointermove",event=>{
    if(drag?.id!==event.pointerId)return;
    const {row,top,start}=drag;
    const y=top+event.clientY-start;
    const center=y+row.offsetHeight/2;
    for(const other of [...list.children]){
      if(other===row)continue;
      const rect=other.getBoundingClientRect();
      const before=!!(row.compareDocumentPosition(other)&Node.DOCUMENT_POSITION_FOLLOWING);
      if(before && center>rect.top+rect.height/2)other.after(row);
      if(!before && center<rect.top+rect.height/2){other.before(row);break;}
    }
    const bounds=list.getBoundingClientRect();
    row.style.transform="";
    const offset=Math.max(bounds.top,Math.min(y,bounds.bottom-row.offsetHeight))-row.getBoundingClientRect().top;
    row.style.transform="translateY("+offset+"px)";
  });
  function finish(event){
    if(drag?.id!==event.pointerId)return;
    const {row,original}=drag;
    drag=null;
    row.classList.remove("moving");
    row.style.transform="";
    if(event.type!=="pointerup")list.replaceChildren(...original);
    sync(event.type==="pointerup");
  }
  for(const name of ["pointerup","pointercancel","lostpointercapture"])list.addEventListener(name,finish);
  input.addEventListener("route-loaded",render);
  render();
}
setupRouteOrder();


// Measure the first ten rows, including wrapped content and any table header.
function limitMonitorList(box) {
  function resize() {
    if (!box.clientWidth) return;
    const rows = box.querySelector("tbody")?.rows ?? box.children;
    const next = rows[10];
    const height = next ? Math.round(next.getBoundingClientRect().top -
      box.getBoundingClientRect().top + box.scrollTop) + "px" : "";
    if (box.style.maxHeight !== height) box.style.maxHeight = height;
  }
  const sizes = new ResizeObserver(resize);
  function observeRows() {
    sizes.disconnect();
    sizes.observe(box);
    const head = box.querySelector("thead");
    if (head) sizes.observe(head);
    const rows = box.querySelector("tbody")?.rows ?? box.children;
    for (let i = 0; i < Math.min(rows.length, 10); i++) sizes.observe(rows[i]);
    resize();
  }
  new MutationObserver(observeRows).observe(box, {childList:true});
  observeRows();
}
document.querySelectorAll("#nf-results, #monitor-discovery, #service-editor").forEach(limitMonitorList);

function renderMonitoringResults(result, running) {
  const target = byId("monitor-results");
  if (!byId("monitor-status")) return;
  target?.setAttribute("aria-busy", String(Boolean(running || monitorPending)));
  setText("monitor-status", running || monitorPending ? "Проверяем ресурсы. Можно продолжать работу с панелью." : result ? `${result.message} · ${formatDateTime(result.checked_at)}` : "Добавьте сервисы или включите обнаружение доменов, затем запустите проверку.");
  if (!result) {
    target?.replaceChildren();
    return;
  }
  const reports = result.services || [];
  if (serviceEditor && currentConfig.monitoring?.auto_add &&
      reports.some(r => r.service.policy === "auto" &&
        !currentConfig.monitoring.services.some(s => s.url === r.service.urls[0]))) {
    syncAddedServices().catch(error => setText("monitor-status",error.message));
  }
  if (serviceEditor) {
    for (const report of reports) {
      const urls = report.service.urls;
      const host = serviceHost(urls[0]);
      if (urls.length === 1 && urls[0] === "https://" + host + "/" && !report.service.expected_text)
        rememberDomainCheck(host,report.checked_at,report.paths);
    }
    renderMonitoringDiscovery(result.discovery);
  }
  if (!target) return;
  target.innerHTML = reports.length ? `<table class="monitor-table" aria-labelledby="monitor-routes-title"><thead><tr><th scope="col">Сервис</th><th scope="col">Напрямую</th><th scope="col">nfqws</th><th scope="col">VPN</th><th scope="col">Маршрут / действие</th></tr></thead><tbody>${reports.map(report => {
    const cells = ["direct", "nfqws", "vpn"].map(path => {
      const check = report.paths.find(item => item.path === path || item.path === "current" && path === "direct");
      if (!check) return "<td>—</td>";
      const label = !check.available ? "Недоступна проверка" : check.success ? `Доступен · ${check.duration_ms} мс` : "Ошибка";
      return `<td><span class="monitor-${!check.available ? "unknown" : check.success ? "ok" : "error"}">${label}</span>${check.path === "current" ? "<small>Только текущий путь</small>" : ""}${check.error ? `<small>${escapeHtml(check.error)}</small>` : ""}</td>`;
    });
    return `<tr><th scope="row">${escapeHtml(report.service.name || report.service.urls[0])}<small>${escapeHtml(report.service.urls[0])}</small><small>${report.service.policy === "monitor" ? "Наблюдение" : escapeHtml(report.service.policy)} · ${formatDateTime(report.checked_at)}</small></th>${cells.join("")}<td>${escapeHtml(report.route.path ? monitoringPathNames[report.route.path] || report.route.path : "Не назначен")}${report.action ? `<small>${escapeHtml(report.action)}</small>` : ""}</td></tr>`;
  }).join("")}</tbody></table>` : '<p class="monitor-note">Нет ресурсов для проверки. Добавьте URL в список сервисов или откройте посещаемый сайт и обновите обнаруженные домены.</p>';
  if (result.routing?.success === false) target.insertAdjacentHTML("beforeend", `<p class="monitor-error">Ошибка маршрутизации: ${escapeHtml(result.routing.message || result.routing.stderr || "Ошибка применения правил")}</p>`);
}

let discoveryData = {items: []};
let domainView = "new";
const trialExclusionsKey = "kvpn.trial.excludedDomains";
const domainField = byId("domain-exclusions");
const normalizeHost = name => name.trim().toLowerCase().replace(/^\*\./, "").replace(/\.$/, "");
const domainNames = value => value.split(/[,\n]/).map(normalizeHost).filter(Boolean);
const restoredHosts = new Set();

function initDomainList(config) {
  if (config.trial) {
    try { domainField.value = localStorage.getItem(trialExclusionsKey) ?? domainField.value; }
    catch { /* The list remains usable until reload. */ }
    try {
      const key="kvpn.trial.serviceDraft";
      const pending=sessionStorage.getItem(key);
      if(pending){
        sessionStorage.removeItem(key);
        const {original,draft}=JSON.parse(pending);
        const old=[...serviceEditor.querySelectorAll(".resource-row")].find(row=>row.querySelector('[data-field="url"]').value===original);
        const row=appendEditorRow(serviceEditor,draft);
        if(old)old.replaceWith(row);
        requestAnimationFrame(()=>openService(row));
      }
    } catch { /* Drafts are optional in preview mode. */ }
  }
  setText("domain-hint", config.trial
    ? "Тестовый режим. Исключения хранятся в этом браузере. Изменения сервисов доступны для просмотра до перезагрузки страницы."
    : "Нажмите «Сохранить конфиг», чтобы применить изменения. Исключённые адреса пропускаются при автообнаружении. Журнал DNS сохраняется.");
  setText("domain-feedback", "");
  renderMonitoringDiscovery();
}

function serviceDomains() {
  const entries = [];
  for (const row of serviceEditor.querySelectorAll(".resource-row")) {
    const service = serviceFromRow(row);
    const hosts = new Set(domainNames(service.domains));
    for (const url of [service.url, ...service.check_urls.split(/\s+/)]) {
      const host = normalizeHost(serviceHost(url));
      if (host) hosts.add(host);
    }
    const name = service.name || service.url;
    const status = (row.dataset.autoAdded ? "Добавлен автоматически · " : "") + (service.monitor ? servicePolicies[service.policy] : "Проверка выключена");
    for (const domain of hosts) entries.push({domain, name, status, row});
  }
  return entries;
}

const domainChecks = new Map();
let checkingDomain = "";
const domainCheckErrors = new Map();

function rememberDomainCheck(domain, at, paths) {
  const key = normalizeHost(domain);
  const time = Date.parse(at);
  if (!key || !Number.isFinite(time) || !paths?.length ||
      (domainChecks.get(key)?.time ?? 0) >= time) return;
  domainChecks.set(key, {time, at, paths});
}

function domainAdvice(paths) {
  const get = path => paths.find(p => p.path === path && p.available);
  const direct = get("direct");
  const alternatives = ["nfqws","vpn"].filter(key => get(key)?.success).map(key => key.toUpperCase());
  if (direct?.success) return ["Доступен напрямую", "Добавлять необязательно", "monitor-ok"];
  if (!direct) return [get("current")?.success ? "Доступен текущим путём" : "Нет прямого замера",
    alternatives.length ? "Доступен через " + alternatives.join(" и ") : "Проверьте прямой путь", "monitor-unknown"];
  const code = direct.status_codes?.at(-1);
  const reason = code >= 400 ? "HTTP " + code : /certificate|x509|tls/i.test(direct.error) ? "Ошибка TLS" :
    /lookup|no such host/i.test(direct.error) ? "Ошибка DNS" :
    /timeout|deadline/i.test(direct.error) ? "Таймаут" : "Ошибка запроса";
  if (alternatives.length) return ["Доступен через " + alternatives.join(" и "),
    "Напрямую — " + reason + ". Можно добавить для наблюдения", "domain-warning"];
  if (code >= 400 || /redirect|редирект|certificate|x509/i.test(direct.error)) {
    return [reason, "Уточните URL перед добавлением", "domain-warning"];
  }
  return [reason + " напрямую", "Повторите проверку позже", "domain-warning"];
}

function domainStatus(domain) {
  const box = document.createElement("span");
  box.className = "domain-check";
  const report = domainChecks.get(domain);
  const error = domainCheckErrors.get(domain);
  const [label, advice, tone] = checkingDomain === domain ? ["Проверяем…", "", "monitor-unknown"] :
    error ? ["Проверка не завершена", error, "domain-warning"] :
    report ? domainAdvice(report.paths) : ["Не проверен", "", "monitor-unknown"];
  const state = document.createElement("strong");
  state.className = tone;
  state.textContent = label;
  box.append(state);
  if (advice || report && checkingDomain !== domain) {
    const details = document.createElement("small");
    details.textContent = [advice, report && !error && checkingDomain !== domain ? formatDateTime(report.at) : ""].filter(Boolean).join(" · ");
    box.append(details);
  }
  return box;
}

async function checkDiscoveredDomain(domain) {
  if (checkingDomain) return;
  checkingDomain = domain;
  domainCheckErrors.delete(domain);
  renderMonitoringDiscovery();
  try {
    const job = await fetchJson("/api/actions/check", {method:"POST", headers:{"Content-Type":"application/json"},
      body:JSON.stringify({url:"https://"+domain+"/",path:"all",attempts:1})});
    for (let i=0;i<130;i++) {
      await new Promise(resolve=>setTimeout(resolve,1000));
      const result = await fetchJson("/api/actions/check", {cache:"no-store"});
      if (!result || result.id !== job.id) throw new Error("Запущена другая проверка. Повторите попытку.");
      if (result.running) continue;
      rememberDomainCheck(domain,result.checked_at,result.paths);
      return;
    }
    throw new Error("Превышено время ожидания.");
  } catch (error) {
    domainCheckErrors.set(domain,error.message);
  } finally {
    checkingDomain = "";
    renderMonitoringDiscovery();
  }
}

function renderMonitoringDiscovery(data) {
  const target = byId("monitor-discovery");
  if (!target || !serviceEditor) return;
  if (data) discoveryData = data;
  const added = serviceDomains();
  const excluded = new Set(domainNames(domainField.value));
  const recent = new Map((discoveryData.items || []).map(item => [item.domain, item]));
  for (const domain of restoredHosts) if (!recent.has(domain)) recent.set(domain, {domain});
  const groups = {
    new: [...recent.values()].filter(item => !excluded.has(item.domain) &&
      !added.some(s => s.domain === item.domain || item.domain.endsWith("." + s.domain))),
    added,
    excluded: [...excluded].map(domain => ({domain}))
  };
  const labels = {new:"Новые", added:"Добавленные", excluded:"Исключённые"};
  for (const button of document.querySelectorAll("[data-domains]")) {
    const key = button.dataset.domains;
    button.textContent = labels[key] + " · " + groups[key].length;
    button.setAttribute("aria-pressed", String(key === domainView));
  }
  const query = byId("domain-search").value.trim().toLowerCase();
  const items = groups[domainView].filter(item => [item.domain, item.name || ""].some(v => v.toLowerCase().includes(query)));
  const empty = {new: discoveryData.available === false ? discoveryData.message : discoveryData.enabled === false ? "Обнаружение выключено." : "Новых доменов нет. Обновите список.", added:"Сервисов с доменами пока нет.", excluded:"Исключённых доменов нет."};
  target.replaceChildren();
  if (!items.length) target.textContent = query ? "Совпадений нет." : empty[domainView];
  for (const item of items) {
    const row = document.createElement("div");
    row.className = "monitor-domain";
    const title = document.createElement("span");
    title.textContent = item.domain;
    const detail = document.createElement("small");
    if (item.row) detail.textContent = item.name + " · " + item.status;
    else if (item.last_seen) detail.textContent = "DNS-запросов: " + item.queries + " · " + formatDateTime(item.last_seen);
    if (detail.textContent) title.append(detail);
    const actions = document.createElement("div");
    actions.className = "domain-actions";
    function action(label, run) {
      const button = document.createElement("button");
      button.type = "button";
      button.className = "ghost small";
      button.textContent = label;
      button.addEventListener("click", run);
      actions.append(button);
      return button;
    }
    if (item.row) {
      action("Открыть", () => openService(item.row));
      action("Удалить", () => removeMonitoredService(item.row));
      action("Исключить", () => removeMonitoredService(item.row, item.domain));
    } else if (domainView === "excluded") action("Вернуть", () => excludeHost(item.domain, false));
    else {
      action(checkingDomain === item.domain ? "Проверяем…" : "Проверить", () => checkDiscoveredDomain(item.domain)).disabled = !!checkingDomain;
      action("В мониторинг", () => {
        const service = appendEditorRow(serviceEditor, {name:item.domain, url:"https://" + item.domain + "/", domains:item.domain}, false);
        openService(service, true);
      });
      action("Убрать", () => excludeHost(item.domain, true));
    }
    row.append(title);
    if (domainView === "new") {
      row.classList.add("domain-candidate");
      row.append(domainStatus(item.domain));
    }
    row.append(actions);
    target.append(row);
  }
}

function removeMonitoredService(row, excludedDomain = "") {
  const name = serviceFromRow(row).url;
  const hosts = serviceDomains().filter(item => item.row === row).map(item => item.domain);
  if (name || hosts.length) {
    const details = hosts.length > 1 ? " Из мониторинга будут удалены все адреса этого сервиса (" + hosts.length + ")." : "";
    const effect = excludedDomain
      ? " Запретить автоматическое добавление адреса " + excludedDomain + "?"
      : " Повторное обнаружение возможно для адресов вне списка исключений.";
    if (!confirm("Удалить сервис «" + (name || hosts[0]) + "» из мониторинга?" + details + effect)) return;
  }
  row.remove();
  if (excludedDomain) {
    excludeHost(excludedDomain, true);
  } else {
    renderMonitoringDiscovery();
    setText("domain-feedback", currentConfig.trial
      ? "Сервис убран из мониторинга до перезагрузки страницы."
      : "Сервис убран из мониторинга. Нажмите «Сохранить конфиг» для применения.");
  }
}

function openService(row, adding = false) {
  const resource = normalizeResource(serviceFromRow(row));
  const dialog = document.createElement("dialog");
  dialog.className = "updates-dialog service-dialog";
  dialog.setAttribute("aria-labelledby","service-settings-title");
  dialog.innerHTML = `
    <form>
      <header><h2 id="service-settings-title">${adding ? "Добавить в мониторинг" : "Параметры сервиса"}</h2>
        <button class="ghost small" type="button" aria-label="Закрыть" data-cancel>✕</button>
      </header>
      <div class="field-grid">
        ${row.dataset.autoAdded ? '<small class="full-span">Добавлен автоматически</small>' : ""}
        <label class="full-span">URL сервиса<input data-field="url" type="url" required value="${escapeAttribute(resource.url)}"></label>
        <label>Маршрутизация<select data-field="policy">${Object.entries(servicePolicies).map(([value,title]) => `<option value="${value}" ${resource.policy === value ? "selected" : ""}>${title}</option>`).join("")}</select></label>
        <label>Домены сервиса через запятую<input data-field="domains" type="text" value="${escapeAttribute(resource.domains)}" placeholder="example.com, example-cdn.com"></label>
        <label class="full-span">Дополнительные URL проверок, по одному в строке<textarea data-field="check_urls" rows="2" placeholder="https://example.com/api/health">${escapeHtml(resource.check_urls)}</textarea></label>
        <label class="full-span">Ожидаемый текст основного URL (необязательно)<input data-field="expected_text" type="text" value="${escapeAttribute(resource.expected_text)}"></label>
        <label>Таймаут запроса, сек<input data-field="timeout_seconds" type="number" min="1" max="60" placeholder="Общий" value="${escapeAttribute(resource.timeout_seconds ?? "")}"></label>
        <label>Количество попыток<input data-field="attempts" type="number" min="1" max="10" value="${escapeAttribute(resource.attempts ?? 1)}" required></label>
        <label>Пауза между попытками, сек<input data-field="retry_delay" type="number" min="0" max="60" value="${escapeAttribute(resource.retry_delay ?? 0)}" required></label>

      </div>
      <footer class="form-actions">
        <button class="ghost" type="button" data-cancel>Отмена</button>
        <button class="primary" type="submit">${adding ? "Добавить" : "Применить"}</button>
      </footer>
    </form>`;
  document.body.append(dialog);
  const fields = dialog.querySelector("form");
  const url = fields.querySelector('[data-field="url"]');
  const domains = fields.querySelector('[data-field="domains"]');
  let previousHost = serviceHost(url.value);
  url.addEventListener("input", () => {
    if (!domains.value || domains.value === previousHost) domains.value = serviceHost(url.value);
    previousHost = serviceHost(url.value);
  });
  for (const button of dialog.querySelectorAll("[data-cancel]")) button.addEventListener("click", () => dialog.close());
  dialog.addEventListener("close", () => dialog.remove(), {once:true});
  fields.addEventListener("submit", event => {
    event.preventDefault();
    const draft = serviceFromRow(row);
    for (const input of fields.querySelectorAll("[data-field]")) {
      const key = input.dataset.field;
      if (input.type !== "number") draft[key] = input.value.trim();
      else if (input.value) draft[key] = input.valueAsNumber;
      else delete draft[key];
    }
    const address = row.querySelector('[data-field="url"]');
    if (serviceHost(address.value,true) !== serviceHost(draft.url,true)) draft.name = serviceHost(draft.url,true);
    address.value = draft.url;
    serviceOptions.set(row,draft);
    if (adding) {
      serviceEditor.append(row);
      setText("domain-feedback", draft.url + " добавлен в «Сервисы для проверки». " + (currentConfig.trial ? "До перезагрузки страницы." : "Сохраните конфигурацию."));
    }
    dialog.close();
    address.dispatchEvent(new Event("change",{bubbles:true}));
    setText("monitor-status", currentConfig.trial ? "Изменения действуют до перезагрузки страницы." : "Нажмите «Сохранить конфиг», чтобы сохранить изменения.");
  });
  dialog.showModal();
}
function excludeHost(domain, remove) {
  const names = new Set(domainNames(domainField.value));
  if (remove) names.add(domain);
  else { names.delete(domain); restoredHosts.add(domain); }
  domainField.value = [...names].join(", ");
  let note = remove ? domain + " перенесён в исключённые." : domain + " удалён из исключений.";
  if (currentConfig.trial) {
    try { localStorage.setItem(trialExclusionsKey, domainField.value); }
    catch { note += " Хранение недоступно, изменение действует до перезагрузки."; }
  }
  setText("domain-feedback", note);
  renderMonitoringDiscovery();
}

for (const button of document.querySelectorAll("[data-domains]")) {
  button.addEventListener("click", () => {
    domainView = button.dataset.domains;
    setText("domain-feedback", "");
    renderMonitoringDiscovery();
  });
}
byId("domain-search")?.addEventListener("input", () => renderMonitoringDiscovery());
serviceEditor?.addEventListener("change", () => renderMonitoringDiscovery());

async function monitoringAction(buttonId, action) {
  const button = byId(buttonId);
  if (!button || button.disabled) return;
  button.disabled = true;
  try { await action(); } catch (error) { setText("monitor-status", error.message); setStatusMessage(error.message); }
  finally { button.disabled = false; }
}

// Merge only new, server-appended rows. Preserve unsaved edits in the form.
async function syncAddedServices() {
  const latest = (await fetchJson("/api/config")).monitoring.services;
  const previous = currentConfig.monitoring.services;
  if (latest.length <= previous.length ||
      previous.some((s,i) => JSON.stringify(s) !== JSON.stringify(latest[i]))) return;
  const additions = latest.slice(previous.length);
  const draft = getResourcesFromEditor(serviceEditor);
  if (additions.some(s => !s.auto_added || draft.some(row => row.url === s.url))) return;
  for (const service of additions) appendEditorRow(serviceEditor,service);
  currentConfig.monitoring.services = latest;
  renderMonitoringDiscovery();
}

function updateAutoAddNote() {
  const input = name => form.elements.namedItem(name);
  const enabled = input("monitoring.auto_add").checked;
  const notes = [];
  if (enabled) {
    if (!input("automation.enabled").checked) notes.push("Для фоновой работы включите расписание «Доступность сервисов».");
    if (!input("monitoring.discovery_enabled").checked) notes.push("Включите обнаружение доменов через AdGuard Home в мониторинге сервисов.");
    notes.push(input("monitoring.manage_routes").checked
      ? "После подтверждения рабочего пути панель применит маршрут сервиса для сети."
      : "Управление маршрутами выключено. Панель только добавит сервис и предложит путь.");
  }
  if (currentConfig.trial) notes.push("Тестовый режим. Изменение автоматизаций отключено.");
  setText("auto-add-note", notes.join(" "));
}
function syncAutomationControls(){
  if(!form || !currentConfig.diagnostics)return;
  for(const toggle of form.querySelectorAll(".automation-toggle input")){
    const original=toggle.dataset.mirror ? form.elements.namedItem(toggle.dataset.mirror) : toggle;
    toggle.checked=original.checked;
    toggle.disabled=Boolean(currentConfig.trial || (original!==toggle && original.disabled && !toggle.checked));
    const [group,key]=original.name.split(".");
    const changed=currentConfig[group]?.[key]!==toggle.checked;
    toggle.nextElementSibling.textContent=(toggle.checked?"Включено":"Выключено")+(changed?" *":"");
  }
  updateAutoAddNote();
}
form?.addEventListener("change",event=>{
  const field=event.target.dataset.mirror;
  if(field)form.elements.namedItem(field).checked=event.target.checked;
  syncAutomationControls();
});


bindClick("automation-save", () => monitoringAction("automation-save", async () => {
  const input = name => form.elements.namedItem(name);
  for (const field of form.querySelectorAll(".schedule-table input, #auto-add-options input")) {
    if (!field.reportValidity()) return;
  }
  const extras=Array.from(form.querySelectorAll(".automation-toggle [data-mirror]")).filter(toggle=>{
    const [section,key]=toggle.dataset.mirror.split(".");
    return currentConfig[section][key]!==toggle.checked;
  });
  if(extras.length){
    if(!confirm("Изменены дополнительные настройки автоматизации. Сохранить все изменения формы, включая другие разделы?"))return;
    if(!form.reportValidity())return;
    await saveCurrentConfig(false);
    setText("schedule-result",extras.some(el=>el.dataset.mirror==="autostart.enabled")?"Настройки сохранены. Для изменения службы откройте «Автозапуск».":"Настройки сохранены.");
    return;
  }
  const monitoring = {auto_add:input("monitoring.auto_add").checked,
    auto_add_threshold:Number(input("monitoring.auto_add_threshold").value)};
  const diagnostics = { enabled: input("diagnostics.enabled").checked, interval: Number(input("diagnostics.interval").value) };
  const vpn_health = { scheduled: input("vpn_health.scheduled").checked, check_interval: Number(input("vpn_health.check_interval").value) };
  const result = await fetchJson("/api/automation/update", {
    method: "POST", headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ enabled: input("automation.enabled").checked,
      check_interval: Number(input("automation.check_interval").value), diagnostics, vpn_health, monitoring })
  });
  document.dispatchEvent(new Event("availability-refresh"));
  currentConfig.automation = result.config;
  Object.assign(currentConfig.monitoring, monitoring);
  updateAutoAddNote();
  Object.assign(currentConfig.diagnostics, diagnostics);
  Object.assign(currentConfig.vpn_health, vpn_health);
  syncAutomationControls();
  setText("schedule-result", result.message);
  setStatusMessage(result.message);
  await loadState();
}));

bindClick("monitor-prepare", () => monitoringAction("monitor-prepare", async () => {
  await saveCurrentConfig(false);
  const result = await fetchJson("/api/resources/prepare", { method: "POST", headers: { "Content-Type": "application/json" }, body: "{}" });
  if (!result.success) throw new Error(result.message + (result.stderr ? `: ${result.stderr}` : ""));
  setText("monitor-status", "Изолированные пути подготовлены. Можно сравнивать прямой доступ, nfqws и VPN.");
}));

bindClick("monitor-check", () => monitoringAction("monitor-check", async () => {
  if (!currentConfig.trial) await saveCurrentConfig(false);
  const previous = await fetchJson("/api/resources/status");
  await fetchJson("/api/resources/check", { method: "POST", headers: { "Content-Type": "application/json" }, body: "{}" });
  monitorPending = true;
  setText("monitor-status", "Проверяем ресурсы. Это может занять до двух минут.");
  try {
    for (let attempt = 0; attempt < 130; attempt++) {
      await new Promise(resolve => setTimeout(resolve, 1000));
      const status = await fetchJson("/api/resources/status");
      if (!status.running && status.last_result?.checked_at && status.last_result.checked_at !== previous.last_result?.checked_at) {
        monitorPending = false;
        renderMonitoringResults(status.last_result, false);
        return;
      }
    }
    throw new Error("Проверка ещё выполняется. Нажмите «Статус», чтобы обновить результат.");
  } finally { monitorPending = false; }
}));

bindClick("monitor-discover", () => monitoringAction("monitor-discover", async () => {
  const latest = await fetchJson("/api/resources/discovery");
  restoredHosts.clear();
  renderMonitoringDiscovery(latest);
}));

let nfLatest, nfRefresh;
const nfSelected = new Set();
let nfBusy = false;
function nfFiltered() {
  const search = byId("nf-search").value.trim().toLowerCase();
  const verdict = byId("nf-filter").value;
  return (nfLatest?.rows || []).filter(r => r.domain.includes(search) &&
    (!verdict || r.verdict === verdict || r.diagnosis === verdict));
}
function syncNFSelection() {
  const all = byId("nf-all");
  const visible = nfFiltered();
  const count = visible.filter(r => nfSelected.has(r.domain)).length;
  all.checked = count > 0 && count === visible.length;
  all.indeterminate = count > 0 && count < visible.length;
  all.disabled = nfBusy || !!nfLatest.running || !visible.length;
  byId("nf-details").disabled = nfBusy || !!nfLatest.running || !nfSelected.size;
  byId("nf-clear").hidden = !nfSelected.size;
  setText("nf-details","Уточнить доступность" + (nfSelected.size ? " · " + nfSelected.size : ""));
}
function nfCell(p) {
  if (!p) return "—";
  if (p.success) return '<span class="monitor-ok">Доступен · '+p.duration_ms+' мс</span>';
  const err = (p.error || "Нет данных").replace(/^Get ".*?": /, "").slice(0,160);
  const label = p.status_codes?.at(-1) ? "HTTP "+p.status_codes.at(-1) :
    !p.available ? "Нет замера" : /timeout|deadline/i.test(err) ? "Таймаут" :
    /lookup/i.test(err) ? "Ошибка DNS" : /tls|x509/i.test(err) ? "Ошибка TLS" : "Сбой";
  return '<span class="domain-warning" title="'+escapeAttribute(err)+'">'+label+'</span>';
}
function renderNFAudit() {
  const box = byId("nf-results");
  if (!box || !nfLatest) return;
  const rows = nfFiltered();
  const busy = nfBusy || nfLatest.running;
  const valid = new Set((nfLatest.rows || []).map(r=>r.domain));
  for (const d of nfSelected) if (!valid.has(d)) nfSelected.delete(d);
  byId("nf-filters").hidden = byId("nf-bulk").hidden = !valid.size;
  setText("nf-status", nfLatest.message + (rows.length!==valid.size ? " · найдено " + rows.length : ""));
  syncNFSelection();
  box.innerHTML = rows.length ? '<table class="monitor-table"><thead><tr><th>Домен</th><th>Напрямую</th><th>NFQWS</th><th>VPN</th><th>Вывод</th><th>Действия</th></tr></thead><tbody>'+
    rows.map(r => {
      const d = escapeAttribute(r.domain);
      return `<tr data-nf-host="${d}"><th scope="row"><label class="checkbox-label"><input type="checkbox" aria-label="Выбрать ${d}" ${nfSelected.has(r.domain)?"checked":""} ${busy?"disabled":""}>${d}</label><small>${formatDateTime(r.at)}</small></th>
      <td>${nfCell(r.direct)}</td><td>${nfCell(r.nfqws)}</td><td>${nfCell(r.vpn)}</td>
      <td>${escapeHtml(r.diagnosis || r.verdict)}</td><td><div class="domain-actions">
      <button type="button" class="ghost small" data-deep ${busy?"disabled":""}>Уточнить доступность</button>
      <button type="button" class="ghost small" data-info>Отчёт и история</button></div></td></tr>`;
    }).join("")+'</tbody></table>' : "";
}
function nfReportDialog(r) {
  const dialog = document.createElement("dialog");
  dialog.className = "updates-dialog nf-report";
  dialog.setAttribute("aria-label","Диагностика "+r.domain);
  const activity = r.activity;
  const usage = !r.log_available ? "Журнал недоступен или обнаружение доменов выключено." :
    activity?.last ? "Запросов от клиентов · "+activity.count+" · последний "+formatDateTime(activity.last) :
    "В выборке нет запросов от клиентов. Данных для вывода об использовании недостаточно.";
  const paths = [r.direct,r.nfqws,r.vpn].filter(Boolean);
  dialog.innerHTML = `<header><h2>${escapeHtml(r.domain)}</h2><button type="button" class="ghost small" aria-label="Закрыть">✕</button></header>
   <div class="nf-body"><strong>${escapeHtml(r.diagnosis||r.verdict)}</strong> · ${formatDateTime(r.at)}
   <p>${escapeHtml(r.advice||"Нажмите «Уточнить доступность» для проверки всех этапов и VPN.")}</p>
   ${r.dns ? '<h4>DNS · IPv4</h4>'+r.dns.map(o=>'<p>'+escapeHtml(o.name)+' · '+escapeHtml(o.detail)+' · '+o.ms+' мс</p>').join("") : ""}
   <div style="overflow-x:auto"><table class="monitor-table"><thead><tr><th>Путь</th><th>TCP</th><th>TLS</th><th>HTTP</th><th>Результат</th></tr></thead><tbody>
   ${paths.map(p=>`<tr><th>${escapeHtml(monitoringPathNames[p.path])}</th><td>${escapeHtml(p.stages?.tcp||"—")}</td>
   <td>${escapeHtml(p.stages?.tls||"—")}${p.stages?.certificate?"<small>Сертификат до "+escapeHtml(p.stages.certificate)+"</small>":""}</td>
   <td>${escapeHtml(p.status_codes?.join(", ")||"—")}${p.stages?.destination && p.stages.destination!==r.domain?"<small>→ "+escapeHtml(p.stages.destination)+"</small>":""}</td>
   <td>${nfCell(p)}${p.error?"<small>"+escapeHtml(p.error.replace(/^Get ".*?": /,"").slice(0,180))+"</small>":""}</td></tr>`).join("")}</tbody></table></div>
   ${activity ? "<h4>AdGuard Home · последние 2 МиБ</h4><p>"+escapeHtml(usage)+"</p>" : ""}
   <h4>История проверок</h4><div role="status">Загрузка…</div></div>`;
  dialog.querySelector("button").onclick = () => dialog.close();
  dialog.onclose = () => dialog.remove();
  document.body.append(dialog);
  dialog.showModal();
  const history = dialog.querySelector('[role="status"]');
  fetchJson("/api/resources/nf-history?domain="+encodeURIComponent(r.domain)).then(events=>{
    history.innerHTML=events.map(e=>"<p>"+formatDateTime(e.at)+" · "+escapeHtml(e.detail)+"</p>").join("")||"Записей пока нет.";
  }).catch(e=>{history.textContent=e.message;});
}
async function runNFDetails(domains) {
  if (!domains.length || nfBusy) return;
  if (domains.length > 512) { setText("nf-status","Выберите до 512 доменов за один запуск."); return; }
  nfBusy = true;
  renderNFAudit();
  const button = byId("nf-audit");
  button.disabled = true;
  try {
    const job=await fetchJson("/api/resources/check",{method:"POST",headers:{"Content-Type":"application/json"},
      body:JSON.stringify({nf_audit:true,nf_domains:domains})});
    setText("nf-status","Уточняем доступность · "+domains.length);
    for (;;) {
      await new Promise(resolve=>setTimeout(resolve,1500));
      const status = await fetchJson("/api/resources/status",{cache:"no-store"});
      if(status.job?.id!==job.id) throw new Error("Запущена другая проверка. Обновите отчёт.");
      if(status.job.running) {
        if(!nfLatest.running) await showNFAudit();
        continue;
      }
      await showNFAudit();
      if(!status.job.success) throw new Error(status.job.message);
      for(const d of domains) nfSelected.delete(d);
      const row=nfLatest.rows?.find(r=>r.domain===domains[0]);
      if(domains.length===1 && row && byId("nf-results").getClientRects().length && !document.querySelector("dialog[open]")) nfReportDialog(row);
      return;
    }
  } catch(e) {nfLatest.message=e.message;}
  finally {nfBusy=false;button.disabled=false;renderNFAudit();}
}
byId("nf-results")?.addEventListener("change",e=>{
  const d=e.target.closest("[data-nf-host]")?.dataset.nfHost;
  if(!d)return;
  if(e.target.checked)nfSelected.add(d);else nfSelected.delete(d);
  syncNFSelection();
});
byId("nf-results")?.addEventListener("click",e=>{
  const d=e.target.closest("[data-nf-host]")?.dataset.nfHost;
  if(e.target.closest("[data-deep]"))runNFDetails([d]);
  if(e.target.closest("[data-info]"))nfReportDialog(nfLatest.rows.find(r=>r.domain===d));
});
byId("nf-all")?.addEventListener("change",e=>{
  for(const r of nfFiltered())if(e.target.checked)nfSelected.add(r.domain);else nfSelected.delete(r.domain);
  renderNFAudit();
});
bindClick("nf-clear",()=>{nfSelected.clear();renderNFAudit();});
bindClick("nf-details",()=>runNFDetails([...nfSelected]));
byId("nf-filter")?.addEventListener("change", renderNFAudit);
byId("nf-search")?.addEventListener("input", renderNFAudit);
async function showNFAudit() {
  const box = byId("nf-results");
  if (!box) return;
  const report = await fetchJson("/api/resources/nf-audit");
  if (!report) return;
  nfLatest = report;
  for (const row of report.rows || []) rememberDomainCheck(row.domain,row.at,[row.direct,row.nfqws,row.vpn].filter(Boolean));
  if (serviceEditor && discoveryData.items?.length && !report.running) renderMonitoringDiscovery();
  renderNFAudit();
  clearTimeout(nfRefresh);
  if (report.running) nfRefresh = setTimeout(() => showNFAudit().catch(error => setText("nf-status",error.message)), 5000);
}
showNFAudit().catch(error => setText("nf-status",error.message));

for (const id of ["monitor-configured","nf-audit"]) {
  bindClick(id, () => monitoringAction(id, async () => {
    const audit = id === "nf-audit";
    const apply = !audit && !currentConfig.trial && currentConfig.monitoring.manage_routes;
    if (apply && !confirm("Проверить сохранённые сервисы и применить маршруты по действующим правилам?")) return;
    const label = audit ? "nf-status" : "monitor-status";
    const job = await fetchJson("/api/resources/check",{method:"POST",headers:{"Content-Type":"application/json"},
      body:JSON.stringify(audit ? {nf_audit:true} : {configured:true,apply})});
    setText(label,"Проверка запущена. Можно продолжать работу с панелью.");
    for (let i=0;audit || i<130;i++) {
      await new Promise(resolve=>setTimeout(resolve,1000));
      const status = await fetchJson("/api/resources/status");
      if (status.job?.id !== job.id) break;
      if (status.job.running) { if (audit && i===0) await showNFAudit(); continue; }
      if (audit) await showNFAudit();
      else if (status.job.success) renderMonitoringResults(status.last_result,false);
      setText(label,status.job.message);
      return;
    }
    setText(label,"Обновите страницу для просмотра последних результатов.");
  }));
}


bindClick("jump-to-discovery", () => {
  byId("monitor-domains-title").scrollIntoView({block:"center"});
  byId("domain-search").focus({preventScroll:true});
});

function ipv4Number(address) {
  const parts = address.split(".");
  if (parts.length !== 4 || parts.some(p => !/^\d{1,3}$/.test(p) || Number(p)>255)) return null;
  return parts.reduce((value, part) => value * 256 + Number(part), 0);
}

function containsIPv4(range, address) {
  const [base, bits="32"] = range.split("/");
  const network = ipv4Number(base);
  const ip = ipv4Number(address);
  if (network === null || ip === null || !/^\d+$/.test(bits) || Number(bits)>32) return false;
  const size = 2 ** (32 - Number(bits));
  return Math.floor(network/size) === Math.floor(ip/size);
}

function ipMonitorRows(status, discovery) {
  const lists = [];
  for (const [source, label] of [["existing_lists","NFQWS"],["panel_lists","Панель"]]) {
    for (const kind of ["include_ips","exclude_ips"]) {
      for (const ip of status?.[source]?.[kind] || []) {
        const action = kind === "include_ips" ? "Обработка" : "Исключение";
        lists.push({ip,kind,label:label+" · "+action,domains:new Set()});
      }
    }
  }
  const dns = new Map();
  for (const item of discovery?.items || []) {
    for (const ip of item.addresses || []) {
      if (!dns.has(ip)) {
        const matches = lists.filter(entry=>containsIPv4(entry.ip,ip));
        dns.set(ip,{ip,matches,domains:new Set(),label:[...new Set(matches.map(r=>r.label))].join(", ") || "Нет в списках"});
      }
      const row = dns.get(ip);
      row.domains.add(item.domain);
      for (const entry of row.matches) entry.domains.add(item.domain);
    }
  }
  return {lists,dns:[...dns.values()].sort((a,b)=>ipv4Number(a.ip)-ipv4Number(b.ip))};
}

if (byId("monitor-ips")) {
  let data, loading = false;
  function renderIPs() {
    if (!data) return;
    const mode = byId("ip-view").value;
    const query = byId("ip-search").value.trim().toLowerCase();
    const source = mode === "dns" ? data.dns : data.lists.filter(r=>mode==="lists" || mode===r.kind);
    const rows = source.filter(r=>!query || (ipv4Number(query)===null && r.ip.includes(query)) || containsIPv4(r.ip,query) ||
      (query.includes("/") && containsIPv4(query,r.ip.split("/")[0])) || [...r.domains].some(d=>d.includes(query)));
    setText("ip-summary", "Показано "+rows.length+" из "+source.length+" · "+data.time);
    const table = byId("ip-table");
    if (!rows.length) {
      table.textContent = query ? "Совпадений нет." : mode==="dns" ? "В доступной выборке нет IPv4-адресов." : "В списках нет записей.";
      return;
    }
    table.innerHTML = '<table class="monitor-table"><thead><tr><th>IPv4 / CIDR</th><th>Список</th><th>Домены из DNS</th></tr></thead><tbody>'+
      rows.map(r=>'<tr><th scope="row">'+escapeHtml(r.ip.replace(/\/32$/,""))+'</th><td>'+escapeHtml(r.label)+'</td><td>'+
      ([...r.domains].map(escapeHtml).join(", ") || "—")+'</td></tr>').join("")+'</tbody></table>';
  }
  async function loadIPs() {
    if (loading) return;
    loading = byId("ip-refresh").disabled = true;
    setText("ip-summary","Загружаем списки…");
    try {
      const [status, response] = await Promise.all([
        fetchJson("/api/nfqueue/status"),
        fetchJson("/api/resources/discovery").catch(e=>({available:false,message:e.message}))
      ]);
      data = ipMonitorRows(status,response);
      data.time = formatDateTime(status.checked_at);
      const sources = (status.sources||[]).filter(s=>s.kind.endsWith("_ips")).map(s=>s.path+" ("+s.count+")");
      if (response.enabled===false) sources.push("Обнаружение доменов выключено.");
      else if (response.available===false) sources.push(response.message || "Журнал AdGuard Home недоступен.");
      setText("ip-sources",sources.join(" · "));
      renderIPs();
    } catch (error) {
      setText("ip-summary","Не удалось обновить списки. "+error.message);
    } finally { loading = byId("ip-refresh").disabled = false; }
  }
  byId("ip-search").addEventListener("input",renderIPs);
  byId("ip-search").addEventListener("keydown",event=>{if(event.key==="Enter")event.preventDefault();});
  byId("ip-view").addEventListener("change",renderIPs);
  bindClick("ip-refresh",loadIPs);
  document.addEventListener("monitor-ips-open",loadIPs);
  if (!byId("monitor-ips").hidden) loadIPs();
}
