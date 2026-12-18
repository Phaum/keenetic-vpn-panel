(() => {
  const net = page === "network";
  const logs = page === "logs";
  const home = page === "dashboard";
  const $ = id => document.getElementById("net-" + id);
  const esc = value => escapeHtml(String(value ?? "—"));
  const date = formatDateTime;
  const bytes = n => (n / 1048576).toFixed(2) + " МиБ";
  const post = (path, data = {}) => fetchJson("/api/" + path, {
    method: "POST", headers: {"Content-Type":"application/json"}, body: JSON.stringify(data)
  });
  const put = (id, html) => { if ($(id)) $(id).innerHTML = html; };
  const msg = text => { if ($("feedback")) $("feedback").textContent = text; };
  let info = {}, events = [], limit = 50;
  function table(titles, rows, empty = "Нет сохранённых данных") {
    if (!rows.length) return '<p class="net-note">' + esc(empty) + '</p>';
    return '<div class="net-scroll"><table class="monitor-table"><thead><tr>' +
      titles.map(t => '<th scope="col">' + esc(t) + '</th>').join("") +
      '</tr></thead><tbody>' + rows.map(row => '<tr>' +
        row.map((v,i) => '<td data-label="' + esc(titles[i]) + '">' + esc(v) + '</td>').join("") + '</tr>').join("") +
      '</tbody></table></div>';
  }
  async function perform(button, fn) {
    if (button.disabled) return;
    button.disabled = true;
    const label = button.textContent;
    button.textContent = "Выполняется…";
    msg("");
    try { await fn(); } catch (e) { if(home && button===$("services")) $("auto-feedback").textContent=e.message; else msg(e.message); }
    finally { button.textContent = label; button.disabled = false; }
  }
  const action = (id, fn) => $(id)?.addEventListener("click", () => perform($(id), fn));
  function issue(path) {
    const error = path.error || "";
    if (/lookup|no such host|dns|name resolution/i.test(error)) return "Ошибка DNS";
    if (/certificate|x509/i.test(error)) return "Ошибка сертификата";
    if (/timeout|deadline/i.test(error)) return "Истекло время ожидания";
    const code = path.status_codes?.find(x=>x>=400);
    if (code === 403) return "Доступ запрещён (403)";
    return code ? "HTTP "+code : "Запрос не прошёл";
  }

  let allIssues=false, quickBusy=false;
  const pathsRU={current:"Текущий",direct:"Напрямую",nfqws:"NFQWS",vpn:"VPN",monitor:"Только наблюдение",auto:"Автоматически"};
  function failuresOnly(){
    let excluded=[];
    if(currentConfig.trial)try{excluded=domainNames(localStorage.getItem(trialExclusionsKey)||"");}catch{}
    return (info.services?.services||[]).filter(s=>s.paths?.some(p=>p.available&&!p.success)&&
      (!excluded.includes(new URL(s.service.urls[0]).hostname)||currentConfig.monitoring?.services?.some(item=>item.url===s.service.urls[0])));
  }
  function advice(s){
    const bad=s.paths.filter(p=>p.available&&!p.success);
    const errors=bad.map(p=>p.error||"").join(" ");
    const codes=bad.flatMap(p=>p.status_codes||[]);
    const good=s.paths.filter(p=>p.available&&p.success);
    const best=good.find(p=>p.path==="direct")||good[0];
    if(/certificate|x509/i.test(errors))return ["edit","Проверьте сертификат, адрес и время на роутере."];
    if(/lookup|no such host|dns|name resolution/i.test(errors))return ["dns","Сравните ответы DNS для этого домена."];
    if(codes.includes(404))return ["edit","Сервер отвечает. Проверьте путь в URL, страница не найдена."];
    if(codes.includes(403))return ["restore","Сервер отклонил запрос. Сравните пути и проверьте требования к авторизации."];
    if(s.service.local)return ["edit","Проверьте локальный адрес, порт и доступность устройства."];
    if(best)return ["restore","Рабочий путь — "+pathsRU[best.path]+".",best.path];
    return ["restore",/timeout|deadline/i.test(errors)?"Истекло время ожидания. Повторите сравнение путей.":"Доступ не подтверждён. Повторите проверку и проверьте URL."];
  }
  const quickText=text=>{$("quick-result").textContent=text;};
  function exceptions(){
    const failed=failuresOnly();
    const checked=(info.services?.services||[]).filter(s=>s.paths?.some(p=>p.available)&&(failed.includes(s)||!s.paths.some(p=>p.available&&!p.success)));
    const target=$("exceptions");
    if(!target)return;
    const pending=$("quick-result")?.textContent||"";
    const button=(key,label,title=label)=>'<button type="button" class="ghost small" data-quick="'+key+'" aria-label="'+esc(title)+'" title="'+esc(title)+'"'+(quickBusy?' disabled':'')+'>'+label+'</button>';
    const rows=failed.slice(0,allIssues?undefined:3).map(s=>{
      const svc=s.service, name=svc.name;
      const [action,tip]=advice(s);
      const reasons=[...new Set(s.paths.filter(p=>p.available&&!p.success).map(issue))];
      const label=action==="edit"?"Настроить":action==="dns"?"Проверить DNS":"Восстановить";
      const added=currentConfig.monitoring?.services?.some(item=>item.url===svc.urls[0]);
      const more=[...(!added?[["add","Добавить в мониторинг"]]:[]),...(!svc.local?[["route","Маршрут"]]:[]),["edit","Настроить"],["dns","Проверить DNS"],["exclude","Исключить"]];
      return '<div class="brief-row issue" data-service="'+esc(svc.id)+'"><strong>'+esc(name)+'</strong><span title="'+esc(tip)+'">'+esc(reasons.join(" · "))+'</span>'+
        '<div class="service-actions">'+button("retry","↻","Проверить "+name)+button(action,label)+
        '<details><summary aria-label="Действия для '+esc(name)+'">⋮</summary><div>'+
        '<a href="/logs.html?service='+encodeURIComponent(name)+'#journal">История</a>'+
        more.filter(([key])=>key!==action).map(([key,title])=>button(key,title)).join("")+'</div></details></div></div>';
    });
    const text=!checked.length?"Нет результатов":(failed.length?"С ошибками — "+failed.length:"Без ошибок — "+checked.length)+" из "+checked.length;
    target.innerHTML='<section class="panel"><div class="brief-row"><h3>Сервисы</h3><div class="action-cluster">'+
      (failed.length?button("retry","Проверить повторно")+button("restore","Восстановить доступ"):"")+
      '<a href="/network.html#overview">Все проверки →</a></div></div><p class="net-note">'+text+
      (info.services?.checked_at?" · "+esc(date(info.services.checked_at)):"")+'</p><div id="net-quick-result" role="status">'+esc(pending)+'</div>'+rows.join("")+
      (failed.length>3?button("more",allIssues?"Свернуть":"Показать ещё "+(failed.length-3)):"")+'</section>';
  }

  async function checkSelected(ids,apply=false){
    const started=await post("resources/check",{ids,apply});
    for(let i=0;i<140;i++){
      await new Promise(resolve=>setTimeout(resolve,1000));
      const {job}=await fetchJson("/api/resources/status",{cache:"no-store"});
      if(job?.id!==started.id)throw Error("Уже началась другая проверка. Обновите результаты.");
      if(job.running)continue;
      if(!job.success)throw Error(job.message||"Не удалось завершить проверку.");
      await refresh();
      const reports=info.services?.services||[];
      const success=reports.filter(r=>ids.includes(r.service.id)&&r.paths.some(p=>p.available&&p.success));
      const errors=failuresOnly().filter(r=>ids.includes(r.service.id));
      if(ids.length===1){
        const report=reports.find(r=>r.service.id===ids[0]);
        if(!report)return "Результат устарел. Обновите список.";
        const paths=report.paths.filter(p=>p.available);
        const result=paths.map(p=>pathsRU[p.path]+" — "+(p.success?"доступно":issue(p)));
        return report.service.name+" · "+(result.join(" · ")||"Нет доступных путей для проверки.");
      }
      return "Проверено сервисов — "+ids.length+". Хотя бы один путь работает у "+success.length+" из "+ids.length+". С ошибками — "+errors.length+".";
    }
    throw Error("Проверка ещё идёт. Откройте все проверки позже.");
  }
  async function saveServices(m,services,excluded=m.excluded_domains){
    await post("resources/settings",{services,services_base:m.services,excluded_base:m.excluded_domains,managed_base:m.manage_routes,excluded_domains:excluded});
    await loadConfig();
  }
  async function excludeService(s,c){
    const host=new URL(s.urls[0]).hostname;
    const m=c.monitoring;
    const entries=m.services.filter(item=>item.url!==s.urls[0]);
    const configured=entries.length!==m.services.length;
    if(c.trial&&configured)throw Error("В тестовом режиме сохранённый сервис можно убрать только в редакторе до перезагрузки страницы.");
    if(!confirm((configured?"Удалить «"+s.name+"» из мониторинга и исключить ":"Исключить ")+host+" из обнаружения?"+(c.trial?" Только в этом браузере.":"")))return;
    const previous=c.trial?localStorage.getItem(trialExclusionsKey)??m.excluded_domains:m.excluded_domains;
    const value=[...new Set([...domainNames(previous||""),host])].join(", ");
    if(c.trial)localStorage.setItem(trialExclusionsKey,value);
    else await saveServices(m,entries,value);
    quickText(host+" исключён"+(c.trial?" в браузере.":".")+" Результат останется в истории.");
    exceptions();
  }
  function servicePlan(reports,c,kind){
    const m=c.monitoring;
    const recovery=kind==="restore";
    const dialog=document.createElement("dialog");
    dialog.className="updates-dialog recovery-dialog service-plan";
    const title={add:"Добавить в мониторинг",route:"Маршрут сервиса",edit:"Настроить проверку",restore:"Восстановление доступа"}[kind];
    dialog.setAttribute("aria-label",title);
    dialog.innerHTML='<header><h2>'+title+'</h2><button class="ghost updates-close" aria-label="Закрыть">×</button></header>'+
      '<form class="updates-content"><div class="recovery-plan"></div><p class="net-note"></p><footer><button type="button" class="ghost">Проверить повторно</button><button type="submit" class="primary"></button></footer><p role="status"></p></form>';
    const form=dialog.querySelector("form"), plan=form.querySelector(".recovery-plan");
    const status=form.querySelector("[role=status]"), submit=form.querySelector(".primary"), retry=form.querySelector("button");
    const close=dialog.querySelector(".updates-close");
    const items=reports.map(r=>{
      const s=r.service;
      const base=m.services.find(item=>item.url===s.urls[0]);
      const [,tip,best]=advice(r);
      const article=document.createElement("article");
      const policy=base?.policy||"monitor";
      const choice=recovery && best && policy==="monitor"?best:policy;
      const selected=!recovery || Boolean(best && policy==="monitor" && m.manage_routes);
      const paths=r.paths.map(p=>esc(pathsRU[p.path])+" · "+esc(!p.available?"нет проверки":p.success?"доступно, "+p.duration_ms+" мс":issue(p))).join(" / ");
      article.innerHTML='<label class="checkbox-label"><input type="checkbox" class="pick" '+(selected?"checked ":"")+(recovery?"":"hidden")+'> <strong>'+esc(s.name)+'</strong></label>'+
        '<small>'+esc(date(r.checked_at))+' · '+paths+'</small><div>'+esc(tip)+'</div>'+
        (recovery?'<small>'+esc(s.urls[0])+(base?"":" · Будет добавлен в мониторинг")+'</small>':
        '<label>URL для проверки<input type="url" required value="'+esc(s.urls[0])+'"></label><label>Ожидаемый текст<input type="text" value="'+esc(s.expected_text||"")+'"></label>')+
        '<label>Маршрут<select>'+ (s.local?["monitor"]:["monitor","auto","direct","nfqws","vpn"]).map(k=>
          '<option value="'+k+'" '+(choice===k?"selected":"")+'>'+pathsRU[k]+'</option>').join("")+'</select></label>';
      const pick=article.querySelector(".pick"), select=article.querySelector("select");
      select.onchange=()=>{pick.checked=true;};
      plan.append(article);
      return {s,base,article,pick,select};
    });
    const note=form.querySelector(".net-note");
    note.textContent=c.trial?"Тестовый режим. Можно сравнить пути и просмотреть план без изменения сети.":m.manage_routes?"Отметьте сервисы для сохранения. Изменение маршрутов затронет устройства сети. Для режима «Авто» действуют пороги успешных проверок.":"Управление маршрутами отключено. Можно сохранить настройки без переключения трафика.";
    const settings=document.createElement("a");
    settings.href="/settings.html#monitoring-config";
    settings.textContent=" Мониторинг ресурсов → Сервисы";
    note.append(settings);
    submit.textContent=recovery&&m.manage_routes?"Применить и проверить":"Сохранить";
    submit.hidden=Boolean(c.trial && recovery);
    if(c.trial&&!recovery)submit.textContent="Открыть в редакторе";
    let busy=false;
    const lock=value=>{busy=value;for(const b of dialog.querySelectorAll("button,input,select"))b.disabled=value;};
    dialog.oncancel=e=>{if(busy)e.preventDefault();};
    close.onclick=()=>dialog.close();
    dialog.onclose=()=>dialog.remove();
    retry.onclick=async()=>{
      lock(true);status.textContent="Сравниваем пути без изменения маршрутов…";
      try{
        const ids=items.map(x=>x.s.id);
        const result=await checkSelected(ids);
        dialog.close();
        const latest=info.services.services.filter(r=>ids.includes(r.service.id));
        quickText(result);
        if(latest.some(r=>r.paths.some(p=>p.available&&!p.success)))servicePlan(latest.filter(r=>r.paths.some(p=>p.available&&!p.success)),c,kind);
      }catch(e){status.textContent=e.message;}finally{lock(false);}
    };
    form.onsubmit=async e=>{
      e.preventDefault();
      if(busy||(c.trial&&recovery))return;
      const chosen=items.filter(x=>x.pick.checked);
      if(!chosen.length){status.textContent="Отметьте сервисы для изменения или повторите проверку.";return;}
      const services=structuredClone(m.services);
      for(const {s,base,article,select} of chosen){
        const url=article.querySelector('[type=url]')?.value.trim()??s.urls[0];
        const expected=article.querySelector('[type=text]')?.value??s.expected_text;
        const entry=base?services[m.services.indexOf(base)]:{name:s.name,domains:s.domains.join(", ")};
        if(new URL(url).hostname!==new URL(s.urls[0]).hostname){status.textContent="Для смены домена откройте «Мониторинг ресурсов → Сервисы».";return;}
        Object.assign(entry,{url,expected_text:expected,monitor:true,policy:select.value});
        if(!base)services.push(entry);
      }
      if(c.trial){
        const original=chosen[0].s.urls[0];
        const draft=chosen[0].base?services[m.services.indexOf(chosen[0].base)]:services[services.length-1];
        try{
          sessionStorage.setItem("kvpn.trial.serviceDraft",JSON.stringify({original,draft}));
          location.assign("/settings.html#monitoring-config");
        }catch{status.textContent="Браузер не разрешил передать черновик.";}
        return;
      }
      const apply=m.manage_routes && (recovery||kind==="route") && chosen.every(x=>!x.article.querySelector("[type=url]")||x.article.querySelector("[type=url]").value===x.s.urls[0]);
      if(apply&&!confirm("Сохранить план и запустить проверку с применением маршрутов? Сервисов — "+chosen.length+"."))return;
      lock(true);status.textContent="Сохраняем настройки…";
      let saved=false;
      try{
        await saveServices(m,services);
        saved=true;
        status.textContent="Настройки сохранены. Проверяем доступ…";
        if(apply){
          const result=await checkSelected(chosen.map(x=>x.s.id),true);
          quickText("Настройки сохранены. "+result);
        }else quickText("Настройки сервисов сохранены. Результаты обновятся после проверки.");
        dialog.close();
      }catch(err){status.textContent=(saved?"Настройки сохранены. Применение маршрутов не подтверждено. ":"")+err.message;}finally{lock(false);}
    };
    document.body.append(dialog);
    dialog.showModal();
  }
  if(home){
    document.addEventListener("click",event=>{
      for(const menu of document.querySelectorAll(".service-actions details[open]"))if(!menu.contains(event.target))menu.open=false;
    });
    $("exceptions").onclick=async event=>{
      const button=event.target.closest("[data-quick]");
      if(!button||quickBusy)return;
      const kind=button.dataset.quick,id=button.closest("[data-service]")?.dataset.service;
      if(kind==="more"){allIssues=!allIssues;exceptions();return;}
      const reports=failuresOnly().filter(r=>!id||r.service.id===id);
      if(!reports.length)return;
      const s=reports[0].service;
      quickBusy=true;exceptions();quickText("Загрузка…");
      try{
        if(kind==="retry"){
          quickText("Сравниваем пути для выбранных сервисов…");
          quickText(await checkSelected(reports.map(r=>r.service.id)));
        }else if(kind==="dns"){
          const domain=new URL(s.urls[0]).hostname;
          const answers=await post("network/dns",{domain});
          quickText(domain+" · "+answers.map(a=>a.name+" — "+a.detail).join(" / "));
        }else{
          const config=await fetchJson("/api/config",{cache:"no-store"});
          quickText("");
          if(kind==="exclude")await excludeService(s,config);
          else servicePlan(reports,config,kind);
        }
      }catch(error){quickText(error.message);}finally{quickBusy=false;exceptions();}
    };
  }
  function summary() {
    const mode = info.mode || info.report?.mode || "router-only";
    const r = info.report?.mode && info.report.mode !== mode ? null : info.report;
    const disk = info.disk, checks = r?.dns || [];
    const stats = [["Провайдер",r?.wan]];
    if (mode === "tun-policy") {
      stats.push(["TUN",r?.tunnel?.total ? r.tunnel : r && {success:false,total:1,passed:0}]);
    } else {
      if (mode !== "nfqueue") stats.push(["SOCKS5",r?.socks]);
      if (mode !== "nfqueue" && (r?.device || !r?.mode)) stats.push(["Proxy0",r?.tunnel]);
      if (mode === "nfqueue" || mode === "transparent-redsocks") {
        stats.push([mode === "nfqueue" ? "NFQUEUE" : "redsocks",r && {success:r.component_ok,total:1,passed:Number(r.component_ok)}]);
      }
    }
    stats.push(["DNS",{success:checks.every(d=>d.ok),passed:checks.filter(d=>d.ok).length,total:checks.length}]);
    if (net) {
      $("long").closest("section").hidden = mode === "tun-policy" || mode === "nfqueue";
    }
    const failed = stats.filter(([,p])=>p?.total && !p.success);
    const partial = stats.some(([,p])=>!p?.total || p.passed < p.total);
    const age = Date.now()-Date.parse(r?.at);
    const stale = !Number.isFinite(age) || age < -60000 || age > Math.max(900, 2*(info.settings?.enabled ? info.settings.interval : 0))*1000;
    const headline = !r ? "Сеть ещё не проверена" : stale ? "Нужна свежая проверка" :
      failed.length ? "Сбой · "+failed.map(([title])=>title).join(", ") :
      partial ? "Проверки прошли частично" : "Сетевые проверки пройдены";
    const tone = !r || stale ? "" : failed.length ? "net-bad" : partial ? "caution" : "net-good";
    const cells = stats.map(([title,p])=>{
      const state = !p?.total ? "" : !p.success ? "net-bad" : p.passed<p.total ? "caution" : "net-good";
      return '<div><span>'+title+'</span><strong class="'+(stale?"":state)+'">'+
        (!p?.total ? "Нет замера" : (p.success ? (p.passed<p.total?"Частично":"Доступен") : "Сбой")+" · "+p.passed+"/"+p.total)+'</strong></div>';
    });
    const alerts = [info.diagnostic_error,info.journal_error,info.delivery_error,
      disk.warning ? "Мало места · свободно "+bytes(disk.free) : ""].filter(Boolean);
    $("headline").className = tone;
    $("headline").textContent = headline;
    put("results",'<p class="net-note">'+
      (r ? "Последний замер · "+esc(date(r.at)) : "Нажмите «Проверить сеть» для первого замера.")+'</p>'+
      '<div class="net-stats">'+cells.join("")+'</div>'+
      alerts.map(e=>'<p class="net-bad">'+esc(e)+'</p>').join("")+
      (home ? "" : '<p class="net-note">'+[...new Set([r?.summary,r?.mode_message,r?.device,info.vpn?.location,info.health?.message].filter(Boolean))].map(esc).join(" · ")+'</p>'));
    if(home) exceptions();
  }
  function services() {
    const expanded = $("service-table").querySelector("details")?.open;
    const rows = (info.services?.services || []).map(s => [s.service.name,...["direct","nfqws","vpn"].map(k => {
      const p = s.paths?.find(v=>v.path===k || k==="direct" && v.path==="current");
      if (!p?.available) return "—";
      return (p.path==="current"?"Локально · ":"")+(p.success ? p.duration_ms+" мс" : issue(p));
    }),date(s.checked_at)]);
    const errors = (info.services?.services || []).flatMap(s=>
      (s.paths || []).filter(p=>p.error).map(p=>[s.service.name,p.path,p.error]));
    put("service-table",table(["Сервис","Прямой / текущий","nfqws","VPN","Проверка"],rows,"Нет проверок. Добавьте ресурсы в параметрах.")+
      (errors.length?'<details class="fold"><summary>Подробности ошибок и пропущенных проверок</summary>'+
        table(["Сервис","Путь","Причина"],errors)+'</details>':""));
    const details = $("service-table").querySelector("details");
    if (details && expanded) details.open = true;
  }
  function dns(items) {
    put("answers",table(["Домен","DNS","Ответ","Время"],items.map(x=>[x.path,x.name,x.detail,x.ms+" мс"])));
  }
  let clients, selectedClient, clientQueries=[], clientLoading=false;
  const paths={vpn:"VPN",direct:"Напрямую",nfqws:"NFQWS",unknown:"Не определён",exclude:"Без VPN панели",default:"По правилам сервисов"};
  const clientName=d=>d.name || "Без имени";
  const clientState=d=>d.active===true?"В сети":d.active===false?"Не в сети":"Нет статуса";
  const clientTime=d=>[d.seen,d.dns?.last].filter(Boolean).sort((a,b)=>Date.parse(b)-Date.parse(a))[0];
  const clientRoute=d=>{
    const known=Object.keys(d.connections||{}).filter(k=>k!=="unknown");
    return known.length>1?"Смешанный":known.length?paths[known[0]]:"Не определён";
  };
  function clientIssues(d){
    const dns=d.dns;
    if(!dns)return "Нет данных DNS";
    return [dns.errors?"Ошибок DNS · "+dns.errors:"",dns.filtered?"Фильтр · "+dns.filtered:""].filter(Boolean).join(" / ") || "Ошибок DNS нет";
  }
  function devices(){
    if(!clients)return;
    const q=$("device-search").value.trim().toLowerCase(),filter=$("client-filter").value;
    const rows=clients.items.map((d,i)=>({d,i})).filter(({d})=>
      [d.name,d.ip,d.mac,d.interface].some(v=>v?.toLowerCase().includes(q)) &&
      ({all:true,online:d.active===true,errors:d.dns?.errors,filtered:d.dns?.filtered,rules:d.policy})[filter]);
    $("client-count").textContent="Показано "+rows.length+" из "+clients.items.length+
      (clients.keenetic?" · В сети "+clients.items.filter(d=>d.active===true).length:" · Статус Keenetic недоступен")+
      " · С ошибками DNS "+clients.items.filter(d=>d.dns?.errors).length;
    $("client-note").textContent="Маршрут оценён по IPv4-соединениям и меткам панели. Последняя активность учитывает данные Keenetic и DNS. "+
      (clients.adguard?"Показаны запросы за час из последних 512 КиБ журнала. Фильтрация учитывается отдельно от ошибок.":"Данные AdGuard Home недоступны или обнаружение доменов выключено.");
    const labels=["Устройство","IP-адрес","Статус","Маршрут","Активность","Диагностика"];
    put("devices",rows.length?'<div class="net-scroll"><table class="monitor-table"><thead><tr>'+labels.map(v=>'<th scope="col">'+v+'</th>').join("")+'</tr></thead><tbody>'+
      rows.map(({d,i})=>{
        const cells=['<button type="button" class="client-link" data-client="'+i+'">'+esc(clientName(d))+'</button>',
          esc(d.ip||"—"),'<span class="'+(d.active===true?"net-good":"")+'">'+clientState(d)+'</span>',
          esc(clientRoute(d))+(d.policy?'<small>Правило · '+esc(paths[d.policy])+'</small>':""),
          esc(date(clientTime(d))),'<span class="'+(d.dns?.errors?"net-bad":"")+'">'+clientIssues(d)+'</span>'];
        return "<tr>"+cells.map((v,j)=>'<td data-label="'+labels[j]+'">'+v+'</td>').join("")+"</tr>";
      }).join("")+'</tbody></table></div>':"<p>"+(clients.available?"Нет подходящих устройств.":"Нет данных о клиентах.")+"</p>");
  }
  async function loadClients(){
    if(clientLoading || !net || location.hash!=="#devices")return;
    clientLoading=true;$("clients-refresh").disabled=true;
    try{
      clients=await fetchJson("/api/network/devices");
      devices();
    }catch(e){$("client-count").textContent="Ошибка загрузки. "+e.message;}
    finally{clientLoading=false;$("clients-refresh").disabled=false;}
  }
  function openClient(d){
    selectedClient=d;clientQueries=[];
    $("clients").hidden=true;$("client-card").hidden=false;
    $("client-name").textContent=clientName(d)+" · "+(d.ip||d.mac);
    $("client-name").focus();
    $("client-card").scrollIntoView({block:"start"});
    const dns=d.dns, flows=Object.entries(d.connections||{}).map(([k,n])=>paths[k]+" · "+n);
    const data=[["Состояние",clientState(d)],["Последняя активность",date(clientTime(d))],["MAC",d.mac],["Интерфейс",d.interface||"—"],
      ["Привязка ARP",d.resolved?"Есть":"Нет подтверждения"],["Политика Keenetic",d.keen_policy||"—"],["Соединения IPv4",flows.join(", ")||"Нет данных"],
      ["Запросы DNS",dns?.queries],["Фильтрация",dns?.filtered],["Ошибки DNS",dns?.errors],["Последний DNS",date(dns?.last)]];
    put("client-overview",'<dl class="client-facts">'+data.map(([k,v])=>'<div><dt>'+esc(k)+'</dt><dd>'+esc(v)+'</dd></div>').join("")+'</dl>');
    $("client-status").textContent=d.resolved?"":"Для проверки и журнала нужна подтверждённая привязка IP к MAC.";
    $("ping").disabled=!d.resolved;
    $("journal").disabled=!clients.adguard || !d.resolved;
    $("query-box").hidden=true;$("query-search").value="";$("query-filter").value="";put("query-table","");
    $("route-status").textContent="";
    const restricted=!d.resolved || d.interface!==clients.lan;
    const reason=clients.routing || (restricted?"Для назначения нужен подтверждённый адрес в управляемой LAN.":"");
    $("policy").value=d.policy||"default";
    for(const option of $("policy").options)option.disabled=restricted && option.value!=="default";
    $("policy").disabled=$("apply-client").disabled=Boolean(clients.routing || (restricted && !d.policy));
    $("route-note").textContent=reason+" Правило действует по MAC для новых внешних IPv4-соединений. Исключение заменяет только VPN-маршруты сервисов панели прямым путём.";
  }
  function queryTable(){
    const filter=$("query-filter").value,q=$("query-search").value.trim().toLowerCase();
    const rows=clientQueries.filter(x=>(!filter||x.state===filter)&&x.domain.toLowerCase().includes(q));
    $("query-note").textContent="Показано "+rows.length+" из "+clientQueries.length+" · Последние 512 КиБ журнала AdGuard Home. Данные привязаны к IP на момент запроса.";
    const status={ok:"Без ошибок",unknown:"Нет ответа",filtered:"Фильтрация",error:"Ошибка DNS"};
    put("query-table",table(["Время","Домен","Тип","Результат","Причина или правило"],rows.map(x=>[date(x.at),x.domain,x.type,status[x.state],x.reason||"—"]),"Нет запросов по выбранным условиям."));
  }
  const clientAction=(kind,d,extra={})=>fetchJson("/api/network/device/"+kind,{
    method:"POST",headers:{"Content-Type":"application/json","X-Panel-Device":"confirm"},
    body:JSON.stringify({ip:d.ip,mac:d.mac,...extra})
  });
  function bindClients(){
    $("clients-refresh").onclick=loadClients;
    $("client-filter").onchange=devices;
    $("devices").onclick=e=>{
      const button=e.target.closest("[data-client]");
      if(button)openClient(clients.items[Number(button.dataset.client)]);
    };
    $("close-client").onclick=()=>{
      selectedClient=null;clientQueries=[];put("query-table","");
      $("client-card").hidden=true;$("clients").hidden=false;$("device-search").focus();
    };
    $("query-search").oninput=queryTable;$("query-filter").onchange=queryTable;
    action("ping",async()=>{
      const d=selectedClient;
      $("client-status").textContent="Проверяем доступность…";
      try{const r=await clientAction("ping",d);if(d===selectedClient)$("client-status").textContent=r.message;}
      catch(e){if(d===selectedClient)$("client-status").textContent=e.message;}
    });
    action("journal",async()=>{
      const d=selectedClient;
      $("query-box").hidden=false;$("query-note").textContent="Читаем журнал…";clientQueries=[];put("query-table","");
      try{
        const r=await fetchJson("/api/network/device/queries?"+new URLSearchParams({ip:d.ip,mac:d.mac}));
        if(d!==selectedClient)return;
        if(!r.adguard)throw new Error("Журнал AdGuard Home недоступен.");
        clientQueries=r.queries;queryTable();$("query-box").scrollIntoView({block:"start"});
      }catch(e){if(d===selectedClient)$("query-note").textContent=e.message;}
    });
    action("apply-client",async()=>{
      const d=selectedClient,policy=$("policy").value;
      if(!window.confirm("Применить «"+paths[policy]+"» для "+clientName(d)+" ("+d.mac+")? Изменится путь новых соединений."))return;
      $("route-status").textContent="Применяем правило…";
      try{
        const r=await clientAction("route",d,{policy});
        if(d===selectedClient)$("route-status").textContent=r.message;
        await loadClients();
      }catch(e){if(d===selectedClient)$("route-status").textContent=e.message;}
    });
  }
  const kinds={nfqws:"NFQWS",nf_detail:"Диагностика NFQWS",automation:"Автоматизация",quality:"Качество",service:"Сервис",storage:"Диск",network:"Сеть",config:"Настройки",location:"Локация",connection:"Соединение",route:"Маршрут",manual:"Вручную",dns:"DNS",recovery:"Восстановление"};
  function timeScale(start, period) {
    const step = period / 24;
    const duration = step < 3600000 ? "2 мин 30 с" : step / 3600000 + " ч";
    const ticks = Array.from({length: 7}, (_, i) => {
      const t = new Date(start + 4 * i * step);
      const time = pad2(t.getHours()) + ":" + pad2(t.getMinutes());
      const day = pad2(t.getDate()) + "." + pad2(t.getMonth() + 1);
      return `<time datetime="${t.toISOString()}" title="${date(t)}" style="left:${100 * i / 6}%">${time}${period >= 86400000 ? "<small>" + day + "</small>" : ""}</time>`;
    });
    return `<div class="net-axis"><span>Интервал · ${duration}</span><div class="net-ticks">${ticks.join("")}</div><span>Успешно</span></div>`;
  }
  function history() {
    const period=Number($("period").value)*3600000, end=Date.now(), start=end-period;
    const recent=events.filter(x=>Date.parse(x.at)>=start);
    if (logs) return renderEvents(recent);
    const graph=new Map(), locations=new Map();
    for(const x of recent) {
      if(x.kind==="location" || x.kind==="quality"){
        const v=locations.get(x.name)||{a:0,n:0,ok:0,total:0,ms:0};
        if(x.kind==="location"){v.a+=Number(x.ok);v.n++;}
        else{v.ok+=Number(x.ok);v.total++;if(x.ok)v.ms+=x.ms||0;}
        v.at=x.at;locations.set(x.name,v);
      }
      if(!["service","network","dns"].includes(x.kind))continue;
      const name=[x.name,x.path].filter(Boolean).join(" · ");
      if(!graph.has(name))graph.set(name,Array.from({length:24},()=>[0,0]));
      const b=graph.get(name)[Math.min(23,Math.floor((Date.parse(x.at)-start)*24/period))];
      b[0]+=Number(x.ok);b[1]++;
    }
    const series = Array.from(graph,([name,bins])=>{
      const ok=bins.reduce((s,b)=>s+b[0],0),n=bins.reduce((s,b)=>s+b[1],0);
      return '<div class="net-series"><span>'+esc(name)+'</span><div>'+bins.map(([good,total],i)=>{
        const title=date(new Date(start+period*i/24))+" — "+date(new Date(start+period*(i+1)/24))+
          (total ? " · Успешно "+good+"/"+total : " · Нет данных");
        return '<i title="'+esc(title)+'" style="--pct:'+(total?Math.round(good/total*100):0)+'%" class="'+(total?"measured":"")+'"></i>';
      }).join("")+'</div><strong>'+Math.round(ok/n*100)+'% · '+ok+'/'+n+'</strong></div>';
    }).join("");
    put("chart",series ? timeScale(start,period)+series : '<p>Нет замеров за период.</p>');
    put("locations",table(["Локация","Подключения","Успех VPN","Среднее время","Последний замер"],Array.from(locations,([k,v])=>[k,v.n?v.a+" / "+v.n:"—",v.total?Math.round(100*v.ok/v.total)+"% · "+v.ok+"/"+v.total:"—",v.ok?Math.round(v.ms/v.ok)+" мс":"—",date(v.at)])));
  }
  function renderEvents(recent) {
    const q=$("search").value.toLowerCase(),when=Date.parse($("time").value);
    $("period").disabled=!Number.isNaN(when);
    const filtered=(Number.isNaN(when)?recent:events.filter(x=>Math.abs(Date.parse(x.at)-when)<=300000))
      .filter(x=>(!$("alerts").checked||x.alert)&&[x.name,x.detail,x.path,kinds[x.kind]].join(" ").toLowerCase().includes(q)).reverse();
    const scroll = $("events").querySelector(".net-scroll");
    const top = scroll?.scrollTop || 0, left = scroll?.scrollLeft || 0;
    put("events",table(["Время","Тип","Компонент","Итог","Подробности"],filtered.slice(0,limit).map(x=>[date(x.at),kinds[x.kind], [x.name,x.path].filter(Boolean).join(" · "),x.ok?"Успех":"Ошибка",x.detail+(x.ms?" · "+x.ms+" мс":"")])));
    $("events").querySelector(".net-scroll")?.scrollTo(left, top);
    $("more").hidden=filtered.length<=limit;
  }
  function system() {
    const disk=info.disk;
    put("disk", disk.available
      ? '<p>'+bytes(disk.free)+' свободно из '+bytes(disk.total)+'</p><progress max="100" value="'+disk.used_percent+'" aria-label="Занято на диске"></progress>'
      : '<p>Нет данных о свободном месте.</p>');
    $("delivery").textContent=(info.webhook?"Webhook настроен. ":"Webhook задаётся переменной KVPN_WEBHOOK. ")+"Оповещения после двух сбоев подряд и при восстановлении. Для уведомлений браузера оставьте панель открытой.";
    put("backups", info.backups.map((name,i)=>'<div class="net-row"><code>'+esc(name)+'</code><button data-backup="'+i+'">Сравнить и восстановить</button></div>').join("")||"<p>Копий пока нет.</p>");
  }
  async function refresh(initial=false) {
    info=await fetchJson("/api/network");
    summary();
    if(!net)return;
    services();loadClients();system();
    if(initial) {
      for(const field of $("options").elements){
        if(!field.name)continue;
        if(field.type==="checkbox")field.checked=info.settings[field.name];
        else field.value=info.settings[field.name];
      }
    }
    if(info.report)dns(info.report.dns);
    events=await fetchJson("/api/network/history");
    history();
  }
  const notifyKey="kvpn-alerts";
  const canNotify=window.isSecureContext && "Notification" in window;
  function showAlerts(){
    if(!canNotify||Notification.permission!=="granted"||localStorage.getItem(notifyKey)!=="on")return;
    const last=localStorage.getItem("kvpn-last-alert")||"";
    const fresh=events.filter(x=>x.alert&&x.at>last);
    if(!fresh.length)return;
    const x=fresh[fresh.length-1];
    localStorage.setItem("kvpn-last-alert",x.at);
    const latest=new Map();
    for(const event of fresh)latest.set(event.kind==="automation"?"automation-"+event.name:"kvpn",event);
    for(const [tag,event] of latest){
      new Notification(event.name+" · "+(event.ok?"Восстановлено":"Сбой"),{body:event.detail,tag});
    }
  }
  async function refreshLogSizes() {
    try {
      const {disk} = await fetchJson("/api/network");
      const rows = disk.files.map(file => [file.name, bytes(file.bytes)]);
      const dns = disk.query_log?.found
        ? "журнал DNS обновлён " + date(disk.query_log.modified)
        : "журнал DNS не найден по настроенному пути";
      put("log-sizes-content", table(["Журнал", "Размер"], rows) +
        '<p class="net-note">AdGuard Home · ' + esc(dns) + '</p>');
    } catch (error) {
      $("log-sizes-content").textContent = "Не удалось получить размеры журналов. " + error.message;
    }
  }
  async function refreshJournal() {
    try {
      events=await fetchJson("/api/network/history");
      history();
      msg("");
    } catch (error) {
      if (!events.length) put("events", "");
      msg("Не удалось обновить журнал событий. " + error.message);
    }
  }
  if (logs) {
    $("search").value=new URLSearchParams(location.search).get("service")||"";
    const tabs = Array.from(document.querySelectorAll(".log-tabs a"));
    function selectLogTab() {
      const current = tabs.find(link => link.hash === location.hash) || tabs[0];
      for (const link of tabs) {
        const active = link === current;
        link.setAttribute("aria-current", active ? "page" : "false");
        document.getElementById(link.getAttribute("aria-controls")).hidden = !active;
      }
    }
    async function refreshRouteLog(){
      if(document.hidden || byId("log-routes").hidden)return;
      try{
        const data=await fetchJson("/api/resources/status",{cache:"no-store"});
        renderMonitoringResults(data.last_result,data.running);
      }catch(error){setText("monitor-status",error.message);}
    }
    selectLogTab();
    window.addEventListener("hashchange",()=>{selectLogTab();refreshRouteLog();});
    document.addEventListener("visibilitychange",refreshRouteLog);
    setInterval(refreshRouteLog,15000);
    const refreshLogsView = () => Promise.all([refreshJournal(), refreshLogSizes()]);
    refreshLogsView();
    document.getElementById("refresh-logs").addEventListener("click", refreshLogsView);
    document.addEventListener("logs-cleared", refreshLogSizes);
    for (const id of ["search","period","time","alerts"]) {
      $(id).addEventListener("input",()=>{
        limit=50;
        $("events").querySelector(".net-scroll")?.scrollTo(0,0);
        history();
      });
    }
    $("more").onclick=()=>{limit+=50;history();};
  }
  const schedules={
    network:["Сеть","diagnostics","enabled","interval"],
    services:["Сервисы","automation","enabled","check_interval"],
    vpn:["VPN","vpn_health","scheduled","check_interval"]
  };
  let changingSchedule=false;
  function showAutomation(data){
    if(!home)return;
    const items=data?.items;
    $("schedules").hidden=!items;
    $("auto-next").hidden=true;
    $("auto-count").textContent="";
    if(!items){
      $("auto-summary").textContent="Нет актуальной сводки.";
      return;
    }
    const active=items.filter(x=>x.enabled);
    $("auto-count").textContent="Включено "+active.length+" из "+items.length;
    const label={paused:"пауза",pending:"ожидание",error:"сбой"};
    $("auto-summary").innerHTML=active.length?active.map(x=>
      '<span class="'+(x.status==="error"?"monitor-error":x.status==="ok"?"monitor-ok":"")+'">'+esc(x.name)+(label[x.status]?" ("+label[x.status]+")":"")+'</span>'
    ).join(" · "):"Нет включённых автоматизаций.";
    const trial=Boolean(currentConfig.trial);
    $("auto-trial").hidden=!trial;
    for(const button of $("schedules").querySelectorAll("button")){
      const key=button.dataset.schedule;
      const [name,section,,intervalKey]=schedules[key];
      const item=items.find(x=>x.key===key);
      const interval=currentConfig[section]?.[intervalKey];
      const period=interval%60===0?interval/60+" мин":interval+" сек";
      button.disabled=trial || !interval || changingSchedule || !item;
      button.setAttribute("aria-pressed",String(Boolean(item?.enabled)));
      button.textContent=name+" · "+(!item?"—":item.enabled?(interval?period:"Вкл."):"Выкл.");
      button.title=trial?"Изменения отключены в тестовой версии":(item?.enabled?"Остановить":"Включить")+" проверки по расписанию";
    }
    const next=$("auto-next").dataset.next;
    if(next && active.some(x=>x.key==="services")){
      $("auto-next").textContent="Сервисы · "+next;
      $("auto-next").hidden=false;
    }
  }
  if(home)$("schedules").addEventListener("click",async event=>{
    const button=event.target.closest("button[data-schedule]");
    if(!button || button.disabled || changingSchedule)return;
    const key=button.dataset.schedule;
    const [name,section,flag,intervalKey]=schedules[key];
    const enable=button.getAttribute("aria-pressed")!=="true";
    const text=message=>{$("auto-feedback").textContent=message;};
    changingSchedule=true;
    const buttons=$("schedules").querySelectorAll("button");
    buttons.forEach(b=>b.disabled=true);
    try{
      const config=await fetchJson("/api/config",{cache:"no-store"});
      if(config.trial)return;
      if(config[section][flag]===enable){text("Расписание уже изменено. Обновляем сводку.");return;}
      const effects={
        network:config.diagnostics.repair_proxy?"перезапуск Proxy0":"",
        vpn:config.vpn_health.enabled?"восстановление VPN":"",
        services:[config.monitoring.auto_add?"добавление сервисов":"",config.monitoring.manage_routes?"применение маршрутов":""].filter(Boolean).join(", ")
      };
      const detail=effects[key]?" Зависимые действия — "+effects[key]+".":"";
      const period=enable?" Интервал — "+config[section][intervalKey]+" сек.":"";
      if(!confirm((enable?"Включить":"Остановить")+" проверки по расписанию «"+name+"»?"+period+detail))return;
      await post("automation/update",key==="services"?{enabled:enable}:{[section]:{[flag]:enable}});
      if(currentConfig[section])currentConfig[section][intervalKey]=config[section][intervalKey];
      if(key==="services")await loadState().catch(()=>{});
      text(name+" · расписание "+(enable?"включено":"остановлено")+".");
    }catch(error){text(error.message);}
    finally{
      changingSchedule=false;
      setTimeout(readAvailability,800);
    }
  });
  const availabilityList=document.getElementById("automation-availability");
  const warning=document.createElement("section");
  warning.className="automation-warning";
  warning.hidden=true;
  warning.setAttribute("role","status");
  document.querySelector(".topbar")?.after(warning);
  let readingAvailability=false;
  async function readAvailability(){
    if(readingAvailability || document.hidden)return;
    readingAvailability=true;
    const controller=new AbortController();
    const timeout=setTimeout(()=>controller.abort(),8000);
    try{
      const data=await fetchJson("/api/automation/availability",{cache:"no-store",signal:controller.signal});
      if(!data?.items){
        setTimeout(readAvailability,2000);
        return;
      }
      showAutomation(data);
      const errors=data.items.filter(x=>x.enabled && x.status==="error");
      const link=x=>'<a href="'+esc(x.link)+'">'+esc(x.name)+'</a>';
      warning.innerHTML=errors.length?'<strong>Проблемы с автоматизацией</strong>'+errors.map(x=>
        '<div>'+link(x)+' — '+esc(x.detail)+'</div>').join(""):"";
      warning.hidden=!errors.length;
      if(availabilityList){
        availabilityList.textContent="Доступность автоматизаций · Проверено "+date(data.checked_at)+(currentConfig.trial?" · Тестовый режим, только просмотр":"");
        for(const row of form.querySelectorAll("[data-automation]")){
          const x=data.items.find(item=>item.key===row.dataset.automation);
          const cell=row.querySelector(".readiness");
          cell.textContent=x?.detail || "Нет данных";
          cell.className="readiness"+(x?.status==="ok"?" monitor-ok":x?.status==="error" && x.enabled?" monitor-error":"");
          if(x?.status==="error"){
            const action=document.createElement("a");
            const required={repair:"vpn",proxy:"network",auto:"services"}[x.key];
            const target=required && x.detail.includes("расписание") && form.querySelector('[data-automation="'+required+'"]');
            if(target){
              action.href="#automation-config";
              action.onclick=event=>{
                event.preventDefault();
                target.scrollIntoView({block:"center"});
                target.querySelector("input").focus({preventScroll:true});
              };
              action.textContent="К расписанию";
            }else{
              action.href=x.detail.includes("CLI")?"/settings.html#cli-config":x.link;
              action.textContent="Настроить";
            }
            cell.append(" ",action);
          }
        }
      }
    }catch{
      showAutomation(null);
      warning.textContent="Не удалось получить статус автоматизаций. Проверьте связь с панелью. Повторим запрос автоматически.";
      warning.hidden=false;
      if(availabilityList){
        availabilityList.textContent="Нет актуальных данных";
        for(const cell of form.querySelectorAll(".readiness")){cell.className="readiness";cell.textContent="—";}
      }
    }finally{
      clearTimeout(timeout);
      readingAvailability=false;
    }
  }
  readAvailability();
  setInterval(readAvailability,30000);
  document.addEventListener("visibilitychange",readAvailability);
  document.addEventListener("availability-refresh",()=>setTimeout(readAvailability,1200));

  if(net||home)refresh(true).catch(e=>put("headline",esc(e.message)));
  setInterval(async()=>{
    try{
      if (logs && !document.hidden) {
        await Promise.all([refreshJournal(), refreshLogSizes()]);
        showAlerts();
      } else if((canNotify && localStorage.getItem(notifyKey)==="on") || (net && !document.hidden)){
        events=await fetchJson("/api/network/history");showAlerts();if(net)history();
      }
      if((net||home)&&!document.hidden){
        info=await fetchJson("/api/network");
        summary();
        if(net){services();if(!selectedClient)loadClients();}
        if(home) await loadState();
      }
    }catch(e){msg(e.message);}
  },60000);
  function installRecoveryWizard() {
    const dialog = document.createElement("dialog");
    dialog.className = "updates-dialog recovery-dialog";
    dialog.setAttribute("aria-labelledby","recovery-title");
    dialog.innerHTML = `<header><h2 id="recovery-title">Восстановление доступа</h2>
      <button type="button" class="ghost updates-close" aria-label="Закрыть">×</button></header>
      <form class="updates-content">
        <p role="status" aria-live="polite"></p>
        <div class="recovery-plan"></div>
        <footer><button type="button" class="ghost">Обновить план</button>
          <button type="button" class="ghost stop-recovery" hidden>Остановить</button>
          <button type="submit" class="primary">Запустить восстановление</button></footer>
      </form>`;
    document.body.append(dialog);
    const form = dialog.querySelector("form"), plan = dialog.querySelector(".recovery-plan");
    const status = dialog.querySelector("[role=status]"), close = dialog.querySelector(".updates-close");
    const reload = dialog.querySelector("footer .ghost"), start = dialog.querySelector(".primary");
    let busy = false, report, config, target, jobID, stopped, wake;
    const stop = dialog.querySelector(".stop-recovery");
    const recoveryPost = data => fetchJson("/api/network/recovery", {
      method:"POST", headers:{"Content-Type":"application/json","X-Panel-Recovery":"confirm"},
      body:JSON.stringify(data)
    });
    stop.onclick = async () => {
      stop.disabled = true;
      try {
        if (jobID) await recoveryPost({stop:true,id:jobID});
        stopped = true;
        status.textContent = "Останавливаем поиск…";
        wake?.();
      } catch (error) {status.textContent = error.message;stop.disabled=false;}
    };
    const pause = ms => new Promise(resolve => {
      const timer = setTimeout(() => {wake=null;resolve();}, ms);
      wake = () => {clearTimeout(timer);wake=null;resolve();};
    });
    async function followJob(id) {
      jobID=id;
      stop.hidden=stop.disabled=false;
      try {
        for (;;) {
          await pause(1500);
          const state = await fetchJson("/api/network/recovery",{cache:"no-store"});
          if (state?.id!==id) throw new Error("План изменился. Обновите результаты.");
          status.textContent = state.message;
          if (!state.running) return state.message;
        }
      } finally {jobID=null;stop.hidden=true;}
    }
    async function verifyUntilSuccess(data) {
      const required=Number(data.confirmation_checks);
      let passed=0;
      stop.hidden=stop.disabled=false;
      while (!stopped) {
        status.textContent = "Проверяем VPN · "+passed+" из "+required+" подряд";
        const r=await post("network/check");
        const path=r.mode==="tun-policy"?r.tunnel:r.socks;
        passed=r.wan.success && r.component_ok && path.success ? passed+1 : 0;
        if (passed>=required || stopped) break;
        const seconds=passed ? 1 : config.vpn_health.cooldown_seconds;
        status.textContent = "Успешных проверок подряд · "+passed+" из "+required+". Повтор через "+seconds+" сек.";
        await pause(seconds*1000);
      }
      stop.hidden=true;
      return stopped ? "Проверка остановлена." : "VPN доступен · успешных проверок подряд "+passed+".";
    }
    const field = name => form.elements.namedItem(name);
    const busyState = value => {
      busy = value;
      close.disabled = reload.disabled = start.disabled = value;
      for (const input of plan.querySelectorAll("input,select")) input.disabled = value;
    };
    close.onclick = () => dialog.close();
    dialog.oncancel = e => { if (busy) e.preventDefault(); };
    const fault = r => !r.wan.success ? "" : r.target ||
      (r.device && r.socks.success && !r.tunnel.success && r.component_ok ? "Proxy0" : "");
    const failures = data => (data?.services || []).filter(s => s.paths.some(p => p.available && !p.success));
    const serviceRow = s => {
      const bad = s.paths.find(p=>p.available && !p.success);
      const good = s.paths.filter(p=>p.success).map(p=>({direct:"напрямую",current:"текущий путь",vpn:"VPN",nfqws:"nfqws"})[p.path]);
      return `<li>${esc(s.service.name)} · ${esc(issue(bad))}${good.length ? " · доступен "+esc(good.join(", ")) : ""}</li>`;
    };
    async function prepare() {
      if (busy) return;
      plan.replaceChildren();
      busyState(true);
      status.textContent = "Проверяем провайдера, маршрут и DNS…";
      try {
        stopped=false;
        const active=await fetchJson("/api/network/recovery",{cache:"no-store"});
        if (active?.running) {
          status.textContent=active.message;
          status.textContent=await followJob(active.id);
          busyState(false);
          start.disabled=true;
          return;
        }
        report = await post("network/check");
        config = await fetchJson("/api/config");
        await refresh();
        target = fault(report);
        const vpn = report.mode !== "nfqueue";
        const cli = vpn ? await fetchJson("/api/adguardvpn/status") : null;
        const key = cli && cliViews[cli.cli_state] ? cli.cli_state : "error";
        if (cli) renderVpnStatus(cli);
        const needsCLI = vpn && key !== "connected";
        if (needsCLI && target === "VPN") target = "";
        const dnsFailed = report.dns.some(x=>!x.ok);
        const failed = failures(info.services);
        const health = config.vpn_health;
        const trial = config.trial;
        const label = target==="VPN" ? "Восстановить VPN" : target==="Proxy0" ? "Перезапустить Proxy0" : "Восстановить "+target;
        status.textContent = report.summary;
        const rows = [];
        if (!report.wan.success) rows.push('<article><strong>Сначала проверьте провайдера</strong>Проверьте кабель и состояние WAN на Keenetic. Переключение VPN приостановлено.</article>');
        if (needsCLI) {
          const [title,action] = cliViews[key];
          rows.push(`<article><strong>${title}</strong>
            <small>${key==="offline" ? "Подключить VPN с автоматическим выбором локации." : "Сначала проверьте CLI, затем обновите план восстановления."}</small>
            <button type="button" class="ghost" data-cli-action ${trial && key!=="error" ? "disabled":""}>${action}</button></article>`);
        }
        if (target) rows.push(`<article><label class="checkbox-label"><input type="checkbox" name="repair" checked> ${esc(label)}</label>
          <small>${target==="Proxy0" ? "Убедитесь, что "+esc(report.device)+" соответствует Proxy0. " : ""}Возможен перерыв связи для всех устройств. Перед действием мастер повторно подтвердит сбой.</small></article>`);
        else if (!needsCLI && !report.component_ok && report.wan.success) rows.push(`<article>${esc(report.mode_message)}<a href="/settings.html#vpn-health-config">Проверить режим восстановления</a></article>`);
        if (vpn && !needsCLI && (target==="VPN" || !target && report.component_ok && report.wan.success)) {
          status.textContent = "Получаем список локаций…";
          const locations = await fetchJson("/api/adguardvpn/locations").catch(()=>({}));
          const cities = (locations.items || []).filter(i=>i.city).sort((a,b)=>(parseInt(a.score)||Infinity)-(parseInt(b.score)||Infinity));
          rows.push(`<article><strong>VPN · ${esc(report.location || "нет подключения")}</strong>
            <label>Локация для восстановления<select name="location">
              <option value="">Автоматически</option>
              ${cities.map(i=>`<option value="${escapeAttribute(i.city)}">${esc(i.country)} · ${esc(i.city)}${Number.isFinite(Number(i.score))?" · "+esc(i.score)+" мс":""}</option>`).join("")}
            </select></label>
            <small class="location-note"></small>
            <label class="checkbox-label"><input type="checkbox" name="until_success" ${health.until_success?"checked":""}> До успешного подключения</label>
            <small class="repeat-note" hidden></small>
            <div class="field-grid">
              <label>Запасных локаций<input type="number" name="max_locations" min="1" max="10" value="${health.max_locations}" required></label>
              <label>Успешных проверок подряд<input type="number" name="confirmation_checks" min="2" max="5" value="${health.confirmation_checks}" required></label>
            </div>
            <small>${target ? "При неудаче мастер попробует вернуть прежнюю локацию." : "VPN работает. Мастер не будет менять локацию."}</small></article>`);
        }
        if (dnsFailed) rows.push(`<article><label class="checkbox-label"><input type="checkbox" name="dns" checked> Повторить проверку DNS</label>
          <label>Серверы для сравнения<input name="resolvers" required value="${escapeAttribute(config.diagnostics.resolvers)}"></label>
          <small>Домен · ${esc(config.diagnostics.domain)}. DNS роутера не изменится.</small></article>`);
        if (failed.length) rows.push(`<article><strong>Ошибки при последних проверках · ${failed.length}</strong>
          <ul>${failed.slice(0,4).map(serviceRow).join("")}</ul>
          <a href="/settings.html#monitoring-config">Настроить сервисы и маршруты</a></article>`);
        rows.push(`<label class="checkbox-label"><input type="checkbox" name="services" ${failed.length && !config.monitoring.manage_routes && report.wan.success ? "checked":""}> Запустить цикл проверки сервисов</label>
          <small>До ${config.monitoring.max_services} сервисов за цикл.${config.monitoring.manage_routes ? " Могут примениться сохранённые правила маршрутизации." : ""}</small>
          <small>${trial ? "Тестовый режим. Доступны только проверки." : "Настройки действуют один раз. Расписания не изменятся."}</small>`);
        plan.innerHTML = rows.join("");
        const cliButton = plan.querySelector("[data-cli-action]");
        if (cliButton) cliButton.onclick = async () => {
          if (key==="error") return prepare();
          if (key==="offline") {
            busyState(true);
            cliButton.disabled=true;
            status.textContent="Подключаем VPN…";
            try {
              const outcome=await post("adguardvpn/connect",{location:""});
              await loadVpnStatus();
              if (!outcome.success) throw new Error(outcome.message || "Подключение не удалось.");
              busyState(false);
              await prepare();
            } catch(error) {
              busyState(false);
              cliButton.disabled=false;
              status.textContent=error.message;
            }
            return;
          }
          dialog.close();
          await cliAction(key,cliButton);
        };
        status.textContent = report.summary;
        const sync = () => {
          const repair = field("repair")?.checked;
          if (field("location")) {
            const auto = !field("location").value;
            const continuous=field("until_success").checked;
            field("max_locations").closest("label").hidden = !auto || continuous;
            field("max_locations").disabled = !auto || continuous;
            const note=plan.querySelector(".repeat-note");
            note.hidden=!continuous;
            note.textContent="Без ограничения числа циклов. Пауза после неудачи · "+health.cooldown_seconds+" сек. "+
              (repair && !trial ? "Поиск продолжится после закрытия страницы. Для остановки снова откройте мастер." : "Пока мастер открыт, проверяем текущий VPN без переключения локации.");
            plan.querySelector(".location-note").textContent = auto ?
              "Сначала текущая и последняя рабочая локации, затем доступные из списка CLI. Пинг не гарантирует доступ к сайту." :
              "Только выбранный город, без перебора других локаций.";
          }
          if (field("dns")) field("resolvers").disabled = !field("dns").checked;
          start.textContent = repair && !trial ? "Запустить восстановление" : "Запустить проверки";
        };
        busyState(false);
        form.onchange = sync;
        sync();
      } catch(e) {
        status.textContent = e.message;
        busyState(false);
        start.disabled = true;
      }
    }
    reload.onclick = prepare;
    $("configure").onclick = () => {dialog.showModal();prepare();};
    form.onsubmit = async e => {
      e.preventDefault();
      if (busy) return;
      const data = Object.fromEntries(new FormData(form));
      const repair = data.repair && !config.trial;
      const notes = [];
      busyState(true);
      try {
        if (data.dns) {
          status.textContent = "Проверяем DNS…";
          const results = await post("network/dns",{domain:config.diagnostics.domain,resolvers:data.resolvers});
          notes.push(...results.map(x=>x.name+" · "+x.detail));
        }
        if (repair) {
          status.textContent = "Подтверждаем причину сбоя…";
          const job=await recoveryPost({mode:report.mode,target,location:data.location,
            until_success:Boolean(data.until_success),max_locations:data.max_locations && Number(data.max_locations),
            confirmation_checks:data.confirmation_checks && Number(data.confirmation_checks)});
          notes.push(await followJob(job.id));
        } else if (data.until_success) {
          notes.push(await verifyUntilSuccess(data));
        }
        if (stopped) return;
        status.textContent = "Проверяем результат…";
        const after = await post("network/check");
        notes.push(after.summary);
        if (data.services && after.wan.success) {
          const state = await fetchJson("/api/resources/status");
          if (!state.running) await post("resources/check");
          notes.push("Проверка сервисов запущена. Результаты появятся в диагностике сети.");
        }
        await Promise.all([refresh(),loadVpnStatus(),loadState()]);
      } catch(err) { notes.push(err.message); }
      finally {
        busyState(false);
        stop.hidden=true;
        start.disabled = true;
        plan.replaceChildren();
        status.textContent = notes.join("\n");
      }
    };
  }
  if (net || home) installRecoveryWizard();
  action("run",async()=>{
    const panel = document.getElementById("net-summary");
    panel.setAttribute("aria-busy","true");
    try {
      await post("network/check");
      await refresh();
      if(home) await Promise.all([loadVpnStatus(), loadState()]);
    } finally {
      panel.removeAttribute("aria-busy");
    }
  });
  action("services",async()=>{
    const feedback=home?text=>{$("auto-feedback").textContent=text;}:msg;
    feedback("Проверяем сервисы…");
    const previous=await fetchJson("/api/resources/status");
    const last=previous.last_result?.checked_at;
    if(!previous.running)await post("resources/check");
    for(let i=0;i<125;i++){
      await new Promise(resolve=>setTimeout(resolve,1000));
      const s=await fetchJson("/api/resources/status");
      if(!s.running && s.last_result?.checked_at && s.last_result.checked_at!==last){await refresh();feedback(s.last_result.message);await readAvailability();return;}
    }
    feedback("Обновите результаты через минуту.");
  });
  if(!net)return;
  function tab(){
    const hash=location.hash.slice(1);
    if(hash==="devices") loadClients();
    else if(selectedClient) $("close-client").click();
    const active=["devices","history","system"].includes(hash)?hash:"overview";
    document.querySelectorAll("[data-network]").forEach(el=>el.hidden=el.dataset.network!==active);
    document.querySelectorAll(".net-nav a").forEach(a=>a.setAttribute("aria-current",a.hash==="#"+active?"page":"false"));
  }
  bindClients();tab();window.addEventListener("hashchange",tab);
  $("period").oninput=history;
  $("device-search").oninput=devices;
  action("refresh",()=>refresh());

  action("long",async()=>{
    $("long-result").textContent="Проверяем соединение…";
    try{const x=await post("network/connection");$("long-result").textContent=x.detail+" · "+(x.ms||0)+" мс";await refresh();}
    catch(e){$("long-result").textContent=e.message;}
  });
  action("backup",async()=>{await post("network/backup");await refresh();msg("Копия сохранена.");});
  $("backups").onclick=e=>{
    const button=e.target.closest("[data-backup]");if(!button)return;
    perform(button,async()=>{
      const name=info.backups[button.dataset.backup],diff=await post("network/compare",{name});
      if(!diff.fields.length){msg("Настройки совпадают.");return;}
      if(!confirm("Восстановить "+name+"? Активные соединения могут прерваться. Изменятся поля\n"+diff.fields.join("\n")))return;
      await post("backups/restore",{name});await refresh(true);msg("Настройки восстановлены. После смены адреса или порта перезапустите панель.");
    });
  };
  const probe=$("probe"), input=name=>probe.elements.namedItem(name);
  const probeAdd=$("probe-add"), probeRun=byId("run-check");
  let checkedService=null;
  function resetProbeResult(){
    checkedService=null;
    probeAdd.hidden=true;
    $("probe-status").textContent="";
    $("probe-results").replaceChildren();
  }
  function selectProbe(){
    resetProbeResult();
    const item=currentConfig.monitoring.services.find(s=>s.url===input("saved_url").value);
    input("url").readOnly=!!item;
    input("url").value=item?.url||"";
    input("expected_text").value=item?.expected_text||"";
    input("timeout_seconds").value=item?.timeout_seconds??currentConfig.monitoring.timeout_seconds;
    input("attempts").value=item?.attempts??1;
    input("retry_delay").value=item?.retry_delay??0;
    $("probe-note").textContent=(item?.check_urls?"Включены дополнительные URL сервиса. ":"")+
      "До 2 минут на проверку. Для локальных адресов доступен только текущий путь. Настройки и маршруты не изменятся.";
  }
  function populateProbes(){
    const select=input("saved_url");
    select.replaceChildren(new Option("Произвольный URL",""));
    for(const s of currentConfig.monitoring.services){
      select.add(new Option((s.name||s.url)+(s.monitor===false?" · мониторинг выключен":""),s.url));
    }
    probeRun.disabled=false;
    selectProbe();
  }
  document.addEventListener("probe-config-ready",populateProbes);
  if(currentConfig.monitoring)populateProbes();
  input("saved_url").onchange=selectProbe;
  probe.oninput=resetProbeResult;
  probe.onsubmit=async e=>{
    e.preventDefault();
    if(probeRun.disabled)return;
    const values=Object.fromEntries(new FormData(probe));
    for(const key of ["timeout_seconds","attempts","retry_delay"])values[key]=Number(values[key]);
    resetProbeResult();
    const controls=Array.from(probe.elements);
    controls.forEach(el=>el.disabled=true);
    $("probe-status").textContent="Проверяем доступ…";
    try{
      const started=await post("actions/check",values);
      for(let n=0;n<135;n++){
        await new Promise(resolve=>setTimeout(resolve,1000));
        const result=await fetchJson("/api/actions/check",{cache:"no-store"});
        if(result?.id!==started.id)throw Error("Проверка сменилась. Запустите её ещё раз.");
        if(result.running)continue;
        put("probe-results",table(["Путь","Результат","HTTP","Попытки","Время"],result.paths.map(p=>[
          pathsRU[p.path],p.success?"Доступно":p.error||"Нет данных",p.status_codes?.join(", ")||"—",
          p.available?p.attempts:"—",p.available?p.duration_ms+" мс":"—"])));
        $("probe-status").textContent="Проверено "+date(result.checked_at)+" · Доступных путей — "+result.paths.filter(p=>p.success).length+" из "+result.paths.length;
        if(!values.saved_url&&!currentConfig.monitoring.services.some(s=>s.url===values.url)){
          const {url,expected_text,timeout_seconds,attempts,retry_delay}=values;
          const name=new URL(url).hostname;
          checkedService={url,name,domains:name,expected_text,timeout_seconds,attempts,retry_delay,monitor:true,policy:"monitor"};
          probeAdd.hidden=false;
          probeAdd.textContent=currentConfig.trial?"Добавить в редактор":"Добавить в мониторинг";
          if(currentConfig.trial)$("probe-status").textContent+=" · В тестовом режиме доступен только черновик.";
        }
        return;
      }
      throw Error("Истекло время ожидания.");
    }catch(error){$("probe-status").textContent=error.message;}
    finally{controls.forEach(el=>el.disabled=false);}
  };
  probeAdd.onclick=async()=>{
    if(!checkedService)return;
    const draft=checkedService;
    probeAdd.disabled=true;
    try{
      if(currentConfig.trial){
        sessionStorage.setItem("kvpn.trial.serviceDraft",JSON.stringify({original:draft.url,draft}));
        location.assign("/settings.html#monitoring-config");
        return;
      }
      const m=currentConfig.monitoring;
      await saveServices(m,[...m.services,draft]);
      input("saved_url").value=draft.url;
      selectProbe();
      $("probe-status").textContent="Сервис добавлен в режиме наблюдения.";
    }catch(error){$("probe-status").textContent=error.message;}
    finally{probeAdd.disabled=false;}
  };
  $("options").onsubmit = e => {
    e.preventDefault();
    const button = e.submitter || $("compare-dns");
    const values = Object.fromEntries(new FormData(e.target));
    perform(button, async () => {
      if (button === $("compare-dns")) {
        dns(await post("network/dns", values));
        return;
      }
      info.settings = await post("network/settings", values);
      msg("Параметры DNS сохранены.");
    });
  };
  function notifyLabel(){
    $("notify").textContent=!canNotify?"Уведомления требуют HTTPS или localhost":localStorage.getItem(notifyKey)==="on"?"Отключить уведомления":"Включить уведомления";
    $("notify").disabled=!canNotify;
  }
  notifyLabel();
  $("notify").onclick=async()=>{
    if(localStorage.getItem(notifyKey)==="on")localStorage.removeItem(notifyKey);
    else if(await Notification.requestPermission()==="granted"){localStorage.setItem("kvpn-last-alert",new Date().toISOString());localStorage.setItem(notifyKey,"on");}
    else msg("Браузер не разрешил уведомления.");
    notifyLabel();
  };
})();
