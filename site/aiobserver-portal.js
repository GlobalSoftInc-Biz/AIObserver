'use strict';
const TZ='America/New_York';
const ACTIONS=new Set(['link_clicked','button_clicked','input_changed','checkbox_changed','selection_changed','form_submitted']);
const E=s=>String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const number=n=>Number(n||0).toLocaleString('en-US');
function duration(n){n=Math.max(0,Math.round(Number(n)||0));return n>=3600?`${Math.floor(n/3600)}h ${Math.floor(n%3600/60)}m`:n>=60?`${Math.floor(n/60)}m ${n%60}s`:`${n}s`;}
function dateKey(s){const p=Object.fromEntries(new Intl.DateTimeFormat('en-US',{timeZone:TZ,year:'numeric',month:'2-digit',day:'2-digit'}).formatToParts(new Date(s)).map(p=>[p.type,p.value]));return `${p.year}-${p.month}-${p.day}`;}
function clock(s){return new Intl.DateTimeFormat('en-US',{timeZone:TZ,hour:'numeric',minute:'2-digit',second:'2-digit'}).format(new Date(s));}
function stamp(s){return new Intl.DateTimeFormat('en-US',{timeZone:TZ,month:'short',day:'numeric',hour:'numeric',minute:'2-digit'}).format(new Date(s));}
function pathName(url){try{return decodeURIComponent(new URL(url).pathname).split('/').pop().replace(/\.(aspx?|html?)$/i,'');}catch{return 'Unknown page';}}
function pageName(url){let n=pathName(url);return n.replace(/[_-]+/g,' ').replace(/([a-z])([A-Z])/g,'$1 $2')||'Home';}
function fieldName(d){let raw=d.name||d.id||'',s=raw.split(/\$|_/).pop();return s.replace(/^(txt|tb|ddl|chk|cmd|btn|rbl)/i,'').replace(/([a-z])([A-Z])/g,'$1 $2')||d.label||'Field';}
function action(e){let d=e.details||{},label=(d.label||'').trim(),name=fieldName(d),p=d.postbackArgument;
 if(p&&/^Page\$/.test(p))return {title:'Moved to results page '+p.slice(5),kind:'paging',icon:'↗'};
 if(e.type==='input_changed')return {title:(d.value===''?'Cleared ':'Entered ')+name,value:d.value===''?'(empty)':String(d.value??''),kind:'input',icon:'✎'};
 if(e.type==='checkbox_changed')return {title:(d.checked?'Checked ':'Unchecked ')+(label&&label.length<80?label:name),value:d.checked?'Selected':'Not selected',kind:'input',icon:d.checked?'✓':'□'};
 if(e.type==='selection_changed')return {title:'Changed '+name,value:(d.values||[]).map(v=>v.label||v.value).join(', ')||'(no selection)',kind:'input',icon:'≡'};
 if(e.type==='link_clicked')return {title:'Clicked '+(label||'a link'),kind:'link',icon:'↗'};
 if(e.type==='button_clicked')return {title:'Clicked '+(label||name||'a button'),kind:'button',icon:'▸'};
 if(e.type==='form_submitted')return {title:'Submitted the form',kind:'form',icon:'↑'};
 const labels={page_opened:['Opened this page','○'],page_left:['Left this page','↗'],page_restored:['Returned with browser Back / Forward','↶'],page_hidden:['Page became hidden','◌'],page_visible:['Page became visible','◉'],page_blurred:['Switched focus away','◌'],page_focused:['Returned focus to this page','◉'],page_checkpoint:['Time checkpoint','·']};
 return {title:(labels[e.type]||[e.type.replace(/_/g,' ')])[0],kind:'quiet',icon:(labels[e.type]||['','·'])[1]};
}
function eventHTML(e){const d=e.details||{},a=action(e);let extra='';if(a.value!==undefined)extra+=`<div class="field-label">${e.type==='input_changed'?'VALUE ENTERED':'RECORDED SELECTION'}</div><div class="value">${E(a.value)}</div>`;if(d.rowText){const context=E(d.rowText).replace(/\t/g,' · ');extra+=/gv|grid/i.test(d.tableId||'')?`<div class="record"><strong>Associated record${d.rowIndex!==undefined?' · row '+E(d.rowIndex):''}</strong>${context}</div>`:`<details><summary>Surrounding page text</summary><div class="record">${context}</div></details>`;}if(d.href&&/^https?:\/\//.test(d.href)&&!/\/null(?:[?#]|$)/.test(d.href))extra+=`<a href="${E(d.href)}" target="_blank" rel="noopener noreferrer">${E(d.href)} ↗</a>`;
 const meta=[['Control',d.id||d.name],['Grid',d.tableId||d.postbackTarget],['Paging',d.postbackArgument],['Form',d.formId]].filter(x=>x[1]);if(meta.length)extra+=`<details><summary>Element context</summary><dl>${meta.map(([k,v])=>`<dt>${k}</dt><dd>${E(v)}</dd>`).join('')}</dl></details>`;
 return `<div class="event ${a.kind}"><time datetime="${E(e.at)}">${E(clock(e.at))}</time><div class="event-mark"><span>${a.icon}</span></div><div class="event-body"><h3>${E(a.title)}</h3>${extra}</div></div>`;}
function bars(items){const max=Math.max(...items.map(x=>x[1]),1);return `<div class="bar-list">${items.map(([n,v])=>`<div class="bar-row"><span>${E(n)}</span><div class="bar-track"><div class="bar-fill" style="width:${100*v/max}%"></div></div><strong>${number(v)}</strong></div>`).join('')}</div>`;}
