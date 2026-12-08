'use strict';
const $=s=>document.querySelector(s), $$=s=>[...document.querySelectorAll(s)];
let user=null,offset=0,total=0,section='overview',view='list',selected=null,loadSerial=0,toastTimer;
const node=(tag,text,cls)=>{const e=document.createElement(tag);if(text!==undefined)e.textContent=text;if(cls)e.className=cls;return e};
const labels={open:'Open',in_progress:'In progress',resolved:'Resolved'};
const stamp=t=>new Date(t*1000).toLocaleString([], {month:'short',day:'numeric',hour:'2-digit',minute:'2-digit'});
const initials=n=>(n||'?').split(' ').map(s=>s[0]).slice(0,2).join('').toUpperCase();
const statusBadge=s=>node('span',labels[s],'badge '+s);
function toast(text,error=false){clearTimeout(toastTimer);$('#toast').textContent=text;$('#toast').className=error?'error-toast':'';$('#toast').hidden=false;toastTimer=setTimeout(()=>$('#toast').hidden=true,error?10000:4500)}
function errorMessage(detail) {
  if (typeof detail === 'string') return detail;
  if (!Array.isArray(detail) || !detail.length) return 'Check the form fields and try again.';
  const issue = detail[0];
  const field = issue.loc?.at(-1);
  const labels = {title:'Subject', description:'Description', body:'Reply', email:'Email', password:'Password'};
  return (labels[field] ? labels[field] + ': ' : '') + issue.msg.replace(/^Value error, /, '');
}
async function api(path, method = 'GET', data) {
  let response;
  try {
    response = await fetch('/api' + path, {
      method, headers: {'Content-Type':'application/json'},
      ...(data !== undefined ? {body: JSON.stringify(data)} : {})
    });
  } catch {
    throw Error(method === 'GET' ? 'Connection lost. Try refreshing.' :
      'Connection lost. Check whether your update was saved before retrying.');
  }
  const body = await response.json().catch(() => null);
  if (!response.ok) {
    if (response.status === 401 && path !== '/login') showLogin();
    throw Error(errorMessage(body?.detail ?? 'The service could not complete the request. Please try again.'));
  }
  return body;
}
async function run(action, button) {
  if (button?.disabled) return;
  const original = button ? [...button.childNodes] : [];
  if (button) {
    button.disabled = true;
    button.setAttribute('aria-busy', 'true');
    if (button.dataset.busyLabel) button.textContent = button.dataset.busyLabel;
  }
  try {
    await action();
  } catch (error) {
    toast(error.message, true);
  } finally {
    if (button) {
      if (button.dataset.busyLabel) button.replaceChildren(...original);
      button.removeAttribute('aria-busy');
      button.disabled = false;
    }
  }
}
function showLogin(){user=null;$$('dialog[open]').forEach(d=>d.close());$('#workspace').hidden=true;$('#login-view').hidden=false;$('#login').hidden=false;$('#register').hidden=true;$('#login-switch').hidden=false;$('#register-switch').hidden=true;$('#auth-title').textContent='Welcome back.';$('#auth-subtitle').textContent='Sign in and pick up where you left off.';$('#login input[name=password]').value='';$('#register').reset();$('#login-error').textContent='';$('#register-error').textContent='';$('#login input[name=email]').focus()}
function showRegisterForm(){$('#login').hidden=true;$('#register').hidden=false;$('#login-switch').hidden=true;$('#register-switch').hidden=false;$('#auth-title').textContent='Create your account.';$('#auth-subtitle').textContent='Join SupportDesk and keep your requests in one place.';$('#login-error').textContent='';$('#register-error').textContent='';$('#register input[name=name]').focus()}
function showLoginForm(){$('#register').hidden=true;$('#login').hidden=false;$('#login-switch').hidden=false;$('#register-switch').hidden=true;$('#auth-title').textContent='Welcome back.';$('#auth-subtitle').textContent='Sign in and pick up where you left off.';$('#register-error').textContent='';$('#login input[name=email]').focus()}
function setTheme(dark){document.body.classList.toggle('dark',dark);localStorage.setItem('supportdesk-theme',dark?'dark':'light');$$('.theme-toggle').forEach(b=>b.setAttribute('aria-label',dark?'Switch to light theme':'Switch to dark theme'))}
setTheme(localStorage.getItem('supportdesk-theme')==='dark');$$('.theme-toggle').forEach(b=>b.onclick=()=>setTheme(!document.body.classList.contains('dark')));
async function signedIn(u){user=u;$('#login-view').hidden=true;$('#workspace').hidden=false;$('#user-name').textContent=u.name;$('#user-role').textContent=[u.designation || {customer:'Customer',agent:'Complaint staff',admin:'Administrator'}[u.role], 'User ID '+u.id].join(' · ');$('#user-avatar').textContent=initials(u.name);$('#mine-nav').hidden=u.role==='customer';$('#export').hidden=u.role==='customer';$('#employees-nav').hidden=!u.can_manage_employees;$('#date-label').textContent=new Date().toLocaleDateString(undefined,{weekday:'long',month:'long',day:'numeric'}).toUpperCase();section='overview';offset=0;$('#filters').reset();navigateUI();await refresh()}
function query(){const f=new FormData($('#filters'));const p=new URLSearchParams();for(const [k,v]of f)if(v)p.set(k,v);if(section==='mine')p.set('mine','true');if(section==='overdue')p.set('overdue','true');return p}
function due(t){if(t.status==='resolved')return {text:'Completed',overdue:false};if(!t.due_at)return {text:'No target',overdue:false};const hours=Math.ceil((t.due_at-Date.now()/1000)/3600);return {text:hours<0?Math.abs(hours)+'h overdue':hours+'h remaining',overdue:hours<0}}
function navigateUI(){const titles={overview:['A clear view. A better day.',"Here's what's happening across your support workspace.",'Overview'],tickets:['Every conversation, in one place.','Find, follow up and keep requests moving.','All tickets'],mine:['Your next steps, simplified.','The open and completed requests assigned to you.','Assigned to me'],overdue:['A little attention goes a long way.','Unresolved requests beyond their resolution target.','Needs attention'],employees:['The people behind the support.','Add employees, set their designations and manage their access.','Employees']};const t=titles[section];$('#page-title').textContent=t[0];$('#page-subtitle').textContent=t[1];$('#breadcrumb').textContent=t[2];$('#list-title').firstChild.textContent=section==='mine'?'Your assigned tickets ':section==='overdue'?'Overdue conversations ':section==='employees'?'Team employees ':'Your conversations ';$$('[data-section]').forEach(b=>b.classList.toggle('active',b.dataset.section===section));const employeeView=section==='employees';$('.view-actions').hidden=employeeView;$('#filters').hidden=employeeView;$('.pagination').hidden=employeeView;$('.right-column').hidden=employeeView;$('#new-ticket').hidden=employeeView;$('#new-employee').hidden=!(employeeView&&user?.can_manage_employees);$('#employee-toolbar').hidden=!(employeeView&&user?.can_manage_employees)}
async function navigate(s){if(s==='employees'&&!user?.can_manage_employees)throw Error('Employee Manager access required');section=s;offset=0;$('#filters').reset();navigateUI();if(s==='employees')await loadEmployees();else await load()}
async function refresh(){if(section==='employees')await loadEmployees();else await Promise.all([load(),stats()]);$('#sync-time').textContent='Updated '+new Date().toLocaleTimeString([],{hour:'2-digit',minute:'2-digit'})}
async function stats(){const data=await api('/stats');$('#stat-total').textContent=data.total;$('#stat-open').textContent=data.counts.open;$('#stat-progress').textContent=data.counts.in_progress;$('#stat-resolved').textContent=data.counts.resolved;$('#nav-count').textContent=data.total;const rate=data.total?Math.round(data.counts.resolved/data.total*100):0;$('#resolution-rate').textContent=data.total?rate+'% of all requests':'No requests yet';$('#pulse-rate').textContent=rate+'%';$('#progress').value=rate;$('#pulse-copy').textContent=data.counts.resolved+' conversations resolved. Every next step matters.';$('#overdue-count').textContent=data.overdue;$('#recent-activity').replaceChildren();for(const a of data.activity){const b=node('button',undefined,'activity-item');b.append(node('span',initials(a.actor_name),'avatar'));const body=node('div');body.append(node('p',a.action),node('small',a.actor_name+' · '+stamp(a.created_at)));b.append(body);b.onclick=()=>run(()=>openTicket(a.ticket_id));$('#recent-activity').append(b)}if(!data.activity.length)$('#recent-activity').append(node('p','Your activity will appear here as conversations begin.','muted'))}
async function load(){const serial=++loadSerial;const p=query();p.set('offset',offset);p.set('limit','12');const data=await api('/tickets?'+p);if(serial!==loadSerial)return;total=data.total;if(offset>=total&&offset>0){offset=Math.max(0,Math.floor((total-1)/12)*12);return load()}$('#list-count').textContent=total;$('#ticket-results').replaceChildren();if(!data.items.length){const empty=node('div',undefined,'empty');empty.append(node('span','◈'),node('h3',total?'Nothing on this page':'A little breathing room'),node('p','No tickets match this view. Try another filter or create a request.'));$('#ticket-results').append(empty)}else if(view==='board')renderBoard(data.items);else renderTable(data.items);$('#page-info').textContent=total?`${offset+1}–${Math.min(offset+12,total)} of ${total} tickets${view==='board'?' · board shows this page':''}`:'No tickets to display';$('#prev').disabled=offset===0;$('#next').disabled=offset+12>=total}
async function loadEmployees(){const result=await api('/employees');const items=result;$('#list-count').textContent=items.length;$('#ticket-results').replaceChildren();const wrap=node('div',undefined,'table-scroll'),table=node('table',undefined,'tickets-table'),head=node('thead'),hr=node('tr');for(const title of ['Employee','Application access','Designation','Department','Status',''])hr.append(node('th',title));head.append(hr);table.append(head);const body=node('tbody');for(const e of items){const row=node('tr'),identity=node('td');identity.append(node('strong',e.name),node('span',e.email,'ticket-ref'));const role=node('td',e.role==='admin'?'Administrator':'Support agent');const designation=node('td',e.designation);const department=node('td',e.department||'—');const status=node('td',e.is_active?'Active':'Inactive','employee-status '+(e.is_active?'active':'inactive'));const actions=node('td');if(e.is_manager){actions.append(node('span','Employee Manager','ticket-ref'))}else{const edit=node('button','Edit details');edit.onclick=()=>openEmployeeEditor(e);actions.append(edit)}row.append(identity,role,designation,department,status,actions);body.append(row)}table.append(body);wrap.append(table);$('#ticket-results').append(wrap);const transfer=$('#manager-transfer-select');transfer.replaceChildren();const placeholder=node('option','Transfer manager access…');placeholder.value='';transfer.append(placeholder);for(const e of items.filter(x=>x.role==='admin'&&x.is_active&&!x.is_manager)){const option=node('option',e.name+' · '+e.designation);option.value=e.id;transfer.append(option)}$('#manager-transfer-button').disabled=transfer.options.length<=1;$('#list-count').textContent=items.length}
let employeeMode='create',editingEmployeeId=null;
function openEmployeeEditor(employee=null){employeeMode=employee?'edit':'create';editingEmployeeId=employee?.id??null;const form=$('#employee-form');form.reset();$('#employee-dialog-title').textContent=employee?'Edit employee':'Add employee';$('#employee-name').value=employee?.name||'';$('#employee-email').value=employee?.email||'';$('#employee-role').value=employee?.role||'agent';$('#employee-designation').value=employee?.designation||'';$('#employee-department').value=employee?.department||'';$('#employee-active').value=employee?.is_active===false?'false':'true';$('#employee-email').disabled=!!employee;$('#employee-password-label').hidden=!!employee;$('#employee-password').required=!employee;$('#employee-active').closest('label').hidden=!employee;$('#employee-form-note').textContent=employee?'Changing application access affects what this employee can do. Deactivating the account immediately revokes existing sessions.':'The employee receives the selected application access. Only this Employee Manager can create or edit staff accounts.';$('#employee-form-error').textContent='';form.querySelector('button.primary').textContent=employee?'Save employee changes':'Create employee';$('#employee-dialog').showModal()}
function renderTable(items){const wrap=node('div',undefined,'table-scroll'),table=node('table',undefined,'tickets-table'),head=node('thead'),hr=node('tr');for(const t of ['Request','Status','Priority','Assignee','Target'])hr.append(node('th',t));head.append(hr);table.append(head);const body=node('tbody');for(const t of items){const row=node('tr'),subject=node('td'),b=node('button',t.title,'ticket-title');b.title=t.title;b.onclick=()=>run(()=>openTicket(t.id));subject.append(b,node('span',`SD-${String(t.id).padStart(4,'0')} · ${t.category} · ${t.customer_name}`,'ticket-ref'));const status=node('td');status.append(statusBadge(t.status));const priority=node('td');priority.append(node('span',t.priority,'priority '+t.priority));const target=due(t);row.append(subject,status,priority,node('td',t.assignee_name||'Unassigned'),node('td',target.text,'due'+(target.overdue?' overdue':'')));body.append(row)}table.append(body);wrap.append(table);$('#ticket-results').append(wrap)}
function renderBoard(items){const board=node('div',undefined,'board');for(const s of Object.keys(labels)){const col=node('section',undefined,'board-column'),matched=items.filter(t=>t.status===s),h=node('div',undefined,'board-heading');h.append(node('strong',labels[s]),node('span',matched.length));col.append(h);for(const t of matched){const card=node('button',undefined,'board-card');card.append(node('span','SD-'+String(t.id).padStart(4,'0'),'ticket-ref'),node('h3',t.title));const meta=node('div',undefined,'meta');meta.append(node('span',t.priority,'priority '+t.priority),node('span',t.assignee_name||'Unassigned','ticket-ref'));card.append(meta);card.onclick=()=>run(()=>openTicket(t.id));col.append(card)}if(!matched.length)col.append(node('p','No tickets in this column on the current page.'));board.append(col)}$('#ticket-results').append(board)}
async function openTicket(id){const t=await api('/tickets/'+id);selected=t;const d=$('#detail');d.replaceChildren(node('h2',t.title));$('#ticket-ref').textContent='SD-'+String(id).padStart(4,'0');const meta=node('div',undefined,'meta');meta.append(statusBadge(t.status),node('span',t.priority+' priority','priority '+t.priority),node('span',t.category,'badge'));d.append(meta,node('p',t.description,'description'));const info=node('div',undefined,'detail-info');for(const [label,value]of [['Requested by',t.customer_name],['Assigned to',t.assignee_name||'Unassigned'],['Resolution target',t.due_at?stamp(t.due_at):'Not set']]){const e=node('span',label);e.append(node('strong',value));info.append(e)}d.append(info);
if(user.role==='admin'){const row=node('div',undefined,'actions'),s=node('select');s.setAttribute('aria-label','Assign agent');const blank=node('option','Unassigned');blank.value='';s.append(blank);for(const a of await api('/agents')){const o=node('option',a.name);o.value=a.id;s.append(o)}s.value=t.assignee_id??'';const b=node('button','Save assignment');b.onclick=()=>run(async()=>{await api(`/tickets/${id}/assignment`,'PATCH',{assignee_id:s.value?Number(s.value):null,version:t.version});await openTicket(id);await refresh();toast('Assignment updated')},b);row.append(s,b);d.append(row)}
if(user.role==='admin'||(user.role==='agent'&&t.assignee_id===user.id)){const row=node('div',undefined,'actions');for(const s of {open:['in_progress'],in_progress:['resolved','open'],resolved:['open']}[t.status]){const b=node('button',s==='in_progress'?'Start working':s==='resolved'?'Mark resolved':'Reopen ticket');b.onclick=()=>run(async()=>{await api(`/tickets/${id}/status`,'PATCH',{status:s,version:t.version});await openTicket(id);await refresh();toast('Ticket moved to '+labels[s].toLowerCase())},b);row.append(b)}d.append(row)}
d.append(node('h3','Conversation'));for(const c of t.comments){const box=node('div',undefined,'comment');box.append(node('small',`${c.author_name} · ${c.author_role} · ${stamp(c.created_at)}`),node('p',c.body));d.append(box)}if(!t.comments.length)d.append(node('p','Start a conversation. Every detail helps.','muted'));
if(user.role!=='agent'||t.assignee_id===user.id){const f=node('form'),l=node('label','Your reply'),area=node('textarea');area.required=true;area.maxLength=5000;area.rows=3;area.placeholder='Add an update or ask a question…';l.append(area);const b=node('button','Send reply →','primary');f.append(l,b);f.onsubmit=e=>{e.preventDefault();run(async()=>{await api(`/tickets/${id}/comments`,'POST',{body:area.value});await openTicket(id);await refresh();toast('Reply sent')},b)};d.append(f)}d.append(node('h3','Activity timeline'));for(const a of t.audit)d.append(node('div',`${a.action} · ${a.actor_name} · ${stamp(a.created_at)}`,'activity'));if(!$('#ticket-dialog').open)$('#ticket-dialog').showModal()}
$('#login').onsubmit=e=>{e.preventDefault();$('#login-error').textContent='';const b=e.target.querySelector('button.primary');run(async()=>{try{await signedIn(await api('/login','POST',Object.fromEntries(new FormData(e.target))));e.target.reset()}catch(err){$('#login-error').textContent=err.message}},b)};
$('#register').onsubmit=e=>{e.preventDefault();$('#register-error').textContent='';const b=e.target.querySelector('button.primary');run(async()=>{try{await signedIn(await api('/register','POST',Object.fromEntries(new FormData(e.target))));e.target.reset()}catch(err){$('#register-error').textContent=err.message}},b)};
$('#show-register').onclick=showRegisterForm;
$('#show-login').onclick=showLoginForm;

$('#new-employee').onclick=()=>openEmployeeEditor();
$('#employee-form').onsubmit=e=>{e.preventDefault();const b=e.target.querySelector('button.primary');run(async()=>{try{const payload=Object.fromEntries(new FormData(e.target));if(employeeMode==='create'){await api('/employees','POST',payload);toast('Employee account created. Share the temporary password securely.')}else{payload.is_active=payload.is_active==='true';delete payload.email;delete payload.password;await api('/employees/'+editingEmployeeId,'PATCH',payload);toast('Employee details updated.')}e.target.reset();$('#employee-dialog').close();await loadEmployees()}catch(err){$('#employee-form-error').textContent=err.message}},b)};
$('#manager-transfer-button').onclick=()=>run(async()=>{const id=Number($('#manager-transfer-select').value);if(!id)throw Error('Select an active Admin to transfer Employee Manager access to.');if(!confirm('Transfer Employee Manager access? You will immediately lose access to employee administration.'))return;await api('/employees/manager','POST',{user_id:id});await signedIn(await api('/me'));toast('Employee Manager access transferred.')},$('#manager-transfer-button'));
$('#logout').onclick=()=>run(async()=>{await api('/logout','POST',{});showLogin()});$('#new-ticket').onclick=()=>$('#create-dialog').showModal();
$('#create').onsubmit = event => {
  event.preventDefault();
  const form = event.currentTarget;
  run(async () => {
    const complaint = await api('/tickets', 'POST', Object.fromEntries(new FormData(form)));
    form.reset();
    $('#create-dialog').close();
    const reference = 'SD-' + String(complaint.id).padStart(4, '0');
    try {
      await navigate('tickets');
      await stats();
      await openTicket(complaint.id);
      toast('Complaint ' + reference + ' submitted.');
    } catch {
      toast('Complaint ' + reference + ' was saved. Refresh to see it.');
    }
  }, form.querySelector('button.primary'));
};
$$('.close-dialog').forEach(b=>b.onclick=()=>b.closest('dialog').close());$$('[data-section]').forEach(b=>b.onclick=()=>run(()=>navigate(b.dataset.section)));$('#attention-link').onclick=()=>run(()=>navigate('overdue'));$('#refresh').onclick=()=>run(refresh,$('#refresh'));
$('#filters').onsubmit=e=>{e.preventDefault();offset=0;run(load)};$('#filters').onchange=()=>{offset=0;run(load)};let searchTimer;$('#filters input').oninput=()=>{clearTimeout(searchTimer);searchTimer=setTimeout(()=>{offset=0;run(load)},300)};
$('#prev').onclick=()=>{offset=Math.max(0,offset-12);run(load)};$('#next').onclick=()=>{offset+=12;run(load)};
for(const name of ['list','board'])$('#'+name+'-view').onclick=()=>{view=name;for(const v of ['list','board']){$('#'+v+'-view').classList.toggle('active',v===view);$('#'+v+'-view').setAttribute('aria-pressed',String(v===view))}run(load)};
$$('[data-filter]').forEach(b=>b.onclick=()=>run(async()=>{section='tickets';offset=0;$('#filters').reset();$('#filters select[name=status]').value=b.dataset.filter;navigateUI();await load()}));
$('#settings').onclick=()=>{$('#account-info').textContent=user.name+' · '+user.email+' · '+user.role;$('#settings-dialog').showModal()};$('#password-form').onsubmit=e=>{e.preventDefault();run(async()=>{await api('/me/password','POST',Object.fromEntries(new FormData(e.target)));e.target.reset();showLogin();toast('Password updated. Sign in with your new password.')},e.target.querySelector('button.primary'))};
$('#export').onclick=()=>run(async()=>{const p=query();const r=await fetch('/api/export.xlsx?'+p);if(!r.ok){let e=await r.json();throw Error(e.detail||'Export failed')}const url=URL.createObjectURL(await r.blob());const a=node('a');a.href=url;a.download='SupportDesk-Complaints-'+new Date().toISOString().slice(0,10)+'.xlsx';document.body.append(a);a.click();a.remove();setTimeout(()=>URL.revokeObjectURL(url),1000);toast('Excel report downloaded')},$('#export'));
document.addEventListener('keydown',e=>{if(e.key==='/'&&user&&!['INPUT','TEXTAREA','SELECT'].includes(document.activeElement.tagName)&&!$('dialog[open]')){e.preventDefault();$('#filters input').focus()}});


for (const input of $$('#login input[type=password], #register input[type=password]')) {
  const wrapper = node('span', undefined, 'password-field');
  input.before(wrapper);
  wrapper.append(input);
  const toggle = node('button', 'Show');
  toggle.type = 'button';
  toggle.setAttribute('aria-label', 'Show password');
  toggle.setAttribute('aria-pressed', 'false');
  toggle.onclick = () => {
    const visible = input.type === 'password';
    input.type = visible ? 'text' : 'password';
    toggle.textContent = visible ? 'Hide' : 'Show';
    toggle.setAttribute('aria-label', visible ? 'Hide password' : 'Show password');
    toggle.setAttribute('aria-pressed', String(visible));
  };
  input.form.addEventListener('reset', () => {
    if (input.type === 'text') toggle.click();
  });
  wrapper.append(toggle);
}
$('#mobile-logout').onclick = () => $('#logout').click();

const helpButton = $('#forgot-password');
const resetRequest = $('#email-code-request');
const resetForm = $('#email-code-verify');
const resetStatus = $('#email-auth-status');
const resetDialog = $('#email-auth-dialog');
const resetToken = new URLSearchParams(location.hash.slice(1)).get('reset');
if (resetToken) history.replaceState(null, '', location.pathname + location.search);

const emailAvailability = api('/email-auth/availability')
  .then(result => result.enabled === true)
  .catch(() => false);

helpButton.onclick = () => run(async () => {
  const enabled = await emailAvailability;
  resetForm.hidden = true;
  resetRequest.hidden = !enabled;
  $('#email-auth-title').textContent = 'Reset your password';
  resetStatus.textContent = enabled ? 'Enter your registered email address.' :
    'Email reset is not set up yet. Ask your SupportDesk administrator for help with your account.';
  resetRequest.elements.email.value = $('#login input[name=email]').value;
  resetDialog.showModal();
}, helpButton);

resetRequest.onsubmit = event => {
  event.preventDefault();
  run(async () => {
    try {
      await api('/email-auth/reset-link', 'POST', Object.fromEntries(new FormData(resetRequest)));
      resetStatus.textContent = 'If your account can receive email, check your inbox for a reset link. It expires in 15 minutes.';
    } catch (error) {
      resetStatus.textContent = error.message;
    }
  }, resetRequest.querySelector('button.primary'));
};
resetForm.onsubmit = event => {
  event.preventDefault();
  run(async () => {
    try {
      const {password, confirm} = Object.fromEntries(new FormData(resetForm));
      if (password !== confirm) throw Error('The passwords do not match.');
      await api('/email-auth/reset-password', 'POST', {token: resetToken, password});
      resetForm.reset();
      showLogin();
      toast('Password updated. Sign in with your new password.');
    } catch (error) {
      resetStatus.textContent = error.message;
    }
  }, resetForm.querySelector('button.primary'));
};
if (resetToken) {
  $('#email-auth-title').textContent = 'Choose a new password';
  resetForm.hidden = false;
  resetDialog.showModal();
}

if (!resetToken) (async()=>{try{await signedIn(await api('/me'))}catch{showLogin()}})();
