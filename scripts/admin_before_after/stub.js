// Тестовые данные для сверки «было → стало» (scripts/admin_before_after/compare.js). Без сети: fetch подменён.
try{const a=new URLSearchParams(top.location.search).get('admin');if(a)localStorage.setItem('user_email',a);localStorage.setItem('access_token','x');localStorage.setItem('token_expires', String(Date.now()+864e5));}catch(e){}
window.__LOG=[];window.__fail=false;window.__goneD=false;
window.__D=[
 {device_id:'Polivalka-AAA111',name:'Full',online:true,firmware_version:'1.1.12',reboot_count:7,clean_restarts:5,unexpected_restarts:2,total_water_ml:1200,pump_runtime_sec:300,pump2_type:'Valve',total_water2_ml:400,pump2_runtime_sec:60,last_update:1765300000,microprime_interval_hours:12,wifi_scan_interval_hours:3,sensor_preset:{water:900,dry_soil:2060,air:2060},pump_preset:2.5,level:{liquid:1,sig:1,last_change_ts:1765200000},plant:{common_name:'Monstera',preset:'Tropical',started_at:1765000000}},
 {device_id:'Polivalka-BBB222'},
 {device_id:'Polivalka-CCC333',name:'Fan',online:false,pump2_type:'Fan',pump_calibration:1.7,sensor2_preset:{water:1000,dry_soil:2200,air:2500},level:{liquid:0,sig:0}},
 {device_id:'Polivalka-DDD444',name:'Gone',firmware_version:'1.0.9'},
 {device_id:'Polivalka-EEE555',name:'Err',firmware_version:'1.1.0'}];
(function(){const J=(o,st)=>new Response(JSON.stringify(o),{status:st||200,headers:{'Content-Type':'application/json'}});
window.confirm=()=>true;window.prompt=()=>'x';
window.__GET=[];window.fetch=async(u,o)=>{u=String(u);o=o||{};if(!o.method||o.method==='GET')window.__GET.push(u.replace(/^https?:\/\/[^/]+/,'').replace(/[?].*/,''));
 if(o.method&&o.method!=='GET'){window.__LOG.push([o.method,u.replace(/^https?:\/\/[^/]+/,''),o.body||'']);return J({ok:true});}
 if(/\/devices$/.test(u)){ if(window.__fail) return J({error:'x'},500); return J(window.__goneD?window.__D.filter(d=>d.device_id!=='Polivalka-DDD444'):window.__D);}
 if(/admin\/users/.test(u))return J([]);
 if(/archived|deleted|claims|history/.test(u))return J([]);
 return J({});};})();
