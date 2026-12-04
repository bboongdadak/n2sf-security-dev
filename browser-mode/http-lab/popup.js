async function run(command){
 const buttons=[...document.querySelectorAll('button')];buttons.forEach(b=>b.disabled=true);
 try{const r=await chrome.runtime.sendMessage({command});if(r.error)throw Error(r.error);
 document.getElementById('state').textContent=r.state;document.getElementById('detail').textContent=JSON.stringify(r.proxy,null,2);
 }catch(e){document.getElementById('state').textContent='ERROR';document.getElementById('detail').textContent=e.message;}
 finally{buttons.forEach(b=>b.disabled=false);}
}
for(const b of document.querySelectorAll('button'))b.onclick=()=>run(b.id);run('status');
