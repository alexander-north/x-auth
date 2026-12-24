import {sandbox} from './sandbox.mjs'
const find=s=>document.querySelector(s)
const all=s=>[...document.querySelectorAll(s)]
const menu=find('#menu')
function closeMenu(){
  menu.setAttribute('aria-expanded','false')
  find('#links').classList.remove('open')
}
menu.onclick=()=>menu.setAttribute('aria-expanded',String(find('#links').classList.toggle('open')))
document.addEventListener('keydown',e=>{if(e.key==='Escape')closeMenu()})
document.addEventListener('click',e=>{if(!menu.contains(e.target))closeMenu()})
for(const btn of all('.copy')){
  btn.onclick=async()=>{
    const pre=btn.closest('.code').querySelector('code')
    try{
      await navigator.clipboard.writeText(pre.textContent)
      btn.textContent='Copied!'
    }catch{
      getSelection().selectAllChildren(pre)
      btn.textContent='Selected'
    }
    setTimeout(()=>btn.textContent='Copy',1800)
  }
}
const sections=all('article section')
function highlight(){
  if(sections.length){
    const visible=sections.filter(el=>el.getBoundingClientRect().top<=140)
    const atBottom=innerHeight+scrollY>=document.documentElement.scrollHeight-3
    const id=(atBottom?sections.at(-1):visible.at(-1)||sections[0]).id
    all('aside a').forEach(a=>a.classList.toggle('current',a.hash==='#'+id))
  }
  if(find('#demo')){
    const {top,bottom}=find('#demo').getBoundingClientRect()
    const inDemo=top<innerHeight*.4&&bottom>innerHeight*.4
    all('#links a').forEach(a=>a.classList.toggle('current',inDemo?a.hash==='#demo':a.getAttribute('href')==='/'))
    find('#links a[aria-current]')?.removeAttribute('aria-current')
  }
}
addEventListener('scroll',highlight,{passive:true})
highlight()
if(find('#demo'))initDemo()
function initDemo(){
  const dialog=find('dialog'), log=find('#log'), approve=find('#continue'), cancel=find('#cancel')
  let demo=sandbox(),count=0,pending,phase
  const apps={a:'Workspace',b:'Analytics'}
  function note(message){
    const row=document.createElement('li')
    row.dataset.step=String(++count).padStart(2,'0')
    row.textContent=message
    log.append(row)
    if(log.children.length>100)log.firstChild.remove()
    log.scrollTop=log.scrollHeight
  }
  function render(){
    find('#identity').textContent=demo.active()?'Signed in as Jamie Doe':'Not signed in'
    find('#end').hidden=!demo.active()
    for(const el of all('.app')){
      const active=demo.signedIn(el.dataset.app)
      el.classList.toggle('active',active)
      el.querySelector('.status').textContent=active?'Jamie Doe':'Signed out'
      const button=el.querySelector('button')
      button.textContent=active?'Sign out':'Sign in'
      button.setAttribute('aria-label',button.textContent+(active?' of ':' to ')+apps[el.dataset.app])
    }
  }
  function reset(){
    demo=sandbox()
    count=0
    log.replaceChildren()
    note('Ready. Sign in to either app to begin.')
    render()
  }
  function ask(step){
    phase=step
    const login=phase==='login'
    find('#request').textContent=login?'Sign in to XAuth':'Allow '+apps[pending]+'?'
    find('#explain').textContent=login?'Use this made-up account. It stays in this tab.':
      apps[pending]+' will see this name, email and account ID. If you deny access, you stay signed in to XAuth.'
    approve.textContent=login?'Continue as Jamie':'Allow access'
    cancel.textContent=login?'Cancel':'Deny'
    if(!dialog.open)dialog.showModal()
    approve.focus()
  }
  async function finish(granted){
    const current=demo,app=pending
    dialog.close()
    const buttons=all('.lab button')
    buttons.forEach(b=>b.disabled=true)
    try{
      await current.open(app,granted)
      if(demo!==current)return
      note(apps[app]+' verified the PKCE exchange and signed identity.')
      note(apps[app]+' started its own encrypted session.')
      const other=app==='a'?'b':'a'
      if(!current.signedIn(other))note('Now sign in to '+apps[other]+'.')
      else note('You’re signed in to both. Sign out of either one.')
    }catch{
      note('This browser couldn’t run the simulation. Try a current version of Chrome, Edge, Firefox or Safari.')
    }finally{
      buttons.forEach(b=>b.disabled=false)
      render()
    }
  }
  function consent(){
    if(demo.needsConsent(pending))ask('consent')
    else {note('Access was already approved.');void finish(false)}
  }
  for(const button of all('[data-action]'))button.onclick=()=>{
    pending=button.dataset.action
    if(demo.signedIn(pending)){
      demo.logout(pending)
      const other=pending==='a'?'b':'a'
      note(apps[pending]+' signed out.'+(demo.signedIn(other)?' '+apps[other]+' is still signed in.':''))
      render()
      return
    }
    note(apps[pending]+' requested sign-in.')
    if(!demo.active())ask('login')
    else {note('XAuth recognized Jamie. No new login needed.');consent()}
  }
  approve.onclick=()=>{
    if(phase==='login'){
      demo.identify()
      note('Jamie signed in to XAuth.')
      render()
      consent()
    }else {note('Jamie approved '+apps[pending]+'.');void finish(true)}
  }
  dialog.oncancel=cancel.onclick=()=>{
    note(phase==='login'?'Sign-in canceled.':apps[pending]+' access denied. No app session created.')
    dialog.close()
  }
  find('#end').onclick=()=>{
    demo.end()
    note('Jamie signed out of XAuth. Open app sessions are unchanged.')
    render()
  }
  find('#reset').onclick=reset
  reset()
}
