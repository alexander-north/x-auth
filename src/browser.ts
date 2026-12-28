import {passkeyClient} from '@better-auth/passkey/client'
import { oauthProviderClient } from "@better-auth/oauth-provider/client";
import { createAuthClient } from "better-auth/client";


const uiHeader = document.documentElement.dataset.uiHeader || "X-XAuth";
const appName = document.documentElement.dataset.appName || "XAuth";
const authClient = createAuthClient({ plugins: [oauthProviderClient(),passkeyClient()], fetchOptions:{headers:{[uiHeader]:"1"}} });

function showStatus(element: HTMLElement | null, message: string, error = false): void {
  if (!element) return;
  element.toggleAttribute("data-error", error);
  element.textContent = message;
}

function setupLogin(): void {
  const signIn = document.querySelector<HTMLButtonElement>("#google-sign-in");
  if (!signIn) return;

  const status = document.getElementById("status");
  const query = new URLSearchParams(window.location.search);
  // An app's sign-in request lasts ten minutes. Retrying here cannot revive it.
  const expired = () => query.has("exp") && Number(query.get("exp")) * 1000 < Date.now();
  const expiredMessage = "This sign-in request has expired. Go back to the app and sign in again.";
  if (query.has("error")) {
    showStatus(status, "We couldn’t complete Google sign-in. Try again or check your access with your administrator.", true);
  }

  const passkey=document.querySelector<HTMLButtonElement>('#use-key')
  if(passkey && window.PublicKeyCredential && !query.getAll("prompt").some(p=>p.split(" ").includes("login"))){
    passkey.hidden=false
    passkey.onclick=async()=>{
      passkey.disabled=true
      signIn.disabled=true
      showStatus(status,"Waiting for your passkey…")
      try{
        const {data,error}=await authClient.signIn.passkey()
        if(!error && data){
          if(!('redirect' in data && data.redirect)) window.location.assign('/account')
          return
        }
        if(error && 'code' in error && error.code==='GOOGLE_SIGN_IN_REQUIRED'){
          showStatus(status,"Continue with Google this time. We confirm your Google account every 30 days.",true)
          signIn.disabled=false
          return
        }
      }catch{}
      showStatus(status,expired()?expiredMessage:"Passkey sign-in didn’t finish. Retry or continue with Google.",true)
      passkey.disabled=false
      signIn.disabled=false
    }
  }

  signIn.addEventListener("click", async () => {
    signIn.disabled = true;
    showStatus(status, "Opening Google sign-in…");
    try {
      const { data, error } = await authClient.signIn.social({
        provider: "google",
        callbackURL: "/account",
        errorCallbackURL: "/login",
      });
      if (!error && data?.redirect) return;
    } catch {
      // A failed request leaves the user on this page with the same retry option.
    }
    showStatus(status, expired() ? expiredMessage : "We couldn’t open Google sign-in. Try again.", true);
    signIn.disabled = false;
  });
  signIn.disabled = false;
}

function setupConsent(): void {
  const approve = document.querySelector<HTMLButtonElement>("#approve");
  const deny = document.querySelector<HTMLButtonElement>("#deny");
  const status = document.getElementById("status");
  const proof = approve?.dataset.proof;
  if (!approve || !deny || !proof) return;

  const submitConsent = async (accept: boolean) => {
    approve.disabled = deny.disabled = true;
    showStatus(status, "Returning you to the app…");
    try {
      const { data, error } = await authClient.oauth2.consent({ accept }, {
        headers: { "X-Auth-Consent": proof },
      });
      if (!error && data?.redirect) return;
    } catch {
      // The client automatically redirects on a successful response.
    }
    showStatus(status, "We couldn’t save your choice. If you changed accounts, restart sign-in from the app.", true);
    approve.disabled = deny.disabled = false;
  };

  approve.addEventListener("click", () => void submitConsent(true));
  deny.addEventListener("click", () => void submitConsent(false));
  approve.disabled = deny.disabled = false;
}

function browserName(userAgent: string | null | undefined): string {
  if (!userAgent) return "Other session";
  if (/\b(?:Edg|EdgA|EdgiOS)\//.test(userAgent)) return "Microsoft Edge";
  if (/\b(?:OPR|OPiOS)\//.test(userAgent)) return "Opera";
  if (/\b(?:Chrome|CriOS)\//.test(userAgent)) return "Chrome";
  if (/\b(?:Firefox|FxiOS)\//.test(userAgent)) return "Firefox";
  if (/\bSafari\//.test(userAgent)) return "Safari";
  return "Other session";
}

async function setupAccount(): Promise<void> {
  const status = document.getElementById("status");
  const sessionStatus = document.getElementById("sessions-status");
  const content = document.getElementById("account-content");
  const name = document.getElementById("profile-name");
  const email = document.getElementById("profile-email");
  const sessionList = document.getElementById("sessions");
  const login = document.getElementById("account-login");
  const revoke = document.querySelector<HTMLButtonElement>("#revoke-others");
  const signOut = document.querySelector<HTMLButtonElement>("#sign-out");
  if (!content || !name || !email || !sessionList || !login || !revoke || !signOut) return;

  let currentSessionId: string;
  try {
    const { data, error } = await authClient.getSession();
    if (error && error.status !== 401) throw error;
    if (!data) {
      showStatus(status, "Sign in to view your account.");
      login.hidden = false;
      return;
    }
    currentSessionId = data.session.id;
    name.textContent = data.user.name || "No name provided";
    email.textContent = data.user.email;
    void setupSecurity(currentSessionId,data.user.email)
    if(document.getElementById('connections-panel')) void setupConnections(currentSessionId)
    content.hidden = false;
    showStatus(status, "");
  } catch {
    showStatus(status, "We couldn’t load your account. Refresh the page to try again.", true);
    return;
  }

  const dateFormat = new Intl.DateTimeFormat(undefined, { dateStyle: "medium", timeStyle: "short" });

  const refreshSessions = async (successMessage = "") => {
    revoke.disabled = true;
    showStatus(sessionStatus, "Loading active sessions…");
    try {
      const { data, error } = await authClient.listSessions();
      if (error?.status === 403) {
        const message = "Sign out here and sign in again to view active sessions.";
        showStatus(sessionStatus, successMessage ? `${successMessage} ${message}` : message, !successMessage);
        revoke.disabled = Boolean(successMessage);
        return;
      }
      if (error || !data) throw error;

      sessionList.replaceChildren();
      for (const session of data) {
        const row = document.createElement("li");
        const title = document.createElement("strong");
        title.textContent = session.id === currentSessionId ? "This session" : browserName(session.userAgent);
        row.appendChild(title);
        const start = new Date(session.createdAt);
        if (!Number.isNaN(start.getTime())) {
          const meta = document.createElement("small");
          meta.textContent = `Signed in ${dateFormat.format(start)}`;
          row.appendChild(meta);
        }
        sessionList.appendChild(row);
      }
      revoke.disabled = !data.some((session) => session.id !== currentSessionId);
      showStatus(sessionStatus, data.length ? successMessage : "No active sessions found.");
    } catch {
      showStatus(sessionStatus, "We couldn’t load active sessions. Refresh the page to try again.", true);
    }
  };

  revoke.addEventListener("click", async () => {
    revoke.disabled = true;
    showStatus(sessionStatus, "Signing out of other sessions…");
    try {
      const { error } = await authClient.revokeOtherSessions();
      if (error) throw error;
      await refreshSessions("Other sessions signed out.");
    } catch {
      showStatus(sessionStatus, "We couldn’t end your other sessions. Try again.", true);
      revoke.disabled = false;
    }
  });

  document.getElementById("demo-reset")?.addEventListener("click", async () => {
    if (!confirm("End all demo sessions and clear both apps’ consent? Your account and passkeys will remain.")) return;
    try {
      const result = await fetch("/demo/end", {method:"POST", headers:{"X-XAuth":"1"}});
      if (!result.ok) throw Error();
      window.location.replace("/login");
    } catch {
      showStatus(status, "Could not reset the demo. Sign in again and retry.", true);
    }
  });

  signOut.addEventListener("click", async () => {
    signOut.disabled = true;
    showStatus(status, "Signing out…");
    try {
      const { error } = await authClient.signOut();
      if (error) throw error;
      window.location.assign("/login");
    } catch {
      showStatus(status, "We couldn’t sign you out. Try again.", true);
      signOut.disabled = false;
    }
  });

  signOut.disabled = false;
  await refreshSessions();
}

function setupReview(){
  const form=document.querySelector<HTMLFormElement>('#review-login')
  if(!form) return
  const buttons=form.querySelectorAll('button')
  const busy=(value:boolean)=>buttons.forEach(button=>button.disabled=value)
  const submit=async(accept:boolean)=>{
    busy(true)
    const data=new FormData(form)
    try{
      const result=await fetch(location.pathname+location.search,{
        method:'POST',credentials:'omit',redirect:'error',
        headers:{'Content-Type':'application/json','X-Auth-Consent':form.dataset.proof!},
        body:JSON.stringify(accept?{accept,username:data.get('username'),password:data.get('password')}:{accept})
      })
      if(!result.ok) throw Error()
      const {url}=await result.json() as {url:string}
      location.assign(url)
    }catch{
      form.reset()
      showStatus(document.getElementById('status'),'Could not continue. Check your demo credentials or restart from the app.',true)
      busy(false)
    }
  }
  form.onsubmit=event=>{event.preventDefault();void submit(true)}
  document.getElementById('decline-review')!.onclick=()=>void submit(false)
  busy(false)
}

switch (window.location.pathname) {
  case "/review":
    setupReview()
    break;
  case "/login":
    setupLogin();
    break;
  case "/consent":
    setupConsent();
    break;
  case "/account":
    void setupAccount();
    break;

}

async function setupConnections(session:string){
  const panel=document.getElementById('connections-panel')!
  const status=document.getElementById('connections-status')
  const list=document.getElementById('connections')!
  const endpoint='/account/connections'
  const headers={[uiHeader]:'1','Content-Type':'application/json'}
  const fail=()=>showStatus(status,'Could not check API access. Refresh your account and try again.',true)
  try{
    const response=await fetch(endpoint,{headers})
    if(!response.ok) throw Error()
    const data=await response.json() as {session:string,connections:{
      id:string,name:string,resource:string,permissions:string[],expires:number,clientId:string
    }[]}
    if(data.session!==session) throw Error()
    for(const link of data.connections){
      panel.hidden=false
      const row=document.createElement('li')
      const title=document.createElement('strong')
      title.textContent=link.name+' ('+link.clientId+')'
      const details=document.createElement('small')
      details.textContent=link.resource+' · '+link.permissions.join(' · ')+' · Expires '+new Date(link.expires*1000).toLocaleString()
      const revoke=document.createElement('button')
      revoke.className='button secondary'
      revoke.textContent='Revoke access'
      revoke.onclick=async()=>{
        if(!confirm('Revoke '+link.name+' access to '+link.resource+'?')) return
        revoke.disabled=true
        try{
          const result=await fetch(endpoint,{method:'POST',headers,body:JSON.stringify({session,id:link.id})})
          if(!result.ok) throw Error()
          row.remove()
          showStatus(status,'Access revoked. APIs that check only the signature can still accept the token until it expires.')
        }catch{revoke.disabled=false;fail()}
      }
      row.appendChild(title)
      row.appendChild(details)
      row.appendChild(revoke)
      list.appendChild(row)
    }
  }catch{panel.hidden=false;fail()}
}

async function setupSecurity(session:string,email:string){
  const status=document.getElementById('key-status')
  const add=document.querySelector<HTMLButtonElement>('#add-key')!
  const list=document.getElementById('keys')!
  const erase=document.querySelector<HTMLFormElement>('#erase-form')!
  const fail=()=>showStatus(status,'Could not finish. Sign in again with the same account and retry.',true)
  try{
    const response=await fetch('/account/security',{headers:{[uiHeader]:'1'}})
    if(!response.ok) throw Error()
    const data=await response.json() as {session:string,proof:string|null,operator:boolean,protectedAccount:boolean,keys:{id:string,createdAt:string}[]}
    if(data.session!==session) throw Error()
    document.getElementById('operator-link')!.hidden=!data.operator
    document.getElementById('protected')!.hidden=!data.protectedAccount
    document.getElementById('fresh')!.hidden=!!data.proof
    document.getElementById('erase')!.hidden=data.protectedAccount||!data.proof
    const headers={'X-Account-Proof':data.proof??''}
    const run=async(action:()=>Promise<{error:unknown}>)=>{
      try{
        showStatus(status,'Waiting for confirmation…')
        if((await action()).error) throw Error()
        location.reload()
      }catch{fail()}
    }
    for(const [index,key] of data.keys.entries()){
      const row=document.createElement('li')
      row.textContent='Passkey '+(index+1)+' · Added '+new Date(key.createdAt).toLocaleString()
      const remove=document.createElement('button')
      remove.className='button secondary'
      remove.disabled=!data.proof
      remove.textContent='Remove'
      remove.onclick=()=>{
        if(confirm(`Remove this passkey from ${appName}?`)) void run(()=>authClient.passkey.deletePasskey({id:key.id},{headers}))
      }
      row.appendChild(remove)
      list.appendChild(row)
    }
    add.disabled=!data.proof||!window.PublicKeyCredential
    add.onclick=()=>void run(()=>authClient.passkey.addPasskey({},{headers}))
    erase.onsubmit=async e=>{
      e.preventDefault()
      const body=Object.fromEntries(new FormData(erase))
      if(body.email!==email) return showStatus(status,'Enter the exact email shown in your profile.',true)
      if(!confirm(`Permanently delete this ${appName} account? This cannot be undone.`)) return
      try{
        const res=await fetch('/account/security',{method:'POST',headers:{...headers,'Content-Type':'application/json'},body:JSON.stringify(body)})
        if(!res.ok) throw Error()
        location.replace('/')
      }catch{fail()}
    }
  }catch{fail()}
}
