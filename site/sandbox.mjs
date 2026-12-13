// The simulated issuer uses ephemeral keys and virtual apps in one tab.
// No cookies, network, credentials, shared storage or production providers.
import { createCookieCodec, sessionCookie } from '../packages/client/src/cookies.ts'
const encoder=new TextEncoder()
const encode=bytes=>btoa(String.fromCharCode(...new Uint8Array(bytes))).replaceAll('+','-').replaceAll('/','_').replace(/=+$/,'')
const random=()=>encode(crypto.getRandomValues(new Uint8Array(32)))
const challenge=async verifier=>encode(await crypto.subtle.digest('SHA-256',encoder.encode(verifier)))
const issuer='https://auth.example.test/api/auth'
const algorithm={name:'ECDSA',hash:'SHA-256'}
export function sandbox(){
  const apps=new Map(),consents=new Set()
  let identity=false,keys
  async function exchange(code,verifier){
    if(await challenge(verifier)!==code.challenge) throw Error('Verifier mismatch')
    const claims={issuer,sub:'demo-member',aud:code.aud,nonce:code.nonce}
    const bytes=encoder.encode(JSON.stringify(claims))
    return {bytes,signature:await crypto.subtle.sign(algorithm,keys.privateKey,bytes)}
  }
  return {
    active:()=>identity,
    needsConsent:app=>!consents.has(app),
    signedIn:app=>apps.has(app),
    identify(){identity=true},
    end(){identity=false},
    logout(app){apps.delete(app)},
    async open(app,granted=false){
      if(!identity||(!granted&&!consents.has(app)))throw Error('Approval required')
      keys??=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},false,['sign','verify'])
      const verifier=random(),nonce=random()
      const code={challenge:await challenge(verifier),aud:app,nonce}
      const {bytes,signature}=await exchange(code,verifier)
      const claims=JSON.parse(new TextDecoder().decode(bytes))
      if(!await crypto.subtle.verify(algorithm,keys.publicKey,signature,bytes)||claims.aud!==app||claims.nonce!==nonce)
        throw Error('Invalid demonstration assertion')
      const codec=createCookieCodec(random(),[app,issuer])
      const value=await codec.seal(sessionCookie,{issuer,sub:claims.sub})
      const session=await codec.open(sessionCookie,value)
      if(session?.sub!==claims.sub)throw Error('Session check failed')
      consents.add(app)
      apps.set(app,{codec,value})
    }
  }
}
