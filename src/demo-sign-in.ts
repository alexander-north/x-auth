import {APIError,createAuthEndpoint,dispatchAuthEndpoint} from 'better-auth/api'
import type {oauthProvider} from '@better-auth/oauth-provider'
import {isDemoSubject} from './demo-policy.ts'

// Only constructed after the dedicated route authenticates this exact subject
// and verifies the signed request and consent proof. No public plugin endpoint.
export interface VerifiedDemo {
  subject:string
  legacy:boolean
  query:string
  complete:(sessionId:string,submit:()=>Promise<Response>)=>Promise<Response>
}

export function demoSignIn(provider:ReturnType<typeof oauthProvider>,review?:VerifiedDemo){
  const deny=()=>new Response(null,{status:403})
  return {
    id:'demo-consent',
    endpoints:{
      approveDemo:createAuthEndpoint.serverOnly({method:'POST'},async ctx=>{
        if(!review || !isDemoSubject(review.subject)) throw new APIError('FORBIDDEN')
        const {subject,query,complete}=review
        const {internalAdapter:accounts,adapter}=ctx.context
        const email=subject+'@review.invalid'
        let user=await accounts.findUserById(subject)
        if(!user && review.legacy){
          // Only a legacy secret can sign in before dashboard provisioning.
          // The configured subject is the durable owner key, including after an upgrade.
          const now=new Date()
          try{
            await adapter.create({model:'user',forceAllowId:true,data:{
              id:subject,email,emailVerified:false,name:'Demo account',createdAt:now,updatedAt:now
            }})
          }catch(error){
            // Only tolerate a concurrent first approval that created the same user.
            if(!await accounts.findUserById(subject)) throw error
          }
          user=await accounts.findUserById(subject)
        }
        if(!user || user.email!==email || user.emailVerified || (await accounts.findAccounts(subject)).length) return deny()
        const session=await accounts.createSession(subject,false,{expiresAt:new Date(Date.now()+15*60_000)},true)
        if(!session) return deny()
        let keep=false
        try{
          const result=await complete(session.id,async()=>{
            // Resume consent through Better Auth's hook pipeline with the session
            // it just issued. No browser request, cookie or session token crosses this boundary.
            const response=await dispatchAuthEndpoint(provider.endpoints.oauth2Consent,{
              context:{...ctx.context,session:{user,session}},method:'POST',asResponse:true,
              headers:new Headers({'Content-Type':'application/json'}),
              body:{accept:true,oauth_query:query}
            })
            return response instanceof Response?response:deny()
          })
          if(!result.ok) return deny()
          const {url}=await result.json<{url:string}>()
          keep=true
          return Response.json({url,redirect:true})
        }finally{
          if(!keep) await accounts.deleteSession(session.token)
        }
      })
    }
  } as const
}
