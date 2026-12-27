import {passkey} from '@better-auth/passkey'
import {betterAuth} from 'better-auth'
import {APIError} from 'better-auth/api'
import {reviewerSignIn,type VerifiedReview} from './reviewer-sign-in.ts'
import {isReviewer} from './reviewer-policy.ts'
import {admit} from './admission.ts'
import {registeredAPIs,validateExchange,validateRefresh,idleLifetime,type Exchange,type RegisteredAPI} from './delegation.ts'
import {googleConfirmed,isBlocked,reconcileEmail} from './accounts.ts'
import {jwt} from 'better-auth/plugins'
import {oauthProvider} from '@better-auth/oauth-provider'
import {branding, type Branding} from './branding.ts'

export interface Settings extends Branding {
  ORIGIN: string
  SUPPORT_EMAIL?: string
  DEMO_WORKSPACE?: string
  DEMO_MODE?: 'setup'|'public'|'paused'
  GOOGLE_CLIENT_ID: string
  GOOGLE_CLIENT_SECRET: string
  BETTER_AUTH_SECRET: string
  ADMIN_USER_ID?: string
  DELEGATED_APIS?: RegisteredAPI[]
  REVIEWER_ACCESS?: string
}
export const scopes = ['openid', 'email', 'profile']
// Google establishes identity only. Keep the provider account binding but
// discard upstream credentials on both initial registration and subsequent logins.
async function identityOnly() {
  return {data:{
    accessToken:null, refreshToken:null, idToken:null,
    accessTokenExpiresAt:null, refreshTokenExpiresAt:null,
    updatedAt:new Date()
  }}
}

export function createAuth(env: Settings, database: D1Database, admin = false,
  {exchange,discovery=false,review}:{exchange?:Exchange,discovery?:boolean,review?:VerifiedReview}={}) {
  const apis=registeredAPIs(env)
  const apiScopes=apis.flatMap(api=>Object.keys(api.permissions))
  const {name}=branding(env)
  const provider=oauthProvider({
    loginPage:'/login', consentPage:'/consent', scopes:apis.length?[...scopes,...apiScopes,'offline_access']:scopes,
    refreshTokenExpiresIn:idleLifetime,refreshTokenReuseInterval:0,
    requireOpenId: !apis.length, allowDynamicClientRegistration:false,
    enforcePerClientResources:true,
    advertisedMetadata:{scopes_supported:scopes},
    clientPrivileges: () => admin,
    resourcePrivileges: () => false,
    // The provider validates the stored code's client and PKCE before this
    // hook, and creates access/refresh/ID tokens only after it returns.
    customTokenResponseFields: async ({grantType,user,scopes,verificationValue}) => {
      const clientId=verificationValue?.query.client_id
      const reject=()=>new APIError('BAD_REQUEST',{error:'invalid_grant'})
      if(!user || await isBlocked(database,user.id)) throw reject()
      // For a refresh the provider has authenticated the client, checked its
      // token and resolved the resource, but has not rotated the token yet.
      if(grantType==='refresh_token'){
        if(!exchange || !await validateRefresh(env,database,exchange,user,scopes)) throw reject()
        return {}
      }
      if(grantType!=='authorization_code' || !clientId || !verificationValue) throw reject()
      if(scopes.includes('openid')){
        if(exchange?.form.has('resource') || !await admit(database,clientId,user)) throw reject()
      }else{
        const resources=verificationValue.resource
        if(!exchange || resources?.length!==1 || verificationValue.query.scope!==scopes.join(' ') ||
          !await validateExchange(env,database,exchange,user,verificationValue.sessionId,clientId,resources[0],scopes.join(' ')))
          throw reject()
      }
      return {}
    },
    customIdTokenClaims: ({user, scopes}) => ({
      ...(scopes.includes('email') ? {email:user.email,email_verified:user.emailVerified} : {}),
      ...(scopes.includes('profile') ? {name:user.name,picture:user.image} : {})
    })
  })
  return betterAuth({
    appName: name, baseURL: env.ORIGIN,
    logger:{disabled:true},
    secret: env.BETTER_AUTH_SECRET, database,
    advanced:{ipAddress:{ipAddressHeaders:['cf-connecting-ip']}},
    rateLimit:{enabled:true,storage:'memory'},
    disabledPaths: ['/token'],
    account: {accountLinking: {enabled:false}, encryptOAuthTokens:true},
    databaseHooks:{
      account:{create:{before:identityOnly},update:{before:identityOnly}},
      user:{create:{before:async user=>{
        if(env.DEMO_MODE && env.DEMO_MODE!=='public' &&
            !(env.DEMO_MODE==='setup' && user.emailVerified && user.email.toLowerCase()===env.SUPPORT_EMAIL?.toLowerCase()))
          return false
      }}},
      session:{create:{before:async (session,ctx)=>{
        if((isReviewer(session.userId) && session.userId!==review?.subject) || await isBlocked(database,session.userId))
          throw new APIError('FORBIDDEN',{code:'ACCOUNT_BLOCKED',message:'This account is blocked.'})
        if(ctx?.path==='/passkey/verify-authentication' && !await googleConfirmed(database,session.userId))
          throw new APIError('FORBIDDEN',{code:'GOOGLE_SIGN_IN_REQUIRED',message:'Sign in with Google to continue.'})
      }}}
    },
    socialProviders: {google: {
      clientId: env.GOOGLE_CLIENT_ID, clientSecret: env.GOOGLE_CLIENT_SECRET,
      disableDefaultScope: true, scope: scopes, includeGrantedScopes:false,
      prompt:'select_account',
      // Email and verification follow Google on every sign-in. The subject never changes.
      overrideUserInfoOnSignIn:true,
      mapProfileToUser:async profile=>{ await reconcileEmail(database,profile); return {} },
    }},
    // Sessions end on schedule. Activity never extends them.
    session: {expiresIn:env.DEMO_MODE?1800:7*86400,disableSessionRefresh:true},
    plugins: [
      passkey({
        rpID:new URL(env.ORIGIN).hostname, rpName:env.DEMO_MODE?'XAuth Live Demo':name, origin:env.ORIGIN,
        authenticatorSelection:{userVerification:'required',residentKey:'required'},
      }),
      // The provider advertises every extra signing algorithm for ID tokens.
      // RS256 is for API access tokens only. Keep it out of discovery responses.
      jwt({disableSettingJwtHeader:true,jwks:discovery?undefined:{keyPairConfigs:[{alg:'RS256'}]}}),
      provider,reviewerSignIn(provider,review)
    ]
  })
}
export type Auth = ReturnType<typeof createAuth>
