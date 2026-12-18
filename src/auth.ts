import {passkey} from '@better-auth/passkey'
import {betterAuth} from 'better-auth'
import {APIError} from 'better-auth/api'
import {admit} from './admission.ts'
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
}
export const scopes = ['openid', 'email', 'profile']
// Google establishes identity only. Keep the provider account binding but
// discard upstream credentials on both initial registration and subsequent logins.
async function identityOnly() {
  return {data:{
    accessToken:null, refreshToken:null, idToken:null,
    accessTokenExpiresAt:null, refreshTokenExpiresAt:null
  }}
}

export function createAuth(env: Settings, database: D1Database, admin = false) {
  const {name}=branding(env)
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
      }}}
    },
    socialProviders: {google: {
      clientId: env.GOOGLE_CLIENT_ID, clientSecret: env.GOOGLE_CLIENT_SECRET,
      disableDefaultScope: true, scope: scopes, includeGrantedScopes:false,
      prompt:'select_account',
    }},
    session: env.DEMO_MODE ? {expiresIn:1800,disableSessionRefresh:true} : {expiresIn: 7*86400, updateAge:86400},
    plugins: [
      passkey({
        rpID:new URL(env.ORIGIN).hostname, rpName:env.DEMO_MODE?'XAuth Live Demo':name, origin:env.ORIGIN,
        authenticatorSelection:{userVerification:'required',residentKey:'required'},
      }),
      jwt({disableSettingJwtHeader:true}),
      oauthProvider({
        loginPage:'/login', consentPage:'/consent', scopes,
        requireOpenId: true, allowDynamicClientRegistration:false,
        clientPrivileges: () => admin,
        resourcePrivileges: () => false,
        // The provider validates the stored code's client and PKCE before this
        // hook, and creates access/refresh/ID tokens only after it returns.
        customTokenResponseFields: async ({grantType,user,scopes,verificationValue}) => {
          const clientId=verificationValue?.query.client_id
          if(grantType!=='authorization_code' || !user || !clientId || !scopes.includes('openid')
            || !await admit(database,clientId,user)){
            throw new APIError('BAD_REQUEST',{error:'invalid_grant'})
          }
          return {}
        },
        customIdTokenClaims: ({user, scopes}) => ({
          ...(scopes.includes('email') ? {email:user.email,email_verified:user.emailVerified} : {}),
          ...(scopes.includes('profile') ? {name:user.name,picture:user.image} : {})
        })
      })
    ]
  })
}
export type Auth = ReturnType<typeof createAuth>
