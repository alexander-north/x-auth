export interface Branding {
  APP_NAME?: string
  APP_SHORT_NAME?: string
  UI_HEADER?: string
}

// Constrain operator-supplied text before use in HTML, WebAuthn and provider metadata.
function label(value: string | undefined, fallback: string) {
  const text = value?.trim()
  return text && /^[\p{L}\p{N}][\p{L}\p{N} ._-]{0,63}$/u.test(text) ? text : fallback
}

export function branding(settings: Branding = {}) {
  const name = label(settings.APP_NAME, 'XAuth')
  const short = label(settings.APP_SHORT_NAME, name)
  const header = settings.UI_HEADER
  const uiHeader = header && /^X-[A-Za-z0-9-]{1,48}$/.test(header) ? header : 'X-XAuth'
  return {name, short, uiHeader}
}
