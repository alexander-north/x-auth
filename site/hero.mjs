// Project a small network onto a 2:1 isometric grid.
const glyphs = {
  browser: '<rect x="-28" y="-21" width="56" height="42" rx="6"/><path d="M-27-9h54M-20-15h1m6 0h1M-6 0l-7 6 7 6M6 0l7 6-7 6"/>',
  layers: '<path d="m0-24 29 15L0 6-29-9zM-28 2 0 17 28 2M-28 13 0 28 28 13"/>',
  cloud: '<path d="M-16 18a13 13 0 0 1-2-26 19 19 0 0 1 37 3 12 12 0 0 1 0 23Z"/>',
  key: '<path d="M1 6a16 16 0 1 0-7-8l-21 20v9h10l4-4v-6h6v-5h3z"/><circle cx="14" cy="-12" r="3"/>',
  db: '<ellipse cy="-15" rx="22" ry="9"/><path d="M-22-15v32a22 9 0 0 0 44 0v-32M-22 1a22 9 0 0 0 44 0"/>'
}
const points = [[116,143,'browser'],[503,143,'key'],[116,355,'db'],[503,355,'layers']]
function plate(x,y,w,h,thickness,rad,top,side,edge){
  const r=rad, s=r/2, t=thickness
  const rim=`M${-w} 0q0 ${s} ${r} ${2*s}L${-r} ${h-s}q${r} ${s} ${2*r} 0L${w-r} ${2*s}Q${w} ${s} ${w} 0`
  return `<g transform="translate(${x} ${y})" stroke="${edge}" stroke-width="1.25">
    <path fill="${side}" d="${rim}v${t}q0 ${s} -${r} ${2*s}L${r} ${h-s+t}q-${r} ${s} -${2*r} 0L${-w+r} ${2*s+t}Q${-w} ${s+t} ${-w} ${t}Z"/>
    <path fill="${top}" d="${rim}q0 -${s} -${r} -${2*s}L${r} -${h-s}q-${r} -${s} -${2*r} 0L${-w+r} -${2*s}Q${-w} -${s} ${-w} 0Z"/>
  </g>`
}
function node([x,y,icon]){
  return `<g transform="translate(${x} ${y})">
    <ellipse cy="24" rx="75" ry="36" fill="#2348a7" opacity=".16" filter="url(#shadow)"/>
    ${plate(0,7,76,42,12,12,'#e7ecff','url(#lightWall)','#9aaee4')}
    ${plate(0,-2,76,42,12,12,'url(#pearl)','url(#lightWall)','#9aaee4')}
    <path d="M-55 25l12 6" stroke="#5774ee" stroke-width="3" stroke-linecap="round"/>
    <g transform="translate(0 -3) matrix(1 .52 -1 .52 0 0) scale(.94)" fill="none" stroke="#253fa3" stroke-width="4.2" stroke-linejoin="round" stroke-linecap="round">${glyphs[icon]}</g>
  </g>`
}
export const hero=`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 620 486" fill="none" role="img" aria-label="XAuth connects applications, credentials and storage">
<defs>
  <pattern id="paper" width="80" height="44" patternUnits="userSpaceOnUse"><path d="M0 0l80 44M0 44 80 0" stroke="#bbcaef" stroke-width=".8"/></pattern>
  <radialGradient id="fade"><stop offset="45%" stop-color="white"/><stop offset="100%" stop-color="white" stop-opacity="0"/></radialGradient>
  <mask id="m"><ellipse cx="310" cy="246" rx="363" ry="249" fill="url(#fade)"/></mask>
  <linearGradient id="pearl" x2=".3" y2="1"><stop stop-color="#fff"/><stop offset=".64" stop-color="#f8faff"/><stop offset="1" stop-color="#e3eaff"/></linearGradient>
  <linearGradient id="lightWall"><stop stop-color="#e4edff"/><stop offset=".46" stop-color="#c6d5ff"/><stop offset=".52" stop-color="#b3c4f4"/><stop offset=".94" stop-color="#d9e4ff"/><stop offset="1" stop-color="#c1d1ff"/></linearGradient>
  <linearGradient id="top" x1=".3" x2=".7" y2="1"><stop stop-color="#5279ff"/><stop offset="1" stop-color="#1536ed"/></linearGradient>
  <linearGradient id="wall"><stop stop-color="#3755fb"/><stop offset=".47" stop-color="#243ef5"/><stop offset=".54" stop-color="#1027c0"/><stop offset="1" stop-color="#203ddf"/></linearGradient>
  <filter id="shadow" x="-60%" y="-80%" width="220%" height="300%"><feGaussianBlur stdDeviation="11"/></filter>
</defs>
<path d="M0 0h620v486H0z" fill="url(#paper)" mask="url(#m)"/>
<g stroke="#91aaff" stroke-width="1.1" stroke-dasharray="4 5">
  <path d="M33 246 310 94l277 152-277 152Z"/>
  <path d="M115 129 310 22l195 107M115 362l195 107 195-107"/>
</g>
<g stroke="#92abf0" stroke-width="1.5">${[[310,22],[310,470],[33,246],[587,246],[212,75],[409,416],[409,75],[212,416]].map(([x,y])=>`<path d="M${x-5} ${y}h10m-5-5v10"/>`).join('')}</g>
<g stroke-linecap="round">${points.map(([x,y],i)=>{
  const dx=x<310?-1:1,dy=y<250?-1:1
  const d=`M310 269l${dx*62} ${dy*34}q${dx*8} ${dy*4} ${dx*16} 0l${dx*17} ${-dy*9}q${dx*8} ${-dy*4} ${dx*16} 0L${x} ${y+18}`
  return `<path d="${d}" stroke="#fff" stroke-width="7"/><path d="${d}" stroke="#5276f8" stroke-width="2.2"/>
    <path class="pulse" d="${d}" stroke="#1336e3" stroke-width="4" stroke-dasharray="8 260" stroke-dashoffset="${i*65}"/>
    <circle cx="${310+dx*111}" cy="${269+dy*25}" r="4.6" fill="#fff" stroke="#3154f1" stroke-width="2"/>`
}).join('')}</g>
${points.map(node).join('')}
<g transform="translate(310 239)">
  <ellipse cy="73" rx="113" ry="53" fill="#244de0" opacity=".26" filter="url(#shadow)"/>
  ${plate(0,40,129,72,21,17,'url(#pearl)','url(#lightWall)','#849fe4')}
  ${plate(0,29,115,65,14,15,'#385fff','url(#wall)','#294bd5')}
  ${plate(0,11,129,72,21,17,'url(#pearl)','url(#lightWall)','#849fe4')}
  ${plate(0,-3,115,65,18,15,'#385fff','url(#wall)','#1835e5')}
  ${plate(0,-30,129,72,31,17,'url(#top)','url(#wall)','#1635dc')}
  <path d="M-115-18-10 39q10 5 20 0l105-57" stroke="#7d9cff" stroke-width="1.6"/>
  <g transform="translate(0 -31) matrix(1 .55 -1 .55 0 0) scale(2.12) translate(-20 -20)" fill="white">
    <path d="M6 8h9l19 24h-9zM24 8h10l-10 12-5-6zM6 32l10-12 5 6-5 6z"/>
  </g>
  ${[0,1,2].map(i=>`<circle cx="${37+i*10}" cy="${36-i*5.35}" r="2.5" fill="#c3e6ff"/>`).join('')}
  ${[0,1].map(i=>`<path d="M-96 ${i*29+45}l25 13.5" stroke="#556ffd" stroke-width="4.5" stroke-linecap="round"/>`).join('')}
</g>
<style>.pulse{animation:travel 4s linear infinite}@keyframes travel{to{stroke-dashoffset:-268}}@media(prefers-reduced-motion:reduce){.pulse{animation:none}}</style>
</svg>`
