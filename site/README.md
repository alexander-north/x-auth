# XAuth project site

The [project site](https://xauth.xandernorth.com/) is a separate, static Cloudflare Worker. It has no issuer bindings, OAuth client, secrets or database. The interactive demo models two fictional applications in memory. It uses Web Crypto and the client package's session codec. Reloading the page clears the demo.

From the repository root with Node.js 24, run

```sh
npm ci
npm run site:check
npm run site:dev
```

`npm run site:build` generates `site/dist/`, including the documentation, architecture diagrams, bundled demo and local fonts with their licenses. Rebuild after changing source files.

For a separate deployment, copy `site/wrangler.jsonc` to the ignored `site/wrangler.local.jsonc`. Choose a unique Worker name and add a `routes` array containing a custom domain you control. Verify the target and generated files before deploying.

```sh
npm run site:check
npx --no-install wrangler deploy --config site/wrangler.local.jsonc --dry-run
npx --no-install wrangler deploy --config site/wrangler.local.jsonc
```

Keep the site on a different hostname from the issuer. The repository's root `npm run deploy` command targets the issuer.
