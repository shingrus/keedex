# Keedex website

The site lives in `site/`: a one-page static site in plain HTML and CSS. No build step, no
JavaScript, no Cloudflare Functions, and no third-party requests of any kind. This note is in
`docs/` on purpose, so that it is not published with the site.

| File | What it is |
|---|---|
| `site/index.html` | The page |
| `site/styles.css` | Styles (light and dark through `prefers-color-scheme`) |
| `site/favicon.svg` | Icon |
| `site/404.html` | Not-found page (Cloudflare Pages serves it for unknown paths) |
| `site/_headers` | Security headers, read by Cloudflare Pages |

The page states that Keedex is in development and nothing is released. Keep it that way until
that changes: when a release exists, update the status badge, the roadmap and the hero text.

## Preview locally

```sh
npx wrangler pages dev site --port 8000
```

Open <http://localhost:8000>. This is Cloudflare's own local server for Pages, so it applies
`_headers` (the Content-Security-Policy included) and serves `404.html` for unknown paths, as
the deployed site does. It needs Node.js; the first run downloads wrangler from npm.

## Deploy to Cloudflare Pages

The free plan covers this site: it is static files only.

A Pages project is either Git-connected or direct-upload, and it cannot be switched from one
to the other later. Pick one before creating the project.

### a) Git integration

1. In the Cloudflare dashboard open **Workers & Pages**, then **Create**, then **Pages**, then
   **Connect to Git**, and pick the `shingrus/keedex` repository.
2. Set:
   - Framework preset: **None**
   - Build command: *(leave empty)*
   - Build output directory: `site`
   - Build watch paths, in the project's build settings: include `site/*`, so that pushes
     that only change the Rust code do not redeploy the site.
3. Save and deploy.

Git integration deploys only what is committed and pushed. Every push to the production branch
that touches the watched paths redeploys; other branches get preview URLs.

### b) Direct upload

```sh
npx wrangler pages project create keedex
npx wrangler pages deploy site --project-name keedex
```

`project create` is the explicit way to make the project. The deploy command can also create
it on the first run after asking you to log in to Cloudflare. This kind of project is not
connected to Git, so it never deploys by itself.

### Custom domain

Add one under the project's **Custom domains** tab. Keedex is a working name, and no domain
has been chosen.

## After a deploy

Check the headers:
`curl -sI https://<your-project>.pages.dev/ | grep -i -E 'content-security|x-frame|referrer'`.
If you add anything that loads from another origin (a font, a script, an image host), change
the Content-Security-Policy in `site/_headers` first, or the browser will block it.
