# Keedex website

The site lives in `site/`: a one-page static site in plain HTML and CSS. No build step, no
JavaScript, no Worker script, and no third-party requests of any kind. It is deployed as a
Cloudflare Worker with static assets only (config in `wrangler.jsonc` at the repo root). This
note is in `docs/` on purpose, so that it is not published with the site.

| File | What it is |
|---|---|
| `site/index.html` | The page |
| `site/styles.css` | Styles (light and dark through `prefers-color-scheme`) |
| `site/favicon.svg` | Icon |
| `site/404.html` | Not-found page (served with status 404 for unknown paths, through `not_found_handling: "404-page"`) |
| `site/_headers` | Security headers. Cloudflare reads it as header rules; it is not served |
| `site/.assetsignore` | Files that `wrangler deploy` must not upload (`.DS_Store`) |
| `wrangler.jsonc` | Worker config: name `keedex`, `assets.directory` `./site`, no `main`, custom domain `keedex.app`, `workers_dev` off, `preview_urls` on |

The page states that Keedex is in development and nothing is released. Keep it that way until
that changes: when a release exists, update the status badge, the roadmap and the hero text.

## Preview locally

From the repo root:

```sh
npx wrangler dev --port 8000
```

Open <http://localhost:8000>. This runs the same asset handling as production, so it applies
`_headers` (the Content-Security-Policy included) and serves `404.html` for unknown paths. It
needs Node.js; the first run downloads wrangler from npm. `npx` runs the latest wrangler, not a
pinned version, so a new wrangler release can change behavior between runs.

## Deploy

The free plan covers this site. Requests to static assets are free and unlimited (Cloudflare's
billing docs), and there is no Worker code to bill.

`workers_dev` is off in `wrangler.jsonc`, so the Worker has no `workers.dev` address: the only
address is `keedex.app` (plus the branch preview URLs, see below).

### Before the first deploy: clear the old DNS records

The `keedex.app` and `www` hostnames currently have DNS records that point at origins which do not
answer (522/525). Delete them first, because a custom domain cannot be created over an existing
CNAME, and a CI deploy with `custom_domain` in the config fails, rather than asking, when a
conflicting record exists.

In the Cloudflare dashboard open **keedex.app → DNS → Records** and delete the existing records
for `keedex.app` (the apex) and `www`. The `www` record is replaced below, under "www".

### a) From this machine

From the repo root:

```sh
npx wrangler deploy
```

`npx` uses the latest wrangler, unpinned. `wrangler deploy` uploads everything in `site/` except
`_headers`, `_redirects` and `.assetsignore`; `.assetsignore` keeps `.DS_Store` out too.

The first run asks you to log in to Cloudflare and creates the Worker `keedex`. This deploys
whatever is in `site/` at that moment, committed or not.

### b) Git deploys (Workers Builds)

Prerequisite: `wrangler.jsonc` and `site/` must be committed and pushed to `master` before the
first build. Clear the old DNS records first (see above).

1. In the Cloudflare dashboard open **Workers & Pages**, then **Create application**, then
   **Continue with GitHub**, and pick `shingrus/keedex`.
2. Set:
   - Worker name: `keedex`. It must match `name` in `wrangler.jsonc`, or the build fails.
   - Production branch: `master`. The dashboard defaults to `main`, so change it.
   - Build command: *(leave empty)*. There is no build step.
   - Deploy command: `npx wrangler deploy` (this is the default).
   - Root directory: *(leave empty)*; `wrangler.jsonc` is at the repo root.
3. Save and deploy.
4. After the first deploy, open the Worker's **Settings → Build** and set the build watch paths:
   include `site/*, wrangler.jsonc`, leave exclude empty. Without this, every push redeploys,
   including Rust-only changes. Rules are exact paths or use `*` at the start or end.

A push to `master` that touches the watched paths builds and deploys. Other branches build a
Preview (with its own URL, under the Worker's **Previews**), not a production deploy. These URLs
are on `workers.dev` and are enabled by `preview_urls: true` in `wrangler.jsonc`.

### Custom domain

`keedex.app` is declared in `wrangler.jsonc` (`routes` with `custom_domain: true`) and is attached
on deploy. No dashboard step is needed for it. The zone is already on Cloudflare, so the DNS record
and the certificate are created automatically, as long as the old records were deleted (see above).

### www

`www.keedex.app` redirects to `keedex.app`; it does not serve a copy of the site. A custom domain
matches an exact hostname, so the Worker never sees `www` requests. The redirect is done by
Cloudflare before any request reaches an origin. Two steps, in the dashboard:

1. **DNS → Records**: add a proxied record for `www`, either `AAAA` with the value `100::` or `A`
   with the value `192.0.2.0` (the custom domain docs list both). These are reserved placeholder
   addresses; requests never reach them. The record must be proxied (orange cloud), or the
   redirect does not apply.
2. **Rules → Redirect Rules → Create rule → Redirect Rule**. The docs offer rule templates for
   common cases; if there is one for redirecting www to the root domain, pick it and check the
   settings. Otherwise name it, for example, "www to apex", and under "When incoming requests
   match" choose **Wildcard pattern**:
   - Request URL: `https://www.*`
   - Target URL: `https://${1}`
   - Status code: `301`
   - Preserve query string: on

   Deploy it. `${1}` is what `*` matched: `keedex.app/path`, so this is a redirect from
   `www.keedex.app/*` to `https://keedex.app/*`. To also redirect plain HTTP, use the request URL
   `http*://www.*` with the target URL `https://${2}`.

## After a deploy

Check the headers:
`curl -sI https://keedex.app/ | grep -i -E 'content-security|x-frame|referrer'`.
Check that `https://keedex.app/_headers` returns 404 and `https://keedex.app/nope` returns the
404 page.

`_headers` applies to responses served from `site/`. If you ever add a Worker script, it does not
apply to responses the script generates; set headers in the script then.

If you add anything that loads from another origin (a font, a script, an image host), change
the Content-Security-Policy in `site/_headers` first, or the browser will block it.
