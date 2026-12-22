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
| `site/sitemap.xml` | Sitemap with the one page. Update `lastmod` when the page changes meaningfully |
| `site/robots.txt` | Allows all crawlers and points to the sitemap |
| `site/llms.txt` | Short plain-text summary for language models ([llmstxt.org](https://llmstxt.org) format). Keep its status wording in step with the page |
| `site/404.html` | Not-found page (served with status 404 for unknown paths, through `not_found_handling: "404-page"`) |
| `site/_headers` | Security headers. Cloudflare reads it as header rules; it is not served |
| `site/.assetsignore` | Files that `wrangler deploy` must not upload (`.DS_Store`) |
| `wrangler.jsonc` | Worker config: name `keedex`, `assets.directory` `./site`, no `main`, custom domain `keedex.app`, `workers_dev` off, `preview_urls` on |

The page states that the macOS desktop app is released (version 0.0.1, Apple silicon, signed and
notarized) and links straight to its download. Everything else it says about the desktop app must
match what `crates/desktop` really does: say "available" only for what the code shows, and keep
the rest as planned. When a release changes, update the status badge, the roadmap and the hero
text.

## Releases

The "Download for Mac (Apple silicon)" button is a plain link to the DMG asset of a GitHub release,
by its versioned URL (now
`https://github.com/shingrus/keedex/releases/download/v0.0.1/Keedex-0.0.1-arm64.dmg`). It does not
follow "latest", so each new release must update that URL in `site/index.html` (the button and the
roadmap link) and in `site/llms.txt`. The link is a navigation to github.com, not a load, so the
Content-Security-Policy needs no change.

Workers Builds deploys any push to master that touches `site/` (see "Git deploys" below), so the
release must exist before the site change is pushed. Order:

1. Build the DMG with `scripts/package-macos.sh` (signed and notarized; see `docs/packaging.md`)
   and commit any build-script change.
2. Tag `vX.Y.Z` and publish a non-draft GitHub release with the DMG attached (`gh release create`).
3. Check that the asset URL answers 200:
   `curl -sIL -o /dev/null -w '%{http_code}\n' <url>`.
4. Only then commit and push, or deploy, the site change.

What to update in the site for a release: every hit of
`grep -n '0\.0\.1\|8\.9 MB\|arm64\|Apple silicon' site/` (version, size, architecture), and the
desktop feature list and the mockup figcaption when features change. Then bump `lastmod` in
`site/sitemap.xml`.

GitHub shows the size in MiB with an "MB" label, so its release page shows about 8.49 MB for the
same file that the site calls 8.9 MB.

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

A custom domain cannot be created over an existing DNS record for the same hostname, and a CI
deploy with `custom_domain` in the config fails, rather than asking, when one exists. So before
the first deploy, open **keedex.app → DNS → Records** in the Cloudflare dashboard and delete any
existing A, AAAA or CNAME records for `keedex.app` (the apex). This was done for the current
setup: the old records pointed at origins that did not answer (522/525).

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
   This is set for the current setup (since 2026-12-22).

A push to `master` that touches the watched paths builds and deploys; a push that touches
nothing under them does not deploy. Other branches build a Preview (with its own URL, under the
Worker's **Previews**), not a production deploy. These URLs are on `workers.dev` and are enabled
by `preview_urls: true` in `wrangler.jsonc`.

### Custom domain

`keedex.app` is declared in `wrangler.jsonc` (`routes` with `custom_domain: true`) and is attached
on deploy. No dashboard step is needed for it. The zone is already on Cloudflare, so the DNS record
and the certificate are created automatically, as long as the old records were deleted (see above).

### Always Use HTTPS

In the Cloudflare dashboard, for the `keedex.app` zone, open **SSL/TLS → Edge Certificates** and
turn on **Always Use HTTPS**. Without it, `http://keedex.app/` serves the page with a 200 instead
of redirecting to HTTPS. It is on for the current setup.

## After a deploy

- Plain HTTP redirects: `curl -sI http://keedex.app/` answers with a 301 to `https://keedex.app/`.
- The headers are sent:
  `curl -sI https://keedex.app/ | grep -i -E 'content-security|x-frame|referrer'`.
- `https://keedex.app/_headers` returns 404, and `https://keedex.app/nope` returns the 404 page.
- `https://keedex.app/sitemap.xml`, `/robots.txt` and `/llms.txt` return 200.
- The DMG download URL answers 200:
  `curl -sIL -o /dev/null -w '%{http_code}\n' <url>`.

`_headers` applies to responses served from `site/`. If you ever add a Worker script, it does not
apply to responses the script generates; set headers in the script then.

If you add anything that loads from another origin (a font, a script, an image host), change
the Content-Security-Policy in `site/_headers` first, or the browser will block it.
