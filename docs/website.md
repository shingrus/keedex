# Keedex website

The site lives in `site/`: a static site in plain HTML and CSS, one `index.html` per page. No build step and
no Worker script. The Cloudflare Web Analytics snippet is the only JavaScript and the only third-party
request (see "Web Analytics" below). It is deployed as a
Cloudflare Worker with static assets only (config in `wrangler.jsonc` at the repo root). This
note is in `docs/` on purpose, so that it is not published with the site.

| File | What it is |
|---|---|
| `site/index.html` | The home page |
| `site/<path>/index.html` | Every other page (`site/mac/index.html` is served at `/mac/`). The list is under "Pages" below |
| `site/styles.css` | Styles (light and dark through `prefers-color-scheme`) |
| `site/favicon.svg` | Icon |
| `site/sitemap.xml` | Sitemap with every page. Add a `<url>` when you add a page, and update `lastmod` when a page changes meaningfully |
| `site/robots.txt` | Allows all crawlers and points to the sitemap |
| `site/llms.txt` | Short plain-text summary for language models ([llmstxt.org](https://llmstxt.org) format). Keep its status wording in step with the home page, and its page list in step with the site |
| `site/404.html` | Not-found page (served with status 404 for unknown paths, through `not_found_handling: "404-page"`) |
| `site/_headers` | Security headers. Cloudflare reads it as header rules; it is not served |
| `site/.assetsignore` | Files that `wrangler deploy` must not upload (`.DS_Store`) |
| `wrangler.jsonc` | Worker config: name `keedex`, `assets.directory` `./site`, no `main`, custom domain `keedex.app`, `workers_dev` off, `preview_urls` on |

The site states that the macOS desktop app is released (version 0.0.10, Apple silicon or Intel, signed and
notarized) and links straight to its download. Everything it says about the desktop app must
match what `crates/desktop` really does: say "available" only for what the code shows, and say
"not yet" for the rest. When a release changes, update the status badge, the roadmap and the hero
text on the home page, and the pages listed under "What to update for a release".

## Pages

| Path | What it is |
|---|---|
| `/` | Home page: goals, mockup of the window (a design mockup, not a screenshot), principles, the latest 3 releases, roadmap (a timeline). Has the `SoftwareApplication` JSON-LD |
| `/download/` | The DMG button, requirements, size, SHA-256 and how to check it, install steps, how to open a database, other platforms |
| `/mac/` | "KeePass for Mac": what the Mac app does, what is not there yet, FAQ |
| `/releases/` | Release notes: the full history, newest first, one anchor per version (`#v0-0-2`) |
| `/features/` | Hub: the feature list of the released version and a "Not yet" list (no links) |
| `/features/sync/` | How Keedex merges a changed file on save, and what it does not do yet (conflicted copies of sync services) |
| `/features/kdbx/` | KDBX versions and ciphers, key files, round-trip tests |
| `/security/` | What can be checked in the code, limits, how to report a vulnerability |
| `/faq/` | Short answers; the only page with FAQ JSON-LD besides the guides. A question that is in its JSON-LD is not repeated as a question on any other page |
| `/guides/` and `/guides/<slug>/` | Nine general KeePass how-tos |
| `/compare/` and `/compare/<slug>/` | Keedex next to KeePassXC, KeePass 2 and the Mac clients |
| `/offline-password-manager/` | What an offline password manager is |
| `/privacy/` | Privacy policy of the apps and the website. See "Privacy policy" below |

The default auto-lock time is stated on `/security/` (with the other choices) and `/mac/`: 3 minutes,
with 1, 5, 15, 30 or 60 minutes or never to choose. The 3-minute default is newer than 0.0.9 (which
locks after 5 minutes), so that change goes live only with the release that has it.

Pages for features that are not released (Windows, Touch ID, Windows Hello, browser fill, sharing
from the app) do not exist on the site. Add one only when the feature ships.

The iPhone app is not released. These pages say it is coming to the App Store or label it "Coming
soon"; change them all when it is released: `/`, `/faq/` (and its JSON-LD), `/features/`, `/mac/`,
`/download/`, `/offline-password-manager/`, the three pages under `/compare/` (not the `/compare/`
index), `/guides/open-kdbx-file/` and `site/llms.txt`.

## Privacy policy

- `/privacy/` is the one page besides the 404 page without the download call-to-action: it is a policy.
- Update it **before** any app version that stores or sends something new, network features such as
  sharing included, and give it a new "Last updated" date and a new `lastmod` in the sitemap.
- App Store Connect uses `https://keedex.app/privacy/` as the privacy policy URL, so keep the address.

## Releases

The "Download for Mac" button is a plain link to the DMG asset of a GitHub release,
by its versioned URL (now
`https://github.com/shingrus/keedex/releases/download/v0.0.10/Keedex-0.0.10-universal.dmg`). It does not
follow "latest", so each new release must update that URL in `site/index.html` (the button, the
roadmap link and the JSON-LD), on `/download/` and in `site/llms.txt`. The link is a navigation to github.com, not a load, so the
Content-Security-Policy needs no change.

Workers Builds deploys any push to master that touches `site/` (see "Git deploys" below), so the
release must exist before the site change is pushed. Order:

1. Build the DMG with `scripts/package-macos.sh` (signed and notarized; see `docs/packaging.md`)
   and commit any build-script change.
2. Tag `vX.Y.Z` and publish a non-draft GitHub release with the DMG attached (`gh release create`).
3. Check that the asset URL answers 200:
   `curl -sIL -o /dev/null -w '%{http_code}\n' <url>`.
4. Only then commit and push, or deploy, the site change.

## What to update for a release

1. Every hit of the previous release's version and size, plus the architecture and minimum macOS:
   `grep -rn '<old version>\|<old size>\|arm64\|Apple silicon\|Intel\|universal\|macOS 11' site/` (escape the dots
   in the version). That includes the DMG URL and the SHA-256 on `/download/`, the DMG
   URL in `site/index.html` (button, roadmap link and `SoftwareApplication` JSON-LD:
   `softwareVersion`, `downloadUrl`, `operatingSystem`) and in `site/llms.txt`. Run the same grep on
   `README.md` too. Leave the older entries on
   `/releases/` and in the home page's "Release notes" as they are.
2. The feature lists: "What the Mac app does today" on `/mac/`, "What Keedex does" and "Not yet" on
   `/features/`, the "Not yet" and "Features" answers on `/faq/` (and the same questions in its
   JSON-LD), the comparison tables under `/compare/`, the roadmap and the mockup figcaption on the
   home page, and `/features/sync/` and `/security/` when the merge, locking, clipboard or master password
   field behavior changes. A feature that ships moves from "Not yet" to the list, and may get its own page then.
3. Every page that names the previous version in prose (`grep -rln '<old version>' site/`) and the
   "Updated" line of any guide whose text changed.
4. Page titles that carry a year (`/compare/best-keepass-client-mac/`: title, `og:title` and H1) are
   updated each January, together with the "Last checked" notes on the pages under `/compare/`.
5. `README.md`: the version, the DMG URL, the release tag link, the size, and the "What works in"
   list.
6. Add the new entry at the top of `/releases/` (move the "Latest" badge to it) and to "Release
   notes" on the home page. The home page shows the latest 3, so drop its oldest entry when you add one
   (`/releases/` keeps them all). Update the version numbers in the `/releases/`
   meta description, `og:description` and `site/llms.txt` line.
7. Fill in the size and the SHA-256 everywhere from the output of the build.
8. Then bump `lastmod` in `site/sitemap.xml` for the pages that changed.

The site gives the size in decimal megabytes (bytes / 1,000,000, one decimal). GitHub's release page
shows MiB with an "MB" label, so its figure is a little smaller.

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

## Web Analytics

Every HTML page, the 404 page included, has the Cloudflare Web Analytics snippet on its own line just
before `</body>`. The skeleton at the end of this file shows it.

- It counts page views and visits. See them in the Cloudflare dashboard under **Web Analytics**.
- The site sends `Referrer-Policy: strict-origin-when-cross-origin`, because Web Analytics needs the
  referrer to tell a new visit from a click inside the site. Other sites see only `https://keedex.app/`.
  Do not set it back to `no-referrer` while the counter is in use.
- Keep the dashboard on the manual JS snippet option. Automatic injection would report to the site's own
  address, which the policy blocks.
- The token in the snippet is public by design.
- The Content-Security-Policy allows exactly two hosts: `static.cloudflareinsights.com` for the script
  (`script-src`) and `cloudflareinsights.com` for the reports (`connect-src`).
- Ad blockers block it, so the counts run low.
- To remove it, delete the line from every page and from the skeleton, and set both `script-src` and
  `connect-src` in `site/_headers` back to `'none'`. The `Referrer-Policy` header can then go back to
  `no-referrer`.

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

## Page conventions

Every page follows these rules. A page that breaks one is a bug. The skeleton is at the end of this
section; copy it and change only the marked parts. The header, the footer and the call-to-action are
copied by hand into every page, so when you change one of them, change it in every file
(`grep -L 'foot-cols' site/*.html site/*/index.html site/*/*/index.html` lists pages that lack the
footer).

### Content rules

- **No JavaScript, except Web Analytics.** The Cloudflare Web Analytics snippet is the only JavaScript
  and the only third-party request allowed (see "Web Analytics" above). Everything else stays banned:
  no other scripts, no inline scripts, no other third-party requests, no external fonts or images, no
  inline `style` attributes (the policy allows styles from `/styles.css` only). The only other
  `<script>` allowed is `<script type="application/ld+json">`, which is data, not code.
- **Write only what the released version does.** Say "not yet" for what it does not do, and do not
  link to a page for a feature that has not shipped. Keedex is free. Do not invent file names,
  version numbers, OS minimums, file sizes, ratings, user counts, audits or awards. Check every
  feature claim and every technical detail (defaults, formats, behavior) against the code in
  `crates/` before it goes on a page. The window picture on the home page is a design mockup: any
  page that shows or describes it says so.
- **Download links** go to the versioned DMG URL (see "Releases"), or to `/download/`. Never to
  "latest".
- **Style:** plain, short, concrete sentences. No hype words ("revolutionary", "best-in-class",
  "seamless", "blazing"). American spelling ("favorites", "license", "color").
- **Competitors:** state only facts that their own sites support, and recommend them where they are
  better. KeePassXC runs on Linux, Windows and macOS. Strongbox and KeePassium are Apple-platform
  apps. MacPass is a Mac app. KeePass 2 is Windows-first and uses plugins. Say where Keedex does not
  do something.
- **One topic per page.** Two pages must not cover the same topic: `/features/sync/` is
  about Keedex's merge, `/guides/sync-keepass-between-devices/` is the how-to.
- **Public repository:** no marketing, competitor or traffic plans and no goals in
  any file of this repository.
- **Links:** every page links to at least two related pages and ends with the download
  call-to-action, except `/privacy/` and the 404 page. Use absolute paths with a trailing slash (`/mac/`, not `mac` or `/mac/index.html`).
- **Add each new page** to `site/sitemap.xml`, and to the hub page of its section. Every guide also goes in the footer's
  Guides column; any other page goes in the footer only if its section is listed there. It must have the Web Analytics snippet just before `</body>`, once.

### Head

- `<title>`: unique, 60 characters or fewer. The topic of the page first, the brand last or not at all.
- `<meta name="description">`: unique, 140 to 160 characters, one or two plain sentences.
- `<link rel="canonical" href="https://keedex.app/PATH/">`: absolute, `keedex.app`, trailing slash.
- Open Graph: `og:type` (`website`; `article` for guides), `og:title`, `og:description`, `og:url`
  (the same as the canonical), `og:site_name` (`Keedex`) and `og:locale` (`en_US`).
- Social image, directly after `og:locale`, in this order and the same on every page that has Open
  Graph tags (the 404 page has none): `og:image` (`https://keedex.app/og.png`), `og:image:width`
  (`1200`), `og:image:height` (`630`), `og:image:alt` ("Keedex: a fast, lightweight KeePass app,
  written in Rust") and `<meta name="twitter:card" content="summary_large_image">`.
  `site/og.png` is the one shared image, 1200×630 pixels. Its source is `scripts/og-image.svg`;
  render it with `rsvg-convert` and commit the PNG. The image is only for link previews: no page
  shows it.
- Exactly one `<h1>`.
- Breadcrumbs on every page except the home page: a visible `<nav class="crumbs"
  aria-label="Breadcrumb">` with an ordered list, the last item `aria-current="page"` and not a
  link, plus a `BreadcrumbList` JSON-LD block that has the same items, starting with Home.
- The skip link `<a class="skip" href="#main">` is the first thing in `<body>`, and `<main
  id="main">` follows the header.

### Structured data

All JSON-LD sits in the `<head>`, one `<script type="application/ld+json">` per block, as valid JSON.

- **Home page:** one `SoftwareApplication` block (`applicationCategory` "SecurityApplication",
  `operatingSystem` "macOS 11 or later (Apple silicon or Intel)", `softwareVersion`, `downloadUrl` (the
  versioned DMG URL), `offers` price 0, `license`, `url`). No `aggregateRating`, no `review`.
  Update `softwareVersion`, `downloadUrl` and `operatingSystem` with every release.
- **Guides:** `BreadcrumbList` plus `Article` (or `TechArticle` for how-to material) with
  `headline`, `description`, `datePublished`, `dateModified`, `author` and `publisher` as the
  `Organization` named "Keedex". Dates are real dates in ISO format.
- **FAQ blocks:** `FAQPage` is used only on `/faq/` and on the guides, and only when the questions
  and the answers are visible on the page, word for word. Build the visible text and the JSON from
  the same list. Never use `FAQPage` for a question that is repeated on another page. Every other
  page (home, platform, feature, security, comparison and positioning pages) shows its Q&A as
  visible text with no `FAQPage` markup.
- **Comparison pages:** `BreadcrumbList` only. No `ItemList`: it is meant for a list of pages on
  one site, and these lists mix products from different domains.
- Never mark up something the page does not show (ratings, prices, reviews).

### Layout classes

The classes are in `site/styles.css`. Do not add new CSS for a single page; if you need a new
component, add it to `styles.css` once and list it here.

| Class | Use |
|---|---|
| `.wrap`, `.wide` | Page width: 720px, or 960px for the header, the footer and wide figures |
| `.page-head` | The H1 and the `.lead` paragraph, under the breadcrumbs. Guides add `<p class="note">Updated <time datetime="YYYY-MM-DD">D Month YYYY</time></p>` after the lead, with the same date as `dateModified` |
| `.prose` | Long-form text, about 68 characters wide: `h2`, `h3`, `p`, `ul`, `ol`, `code`, `kbd`, `pre`, `blockquote`, `figure`. Do not put a `<section>` inside it |
| `.callout` | A boxed note inside `.prose` |
| `ol.timeline` | A vertical line with a dot per item, used by the home roadmap and `/releases/`. `li.done` is a filled dot, `li.now` a thick ring, a plain `li` a hollow dot. Always give the state as text too (`.st` in the `.h` row). `.releases` adds the release history styles |
| `ul.relnotes` | The latest releases on the home page |
| `ol.steps` | A numbered how-to list. Each `li` may start with a `<strong>` title on its own line |
| `.table-wrap` | Wrapper for a comparison `<table>`; on screens wider than 720px it breaks out to 960px, centered on the page, and it scrolls sideways on narrow screens. Give the table a `<caption>` |
| `ul.hub` with `a.card` | A grid of cards that are links: `<li><a class="card" href="..."><strong>Title</strong> <span>One line.</span></a></li>`. The hub pages use it |
| `.hub-block` | Spacing for a card grid placed straight after `.page-head` |
| `.cta` | The download band at the end of every page except `/privacy/` and the 404 page. The text can change; the primary button goes to `/download/`, except on `/download/` itself, where it goes to the DMG. No button may link to the page it is on |
| `.btn`, `.btn.primary`, `.actions` | Buttons |

A comparison table looks like this:

```html
<div class="table-wrap" role="region" aria-label="Keedex and KeePassXC compared" tabindex="0">
<table>
<caption>Keedex and KeePassXC compared, feature by feature</caption>
<thead><tr><th scope="col">Feature</th><th scope="col">Keedex</th><th scope="col">KeePassXC</th></tr></thead>
<tbody>
<tr><th scope="row">Platforms</th><td>macOS 11 or later, Apple silicon or Intel</td><td>Windows, macOS, Linux</td></tr>
</tbody>
</table>
</div>
```

### Navigation

The header has the brand link and a `<nav aria-label="Main">` with Download, Mac, Features, Guides and
Compare. The link whose URL is the current page carries `aria-current="page"` (`/download/`,
`/mac/`, `/features/`, `/guides/`, `/compare/`). On a page inside a section it is
`aria-current="true"` on the section link: Features for `/features/…`, Guides for `/guides/…`,
Compare for `/compare/…`. Every other page (the home page, `/security/`, `/faq/`,
`/offline-password-manager/`, `/privacy/`, `/releases/`, the 404 page) marks nothing. The breadcrumb's last item keeps
`aria-current="page"`. On a narrow screen the nav wraps onto a second row; there is no menu and no
menu script. The footer has four columns (Product, Guides, Compare, Project) and is the same on every
page, the home page and the 404 page included.

### Skeleton

Replace `TITLE`, `DESCRIPTION`, `PATH`, the breadcrumb names and the body. Mark the page's section in the
header: `aria-current="page"` on a hub page that is that URL, `aria-current="true"` on a page inside
the section (the skeleton shows it on Guides), or no marker on a standalone page.

```html
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>TITLE, 60 characters or fewer</title>
<meta name="description" content="DESCRIPTION, 140 to 160 characters">
<meta name="color-scheme" content="light dark">
<meta property="og:type" content="website">
<meta property="og:title" content="TITLE">
<meta property="og:description" content="DESCRIPTION">
<meta property="og:url" content="https://keedex.app/PATH/">
<meta property="og:site_name" content="Keedex">
<meta property="og:locale" content="en_US">
<link rel="canonical" href="https://keedex.app/PATH/">
<link rel="icon" href="/favicon.svg" type="image/svg+xml">
<link rel="stylesheet" href="/styles.css">
<script type="application/ld+json">{"@context":"https://schema.org","@type":"BreadcrumbList","itemListElement":[{"@type":"ListItem","position":1,"name":"Home","item":"https://keedex.app/"},{"@type":"ListItem","position":2,"name":"SECTION","item":"https://keedex.app/section/"},{"@type":"ListItem","position":3,"name":"PAGE NAME","item":"https://keedex.app/section/page/"}]}</script>
</head>
<body>
<a class="skip" href="#main">Skip to content</a>

<header class="top">
  <div class="wrap wide">
    <a class="brand" href="/"><img src="/favicon.svg" alt="" width="28" height="28">Keedex</a>
    <nav class="nav" aria-label="Main"><a href="/download/">Download</a><a href="/mac/">Mac</a><a href="/features/">Features</a><a href="/guides/" aria-current="true">Guides</a><a href="/compare/">Compare</a></nav>
  </div>
</header>

<main id="main">
<div class="wrap">
<nav class="crumbs" aria-label="Breadcrumb"><ol><li><a href="/">Home</a></li><li><a href="/section/">Section</a></li><li aria-current="page">Page name</li></ol></nav>
<div class="page-head">
<h1>The one H1</h1>
<p class="lead">One or two sentences.</p>
</div>
<div class="prose">
<p>Body text.</p>

<h2>A section heading</h2>
<p>...</p>
</div>
</div>

<section class="cta" aria-labelledby="cta-title">
  <div class="wrap">
    <div class="box">
      <h2 id="cta-title">Get Keedex 0.0.10 for Mac</h2>
      <p>Free and open source, for Macs with Apple silicon or Intel. Early software: open a copy of your .kdbx database first and keep a backup.</p>
      <div class="actions"><a class="btn primary" href="/download/">Download for Mac</a><a class="btn" href="/features/">See all features</a></div>
    </div>
  </div>
</section>
</main>

<footer>
  <div class="wrap wide">
  <div class="foot-cols">
    <!-- copy the footer from any page: four .foot-cols columns, the license line and the working-name line -->
  </div>
  </div>
</footer>
<!-- Cloudflare Web Analytics --><script type='module' src='https://static.cloudflareinsights.com/beacon.min.js' data-cf-beacon='{"token": "4f358fd18c4d43bda2a9f997922ac405"}'></script><!-- End Cloudflare Web Analytics -->
</body>
</html>
```
